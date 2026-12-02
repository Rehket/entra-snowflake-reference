"""Snowflake on-behalf-of demo.

1. The user signs in to this app with Entra (authorization code flow). The token the app
   receives is for the app's OWN API (aud = this app, scp = access_as_user).
2. On demand, the backend exchanges that token on-behalf-of the user for a token whose
   audience is the "Snowflake OAuth Resource" app (scp = session:role-any).
3. The backend connects to Snowflake with that token (authenticator="oauth"). Snowflake
   maps the token's upn to the user, so the session runs as them, with their roles.

The app's client secret is read from Key Vault at startup (kvrotate rotates it). If Entra
rejects it as invalid, the app re-reads the current version once and retries.

Only context functions are run in Snowflake (no warehouse, no data).
Run:  uv run uvicorn app:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import asyncio
import base64
import html
import json
import logging
import os
import secrets
import time
from pathlib import Path

import msal
import snowflake.connector
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from datastar_py import ServerSentEventGenerator as SSE
from datastar_py.starlette import DatastarResponse
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse
from starlette.routing import Route

log = logging.getLogger("obo-demo")
logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
logging.getLogger("azure").setLevel(logging.WARNING)  # the SDK logs every request at INFO
logging.getLogger("snowflake.connector").setLevel(logging.WARNING)  # login/HTTP chatter at INFO
# At login the connector probes AWS/Azure/GCP metadata endpoints (169.254.169.254) to report the
# client's platform in telemetry. Off a cloud VM every probe fails, costing up to ~2s per login.
os.environ.setdefault("SNOWFLAKE_DISABLE_PLATFORM_DETECTION", "true")

DATASTAR = ('<script type="module" crossorigin="anonymous" '
            'src="https://cdn.jsdelivr.net/gh/starfederation/datastar@v1.0.5/bundles/datastar.js" '
            'integrity="sha384-I5ZBss7tGk4woQRId7UUph5fK/sRNd610VQSd68g7pwCBr4VnUB9GwSvBez2roGF"></script>')


def load_env(path: Path) -> dict[str, str]:
    env = {}
    for line in (path.read_text() if path.exists() else "").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


CFG = load_env(Path(__file__).with_name(".env"))
_missing = [k for k in ("TENANT_ID", "CLIENT_ID", "SNOWFLAKE_ACCOUNT", "CLIENT_SECRET_VAULT", "CLIENT_SECRET_NAME")
            if not CFG.get(k)]
if _missing:
    raise SystemExit(f"app/.env is missing {', '.join(_missing)}; run `deploy.py entra-up` (it writes app/.env)")
AUTHORITY = f"https://login.microsoftonline.com/{CFG['TENANT_ID']}"
VERIFY_SQL = ("select current_user(), current_role(), current_secondary_roles(), "
              "is_role_in_session('ACCOUNTADMIN')")


# --------------------------------------------------------------------------- client secret + MSAL

class EntraClient:
    """MSAL confidential client whose secret comes from Key Vault and survives rotation."""

    def __init__(self) -> None:
        self._kv = SecretClient(f"https://{CFG['CLIENT_SECRET_VAULT']}.vault.azure.net",
                                DefaultAzureCredential())
        self._loaded_at = 0.0
        self.app = self._build()

    def _build(self) -> msal.ConfidentialClientApplication:
        secret = self._kv.get_secret(CFG["CLIENT_SECRET_NAME"])  # latest version
        self._loaded_at = time.time()
        log.info("client secret loaded from Key Vault (version %s, key id %s)",
                 secret.properties.version, (secret.properties.tags or {}).get("entra-key-id"))
        return msal.ConfidentialClientApplication(
            CFG["CLIENT_ID"], authority=AUTHORITY, client_credential=secret.value,
            token_cache=getattr(self, "app", None) and self.app.token_cache)

    def call(self, fn_name: str, *args, **kwargs) -> dict:
        """Run an MSAL call; on 'invalid client secret' reload the secret once and retry."""
        result = getattr(self.app, fn_name)(*args, **kwargs)
        if (isinstance(result, dict) and result.get("error") == "invalid_client"
                and time.time() - self._loaded_at > 30):
            log.warning("Entra rejected the client secret (%s); reloading from Key Vault",
                        (result.get("error_codes") or ["?"])[0])
            self.app = self._build()
            result = getattr(self.app, fn_name)(*args, **kwargs)
        return result


ENTRA = EntraClient()
SESSIONS: dict[str, dict] = {}  # server-side session store: sid -> {flow, account, claims}


def sess(request: Request) -> dict:
    sid = request.session.get("sid")
    if not sid or sid not in SESSIONS:
        sid = secrets.token_urlsafe(24)
        request.session["sid"] = sid
        SESSIONS[sid] = {}
    return SESSIONS[sid]


def claims(token: str) -> dict:
    """Decode a JWT payload for display only. Snowflake verifies the signature itself."""
    p = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def cached_accounts(s: dict) -> list[dict]:
    """This session's account(s) in the token cache, which every user of this confidential client
    shares. get_accounts() only filters by username, so match the exact account (oid.tid) here."""
    if not s.get("account"):
        return []
    return [a for a in ENTRA.app.get_accounts() if a.get("home_account_id") == s["account"]]


def app_token(s: dict) -> str:
    """The signed-in user's token for THIS app's API (the OBO assertion), refreshed if needed."""
    accounts = cached_accounts(s)
    if not accounts:
        raise PermissionError("not signed in")
    r = ENTRA.call("acquire_token_silent", [CFG["APP_SCOPE"]], account=accounts[0])
    if not r or "access_token" not in r:
        raise PermissionError((r or {}).get("error_description", "session expired; sign in again"))
    return r["access_token"]


def snowflake_token(s: dict) -> tuple[str, str]:
    """On-behalf-of exchange: user's app token -> Snowflake token. Returns (assertion, sf_token)."""
    assertion = app_token(s)
    r = ENTRA.call("acquire_token_on_behalf_of", user_assertion=assertion, scopes=[CFG["SNOWFLAKE_SCOPE"]])
    if "access_token" not in r:
        raise PermissionError(f"{r.get('error')}: {r.get('error_description', '')[:300]}")
    return assertion, r["access_token"]


# --------------------------------------------------------------------------- HTML

def page(body: str) -> HTMLResponse:
    return HTMLResponse(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Snowflake OBO Demo</title>{DATASTAR}
<style>
:root {{ --bg:#f7f7f5; --fg:#1d1d1b; --muted:#6b6b66; --card:#fff; --line:#e3e3de; --accent:#29b5e8; --bad:#c0392b; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#141414; --fg:#ececea; --muted:#9a9a94; --card:#1e1e1e; --line:#2e2e2e; }} }}
body {{ margin:0; background:var(--bg); color:var(--fg); font:15px/1.5 system-ui, sans-serif; }}
main {{ max-width:960px; margin:0 auto; padding:24px 16px; }}
h1 {{ font-size:1.4rem; margin:0 0 4px; }} .muted {{ color:var(--muted); }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:16px; margin:16px 0; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(280px, 1fr)); gap:16px; }}
button, .btn {{ background:var(--accent); color:#04121a; border:0; border-radius:8px; padding:8px 14px; font-weight:600; cursor:pointer; text-decoration:none; display:inline-block; }}
button[disabled] {{ opacity:.5; cursor:wait; }}
table {{ border-collapse:collapse; width:100%; font-size:13px; }} td {{ border-top:1px solid var(--line); padding:4px 6px; vertical-align:top; word-break:break-all; }}
td:first-child {{ color:var(--muted); white-space:nowrap; word-break:normal; }}
.bad {{ color:var(--bad); font-weight:600; }}
</style></head><body><main>{body}</main></body></html>""")


def kv_table(rows: dict) -> str:
    return "<table>" + "".join(f"<tr><td>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>"
                               for k, v in rows.items()) + "</table>"


def token_summary(c: dict) -> dict:
    keys = ("aud", "iss", "ver", "scp", "upn", "preferred_username", "oid", "appid", "azp")
    out = {k: c[k] for k in keys if k in c}
    out["expires in"] = f"{int(c['exp'] - time.time())} s"
    return out


# --------------------------------------------------------------------------- routes

async def index(request: Request):
    s = sess(request)
    if not s.get("account"):
        return page("""<h1>Snowflake on-behalf-of demo</h1>
<p class="muted">Sign in with Entra; the app then connects to Snowflake as you.</p>
<a class="btn" href="/login">Sign in with Microsoft</a>""")
    who = html.escape(s["claims"].get("preferred_username", "?"))
    return page(f"""<h1>Snowflake on-behalf-of demo</h1>
<p class="muted">Signed in as <b>{who}</b> · <a href="/logout">sign out</a></p>
<div class="card" data-signals:loading="false">
  <button data-on:click="@get('/api/obo')" data-indicator:loading data-attr:disabled="$loading">1. Exchange token (OBO)</button>
  <button data-on:click="@get('/api/snowflake')" data-indicator:loading data-attr:disabled="$loading">2. Connect to Snowflake as me</button>
  <span class="muted" data-show="$loading">working…</span>
</div>
<div id="result"></div>""")


async def login(request: Request):
    s = sess(request)
    s["flow"] = ENTRA.app.initiate_auth_code_flow([CFG["APP_SCOPE"]], redirect_uri=CFG["REDIRECT_URI"])
    return RedirectResponse(s["flow"]["auth_uri"])


async def callback(request: Request):
    s = sess(request)
    flow = s.pop("flow", None)
    if not flow:
        return RedirectResponse("/")
    r = ENTRA.call("acquire_token_by_auth_code_flow", flow, dict(request.query_params))
    if "access_token" not in r:
        return page(f"<h1>Sign-in failed</h1><p class='bad'>{html.escape(r.get('error', ''))}</p>"
                    f"<p>{html.escape(r.get('error_description', ''))}</p><a href='/'>back</a>")
    s["account"] = r["id_token_claims"]["oid"] + "." + r["id_token_claims"]["tid"]
    s["claims"] = r["id_token_claims"]
    return RedirectResponse("/")


async def logout(request: Request):
    s = sess(request)
    for a in cached_accounts(s):
        ENTRA.app.remove_account(a)
    SESSIONS.pop(request.session.get("sid", ""), None)
    request.session.clear()
    return RedirectResponse(f"{AUTHORITY}/oauth2/v2.0/logout?post_logout_redirect_uri=http://localhost:8000/")


def error_fragment(msg: str) -> str:
    return f'<div id="result" class="card"><p class="bad">{html.escape(msg)}</p></div>'


async def api_obo(request: Request):
    s = sess(request)
    try:
        assertion, sf = await asyncio.to_thread(snowflake_token, s)
    except PermissionError as e:
        return DatastarResponse(SSE.patch_elements(error_fragment(str(e))))
    except Exception:
        log.exception("token exchange failed")  # details stay in the server log
        return DatastarResponse(SSE.patch_elements(error_fragment("Unexpected error; see the server log.")))
    return DatastarResponse(SSE.patch_elements(f"""<div id="result" class="grid">
  <div class="card"><b>Token the app received</b><p class="muted">audience = this app; it can't be used with Snowflake</p>{kv_table(token_summary(claims(assertion)))}</div>
  <div class="card"><b>Token for Snowflake (on-behalf-of)</b><p class="muted">audience = Snowflake OAuth Resource; Snowflake maps <code>upn</code> to you</p>{kv_table(token_summary(claims(sf)))}</div>
</div>"""))


def run_snowflake(sf_token: str) -> dict:
    with snowflake.connector.connect(account=CFG["SNOWFLAKE_ACCOUNT"], authenticator="oauth", token=sf_token,
                                     login_timeout=30, client_session_keep_alive=False,
                                     # one query, then close: always log the session out
                                     enable_server_session_keep_alive_auto_detection=False) as conn:
        user, role, secondary, admin = conn.cursor().execute(VERIFY_SQL).fetchone()
        return {"current_user()": user, "current_role()": role, "current_secondary_roles()": secondary,
                "ACCOUNTADMIN active in session": admin, "session id": conn.session_id}


async def api_snowflake(request: Request):
    s = sess(request)

    async def events():
        yield SSE.patch_elements('<div id="result" class="card"><p class="muted">Exchanging token, then signing in to Snowflake…</p></div>')
        try:
            _, sf = await asyncio.to_thread(snowflake_token, s)
            info = await asyncio.to_thread(run_snowflake, sf)
        except PermissionError as e:
            yield SSE.patch_elements(error_fragment(str(e)))
            return
        except snowflake.connector.errors.Error as e:
            yield SSE.patch_elements(error_fragment(f"Snowflake rejected the connection: {e.msg} (errno {e.errno})"))
            return
        except Exception:
            log.exception("Snowflake connection failed")  # details stay in the server log
            yield SSE.patch_elements(error_fragment("Unexpected error; see the server log."))
            return
        warn = ('<p class="bad">ACCOUNTADMIN is active as a secondary role in this session. See README, '
                '"Secondary roles".</p>') if info["ACCOUNTADMIN active in session"] else ""
        yield SSE.patch_elements(f'<div id="result" class="card"><b>Snowflake session</b>{warn}{kv_table(info)}</div>')

    return DatastarResponse(events())


app = Starlette(
    routes=[Route("/", index), Route("/login", login), Route("/auth/callback", callback),
            Route("/logout", logout), Route("/api/obo", api_obo), Route("/api/snowflake", api_snowflake)],
    middleware=[Middleware(SessionMiddleware, secret_key=secrets.token_urlsafe(32), same_site="lax",
                           https_only=False, max_age=8 * 3600)],
)
