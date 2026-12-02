#!/usr/bin/env python3
"""deploy.py - build and tear down Snowflake External OAuth with Microsoft Entra ID.

Standard library only (Python 3.11+). Drives `az` (Bicep) and `snow` (Snowflake CLI)
through subprocess. Reads config.env (copy config.example.env). Never prints tokens or secrets.

    python3 deploy.py up              # entra-up, then snowflake-up, then verify
    python3 deploy.py entra-up        # Bicep: apps, consent, demo secret (Entra admin)
    python3 deploy.py handoff         # print the non-secret values the Snowflake admin needs
    python3 deploy.py snowflake-up    # sql/01 integration, sql/10 app user, sql/11 automation user
    python3 deploy.py verify          # get a real token as you; sign in to Snowflake with it
    python3 deploy.py down            # drop integration + users, delete apps + secret + resource group
    python3 deploy.py status

Add --dry-run to print the commands instead of running them (read-only lookups still run).

snowflake-up confirms the integration's issuer and audience from a real token instead of
trusting the expected values: a one-character mismatch (v1's trailing slash, or a v1 URI
audience where v2 has the client ID) makes Snowflake reject every token.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATE = ROOT / ".state"           # gitignored: generated kvrotate config, handoff.env
DEPLOYMENT = "snowflake-entra-oauth"
DRY_RUN = False


# --------------------------------------------------------------------------- helpers

def log(msg: str) -> None:
    print(f"==> {msg}", flush=True)


def load_config() -> dict[str, str]:
    cfg: dict[str, str] = {}
    path = ROOT / "config.env"
    if not path.exists():
        sys.exit("config.env not found: copy config.example.env to config.env and fill it in")
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line and "=" in line:
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip()
    cfg.update({k: v for k, v in os.environ.items() if k in cfg})
    if not cfg.get("SNOWFLAKE_ACCOUNT"):
        sys.exit("config.env: set SNOWFLAKE_ACCOUNT (<org>-<account>)")
    return cfg


def run(args: list[str], *, capture: bool = False, mutating: bool = True, check: bool = True,
        stdin: str | None = None, show: list[str] | None = None) -> str:
    """Run a command. `show` replaces args in the echoed line (to hide paths/values)."""
    print("    $ " + shlex.join(show or args), flush=True)
    if DRY_RUN and mutating:
        return ""
    exe = shutil.which(args[0])
    if not exe:
        sys.exit(f"{args[0]} not found on PATH")
    p = subprocess.run([exe, *args[1:]], input=stdin, text=True,
                       stdout=subprocess.PIPE if capture else None,
                       stderr=subprocess.PIPE if capture else None)
    if check and p.returncode != 0:
        err = (p.stderr or "").strip()
        sys.exit(f"command failed (exit {p.returncode}): {shlex.join(show or args)}\n{err}")
    return (p.stdout or "") if capture else ""


def az_json(args: list[str], *, mutating: bool = False, check: bool = True):
    out = run(["az", *args, "-o", "json", "--only-show-errors"], capture=True,
              mutating=mutating, check=check)
    return json.loads(out) if out.strip() else None


def snow_args(cfg: dict[str, str]) -> list[str]:
    return ["-c", cfg["SNOWFLAKE_CONNECTION"]] if cfg.get("SNOWFLAKE_CONNECTION") else []


def jwt_claims(token: str) -> dict:
    """Decode a JWT payload for inspection only (Snowflake verifies the signature)."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


@contextlib.contextmanager
def secret_file(content: str):
    """0600 temp file, removed afterwards; keeps tokens off command lines."""
    fd, path = tempfile.mkstemp(prefix="sfoauth-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
        yield path
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)


def outputs() -> dict[str, str] | None:
    d = az_json(["deployment", "group", "show", "-g", CFG["RESOURCE_GROUP"], "-n", DEPLOYMENT,
                 "--query", "properties.outputs"], check=False)
    return {k: v["value"] for k, v in d.items()} if d else None


def require_outputs() -> dict[str, str]:
    o = outputs()
    if not o:
        sys.exit(f"no deployment {DEPLOYMENT!r} in {CFG['RESOURCE_GROUP']}; run `deploy.py entra-up` first")
    return o


def user_token(scope: str, attempts: int = 12) -> str:
    """Token for the signed-in az user. Retries while new apps/consent propagate in Entra."""
    for i in range(1, attempts + 1):
        p = subprocess.run([shutil.which("az") or "az", "account", "get-access-token", "--scope", scope,
                            "--query", "accessToken", "-o", "tsv", "--only-show-errors"],
                           capture_output=True, text=True)
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout.strip()
        first = (p.stderr.strip().splitlines() or ["?"])[0]
        if i == attempts:
            sys.exit(f"could not get a token for {scope}: {first}")
        log(f"token not available yet ({first[:120]}); retry {i}/{attempts - 1} in 10s")
        time.sleep(10)
    raise AssertionError


# --------------------------------------------------------------------------- Entra

def rotator_principal_id(cfg: dict[str, str], key: str) -> str:
    """Object ID of the managed identity named by `key` (<resource group>/<name>), or ""."""
    if not cfg.get(key):
        return ""
    if cfg.get("ENTRA_ROTATOR_IDENTITY") and cfg["ENTRA_ROTATOR_IDENTITY"] == cfg.get("SNOWFLAKE_ROTATOR_IDENTITY"):
        log("WARNING: ENTRA_ROTATOR_IDENTITY and SNOWFLAKE_ROTATOR_IDENTITY are the same identity. It will "
            "hold Graph Application.ReadWrite.OwnedBy (tenant-wide read) and the power to add keys to "
            "Snowflake service users. Use two; see kvrotate/GITHUB_ACTIONS.md, \"Two identities\".")
    rg, name = cfg[key].split("/", 1)
    oid = az_json(["identity", "show", "-g", rg, "-n", name, "--query", "principalId"])
    log(f"{key} {name}: object id {oid}")
    return oid


def entra_up(cfg: dict[str, str]) -> None:
    if cfg["DEPLOY_DEMO_APP"].lower() == "true" and not cfg.get("ROTATION_VAULT"):
        sys.exit("DEPLOY_DEMO_APP=true needs ROTATION_VAULT: the demo app's client secret lives only in "
                 "Key Vault. Set it to a vault you can write to, or set DEPLOY_DEMO_APP=false.")
    rotator_oid = rotator_principal_id(cfg, "ENTRA_ROTATOR_IDENTITY")

    log(f"resource group {cfg['RESOURCE_GROUP']} (holds deployment history only)")
    if az_json(["group", "exists", "-n", cfg["RESOURCE_GROUP"]]) and not owns_resource_group(cfg):
        sys.exit(f"resource group {cfg['RESOURCE_GROUP']} exists and isn't tagged purpose={DEPLOYMENT}; "
                 "pick a new RESOURCE_GROUP (down deletes it)")
    run(["az", "group", "create", "-n", cfg["RESOURCE_GROUP"], "-l", cfg["LOCATION"],
         "--tags", f"purpose={DEPLOYMENT}", "-o", "none", "--only-show-errors"])

    log("Bicep: Entra apps, service principals, admin consent")
    run(["az", "deployment", "group", "create", "-g", cfg["RESOURCE_GROUP"], "-n", DEPLOYMENT,
         "-f", str(ROOT / "infra" / "main.bicep"),
         "-p", f"appPrefix={cfg['APP_PREFIX']}",
         f"allowAzureCliForTesting={cfg['ALLOW_AZURE_CLI'].lower()}",
         f"accessTokenVersion={cfg.get('ACCESS_TOKEN_VERSION', '2')}",
         f"deployDemoApp={cfg['DEPLOY_DEMO_APP'].lower()}",
         f"demoRedirectUri={cfg['DEMO_REDIRECT_URI']}",
         f"rotatorPrincipalId={rotator_oid}",
         f"enableSnowflakeWorkloadIdentity={cfg.get('ENABLE_WORKLOAD_IDENTITY', 'false').lower()}",
         "-o", "none", "--only-show-errors"])
    if DRY_RUN:
        return
    o = require_outputs()
    write_handoff(o, cfg)
    if o.get("demoAppId"):
        write_app_env(o, cfg)
        if cfg.get("ROTATION_VAULT"):
            first_secret(o, cfg)


def first_secret(o: dict[str, str], cfg: dict[str, str]) -> None:
    """Create the demo app's client secret with kvrotate itself, so the first secret is made
    (and tagged) exactly the way scheduled rotations will make it."""
    vault, name = cfg["ROTATION_VAULT"], cfg["ROTATION_SECRET_NAME"]
    existing = az_json(["keyvault", "secret", "list-versions", "--vault-name", vault, "--name", name,
                        "--query", "length(@)"], check=False)
    if existing:
        log(f"{vault}/{name} already has {existing} version(s); not creating another (rotate with kvrotate)")
        return
    STATE.mkdir(exist_ok=True)
    toml = STATE / "kvrotate.toml"
    toml.write_text(kvrotate_entry(o, cfg, header=True))
    kvrotate = (ROOT / cfg["KVROTATE"]).resolve()
    log(f"first client secret via kvrotate -> {vault}/{name}")
    run([sys.executable, str(kvrotate), "rotate", "-c", str(toml)])


def kvrotate_entry(o: dict[str, str], cfg: dict[str, str], header: bool = False) -> str:
    head = '[defaults]\ntags = { managed-by = "kvrotate", project = "snowflake-entra-oauth" }\n\n' if header else ""
    return head + (
        "# Snowflake OBO demo app's client secret (snowflake-entra-oauth).\n"
        "[[secret]]\n"
        f'vault = "{cfg["ROTATION_VAULT"]}"\n'
        f'name = "{cfg["ROTATION_SECRET_NAME"]}"\n'
        'type = "entra-app-secret"\n'
        f'app_id = "{o["demoAppId"]}"\n'
        'object = "app"\n'
        f'expires_in_days = {int(cfg["ROTATION_EXPIRES_IN_DAYS"])}\n'
    )


def write_handoff(o: dict[str, str], cfg: dict[str, str]) -> None:
    STATE.mkdir(exist_ok=True)
    p = STATE / "handoff.env"
    p.write_text(
        "# Values for the Snowflake administrator. None of these are secrets.\n"
        f"TENANT_ID={o['tenantId']}\n"
        f"ACCESS_TOKEN_VERSION={o['accessTokenVersion']}\n"
        f"ISSUER={o['issuer']}\n"
        f"JWS_KEYS_URL={o['jwsKeysUrl']}\n"
        f"AUDIENCE={o['audience']}\n"
        f"SCOPE={o['snowflakeScope']}\n"
        f"USER_MAPPING_CLAIM=upn\n"
        f"USER_MAPPING_ATTRIBUTE={cfg['USER_MAPPING_ATTRIBUTE']}\n")
    log(f"wrote {p.relative_to(ROOT)}")


def write_app_env(o: dict[str, str], cfg: dict[str, str]) -> None:
    p = ROOT / "app" / ".env"
    p.parent.mkdir(exist_ok=True)
    p.write_text(
        "# Generated by deploy.py entra-up. No secrets: the client secret is read from Key Vault.\n"
        f"TENANT_ID={o['tenantId']}\n"
        f"CLIENT_ID={o['demoAppId']}\n"
        f"APP_SCOPE={o['demoScope']}\n"
        f"SNOWFLAKE_SCOPE={o['snowflakeScope']}\n"
        f"SNOWFLAKE_ACCOUNT={cfg['SNOWFLAKE_ACCOUNT']}\n"
        f"REDIRECT_URI={o['demoRedirectUri']}\n"
        f"CLIENT_SECRET_VAULT={cfg.get('ROTATION_VAULT', '')}\n"
        f"CLIENT_SECRET_NAME={cfg.get('ROTATION_SECRET_NAME', '')}\n")
    log(f"wrote {p.relative_to(ROOT)}")


def handoff(cfg: dict[str, str]) -> None:
    p = STATE / "handoff.env"
    if not p.exists():
        write_handoff(require_outputs(), cfg)
    print(p.read_text())


# --------------------------------------------------------------------------- Snowflake

def snowflake_up(cfg: dict[str, str]) -> None:
    o = require_outputs()
    upn = cfg.get("APP_USER_UPN") or ""
    log("confirming issuer and audience from a real token (yours, via Azure CLI)")
    if cfg["ALLOW_AZURE_CLI"].lower() == "true":
        c = jwt_claims(user_token(o["snowflakeScope"]))
        for claim in ("iss", "aud", "upn", "scp", "ver"):
            print(f"    {claim:4} {c.get(claim)}")
        want = "2.0" if int(o["accessTokenVersion"]) == 2 else "1.0"
        if c.get("ver") != want:
            mins = max(0, int((c["exp"] - time.time()) / 60))
            sys.exit(f"token is v{c.get('ver')} but the app now issues v{want}: the Azure CLI cached a token "
                     f"from before the change. Rerun in about {mins} min, when it expires.")
        if "upn" not in c:
            sys.exit("token has no upn claim; check the resource app's optionalClaims (see README)")
        issuer, audience = c["iss"], c["aud"]
        upn = upn or c["upn"]
        if issuer != o["issuer"] or audience != o["audience"]:
            log("NOTE: token differs from the expected values; using the token's")
    else:
        log("ALLOW_AZURE_CLI=false: using expected values from the deployment")
        issuer, audience = o["issuer"], o["audience"]

    log(f"creating {cfg['INTEGRATION_NAME']} (metadata only; no warehouse)")
    run(["snow", "sql", *snow_args(cfg), "-f", str(ROOT / "sql" / "01_create_integration.sql"),
         "-D", f"integration_name={cfg['INTEGRATION_NAME']}",
         "-D", f"issuer={issuer}",
         "-D", f"jws_keys_url={o['jwsKeysUrl']}",
         "-D", f"audience={audience}",
         "-D", f"mapping_attribute={cfg['USER_MAPPING_ATTRIBUTE']}"])

    if cfg.get("APP_USER"):
        if not cfg.get("APP_USER_ROLE"):
            sys.exit("APP_USER needs APP_USER_ROLE: the user's normal (non-admin) working role")
        if cfg["APP_USER_ROLE"].upper() in ADMIN_ROLES:
            sys.exit(f"APP_USER_ROLE={cfg['APP_USER_ROLE']} is an administrator role; see sql/10_app_user.sql")
        if cfg["USER_MAPPING_ATTRIBUTE"] != "LOGIN_NAME":
            sys.exit("APP_USER needs USER_MAPPING_ATTRIBUTE=LOGIN_NAME (sql/10 sets LOGIN_NAME to the UPN)")
        upn = upn or az_json(["account", "show", "--query", "user.name"])
        log(f"app user {cfg['APP_USER']}: LOGIN_NAME={upn}, role {cfg['APP_USER_ROLE']}, no admin roles")
        run(["snow", "sql", *snow_args(cfg), "-f", str(ROOT / "sql" / "10_app_user.sql"),
             "-D", f"user={cfg['APP_USER']}", "-D", f"upn={upn}", "-D", f"role={cfg['APP_USER_ROLE']}"])

    if cfg.get("AUTOMATION_USER"):
        if not o.get("wifServicePrincipalId"):
            sys.exit("AUTOMATION_USER needs ENABLE_WORKLOAD_IDENTITY=true and `deploy.py entra-up` first")
        subject = rotator_principal_id(cfg, "SNOWFLAKE_ROTATOR_IDENTITY")
        if not subject:
            sys.exit("AUTOMATION_USER needs SNOWFLAKE_ROTATOR_IDENTITY (the managed identity that signs in as it)")
        log(f"automation user {cfg['AUTOMATION_USER']}: signs in as managed identity {subject}")
        run(["snow", "sql", *snow_args(cfg), "-f", str(ROOT / "sql" / "11_automation_user.sql"),
             "-D", f"user={cfg['AUTOMATION_USER']}", "-D", f"role={cfg['AUTOMATION_ROLE']}",
             "-D", f"issuer={o['wifIssuer']}", "-D", f"subject={subject}",
             "-D", f"managed_user={cfg['MANAGED_USER']}"])


ADMIN_ROLES = {"ACCOUNTADMIN", "SECURITYADMIN", "USERADMIN", "ORGADMIN", "GLOBALORGADMIN"}


VERIFY_SQL = ("select current_user() as user, current_role() as role, "
              "current_secondary_roles() as secondary_roles, current_available_roles() as available_roles")


def verify(cfg: dict[str, str]) -> None:
    o = require_outputs()
    if cfg["ALLOW_AZURE_CLI"].lower() != "true":
        sys.exit("verify uses the Azure CLI as the client; set ALLOW_AZURE_CLI=true or use the demo app")
    log("getting a Snowflake token as you")
    token = user_token(o["snowflakeScope"])
    c = jwt_claims(token)
    log(f"token: upn={c.get('upn')} scp={c.get('scp')} exp in {int(c['exp'] - time.time())}s")
    log("signing in to Snowflake with it (External OAuth); context functions only, no warehouse")
    if DRY_RUN:
        print("    $ snow sql -x --account ... --authenticator OAUTH --token-file-path <0600 tmp> -q ...")
        return
    with secret_file(token) as path:
        p = subprocess.run([shutil.which("snow") or "snow", "sql", "-x", "--account", cfg["SNOWFLAKE_ACCOUNT"],
                            "--authenticator", "OAUTH", "--token-file-path", path,
                            "-q", VERIFY_SQL, "--format", "json"], capture_output=True, text=True)
    if p.returncode == 0:
        rows = json.loads(p.stdout)
        print(json.dumps(rows[0] if rows and isinstance(rows[0], dict) else rows, indent=2))
        log("OK: Snowflake accepted the Entra token")
        return
    print(p.stderr.strip() or p.stdout.strip())
    diagnose_token(cfg, c)
    sys.exit(1)


def diagnose_token(cfg: dict[str, str], c: dict) -> None:
    """Compare the token's claims with the integration, without sending the token anywhere.

    SYSTEM$VERIFY_EXTERNAL_OAUTH_TOKEN would explain more, but it takes a live token inside the
    SQL text. Snowflake masked the argument in query history when we checked (2026-11-30), but
    sending a credential stays a person's deliberate choice (sql/03_verify_token.sql).
    """
    log("sign-in failed; comparing the token's claims with the integration (DESC, as admin)")
    out = run(["snow", "sql", *snow_args(cfg), "--format", "json", "-q",
               f"use role accountadmin; desc security integration {cfg['INTEGRATION_NAME']}"],
              capture=True, mutating=False, check=False)
    props: dict[str, str] = {}
    with contextlib.suppress(ValueError, TypeError):
        for result in json.loads(out):
            for row in result if isinstance(result, list) else [result]:
                if isinstance(row, dict) and "property" in row:
                    props[row["property"]] = str(row.get("property_value", ""))
    if not props:
        print("    could not read the integration; check its name and your connection's role")
    issuer, audiences = props.get("EXTERNAL_OAUTH_ISSUER", "?"), props.get("EXTERNAL_OAUTH_AUDIENCE_LIST", "?")
    checks = [
        ("issuer", c.get("iss"), issuer, c.get("iss") == issuer),
        ("audience", c.get("aud"), audiences, str(c.get("aud")) in audiences),
        ("upn claim", c.get("upn"), "present", bool(c.get("upn"))),
        ("expiry", f"{int(c.get('exp', 0) - time.time())}s left", "> 0", c.get("exp", 0) > time.time()),
    ]
    for name, have, want, ok in checks:
        print(f"    {'ok  ' if ok else 'FAIL'} {name}: token {have!r}, integration {want!r}")
    if all(ok for *_, ok in checks):
        print(f"    claims match; is there a user whose {cfg['USER_MAPPING_ATTRIBUTE']} equals the upn?")
    print("    For Snowflake's own verdict, an admin can run sql/03_verify_token.sql. It sends a live token")
    print("    in a statement, so run it deliberately; check that query history masks it in your account.")


# --------------------------------------------------------------------------- teardown / status

MARKER = "Managed by snowflake-entra-oauth"   # in the COMMENT of every Snowflake object the SQL creates
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")


def owns_resource_group(cfg: dict[str, str]) -> bool:
    return az_json(["group", "show", "-n", cfg["RESOURCE_GROUP"], "--query", "tags.purpose"]) == DEPLOYMENT


def snowflake_comment(cfg: dict[str, str], kind: str, name: str) -> str | None:
    """COMMENT of a user/role/integration named exactly `name`, or None if it doesn't exist."""
    out = run(["snow", "sql", *snow_args(cfg), "--format", "json", "-q", f"show {kind} like '{name}'"],
              capture=True, mutating=False, check=False)
    with contextlib.suppress(ValueError, TypeError):
        rows = json.loads(out)
        rows = rows[0] if rows and isinstance(rows[0], list) else rows
        for row in rows:
            if isinstance(row, dict) and str(row.get("name", "")).upper() == name.upper():
                return str(row.get("comment") or "")
    return None


def down(cfg: dict[str, str]) -> None:
    log(f"Snowflake: drop {cfg['INTEGRATION_NAME']} and the users/role this kit created")
    # Only objects whose COMMENT carries MARKER are dropped: a config value pointing at a real
    # user, role or integration (MANAGED_USER = an existing service user, say) is left alone.
    # Skipped names fall back to one that can't exist, so DROP ... IF EXISTS is a no-op.
    none = "SNOWFLAKE_ENTRA_OAUTH_UNSET"
    targets = {"integration_name": ("security integrations", cfg.get("INTEGRATION_NAME")),
               "app_user": ("users", cfg.get("APP_USER")),
               "automation_user": ("users", cfg.get("AUTOMATION_USER")),
               "automation_role": ("roles", cfg.get("AUTOMATION_ROLE")),
               "managed_user": ("users", cfg.get("MANAGED_USER"))}
    params = []
    for var, (kind, name) in targets.items():
        value = none
        if name and not IDENTIFIER.fullmatch(name):
            log(f"skip {name!r}: not a plain identifier")
        elif name:
            comment = snowflake_comment(cfg, kind, name)
            if comment is None:
                log(f"{name}: not found")
            elif MARKER not in comment:
                log(f"keep {name}: its comment doesn't say {MARKER!r}, so this kit didn't create it")
            else:
                value = name
        params += ["-D", f"{var}={value}"]
    run(["snow", "sql", *snow_args(cfg), "-f", str(ROOT / "sql" / "99_teardown.sql"), *params], check=False)

    if cfg.get("ROTATION_VAULT"):
        vault, name = cfg["ROTATION_VAULT"], cfg["ROTATION_SECRET_NAME"]
        if az_json(["keyvault", "secret", "list-versions", "--vault-name", vault, "--name", name,
                    "--query", "length(@)"], check=False):
            log(f"Key Vault: delete and purge {vault}/{name} (purge frees the name for a rebuild)")
            run(["az", "keyvault", "secret", "delete", "--vault-name", vault, "--name", name,
                 "-o", "none", "--only-show-errors"])
            for _ in range(12):  # deletion is asynchronous; purge fails until it completes
                if DRY_RUN or az_json(["keyvault", "secret", "show-deleted", "--vault-name", vault,
                                       "--name", name, "--query", "name"], check=False):
                    break
                time.sleep(5)
            run(["az", "keyvault", "secret", "purge", "--vault-name", vault, "--name", name,
                 "--only-show-errors"], check=False)

    prefix = cfg["APP_PREFIX"]
    for unique in (f"{prefix}-obo-demo", f"{prefix}-oauth-resource"):
        apps = az_json(["ad", "app", "list", "--filter", f"uniqueName eq '{unique}'",
                        "--query", "[].{appId:appId, id:id}"]) or []
        for a in apps:
            log(f"Entra: delete app {unique} ({a['appId']}) and purge it from deleted items")
            run(["az", "ad", "app", "delete", "--id", a["appId"], "--only-show-errors"])
            run(["az", "rest", "--method", "DELETE", "--uri",
                 f"https://graph.microsoft.com/v1.0/directory/deletedItems/{a['id']}"], check=False)

    if az_json(["group", "exists", "-n", cfg["RESOURCE_GROUP"]]):
        if not owns_resource_group(cfg):
            log(f"keep resource group {cfg['RESOURCE_GROUP']}: not tagged purpose={DEPLOYMENT}")
        else:
            log(f"delete resource group {cfg['RESOURCE_GROUP']}")
            run(["az", "group", "delete", "-n", cfg["RESOURCE_GROUP"], "--yes", "--only-show-errors"])

    for p in (STATE / "handoff.env", STATE / "kvrotate.toml", ROOT / "app" / ".env"):
        if p.exists() and not DRY_RUN:
            p.unlink()
    log("done")


def status(cfg: dict[str, str]) -> None:
    o = outputs()
    print(f"deployment:  {'present' if o else 'absent'} ({cfg['RESOURCE_GROUP']}/{DEPLOYMENT})")
    for unique in (f"{cfg['APP_PREFIX']}-oauth-resource", f"{cfg['APP_PREFIX']}-obo-demo"):
        apps = az_json(["ad", "app", "list", "--filter", f"uniqueName eq '{unique}'", "--query", "[].appId"]) or []
        print(f"app {unique}: {apps[0] if apps else 'absent'}")
    if cfg.get("ROTATION_VAULT"):
        n = az_json(["keyvault", "secret", "list-versions", "--vault-name", cfg["ROTATION_VAULT"],
                     "--name", cfg["ROTATION_SECRET_NAME"], "--query", "length(@)"], check=False)
        print(f"secret {cfg['ROTATION_VAULT']}/{cfg['ROTATION_SECRET_NAME']}: {n or 0} version(s)")
    out = run(["snow", "sql", *snow_args(cfg), "-q",
               f"show security integrations like '{cfg['INTEGRATION_NAME']}'", "--format", "json"],
              capture=True, mutating=False, check=False)
    try:
        rows = json.loads(out)
        print(f"integration {cfg['INTEGRATION_NAME']}: {'present' if rows else 'absent'}")
    except json.JSONDecodeError:
        print(f"integration {cfg['INTEGRATION_NAME']}: unknown (snow failed)")
    for key in ("APP_USER", "AUTOMATION_USER", "MANAGED_USER"):
        if not cfg.get(key):
            continue
        out = run(["snow", "sql", *snow_args(cfg), "-q", f"show users like '{cfg[key]}'", "--format", "json"],
                  capture=True, mutating=False, check=False)
        try:
            print(f"user {cfg[key]}: {'present' if json.loads(out) else 'absent'}")
        except json.JSONDecodeError:
            print(f"user {cfg[key]}: unknown (snow failed)")


# --------------------------------------------------------------------------- main

def main() -> None:
    global DRY_RUN, CFG
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["up", "entra-up", "handoff", "snowflake-up", "verify", "down", "status"])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    DRY_RUN = a.dry_run
    CFG = load_config()
    if a.command == "up":
        entra_up(CFG)
        snowflake_up(CFG)
        verify(CFG)
    else:
        {"entra-up": entra_up, "handoff": handoff, "snowflake-up": snowflake_up,
         "verify": verify, "down": down, "status": status}[a.command](CFG)


CFG: dict[str, str] = {}

if __name__ == "__main__":
    main()
