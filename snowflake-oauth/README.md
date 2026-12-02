# Snowflake External OAuth with Microsoft Entra ID

Users who sign in to an Entra-protected application reach Snowflake **as themselves, with
their own roles**. The application exchanges the user's token on-behalf-of them for a token
Snowflake trusts. There is no shared service account and no Snowflake password in the app.

```
User ── signs in (Entra) ──► App backend
                               │  on-behalf-of exchange at Entra
                               ▼
                             token: aud = Snowflake OAuth Resource, scp = session:role-any, upn = user
                               │
                               ▼
Snowflake integration ENTRA_EXTERNAL_OAUTH: checks issuer + signature + audience
  → maps upn to an existing user → session runs as that user (default role + secondary roles)
```

## Who does what

| Step | Owner | Tooling | What it touches |
|---|---|---|---|
| 1. Entra apps and consent | Entra administrator (customer) | `deploy.py entra-up` → `infra/main.bicep` | Two app registrations, consent grants |
| 2. Hand over values | Entra administrator | `deploy.py handoff` | Nothing: prints non-secret values |
| 3. Snowflake integration | **Snowflake administrator** | `sql/01_create_integration.sql` | One security integration |
| 4. Users | Snowflake administrator | `sql/10_app_user.sql` (`sql/02_users.sql` for reference) | One non-admin user per person, LOGIN_NAME = UPN |
| 4b. Automation user (optional) | Snowflake administrator | `sql/11_automation_user.sql` | A service user a managed identity signs in as, plus the key-rotation grant |
| 5. Verify | Either | `deploy.py verify` | Signs in once; metadata queries only |
| Teardown | Both | `deploy.py down`, `sql/99_teardown.sql` | Removes everything above (except the tenant's Snowflake Workload Identity service principal) |

**Nothing here creates or uses a warehouse.** Every Snowflake statement is DDL, `DESC`/`SHOW`,
or a context function (`current_user()`, `is_role_in_session()`), which run without compute.

## For the Snowflake team: what you'll be asked to run

Read `sql/01_create_integration.sql`. It is one `CREATE SECURITY INTEGRATION` statement with
five values supplied by the customer (none are secrets):

| Value | Example | Must equal |
|---|---|---|
| `issuer` | `https://login.microsoftonline.com/<tenant-id>/v2.0` | the token's `iss`, exactly |
| `jws_keys_url` | `https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys` | Entra's signing keys |
| `audience` | `<client id of Snowflake OAuth Resource>` (a GUID) | the token's `aud` |
| `mapping_attribute` | `LOGIN_NAME` or `EMAIL_ADDRESS` | see "User mapping" |
| `integration_name` | `ENTRA_EXTERNAL_OAUTH` | your naming |

Run it with the Snowflake CLI (`-D` fills the `<% name %>` placeholders), or replace the
placeholders by hand in a worksheet. It is `CREATE OR REPLACE`, so rerunning it with corrected
values applies them:

```bash
snow sql -f sql/01_create_integration.sql \
  -D "integration_name=ENTRA_EXTERNAL_OAUTH" \
  -D "issuer=https://login.microsoftonline.com/<tenant-id>/v2.0" \
  -D "jws_keys_url=https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys" \
  -D "audience=<client id of Snowflake OAuth Resource>" \
  -D "mapping_attribute=LOGIN_NAME"
```

Settings chosen, and why:

* `EXTERNAL_OAUTH_TOKEN_USER_MAPPING_CLAIM = 'upn'`: the user's UPN. The resource app adds
  `upn` to its tokens as an optional claim, because v2 tokens omit it by default.
* **Token version:** the reference deployment uses Entra **v2** access tokens (verified against
  Snowflake). Snowflake's documentation only shows v1 examples, but it validates whatever the
  integration's issuer and audience say. The two versions differ in exactly these values:

  | | v2 (`ACCESS_TOKEN_VERSION=2`, default) | v1 (`ACCESS_TOKEN_VERSION=1`) |
  |---|---|---|
  | `iss` → `issuer` | `https://login.microsoftonline.com/<tenant-id>/v2.0` | `https://sts.windows.net/<tenant-id>/` (trailing slash) |
  | `aud` → `audience` | the resource app's client ID (GUID) | the identifier URI, `api://<tenant-id>/snowflake-oauth-resource` |
  | `upn` | optional claim (configured) | included by default |

  One integration accepts one issuer, so switching versions means rerunning `sql/01` with the
  new values. `deploy.py snowflake-up` reads them from a real token, so it does this for you.
* `EXTERNAL_OAUTH_ANY_ROLE_MODE = 'ENABLE'`: tokens carry `session:role-any`, meaning "the
  user's default role". It also lets `DEFAULT_SECONDARY_ROLES` activate. **Read
  "Secondary roles" below before production.**
* `EXTERNAL_OAUTH_BLOCKED_ROLES_LIST`: default (ACCOUNTADMIN, ORGADMIN, SECURITYADMIN can't
  be the *primary* role).
* No network policy on the integration; the account's policy applies. Connections arrive
  from the application's servers, so allow their egress IPs.

## User mapping

Snowflake never creates users through External OAuth. Each person needs an existing user
whose mapping attribute equals their Entra UPN exactly (case-insensitive is not guaranteed;
match it exactly):

* **`LOGIN_NAME` (recommended, and what the reference deployment uses):** the user's
  `LOGIN_NAME = '<upn>'`. SCIM provisioning from Entra does this automatically. For people
  who also administer Snowflake, this is a *separate* non-admin user (`sql/10_app_user.sql`,
  see "Secondary roles"), so their administrator user's login doesn't change.
* **`EMAIL_ADDRESS`:** set `EMAIL = '<upn>'`. No change to how users sign in today, but
  emails must be unique across users, and an administrator can't keep a non-admin twin with
  the same email.

Guest (B2B) users' UPNs look like `jane_partner.com#EXT#@contoso.onmicrosoft.com`.

## Secondary roles: read before production

Verified in the reference account: with `session:role-any`, `ANY_ROLE_MODE = ENABLE` and
`DEFAULT_SECONDARY_ROLES = ('ALL')`, **every role granted to the user is active in the OAuth
session, including ACCOUNTADMIN**. The blocked-roles list stops ACCOUNTADMIN from being the
*primary* role but not from being active as a secondary role:

```
current_role()                    SYSADMIN
is_role_in_session('ACCOUNTADMIN') TRUE
```

So an application session for an administrator carries administrator privileges.

**Recommendation: no administrator roles reach the application.** Application users keep
`session:role-any` and `DEFAULT_SECONDARY_ROLES = ('ALL')`, so they can do everything they
normally do, with every non-admin role they hold. People who also administer Snowflake get
two users:

| User | LOGIN_NAME | Roles | Reached by |
|---|---|---|---|
| administrator user (existing) | unchanged | ACCOUNTADMIN etc. | Snowsight, password+MFA / SSO |
| `<NAME>_APP` (`sql/10_app_user.sql`) | their Entra UPN | their normal roles, no ACCOUNTADMIN / SECURITYADMIN / USERADMIN / ORGADMIN | the application only (no password) |

Verified in the reference account after the cutover (2026-11-30, with ANALYST as the `_APP`
user's only working role):

```
current_user()                      JANE_DOE_APP
current_role()                      ANALYST
current_available_roles()           ANALYST, PUBLIC, SNOWFLAKE_LEARNING_ROLE
is_role_in_session('ACCOUNTADMIN')  FALSE
```

Alternatives considered: `DEFAULT_SECONDARY_ROLES = ()` on admins (affects all their
sessions), and role-specific scopes with `ANY_ROLE_MODE = 'DISABLE'` (one Entra scope per
Snowflake role; rejected because users should keep all their normal access).

`deploy.py verify` and the demo app both show `current_available_roles()` /
`is_role_in_session('ACCOUNTADMIN')` so you can check any user.

## Automation user: a managed identity signs in to Snowflake

`sql/11_automation_user.sql` creates a service user that an Azure managed identity signs in as
through Snowflake **workload identity federation**: no password, key or secret exists. Its
role holds `MODIFY PROGRAMMATIC AUTHENTICATION METHODS` on each service user it manages, which
is exactly what rotating that user's key pairs needs: `ALTER USER ... ADD KEY PAIR` / `REMOVE KEY PAIR` and `SHOW USER KEY PAIRS` (named key pairs, which Snowflake recommends over the legacy `RSA_PUBLIC_KEY` / `RSA_PUBLIC_KEY_2` properties).
It does not own those users and can't change their roles or grants.

| Object | Reference deployment |
|---|---|
| Entra: service principal for Snowflake's app `fd3f753b-eed3-462c-b6a7-a4b5bb650aad` ("Snowflake Workload Identity") | `infra/main.bicep`, `enableSnowflakeWorkloadIdentity`. One per tenant; it is the tenant's consent to Snowflake's app and requests no permissions. `deploy.py down` leaves it. |
| Snowflake user `SVC_KVROTATE`, `TYPE = SERVICE` | `WORKLOAD_IDENTITY = (TYPE = AZURE, ISSUER = 'https://login.microsoftonline.com/<tenant>/v2.0', SUBJECT = '<object id of the snowflake lane's managed identity>')` |
| Snowflake role `KVROTATE` | Granted to `SVC_KVROTATE`; rolls up to USERADMIN, not SYSADMIN, so application users can't replace service users' keys |
| Example managed user `SVC_EXAMPLE_KEYPAIR` | `GRANT MODIFY PROGRAMMATIC AUTHENTICATION METHODS ON USER SVC_EXAMPLE_KEYPAIR TO ROLE KVROTATE` |

**Signing in from GitHub Actions.** The Python connector's Azure provider normally asks the
VM's metadata endpoint (IMDS) for a token, and GitHub runners have none. It also reads the
AKS-style federated token file, which works on a runner: write the job's GitHub OIDC token
(audience `api://AzureADTokenExchange`) to a file and set `AZURE_CLIENT_ID` (the managed
identity's client id), `AZURE_TENANT_ID` and `AZURE_FEDERATED_TOKEN_FILE`. The connector
exchanges it for the managed identity's token and signs in. The job must run in the GitHub
environment that matches the identity's federated credential (`kvrotate-snowflake`). Then connect
with `authenticator='WORKLOAD_IDENTITY', workload_identity_provider='AZURE'`. Verified with
snowflake-connector-python 5.2.0; Snowflake's documentation describes only the IMDS path, so
pin the version and retest when upgrading. `examples/wif_connect.py` is the smallest working
version.

## For the Entra administrator

Prerequisites: Azure CLI signed in as an Application Administrator (Global Administrator or
Privileged Role Administrator for the consent grants), Bicep (`az bicep install`), Python 3.11+,
Snowflake CLI for `verify`.

`infra/main.bicep` (Microsoft Graph Bicep extension) creates:

| Object | Purpose |
|---|---|
| App **Snowflake OAuth Resource** (`<prefix>-oauth-resource`) | Stands for Snowflake. URI `api://<tenant>/<prefix>-oauth-resource`, scope `session:role-any`, v2 tokens with `upn` as an optional claim. Optionally pre-authorizes the Azure CLI (testing only; `ALLOW_AZURE_CLI=false` for production). |
| App **Snowflake OBO Demo** (`<prefix>-obo-demo`) | Example confidential client: redirect URI, scope `access_as_user`, delegated permission to the resource. |
| Admin consent (`oauth2PermissionGrants`) | Demo → Snowflake (`session:role-any`), demo → itself, demo → Graph (`openid profile offline_access`). |
| Owner on the demo app | kvrotate's entra-lane managed identity (optional), so it can rotate the demo's client secret. Not the identity that signs in to Snowflake. |
| Service principal for Snowflake's app | Lets managed identities get tokens for Snowflake (workload identity federation). Optional, tenant-wide. |

Graph objects are tenant-level. The deployment is recorded in resource group
`RESOURCE_GROUP`, but deleting that group does not delete the apps; `deploy.py down` does.

```bash
python3 deploy.py entra-up      # Bicep + first client secret (via kvrotate) + app/.env + .state/handoff.env
python3 deploy.py handoff       # values for the Snowflake team
python3 deploy.py snowflake-up  # if you also administer Snowflake: confirms iss/aud from a real token, runs sql/01, 10, 11
python3 deploy.py verify        # signs in to Snowflake with your own Entra token
python3 deploy.py up            # all of the above in order
python3 deploy.py status
python3 deploy.py down          # integration, users + role, secret (deleted + purged), apps (deleted + purged), resource group
```

Every command accepts `--dry-run`. Settings live in `config.env`: copy `config.example.env` and fill it in.

## Client secret and rotation

Your own application should use a **managed identity as its credential** when it runs on
Azure (Entra "app trusts a managed identity"): no secret exists at all. The demo runs on a
laptop, so it uses a client secret:

* Stored only in Key Vault (`ROTATION_VAULT/ROTATION_SECRET_NAME`); the app reads the latest
  version at startup and re-reads it if Entra rejects the cached one.
* Created and rotated by `kvrotate` (`../kvrotate`), in its entra lane. That lane's managed
  identity (`ENTRA_ROTATOR_IDENTITY`) owns the demo app and holds Graph
  `Application.ReadWrite.OwnedBy`, so the kvrotate GitHub workflow can add new secrets to this
  app, and only to apps it owns. It is a different identity from the one that signs in to
  Snowflake (`SNOWFLAKE_ROTATOR_IDENTITY`), so neither holds both Graph and Snowflake rights. Rotation never deletes
  old secrets; `kvrotate prune` does, keeping the one Key Vault references.

## Demo app

```bash
cd app && uv run uvicorn app:app --host 127.0.0.1 --port 8000
```

Open http://localhost:8000, sign in, then **1. Exchange token (OBO)** shows both tokens' claims
side by side, and **2. Connect to Snowflake as me** signs in to Snowflake with the OBO token and
shows `current_user()`, `current_role()`, secondary roles and whether ACCOUNTADMIN is active.
Tokens themselves are never displayed or logged.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `Invalid OAuth access token` (390303) | Issuer or audience mismatch. Compare `iss`/`aud` from `deploy.py verify` with `DESC SECURITY INTEGRATION`. |
| `Incorrect username or password was specified` (390100) on an OAuth sign-in | No user whose LOGIN_NAME/EMAIL equals the token's `upn`. `LOGIN_HISTORY` shows the OAuth sign-in with no `USER_NAME`. |
| Application session lands on the administrator user | That user's LOGIN_NAME (or EMAIL, with EMAIL_ADDRESS mapping) equals the UPN; move it to the `_APP` user. |
| Managed identity: `Azure attestation failed ... deadline has elapsed` | No IMDS (e.g. GitHub runner); use the federated token file variables above. |
| Managed identity: `AADSTS500011` resource not found | Snowflake's app has no service principal in the tenant (`enableSnowflakeWorkloadIdentity`). |
| Token has no `upn` | The resource app's `optionalClaims.accessToken` lacks `upn` (main.bicep adds it). |
| `Invalid OAuth access token` right after switching token version | Clients still hold a cached token of the old version (up to ~90 min), or the integration still has the old issuer/audience. |
| `AADSTS65001` consent required | Consent grant missing or not yet propagated (minutes). |
| `AADSTS7000215` invalid client secret | Secret rotated or expired; the demo app re-reads Key Vault automatically. |
| Anything else | `deploy.py verify` compares the token's claims with the integration on failure. `sql/03_verify_token.sql` gives Snowflake's own verdict; it sends a live token in a statement (query history masked it when we checked). |

## Sources

* Snowflake: [External OAuth with Microsoft Entra ID](https://docs.snowflake.com/en/user-guide/oauth-azure),
  [External OAuth overview](https://docs.snowflake.com/en/user-guide/oauth-ext-overview),
  [CREATE SECURITY INTEGRATION (External OAuth)](https://docs.snowflake.com/en/sql-reference/sql/create-security-integration-oauth-external),
  [Workload identity federation](https://docs.snowflake.com/en/user-guide/workload-identity-federation),
  [Key-pair authentication and rotation](https://docs.snowflake.com/en/user-guide/key-pair-auth)
* Microsoft: [Access token claims (v1 vs v2, `upn`)](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference),
  [App trusting a managed identity](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-config-app-trust-managed-identity)
