# Entra ID ↔ Snowflake reference

Working code for connecting Microsoft Entra ID and Azure to Snowflake without stored
Snowflake credentials. There are two flows:

1. **People: External OAuth with on-behalf-of.** A user signs in to an Entra-protected
   application. The app exchanges the user's token for one Snowflake trusts, and the user
   reaches Snowflake as themselves, with their own roles.
2. **Automation: a managed identity, through workload identity federation.** A GitHub
   Actions job becomes an Azure managed identity. It then signs in to Snowflake as a service
   user that trusts that identity, and rotates other service users' key pairs into Key Vault.

No password, key or client secret exists for either Snowflake sign-in.

The guides explaining why each piece is shaped the way it is:

* People (on-behalf-of): <https://rehket.github.io/guides/snowflake-obo/>
* Automation and secret rotation: <https://rehket.github.io/guides/snowflake-secret-rotation/>
* Roles and grants as code (DCM): <https://rehket.github.io/guides/snowflake-dcm/>

## Layout

| Path | What it is |
|---|---|
| [`snowflake-oauth/`](snowflake-oauth/README.md) | Entra app registrations (Bicep), the Snowflake security integration and users (SQL), `deploy.py` to drive both, and a small Starlette + Datastar demo app that runs the on-behalf-of exchange |
| [`kvrotate/`](kvrotate/GITHUB_ACTIONS.md) | `kvrotate.py`: rotates Snowflake key pairs, random values and Entra app secrets into Key Vault, driven by a TOML file per lane. Standard library only, plus the Snowflake connector for key registration |
| [`snowflake-dcm/`](snowflake-dcm/README.md) | A template repository for Snowflake roles, database roles and grants as a DCM project, planned on pull requests and deployed on merge, as managed identities |
| [`examples/`](examples/) | The smallest working versions: a GitHub Actions workflow and a Python script that sign in to Snowflake as a managed identity. Start here to learn the flow. |
| [`.github/workflows/kvrotate.yml`](.github/workflows/kvrotate.yml) | The hardened version: runs kvrotate over GitHub OIDC, as one managed identity per lane. The snowflake lane has no Graph permission; the entra lane, which needs Graph, never signs in to Snowflake |
| [`.github/workflows/test.yml`](.github/workflows/test.yml) | kvrotate's unit tests |

## Start here

* **Snowflake administrators:** `snowflake-oauth/README.md`, "For the Snowflake team". Every
  statement is DDL, `SHOW`/`DESC` or a context function. **Nothing in this repository starts
  a warehouse.**
* **Entra administrators:** `snowflake-oauth/README.md`, "For the Entra administrator", then
  `kvrotate/GITHUB_ACTIONS.md` for the managed identity.
* **Running the tests:** `cd kvrotate && python3 -m unittest -q test_kvrotate` (Python 3.11+).

## Versions verified

Verified end to end on 2026-11-11: a GitHub job on a self-hosted Ubuntu 24.04 runner signed
in as the managed identity, then to Snowflake through workload identity. It registered two
key pairs, signed in with each, stored them in Key Vault, and pruned the one Key Vault no
longer served. Users signed in to Snowflake through the demo app with Entra v2 tokens.

| Component | Version |
|---|---|
| Python | 3.14.10 (kvrotate needs 3.11+) |
| Azure CLI | 2.91.0 |
| Bicep / Microsoft Graph Bicep extension | 0.49.2 / `v1.0` 1.0.0 |
| OpenSSL | 3.0.13 |
| Snowflake CLI | 3.33.0 |
| snowflake-connector-python | 5.2.0 |
| msal | 1.39.0 |
| azure-identity / azure-keyvault-secrets | 1.27.0 / 4.12.0 |
| starlette / uvicorn | 1.10.0 / 0.54.0 |
| datastar-py / Datastar JS | 1.0.3 / 1.0.5 |

On 2026-11-17 kvrotate's snowflake lane did the same as an identity with no Microsoft Graph
permission and Key Vault access on individual secrets only, and rotated a `random` value. Its
entra lane, as a separate identity holding `Application.ReadWrite.OwnedBy`, rotated and pruned
a test app's client secrets. Not yet exercised in a real run: staged activation and the daily
schedule. Unit tests cover staged activation.

## Before you use this

* **Run the rotation from a private repository** on a GitHub plan that supports environment
  branch policies on private repositories (Pro, Team or Enterprise). The GitHub environment is
  what limits which branches can act as the managed identity, and public run logs would list
  your vaults, apps and Snowflake users.
* **Self-hosted runners belong on private repositories only.** The workflow defaults to
  GitHub-hosted runners. If your Snowflake network policy rejects them, read "Where the job
  runs" in `kvrotate/GITHUB_ACTIONS.md` before switching.
* The demo app is for learning the flow, not a production template: it keeps sessions and
  MSAL token caches in process memory, and a client secret in Key Vault. Your own app should use a managed
  identity as its Entra credential when it runs on Azure.
* Nothing here is an official Microsoft or Snowflake artifact. Read each provider's
  documentation (linked from both READMEs) before relying on a behaviour.
