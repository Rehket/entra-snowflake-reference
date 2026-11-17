# Snowflake roles and grants as code (DCM Projects)

A template repository: Snowflake roles, database roles and grants declared as a
[DCM project](https://docs.snowflake.com/en/user-guide/dcm-projects/dcm-projects-overview).
A pull request shows the plan; merging to `main` deploys it. GitHub Actions signs in to Snowflake
as Azure managed identities, so no secret is stored anywhere.

**Copy this folder to the root of a new repository.** Workflows only run from a repository's
root `.github/`, so nothing here runs inside entra-snowflake-reference.

The guide: <https://rehket.github.io/guides/snowflake-dcm/>

## Layout

| Path | What it is |
|---|---|
| `manifest.yml` | DCM target, and the access model as templating data |
| `sources/definitions/` | `DEFINE` / `GRANT` statements rendered from the model |
| `sources/macros/access_roles.sql` | The `_READ` / `_WRITE` database roles each schema gets |
| `scripts/plan_summary.py` | Turns `out/plan_result.json` into the run summary |
| `.github/workflows/dcm.yml` | Plan on pull requests; deploy on `main` |
| `.github/actions/snow/` | Per-job directories, the hash-locked CLI, the GitHub OIDC token |
| `bootstrap/snowflake.sql` | One-time: roles, the DCM project object, service users |
| `infra/main.bicep` | One-time: the two managed identities and their federated credentials |

## Setup, in order

1. **Snowflake's Entra application** has a service principal in your tenant
   (`az ad sp create --id fd3f753b-eed3-462c-b6a7-a4b5bb650aad`, once per tenant).
2. **Managed identities:** deploy `infra/main.bicep` (command in the file). Note the outputs.
3. **Snowflake:** run `bootstrap/snowflake.sql` as a user with ACCOUNTADMIN, passing the
   identities' principal IDs (command in the file).
4. **GitHub:** create the environment `snowflake-dcm`, limited to the `main` branch, and the
   repository variables `SNOWFLAKE_ACCOUNT`, `AZURE_TENANT_ID`, `DCM_PLAN_CLIENT_ID`,
   `DCM_DEPLOY_CLIENT_ID` (and `DCM_RUNS_ON` for a self-hosted runner).
5. **Your account** in `manifest.yml` (`account_identifier`), then open a pull request.

## Run a plan locally

```bash
snow dcm plan --from . --role DCM_PLANNER --save-output
python3 scripts/plan_summary.py out/plan_result.json
```

## Versions verified (2026-11-16)

Snowflake CLI 3.33.0 (bundles snowflake-connector-python 4.8.1, plus azure-identity 1.27.0 for
workload identity sign-in), Python 3.12, Bicep 0.49.2, self-hosted Ubuntu 24.04 runner.
