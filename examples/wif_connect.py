"""Smallest working example: sign in to Snowflake as an Azure managed identity from GitHub Actions.

No password, key or secret. The job's GitHub OIDC token is exchanged at Entra for the managed
identity's token, which Snowflake accepts for a user created with
    WORKLOAD_IDENTITY = (TYPE = AZURE ISSUER = 'https://login.microsoftonline.com/<tenant>/v2.0'
                         SUBJECT = '<managed identity object id>')

Environment (see github-actions-minimal.yml):
    AZURE_CLIENT_ID     the managed identity's client ID
    AZURE_TENANT_ID     your tenant ID
    SNOWFLAKE_ACCOUNT   <org>-<account>
    SNOWFLAKE_USER      the service user above

Needs: snowflake-connector-python (verified with 5.2.0), and `permissions: id-token: write`.
The hardened version of all this is kvrotate.py with .github/workflows/kvrotate.yml.
"""

import json
import os
import tempfile
import urllib.request

import snowflake.connector


def write_github_oidc_token(directory: str) -> str:
    """Ask GitHub for this job's OIDC token, audience Entra's token exchange, and save it 0600."""
    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=api://AzureADTokenExchange"
    request = urllib.request.Request(
        url, headers={"Authorization": f"Bearer {os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']}"})
    with urllib.request.urlopen(request, timeout=30) as response:
        token = json.load(response)["value"]
    fd, path = tempfile.mkstemp(dir=directory)  # new unpredictable name, mode 0600
    with os.fdopen(fd, "w") as f:
        f.write(token)
    return path


def main() -> None:
    # Off Azure, skip the connector's cloud-metadata probes (they time out and log warnings).
    os.environ.setdefault("SNOWFLAKE_DISABLE_PLATFORM_DETECTION", "true")
    with tempfile.TemporaryDirectory() as tmp:  # deleted, with the token, when we're done
        # The connector's Azure provider reads this file (the AKS workload identity convention)
        # instead of asking IMDS, which GitHub runners don't have.
        os.environ["AZURE_FEDERATED_TOKEN_FILE"] = write_github_oidc_token(tmp)
        with snowflake.connector.connect(
            account=os.environ["SNOWFLAKE_ACCOUNT"],
            user=os.environ["SNOWFLAKE_USER"],
            authenticator="WORKLOAD_IDENTITY",
            workload_identity_provider="AZURE",
        ) as conn:
            user, role = conn.cursor().execute("select current_user(), current_role()").fetchone()
            print(f"signed in to Snowflake as {user}, role {role}")


if __name__ == "__main__":
    main()
