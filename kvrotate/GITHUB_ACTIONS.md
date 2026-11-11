# Running kvrotate from GitHub Actions as a managed identity

`.github/workflows/kvrotate.yml` (at the repository root; it runs from `kvrotate/`) runs kvrotate on a GitHub-hosted runner as a
user-assigned managed identity. No Azure secret is stored in GitHub. GitHub
issues the job an OIDC token, Entra trusts that token through a **federated
credential on the managed identity**, and `azure/login` turns it into an `az`
session. kvrotate itself is unchanged; it still just expects `az login` to
have happened.

```
GitHub job (environment: kvrotate-prod)
  │  OIDC token  iss=https://token.actions.githubusercontent.com
  │              sub=repo:<owner>@<owner id>/<repo>@<repo id>:environment:kvrotate-prod
  ▼
Entra ID ── federated credential on mi-eus2-kvrotate matches iss+sub+aud ──► access tokens as mi-eus2-kvrotate
  │
  ├─► Key Vault data plane   (Key Vault Secrets Officer on each vault)
  ├─► Microsoft Graph        (Application.ReadWrite.OwnedBy + owner of each Entra app)
  └─► Snowflake              (token for Snowflake's Entra app; signs in as the automation user)
```

A hosted runner is not an Azure resource, so it can't *have* a managed
identity. It can only exchange its GitHub token for one. The alternative,
self-hosted runners on an Azure VM with the identity attached
(`azure/login` with `auth-type: IDENTITY`), lets every workflow that lands on
that runner use the identity. Don't use it unless you need private networking
to the vaults.

## What the identity needs

| kvrotate does | Permission | Granted by |
|---|---|---|
| `secret set`, `list-versions`, `download`, `set-attributes` | **Key Vault Secrets Officer** on each vault (RBAC vaults), or access policy `get list set` | Owner / User Access Administrator on the vault |
| `ad app credential reset --append / list / delete` | Graph app role **Application.ReadWrite.OwnedBy**, plus the identity is an **owner** of each app registration | Privileged Role Administrator or Global Administrator (app role); app owner or Application Administrator (ownership) |
| same, with `object = "sp"` | as above, but owner of the **service principal** | same |
| `snowflake-keypair`, `random` | Key Vault only | none beyond Key Vault |
| `snowflake-keypair` with `register = true` | Snowflake: a `TYPE = SERVICE` user whose `WORKLOAD_IDENTITY` subject is the identity's **object (principal) ID**, with a role holding **MODIFY PROGRAMMATIC AUTHENTICATION METHODS** on each target user. Entra: a service principal for Snowflake's app `fd3f753b-eed3-462c-b6a7-a4b5bb650aad` in the tenant | Snowflake USERADMIN; Entra Application Administrator (once per tenant) |

`OwnedBy` limits writes to apps the identity owns. Per Microsoft's permissions
reference, it still lets the identity **list every application and service
principal in the tenant**, and to create new applications (which it then owns).
Tell your security reviewers.

## Setup

Run these as someone who can create identities and role assignments. The
Graph step needs Privileged Role Administrator or Global Administrator.

### 1. Values

```bash
LOC=eastus2                      # Azure location for -l (`az account list-locations -o table`)
REGION=eus2                      # short code used in names; `-l eus2` would be rejected
NAME=kvrotate
RG=rg-${REGION}-${NAME}          # rg-<region>-<name>: rg-eus2-kvrotate
MI=mi-${REGION}-${NAME}          # mi-<region>-<name>: mi-eus2-kvrotate
GH_REPO=$(gh repo view --json nameWithOwner -q .nameWithOwner)   # run inside the repo; case-sensitive owner/repo
echo "$GH_REPO"                  # check it before going on: a wrong value fails steps 2 and 6
GH_ENV=kvrotate-prod             # must match `environment:` in the workflow

az group create -n $RG -l $LOC
az identity create -g $RG -n $MI -l $LOC
MI_CLIENT_ID=$(az identity show -g $RG -n $MI --query clientId -o tsv)    # goes to GitHub
MI_OID=$(az identity show -g $RG -n $MI --query principalId -o tsv)       # used for role grants
TENANT_ID=$(az account show --query tenantId -o tsv)
```

**Client ID or object ID?** The workflow's `client-id` takes the client ID.
Role assignments, app ownership and Graph app roles take the object ID
(`principalId`). Mixing them up is the most common failure.

### 2. GitHub environment, then the federated credential (GitHub → identity)

Create the environment and its branch policy **first**. The federated credential trusts any job
that declares the environment, so until the policy exists, any branch could use the identity.

```bash
gh api -X PUT "repos/$GH_REPO/environments/$GH_ENV" \
  -F 'deployment_branch_policy[protected_branches]=false' \
  -F 'deployment_branch_policy[custom_branch_policies]=true'
gh api -X POST "repos/$GH_REPO/environments/$GH_ENV/deployment-branch-policies" \
  -f name=main -f type=branch

# The subject's repo part, exactly as GitHub will send it. Repositories using immutable
# subjects (the default for new ones) send repo:<owner>@<owner id>/<repo>@<repo id>;
# older ones send repo:<owner>/<repo>. Ask GitHub rather than guessing:
SUB_PREFIX=$(gh api "repos/${GH_REPO}/actions/oidc/customization/sub" -q .sub_claim_prefix)
echo "$SUB_PREFIX"   # empty? the repo uses the legacy format: SUB_PREFIX="repo:${GH_REPO}"

az identity federated-credential create -g $RG --identity-name $MI \
  --name "github-${GH_ENV}" \
  --issuer https://token.actions.githubusercontent.com \
  --subject "${SUB_PREFIX}:environment:${GH_ENV}" \
  --audiences api://AzureADTokenExchange
```

Immutable subjects use numeric IDs, so a renamed repository, or a deleted one
recreated under the same name, can't inherit the identity.

The subject is tied to the **environment**, not a branch. Only jobs that
declare `environment: kvrotate-prod` can become the identity, and the branch
policy above limits that to `main`.

**Check your plan.** Deployment branch policies on *private* repositories need
GitHub Pro, Team or Enterprise. On a Free private repository the environment
exists but can't be limited to `main`, so anyone who can push a branch can
run a job as the identity. Use a paid plan, a public repository with
GitHub-hosted runners, or accept that every writer is trusted.

### 3. Key Vault

For each vault in `secrets.toml`:

```bash
KV=kv-example-apps
if [ "$(az keyvault show -n $KV --query properties.enableRbacAuthorization -o tsv)" = "true" ]; then
  az role assignment create --assignee-object-id $MI_OID --assignee-principal-type ServicePrincipal \
    --role "Key Vault Secrets Officer" --scope "$(az keyvault show -n $KV --query id -o tsv)"
else
  az keyvault set-policy -n $KV --object-id $MI_OID --secret-permissions get list set
fi
```

Secrets Officer also allows deleting secrets, which kvrotate never does. If
that matters, make a custom role with `secrets/getSecret/action`,
`secrets/readMetadata/action`, `secrets/setSecret/action` and
`secrets/update/action` instead.

If a vault has public network access disabled, hosted runners can't reach
it. That's the case for a self-hosted runner inside the network.

### 4. Graph app role (needs Privileged Role Administrator)

You can't grant Graph application permissions to a managed identity in the
portal, so use the API:

```bash
GRAPH_SP=$(az ad sp show --id 00000003-0000-0000-c000-000000000000 --query id -o tsv)
az rest --method POST \
  --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$MI_OID/appRoleAssignments" \
  --body "{\"principalId\":\"$MI_OID\",\"resourceId\":\"$GRAPH_SP\",\"appRoleId\":\"18a4783c-866b-4cc7-a460-3d5e5662c884\"}"
# 18a4783c-... = Application.ReadWrite.OwnedBy

az rest --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$MI_OID/appRoleAssignments" \
  --query "value[].appRoleId" -o tsv     # should list 18a4783c-866b-4cc7-a460-3d5e5662c884
```

### 5. Make the identity an owner of each Entra app

List the `entra-app-secret` entries:

```bash
python3.14 -c 'import sys,tomllib
for s in tomllib.load(open(sys.argv[1],"rb"))["secret"]:
    if s["type"]=="entra-app-secret": print(s["app_id"], s.get("object","app"))' secrets.toml
```

Then for each one:

```bash
APP_ID=00000000-0000-0000-0000-000000000000

# object = "app"
az ad app owner add --id $APP_ID --owner-object-id $MI_OID
az ad app owner list --id $APP_ID --query "[].id" -o tsv      # should include $MI_OID

# object = "sp"  (az has no `ad sp owner add`)
SP_OID=$(az ad sp show --id $APP_ID --query id -o tsv)
az rest --method POST --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$SP_OID/owners/\$ref" \
  --body "{\"@odata.id\":\"https://graph.microsoft.com/v1.0/directoryObjects/$MI_OID\"}"
```

Adding an app to `secrets.toml` later means repeating this step for it.
Otherwise its rotation fails with a Graph 403 and the other entries still
run.

### 6. GitHub variables

```bash
gh variable set AZURE_CLIENT_ID --env $GH_ENV --body "$MI_CLIENT_ID"
gh variable set AZURE_TENANT_ID --env $GH_ENV --body "$TENANT_ID"
```

These are **variables**, not secrets. The IDs aren't sensitive, and keeping
them as variables leaves them readable in logs for troubleshooting.

**On a public repository, run logs are public.** `check` prints the tenant and
subscription; `rotate` and `prune` log vault names, app IDs, Snowflake users and
key fingerprints, and the step summary repeats them. None are secrets, but
together they map your estate. Run this workflow from a private repository.

Commit `kvrotate/secrets.toml` (copy `secrets.example.toml`; it holds no secret
values) and the workflow to `main`. Scheduled workflows only run from the default branch.

## Where the job runs

By default the job runs on a GitHub-hosted runner (`ubuntu-24.04`). Hosted
runners connect from shared, changing Azure addresses, so a Snowflake account
whose network policy allows only known IPs rejects them (`390422 ... is not
allowed to access Snowflake`). Two fixes:

* **A self-hosted runner inside an allowed network** (how the reference
  setup was verified). Set the repository variable `KVROTATE_RUNS_ON` to a JSON label list
  that matches only that runner, e.g. `["self-hosted","snowflake-egress"]`. Labels like
  `Linux`/`X64` alone could land the job on another runner. The runner needs the
  Azure CLI (`uv tool install azure-cli==<version>` works without root; the
  workflow adds `~/.local/bin` to `PATH`), OpenSSL 3, and `/dev/shm`.
  Self-hosted runners still get GitHub's per-job OIDC token, so the federated
  credential and everything after it are unchanged. **Only attach self-hosted
  runners to private repositories**, use a dedicated non-root user, and prefer
  ephemeral runners: anyone who controls the machine during a job can act as
  the managed identity.
* **Allow GitHub's runners for the service users only:** a user-level network
  policy using Snowflake's managed rule
  `SNOWFLAKE.NETWORK_SECURITY.GITHUBACTIONS_GLOBAL`. It covers every GitHub
  customer's runners, so it weakens the network check to "any GitHub job"; the
  workload-identity check still applies. If you do this, consider
  `verify_login = false` on target users so they needn't accept runner IPs.

## Snowflake key registration

With `register = true`, kvrotate adds the public key to the Snowflake user
itself as a named key pair (`ALTER USER ... ADD KEY PAIR`, the method Snowflake
recommends over the legacy `RSA_PUBLIC_KEY` / `RSA_PUBLIC_KEY_2` properties),
signed in as the automation user (`[snowflake]` in `secrets.toml`). The old key
keeps working until `prune` removes it.
Nothing is handed to a Snowflake team and no Snowflake credential is stored
anywhere.

```
GitHub OIDC token (aud api://AzureADTokenExchange), refreshed by kvrotate before each sign-in
  ▼  file at AZURE_FEDERATED_TOKEN_FILE; AZURE_CLIENT_ID / AZURE_TENANT_ID name the identity
Snowflake connector ── exchanges it at Entra ──► token for api://fd3f753b-... as the managed identity
  ▼
Snowflake: WORKLOAD_IDENTITY (TYPE = AZURE, ISSUER = https://login.microsoftonline.com/<tenant>/v2.0,
           SUBJECT = <managed identity object ID>) ──► session as SVC_KVROTATE, role KVROTATE
```

The connector's Azure provider normally asks the VM's metadata endpoint for a
token. A hosted runner has none, so the workflow uses the AKS-style token file
instead. GitHub's OIDC token lives only minutes, which is why kvrotate fetches a
new one (from `ACTIONS_ID_TOKEN_REQUEST_URL`) right before each sign-in rather
than the workflow writing it once.

## Validate, in this order

Each step exercises one more permission. Stop at the first failure.

| # | Run | Proves |
|---|---|---|
| 1 | `gh workflow run kvrotate.yml -f command=check` | federated login works; config valid; prints tenant |
| 2 | `-f command=activate` (dry run) | Key Vault read (`list-versions`) on every vault |
| 3 | `-f command=prune` (dry run) | Graph read of each owned app's credentials |
| 4 | `-f command=rotate -f only="<a random entry in a non-prod vault>" -f dry_run=false` | Key Vault write |
| 5 | same with a throwaway Entra app entry | Graph `addPassword`, keyId lookup, Key Vault write |
| 6 | same with a Snowflake test user | key generation; the public-key artifact appears on the run |
| 6a | `-f command=check` with a `[snowflake]` table | Snowflake sign-in as the managed identity; prints user, role and each target's key pairs |
| 6b | `-f command=rotate -f only="<register = true entry>" -f dry_run=false` | `ALTER USER ... ADD KEY PAIR`, sign-in with the new key, Key Vault write |
| 6c | `-f command=prune -f only="<that entry>" -f dry_run=false` after a second rotate | `ALTER USER ... REMOVE KEY PAIR` of the key Key Vault no longer references |
| 7 | `-f command=prune -f only="<that Entra entry>" -f dry_run=false` | Graph credential delete |

A `rotate` dry run executes no commands, so it doesn't test permissions.
That's why steps 2 and 3 use `activate` and `prune`, whose dry runs do run
read-only queries.

## How it runs day to day

* **Daily 06:17 UTC:** `activate`. **The schedule is commented out until
  `secrets.toml` has entries; uncomment `schedule:` in the workflow to turn it
  on.** If nothing is due it does nothing and exits 0, so pending entries
  don't turn the run red. An empty `secrets.toml` also exits 0, with a
  "nothing to do" warning. Staged Snowflake keys go
  live on the first run after their `activate-at`, which can be up to 24h
  later.
* **Rotate:** run by hand with the dry-run box unchecked. To put it on a
  schedule, add a second `cron` and map it to `rotate` in the workflow's
  `CMD` expression. Keep rotation and activation on separate schedules so a
  rotate never follows straight into its own activation.
* **Snowflake public keys:** for `register = true` entries kvrotate has already
  set them. For the others, download the `snowflake-public-keys-<run id>`
  artifact (kept 30 days) and send it to the Snowflake team. The keys are also
  in the run log.
* **Prune:** run by hand. With the dry-run box unchecked the workflow passes
  `--yes`, because a runner has no terminal to answer the prompt.
* Runs are serialized (`concurrency: kvrotate`). A rotate started during the
  daily activate waits for it to finish.

## Security notes

* **Blast radius.** The identity can overwrite any secret in the listed vaults
  and add or remove credentials on every app it owns. Anyone who can get a
  workflow change onto `main` can use it. Require reviews on `main`, and add
  CODEOWNERS for `.github/workflows/`, `kvrotate.py` and `secrets.toml`.
* **Don't add `pull_request` or `pull_request_target` triggers** to this
  workflow. The environment's branch policy would block them, but don't rely
  on that alone.
* **Required reviewers on the environment would also hold the daily
  `activate`** until someone approves it. If you want approval on rotate and
  prune, use a second environment with reviewers for those commands and a
  second federated credential for it. That only adds protection if the
  unreviewed environment can't run rotate.
* Actions are pinned to commit SHAs. Dependabot (`package-ecosystem:
  github-actions`) can keep them current.
* kvrotate never prints secret values. The run log and the step summary
  contain only its redacted output.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `AADSTS70021` / `AADSTS700213: No matching federated identity record found` | Subject mismatch. The error shows the subject GitHub sent; compare it with step 2. Usual causes: the credential uses `repo:<owner>/<repo>` but GitHub sends the immutable `repo:<owner>@<id>/<repo>@<id>` form (step 2), owner/repo casing, environment name, or the job is missing `environment:`. |
| `AADSTS700016` / app not found | `AZURE_CLIENT_ID` holds the object ID instead of the client ID. |
| `AADSTS700024: client assertion is not within its valid time range` | GitHub's token expired before `az` used it. The workflow fetches Key Vault and Graph tokens right after login to prevent this. If you add steps that call other Azure resources later, fetch those tokens up front too. |
| Key Vault `Forbidden` | Missing role or access policy, or the role assignment hasn't propagated (allow a few minutes). |
| Graph `Authorization_RequestDenied` on `credential reset` | Identity isn't an owner of that app (step 5), or the app role (step 4) isn't granted yet. |
| `--only does not apply to check` | Clear the `only` field when running `check`. |
| Snowflake `Azure attestation failed ... deadline has elapsed` | The connector fell back to the VM metadata endpoint: `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_CLIENT_ID` or `AZURE_TENANT_ID` is missing from the job's env. |
| Snowflake `AADSTS500011` resource not found | Snowflake's Entra app has no service principal in the tenant. |
| Snowflake workload identity sign-in rejected | `SUBJECT` must be the identity's object (principal) ID, not its client ID; `ISSUER` must end in `/v2.0`. |
| `Insufficient privileges to operate on user` | The automation role lacks `MODIFY PROGRAMMATIC AUTHENTICATION METHODS` on that user. |

## What has and hasn't been verified

* **Verified 2026-11-11 on a self-hosted runner** (Ubuntu 24.04, az 2.91.0, OpenSSL
  3.0.13, Python 3.14.10, snowflake-connector-python 5.2.0): federated login as the
  managed identity; Key Vault and Graph token pre-fetch; `check` signing in to
  Snowflake through workload identity; two real `rotate`s of a `register = true`
  entry (ADD KEY PAIR, fingerprint check, sign-in with the new key, Key Vault push);
  `prune` removing the key Key Vault no longer served. Not yet exercised in a real
  run: `entra-app-secret` rotation under `OwnedBy`, `random`, staged activation.
* I haven't confirmed GitHub's OIDC token lifetime. Pre-fetching tokens is a
  defensive step based on reported AADSTS700024 failures in long jobs.
* I haven't tested whether `az ad app credential reset --id <appId>`, which
  looks the app up by `appId` before calling `addPassword`, works under
  `OwnedBy` alone. Microsoft's docs say it should. Validation step 5 is the
  test.
* I'm assuming the `ubuntu-24.04` hosted image still ships `az`. The "Tool
  versions" step fails early if it doesn't.
