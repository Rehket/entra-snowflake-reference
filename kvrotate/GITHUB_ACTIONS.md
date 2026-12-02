# Running kvrotate from GitHub Actions as managed identities

`.github/workflows/kvrotate.yml` (at the repository root; it runs from `kvrotate/`) runs kvrotate on a GitHub-hosted runner as
user-assigned managed identities. No Azure secret is stored in GitHub. GitHub
issues the job an OIDC token, Entra trusts that token through a **federated
credential on the managed identity**, and `azure/login` turns it into an `az`
session. kvrotate itself is unchanged; it still just expects `az login` to
have happened.

The workflow has two **lanes**. Each has its own GitHub environment, its own
managed identity and its own config file, and holds only the permissions its
secret types need:

```
snowflake lane: GitHub job (environment: kvrotate-snowflake), config secrets-snowflake.toml
  │  OIDC token  sub=repo:<owner>@<owner id>/<repo>@<repo id>:environment:kvrotate-snowflake
  ▼
Entra ID ── federated credential on mi-eus2-kvrotate-snowflake ──► tokens as that identity
  ├─► Key Vault data plane   (Key Vault Secrets Officer on its vaults or secrets)
  └─► Snowflake              (token for Snowflake's Entra app; signs in as SVC_KVROTATE)

entra lane: GitHub job (environment: kvrotate-entra), config secrets-entra.toml
  │  OIDC token  sub=repo:<owner>@<owner id>/<repo>@<repo id>:environment:kvrotate-entra
  ▼
Entra ID ── federated credential on mi-eus2-kvrotate-entra ──► tokens as that identity
  ├─► Key Vault data plane   (Key Vault Secrets Officer on its vaults or secrets)
  └─► Microsoft Graph        (Application.ReadWrite.OwnedBy + owner of each Entra app)
```

Set up only the lanes you use. If you only rotate Snowflake key pairs, you
never create the entra lane, and no identity gets a Graph permission.

A hosted runner is not an Azure resource, so it can't *have* a managed
identity. It can only exchange its GitHub token for one. The alternative,
self-hosted runners on an Azure VM with the identity attached
(`azure/login` with `auth-type: IDENTITY`), lets every workflow that lands on
that runner use the identity. Don't use it unless you need private networking
to the vaults.

## Two identities

kvrotate can run every secret type as one identity, from one config file. Don't,
unless you've weighed what that identity becomes. It would hold all of these at
once:

* **Graph `Application.ReadWrite.OwnedBy`.** Writes are limited to apps the
  identity owns, but per Microsoft's permissions reference it can **list every
  application and service principal in the tenant**, and create new
  applications (which it then owns).
* **`MODIFY PROGRAMMATIC AUTHENTICATION METHODS` on Snowflake service users.**
  It can add its own key to each of them and sign in as that user.
* **Write access to every vault holding either kind of secret.**

Anyone who gets that identity, through a workflow change merged to `main`, a
compromised runner, or a stray federated credential, gets all three. Getting the
Graph permission approved also needs a Privileged Role Administrator or Global
Administrator, and that approval would then hold up the Snowflake rotation too.

Split by permission, not by tool. The two lanes run the same kvrotate code:

| Lane | Secret types | Identity holds | Doesn't hold |
|---|---|---|---|
| `snowflake` | `snowflake-keypair`, `random` | Key Vault on its vaults; a Snowflake service user | Any Graph permission |
| `entra` | `entra-app-secret` | Key Vault on its vaults; Graph `OwnedBy`, owner of each app | Any Snowflake user |

`random` values need only Key Vault, so they go in the lane without Graph.

## What each identity needs

| Lane | kvrotate does | Permission | Granted by |
|---|---|---|---|
| both | `secret set`, `list-versions`, `download`, `set-attributes` | **Key Vault Secrets Officer** on each of the lane's vaults (RBAC vaults), or access policy `get list set` | Owner / User Access Administrator on the vault |
| `snowflake` | `snowflake-keypair` with `register = true` | Snowflake: a `TYPE = SERVICE` user whose `WORKLOAD_IDENTITY` subject is the identity's **object (principal) ID**, with a role holding **MODIFY PROGRAMMATIC AUTHENTICATION METHODS** on each target user. Entra: a service principal for Snowflake's app `fd3f753b-eed3-462c-b6a7-a4b5bb650aad` in the tenant | Snowflake USERADMIN; Entra Application Administrator (once per tenant) |
| `snowflake` | `snowflake-keypair` without `register`, `random` | Key Vault only | none beyond Key Vault |
| `entra` | `ad app credential reset --append / list / delete` | Graph app role **Application.ReadWrite.OwnedBy**, plus the identity is an **owner** of each app registration | Privileged Role Administrator or Global Administrator (app role); app owner or Application Administrator (ownership) |
| `entra` | same, with `object = "sp"` | as above, but owner of the **service principal** | same |

## Setup

Run these once per lane, as someone who can create identities and role
assignments. Steps 4 and 5 are for the entra lane only and need Privileged
Role Administrator or Global Administrator. Step 6 is for the snowflake lane only.

### 1. Values

```bash
LANE=snowflake                   # or entra; run the whole setup once per lane you use
LOC=eastus2                      # Azure location for -l (`az account list-locations -o table`)
REGION=eus2                      # short code used in names; `-l eus2` would be rejected
NAME=kvrotate
RG=rg-${REGION}-${NAME}          # rg-<region>-<name>: rg-eus2-kvrotate, shared by both lanes
MI=mi-${REGION}-${NAME}-${LANE}  # mi-eus2-kvrotate-snowflake, mi-eus2-kvrotate-entra
GH_REPO=$(gh repo view --json nameWithOwner -q .nameWithOwner)   # run inside the repo; case-sensitive owner/repo
echo "$GH_REPO"                  # check it before going on: a wrong value fails steps 2 and 7
GH_ENV=kvrotate-${LANE}          # the workflow uses environment kvrotate-<lane>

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
declare `environment: kvrotate-snowflake` can become the snowflake lane's
identity, and the branch policy above limits that to `main`. Each identity gets
exactly one federated credential, for its own lane's environment. A second
credential trusting the other lane's environment would undo the split.

**Check your plan.** Deployment branch policies on *private* repositories need
GitHub Pro, Team or Enterprise. On a Free private repository the environment
exists but can't be limited to `main`, so anyone who can push a branch can
run a job as the identity. Use a paid plan, a public repository with
GitHub-hosted runners, or accept that every writer is trusted.

### 3. Key Vault

For each vault in the lane's config file (`secrets-$LANE.toml`):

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

**If both lanes write to one vault,** assign the role on each secret instead of
the vault (`--scope "<vault id>/secrets/<name>"`, RBAC vaults only), so neither
identity can overwrite the other lane's secrets. The secret has to exist before
you can assign on it: create it with a placeholder and disable that version
(`az keyvault secret set-attributes --enabled false`), so nothing ever serves
the placeholder. The first rotation adds the real value. Separate vaults per
lane are simpler.

If a vault has public network access disabled, hosted runners can't reach
it. That's the case for a self-hosted runner inside the network.

### 4. Graph app role (entra lane only; needs Privileged Role Administrator)

Skip this for the snowflake lane. Its identity needs no Graph permission, and
the workflow doesn't request a Graph token for it.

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

### 5. Make the identity an owner of each Entra app (entra lane only)

List the `entra-app-secret` entries:

```bash
python3.14 -c 'import sys,tomllib
for s in tomllib.load(open(sys.argv[1],"rb"))["secret"]:
    if s["type"]=="entra-app-secret": print(s["app_id"], s.get("object","app"))' secrets-entra.toml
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

Adding an app to `secrets-entra.toml` later means repeating this step for it.
Otherwise its rotation fails with a Graph 403 and the other entries still
run.

### 6. Snowflake service user (snowflake lane only)

For `register = true` entries, kvrotate signs in to Snowflake as a service user
that trusts this lane's identity. `snowflake-oauth/sql/11_automation_user.sql`
creates it, with `subject` set to `$MI_OID` (the object ID, not the client ID),
and grants the `KVROTATE` role `MODIFY PROGRAMMATIC AUTHENTICATION METHODS` on
each target user. `snowflake-oauth/deploy.py` runs it when
`SNOWFLAKE_ROTATOR_IDENTITY` and `AUTOMATION_USER` are set. Put the user and
role in the `[snowflake]` table of `secrets-snowflake.toml`.

Never point this user at the entra lane's identity.

### 7. GitHub variables

```bash
gh variable set AZURE_CLIENT_ID --env $GH_ENV --body "$MI_CLIENT_ID"
gh variable set AZURE_TENANT_ID --env $GH_ENV --body "$TENANT_ID"
```

These are **environment** variables, so each lane's environment names its own
identity. They're **variables**, not secrets. The IDs aren't sensitive, and
keeping them as variables leaves them readable in logs for troubleshooting.

If you set up both lanes and want both on the daily schedule, set the
repository variable `KVROTATE_LANES` (default `["snowflake"]`):

```bash
gh variable set KVROTATE_LANES --body '["snowflake","entra"]'
```

**On a public repository, run logs are public.** `check` prints the tenant and
subscription; `rotate` and `prune` log vault names, app IDs, Snowflake users and
key fingerprints, and the step summary repeats them. None are secrets, but
together they map your estate. Run this workflow from a private repository.

Commit `kvrotate/secrets-$LANE.toml` (copy `secrets-$LANE.example.toml`; it
holds no secret values) and the workflow to `main`. Scheduled workflows only run from the default branch.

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
signed in as the automation user (`[snowflake]` in `secrets-snowflake.toml`). The old key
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

**Snowflake lane** (`-f lane=snowflake` is the default):

| # | Run | Proves |
|---|---|---|
| 1 | `gh workflow run kvrotate.yml -f command=check` | federated login works; config valid; prints tenant; Snowflake sign-in as the managed identity, with user, role and each target's key pairs |
| 2 | `-f command=rotate -f only="<a random entry in a non-prod vault>" -f dry_run=false` | Key Vault write |
| 3 | same with a Snowflake test user without `register` | key generation; the public-key artifact appears on the run |
| 4 | `-f command=rotate -f only="<register = true entry>" -f dry_run=false` | `ALTER USER ... ADD KEY PAIR`, sign-in with the new key, Key Vault write |
| 5 | run 4 again, then `-f command=prune -f only="<that entry>"` (dry run) | Key Vault read (`list-versions`). It reports nothing to prune: both versions are enabled, so both keys count as in use |
| 6 | disable the older Key Vault version, then step 5 with `-f dry_run=false` | `ALTER USER ... REMOVE KEY PAIR` of the key Key Vault no longer serves |

**Entra lane** (add `-f lane=entra` to each):

| # | Run | Proves |
|---|---|---|
| 1 | `-f command=check` | federated login as the entra identity; config valid. Passes even before the Graph app role is granted |
| 2 | `-f command=prune` (dry run) | Graph read of each owned app's credentials. Fails with `Insufficient privileges` until the app role (step 4) is granted, even though the identity owns the app |
| 3 | `-f command=rotate -f only="<a throwaway Entra app entry>" -f dry_run=false` | Graph `addPassword`, keyId lookup, Key Vault write |
| 4 | run 3 again, then `-f command=prune -f only="<that entry>"` (dry run) | Nothing to delete while both Key Vault versions are enabled |
| 5 | disable the older Key Vault version, then step 4 with `-f dry_run=false` | Graph credential delete of the credential Key Vault no longer serves |

A `rotate` dry run executes no commands, so it doesn't test permissions. An
`activate` dry run reads Key Vault only for staged entries, and skips the rest
without a read. That's why the read checks use `prune`, whose dry run reads
every entry it covers.

## How it runs day to day

The schedule is commented out until the config files have entries. Uncomment
`schedule:` in the workflow to turn it on. Each cron runs once per lane in
`KVROTATE_LANES`, and the workflow's `CMD` expression maps each cron to its
command:

| When (UTC) | Command | What it does |
|---|---|---|
| Daily 06:17 | `activate` | Promotes staged values whose `activate-at` has passed. If nothing is due it exits 0, so pending entries don't turn the run red. Staged values go live on the first run after `activate-at`, up to 24h later |
| Daily 06:37 | `rotate --due` | A new value for each entry whose `rotate_after_days` has passed since its last rotation; the rest are skipped. The previous value stays valid |
| Daily 06:57 | `prune` | Disables Key Vault versions that a newer version replaced at least `retire_after_days` ago, then removes the Snowflake keys and Entra credentials no enabled version references |

**`retire_after_days` is what makes unattended rotation work.** Without it,
`prune` only releases a key after a person disables its Key Vault version, so
scheduled rotations pile up keys. A Snowflake user then reaches its 10-key
limit, and `rotate` refuses. With it, the grace period counts from when a
version was **replaced**, not from when it was created. So consumers that
cached the old value always get the full period to re-read Key Vault, however
long the old value was current. The newest enabled version is never retired.
This covers every type, `random` included; set `retire_after_days = 0` on an
entry whose old versions must stay readable (it also overrides
`--retire-after`). Pick a period longer than your slowest consumer's cache or
restart cycle. The examples use 7 days.

**Rotation runs daily and rotates only what is due.** GitHub can drop a
scheduled run under load without reporting anything; on 2026-12-01 the
monthly `rotate` cron never started while the daily ones did. A monthly
"rotate everything" job turns one dropped run into a month without rotation.
`rotate --due` rotates an entry once `rotate_after_days` have passed since its
last rotation (the `rotated-at` tag, which activation carries over), so a
dropped day is caught up the next day. The config check rejects
`rotate_after_days + activate_after_days >= expires_in_days`, because the old
value would expire before its replacement is live. Dispatch
`-f command=rotate -f due_only=true` to see what the schedule would rotate.

* An empty config file exits 0, with a "nothing to do" warning.
* A manual run of any command is still available, and dry runs are the
  default. A scheduled run is never a dry run, and scheduled `prune` passes
  `--yes`, because a runner has no terminal to answer its prompts.
* `prune --retire-after DAYS` overrides the config for a manual run, and the
  dry run prints both the versions it would disable and what that releases.
* **Snowflake public keys:** for `register = true` entries kvrotate has already
  set them. For the others, download the `snowflake-public-keys-<run id>`
  artifact (kept 30 days) and send it to the Snowflake team. The keys are also
  in the run log.
* Runs of one lane are serialized (`concurrency: kvrotate-<lane>`). A scheduled
  prune that starts while that lane's rotate is still running waits for it. The
  two lanes don't share secrets, so they can run at the same time.

## Security notes

* **Blast radius, per lane.** The snowflake lane's identity can overwrite
  secrets in its vaults and add keys to the Snowflake users it's granted on.
  The entra lane's identity can overwrite secrets in its vaults, add or remove
  credentials on every app it owns, and read the tenant's app registrations.
  Neither can do the other's job. Anyone who can get a workflow change onto
  `main` can use both. Require reviews on `main`, and add CODEOWNERS for
  `.github/workflows/`, `kvrotate.py` and `secrets-*.toml`.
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
| `AADSTS700024: client assertion is not within its valid time range` | GitHub's token expired before `az` used it. The workflow fetches the tokens its lane uses right after login to prevent this. If you add steps that call other Azure resources later, fetch those tokens up front too. |
| Key Vault `Forbidden` | Missing role or access policy, or the role assignment hasn't propagated (allow a few minutes). |
| Graph `Insufficient privileges to complete the operation` or `Authorization_RequestDenied` on `credential list` or `credential reset` | The app role (step 4) isn't granted, or hasn't reached new tokens yet (allow a few minutes), or the identity isn't an owner of that app (step 5). Ownership alone isn't enough: without the app role even `credential list` on an owned app fails. |
| `--only does not apply to check` | Clear the `only` field when running `check`. |
| A scheduled entra run fails at Azure login with an empty `client-id` | The lane is in `KVROTATE_LANES`, but its environment or variables don't exist. Remove it from the list, or finish its setup. |
| Graph `Insufficient privileges` or `Authorization_RequestDenied` on a snowflake-lane run | An `entra-app-secret` entry is in `secrets-snowflake.toml`. Move it to `secrets-entra.toml`; don't give the snowflake identity a Graph role. |
| Snowflake `Azure attestation failed ... deadline has elapsed` | The connector fell back to the VM metadata endpoint: `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_CLIENT_ID` or `AZURE_TENANT_ID` is missing from the job's env. |
| Snowflake `AADSTS500011` resource not found | Snowflake's Entra app has no service principal in the tenant. |
| Snowflake workload identity sign-in rejected | `SUBJECT` must be the identity's object (principal) ID, not its client ID; `ISSUER` must end in `/v2.0`. |
| `Insufficient privileges to operate on user` | The automation role lacks `MODIFY PROGRAMMATIC AUTHENTICATION METHODS` on that user. |

## What has and hasn't been verified

* **Snowflake lane verified 2026-11-17 on a self-hosted runner,** dispatched
  with `lane=snowflake`, as an identity with **no Graph app role** whose only
  Azure role assignments were Key Vault Secrets Officer on two individual
  secrets. Verified: `check` signing in to Snowflake; the job fetched only a
  Key Vault token; a real `random` rotation; two `rotate`s of a `register =
  true` entry; a `prune` dry run that found nothing to remove while both
  versions were enabled; and `prune` removing the older key once its Key Vault
  version was disabled.
* **Entra lane verified 2026-11-17 on the same runner,** as a second identity
  owning a throwaway app with no permissions, with Key Vault access on one
  secret only. Before the Graph app role was granted, `check` passed (Entra
  issued a Graph token with no roles in it) and a `prune` dry run failed with
  `Insufficient privileges`. After granting `Application.ReadWrite.OwnedBy`:
  a `prune` dry run read the app's credentials; two `rotate`s each created a
  credential through `az ad app credential reset --id <appId>` and stored it
  in Key Vault, which confirms `OwnedBy` covers the appId lookup; and once the
  older Key Vault version was disabled, `prune` deleted that credential and
  kept the one Key Vault serves.
* **Not yet exercised:** staged activation (`activate_after_days`), GitHub-hosted
  runners, and the `GITHUBACTIONS_GLOBAL` network rule.
* **Verified 2026-11-18 to 2026-12-02 on schedule**, both lanes from `KVROTATE_LANES`:
  daily `activate` and `prune` runs; the first scheduled retirement (2026-12-02)
  disabled the 11-17 versions of a registered key pair, a `random` value and an
  Entra secret, removed the key pair and the client secret they held, and kept
  the 11-30 replacements; `rotate --due` skipped every entry not yet due. GitHub
  created some scheduled runs eight to nine hours late and dropped the monthly
  `rotate` cron on 2026-12-01, which is why rotation now runs daily with `--due`.
* **Verified 2026-11-11 on a self-hosted runner** (Ubuntu 24.04, az 2.91.0, OpenSSL
  3.0.13, Python 3.14.10, snowflake-connector-python 5.2.0): federated login as the
  managed identity; Key Vault and Graph token pre-fetch; `check` signing in to
  Snowflake through workload identity; two real `rotate`s of a `register = true`
  entry (ADD KEY PAIR, fingerprint check, sign-in with the new key, Key Vault push);
  `prune` removing the key Key Vault no longer served.
* I haven't confirmed GitHub's OIDC token lifetime. Pre-fetching tokens is a
  defensive step based on reported AADSTS700024 failures in long jobs.
* I'm assuming the `ubuntu-24.04` hosted image still ships `az`. The "Tool
  versions" step fails early if it doesn't.
