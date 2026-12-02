// Entra side of Snowflake External OAuth (EXTERNAL_OAUTH_TYPE = AZURE).
//
// Creates, in the tenant you deploy from:
//   1. "Snowflake OAuth Resource" app + service principal. It stands for Snowflake: tokens
//      issued for it are what Snowflake accepts. It exposes one delegated scope,
//      session:role-any, meaning "use the user's own default (and secondary) roles".
//   2. Optionally, "Snowflake OBO Demo" app + service principal: a confidential web app that
//      signs users in and exchanges their token on-behalf-of them for a Snowflake token.
//   3. Admin consent (oauth2PermissionGrants) so users are never prompted.
//   4. Optionally, a service principal for Snowflake's own multi-tenant Entra app, which
//      workload identity federation needs: a managed identity signs in to Snowflake with a
//      token issued for that app (no key, no password).
//
// Graph objects are tenant-level, not Azure resources; deploying this to a resource group
// only stores deployment history there. Deleting the resource group does NOT delete the
// apps; `deploy.py down` deletes them explicitly.
//
// The demo app's client secret is NOT created here (the Graph Bicep extension can't create
// password credentials); deploy.py creates the first one with kvrotate and stores it in Key Vault.

extension microsoftGraphV1

@description('Prefix for the apps\' uniqueName and identifier URIs. Change it to deploy a second, independent copy.')
param appPrefix string = 'snowflake'

@description('Pre-authorize the Azure CLI to request Snowflake tokens, so `az account get-access-token` can be used to test without the demo app. Turn off for production.')
param allowAzureCliForTesting bool = true

@description('Deploy the on-behalf-of demo web app registration.')
param deployDemoApp bool = true

@description('Redirect URI of the demo app (must match app/.env REDIRECT_URI).')
param demoRedirectUri string = 'http://localhost:8000/auth/callback'

@description('Object ID of the identity that rotates the demo app\'s client secret (the kvrotate entra lane\'s managed identity, never the one that signs in to Snowflake). It is added as an owner of the demo app, which together with Graph Application.ReadWrite.OwnedBy lets it add and remove that app\'s secrets and nothing else\'s. Empty = no rotation owner.')
param rotatorPrincipalId string = ''

@description('Entra access token version for Snowflake tokens. 2: issuer https://login.microsoftonline.com/<tenant>/v2.0, audience = the resource app\'s client ID, upn added as an optional claim. 1: issuer https://sts.windows.net/<tenant>/, audience = the identifier URI, upn included by default.')
@allowed([1, 2])
param accessTokenVersion int = 2

@description('Register Snowflake\'s multi-tenant Entra app in this tenant so managed identities can sign in to Snowflake (workload identity federation). Tenant-wide, one per tenant.')
param enableSnowflakeWorkloadIdentity bool = true

var tenantId = tenant().tenantId

// Identifier URIs use the api://<tenant-id>/<name> form, which the default app ID URI policy
// allows and which, unlike api://<appId>, is known before the app exists.
var resourceUri = 'api://${tenantId}/${appPrefix}-oauth-resource'
var roleAnyScopeId = guid(tenantId, appPrefix, 'session:role-any')
var demoUri = 'api://${tenantId}/${appPrefix}-obo-demo'
var demoScopeId = guid(tenantId, appPrefix, 'access_as_user')

var azureCliAppId = '04b07795-8ddb-461a-bbee-02f9e1bf7b46' // Microsoft Azure CLI (first-party)
var graphAppId = '00000003-0000-0000-c000-000000000000' // Microsoft Graph
// Snowflake's multi-tenant app (docs: user-guide/workload-identity-federation). Managed identities
// request tokens for api://<this id>; the Snowflake drivers use it as their default resource.
var snowflakeWifAppId = 'fd3f753b-eed3-462c-b6a7-a4b5bb650aad'
var graphScopeIds = {
  openid: '37f7f235-527c-4136-accd-4a02d197296e'
  profile: '14dad69e-099b-42c9-810b-d002981feec1'
  offline_access: '7427e0e9-2fba-42fe-b0c0-848c9e6a8182'
}

// ---------------------------------------------------------------------- Snowflake OAuth Resource

resource snowflakeResource 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: '${appPrefix}-oauth-resource'
  displayName: 'Snowflake OAuth Resource'
  signInAudience: 'AzureADMyOrg'
  identifierUris: [resourceUri]
  api: {
    // Snowflake validates whichever version this is, as long as the integration's issuer and
    // audience match it (deploy.py reads both from a real token). See accessTokenVersion.
    requestedAccessTokenVersion: accessTokenVersion
    oauth2PermissionScopes: [
      {
        id: roleAnyScopeId
        value: 'session:role-any'
        type: 'Admin'
        isEnabled: true
        adminConsentDisplayName: 'Use Snowflake with your own roles'
        adminConsentDescription: 'Lets the app connect to Snowflake as the signed-in user, using the user\'s default role and secondary roles.'
      }
    ]
    preAuthorizedApplications: allowAzureCliForTesting ? [
      {
        appId: azureCliAppId
        delegatedPermissionIds: [roleAnyScopeId]
      }
    ] : []
  }
  // v2 access tokens don't carry `upn` by default; Snowflake maps users on it, so add it.
  // (Harmless for v1, which already includes it.) Per Microsoft's optional-claims reference,
  // include_externally_authenticated_upn makes guests' tokens carry their #EXT# UPN from this
  // tenant; without it guests may get no usable upn. Not tested with a guest user.
  optionalClaims: {
    accessToken: [
      { name: 'upn', essential: false, additionalProperties: ['include_externally_authenticated_upn'] }
    ]
  }
}

resource snowflakeResourceSp 'Microsoft.Graph/servicePrincipals@v1.0' = {
  appId: snowflakeResource.appId
}

// ---------------------------------------------------------------------- Workload identity federation

// Creating the service principal is the tenant's consent to Snowflake's app. It requests no
// permissions; it only lets Entra issue tokens whose audience is Snowflake.
resource snowflakeWifSp 'Microsoft.Graph/servicePrincipals@v1.0' = if (enableSnowflakeWorkloadIdentity) {
  appId: snowflakeWifAppId
}

// ---------------------------------------------------------------------- On-behalf-of demo app

resource demoApp 'Microsoft.Graph/applications@v1.0' = if (deployDemoApp) {
  uniqueName: '${appPrefix}-obo-demo'
  displayName: 'Snowflake OBO Demo'
  signInAudience: 'AzureADMyOrg'
  identifierUris: [demoUri]
  api: {
    requestedAccessTokenVersion: 2
    oauth2PermissionScopes: [
      {
        id: demoScopeId
        value: 'access_as_user'
        type: 'User'
        isEnabled: true
        adminConsentDisplayName: 'Access the Snowflake OBO demo'
        adminConsentDescription: 'Lets the demo app\'s backend act on behalf of the signed-in user.'
        userConsentDisplayName: 'Access the Snowflake OBO demo'
        userConsentDescription: 'Lets the demo app act on your behalf.'
      }
    ]
  }
  web: {
    redirectUris: [demoRedirectUri]
  }
  owners: {
    relationshipSemantics: 'append'
    relationships: empty(rotatorPrincipalId) ? [] : [rotatorPrincipalId]
  }
  requiredResourceAccess: [
    {
      resourceAppId: snowflakeResource.appId
      resourceAccess: [{ id: roleAnyScopeId, type: 'Scope' }]
    }
    {
      resourceAppId: graphAppId
      resourceAccess: [
        { id: graphScopeIds.openid, type: 'Scope' }
        { id: graphScopeIds.profile, type: 'Scope' }
        { id: graphScopeIds.offline_access, type: 'Scope' }
      ]
    }
  ]
}

resource demoSp 'Microsoft.Graph/servicePrincipals@v1.0' = if (deployDemoApp) {
  appId: demoApp!.appId
}

resource graphSp 'Microsoft.Graph/servicePrincipals@v1.0' existing = {
  appId: graphAppId
}

// Admin consent for all users (consentType AllPrincipals).
resource grantDemoToSnowflake 'Microsoft.Graph/oauth2PermissionGrants@v1.0' = if (deployDemoApp) {
  clientId: demoSp!.id
  resourceId: snowflakeResourceSp.id
  consentType: 'AllPrincipals'
  scope: 'session:role-any'
}

resource grantDemoToItself 'Microsoft.Graph/oauth2PermissionGrants@v1.0' = if (deployDemoApp) {
  clientId: demoSp!.id
  resourceId: demoSp!.id
  consentType: 'AllPrincipals'
  scope: 'access_as_user'
}

resource grantDemoToGraph 'Microsoft.Graph/oauth2PermissionGrants@v1.0' = if (deployDemoApp) {
  clientId: demoSp!.id
  resourceId: graphSp.id
  consentType: 'AllPrincipals'
  scope: 'openid profile offline_access'
}

// ---------------------------------------------------------------------- outputs (no secrets)

output tenantId string = tenantId
output resourceAppId string = snowflakeResource.appId
output resourceAppObjectId string = snowflakeResource.id
output resourceUri string = resourceUri
output snowflakeScope string = '${resourceUri}/session:role-any'
// Values the Snowflake integration needs. issuer/audience are the expected values; deploy.py confirms them
// from a real token before creating the integration.
output accessTokenVersion int = accessTokenVersion
output issuer string = accessTokenVersion == 2 ? '${environment().authentication.loginEndpoint}${tenantId}/v2.0' : 'https://sts.windows.net/${tenantId}/'
// v2 tokens' aud is always the client ID; v1 tokens' aud is the identifier URI that was requested.
output audience string = accessTokenVersion == 2 ? snowflakeResource.appId : resourceUri
output jwsKeysUrl string = '${environment().authentication.loginEndpoint}${tenantId}/discovery/v2.0/keys'
output demoAppId string = deployDemoApp ? demoApp!.appId : ''
output demoAppObjectId string = deployDemoApp ? demoApp!.id : ''
output demoScope string = deployDemoApp ? '${demoUri}/access_as_user' : ''
output demoRedirectUri string = demoRedirectUri
// Workload identity federation: CREATE USER ... WORKLOAD_IDENTITY = (TYPE = AZURE ISSUER = <this>).
output wifIssuer string = '${environment().authentication.loginEndpoint}${tenantId}/v2.0'
output wifResource string = 'api://${snowflakeWifAppId}'
output wifServicePrincipalId string = enableSnowflakeWorkloadIdentity ? snowflakeWifSp!.id : ''
