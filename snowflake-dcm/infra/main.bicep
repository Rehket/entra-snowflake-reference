// Two user-assigned managed identities that GitHub Actions jobs in this repository become,
// through GitHub OIDC and federated credentials. No stored Azure or Snowflake secret.
//
//   plan    PR jobs and manual plan runs on main. Its Snowflake user (SVC_DCM_PLAN) holds only
//           PLAN on the DCM project, so a pull request can compute a plan but never deploy.
//   deploy  Jobs in the GitHub environment `snowflake-dcm`, which only the main branch may
//           use. Its Snowflake user (SVC_DCM_DEPLOY) owns the DCM project.
//
// Snowflake's Entra app (fd3f753b-eed3-462c-b6a7-a4b5bb650aad) must already have a service
// principal in the tenant; the entra-snowflake-reference Bicep creates it.
//
//   az group create -n rg-eus2-snowflake-dcm -l eastus2
//   az deployment group create -g rg-eus2-snowflake-dcm -f infra/main.bicep \
//     -p githubSubjectPrefix="$(gh api repos/OWNER/REPO/actions/oidc/customization/sub -q .sub_claim_prefix)"

targetScope = 'resourceGroup'

param location string = resourceGroup().location

@description('GitHub OIDC subject prefix for this repository, e.g. repo:<owner>@<id>/<repo>@<id>. Read it with: gh api repos/OWNER/REPO/actions/oidc/customization/sub -q .sub_claim_prefix')
param githubSubjectPrefix string

@description('GitHub environment whose jobs may become the deploy identity.')
param deployEnvironment string = 'snowflake-dcm'

param namePrefix string = 'mi-eus2-dcm'

var githubIssuer = 'https://token.actions.githubusercontent.com'
var audiences = ['api://AzureADTokenExchange']

resource planIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${namePrefix}-plan'
  location: location
}

resource planFromPullRequests 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2023-01-31' = {
  parent: planIdentity
  name: 'github-pull-request'
  properties: {
    issuer: githubIssuer
    subject: '${githubSubjectPrefix}:pull_request'
    audiences: audiences
  }
}

// Manual plan runs (workflow_dispatch on main) to check for drift.
resource planFromMain 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2023-01-31' = {
  parent: planIdentity
  name: 'github-main'
  properties: {
    issuer: githubIssuer
    subject: '${githubSubjectPrefix}:ref:refs/heads/main'
    audiences: audiences
  }
  // Azure rejects concurrent federated-credential writes on one identity.
  dependsOn: [planFromPullRequests]
}

resource deployIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${namePrefix}-deploy'
  location: location
}

resource deployFromEnvironment 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2023-01-31' = {
  parent: deployIdentity
  name: 'github-${deployEnvironment}'
  properties: {
    issuer: githubIssuer
    subject: '${githubSubjectPrefix}:environment:${deployEnvironment}'
    audiences: audiences
  }
}

output tenantId string = tenant().tenantId
output planClientId string = planIdentity.properties.clientId
output planPrincipalId string = planIdentity.properties.principalId
output deployClientId string = deployIdentity.properties.clientId
output deployPrincipalId string = deployIdentity.properties.principalId
