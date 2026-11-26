param location string
param org string
param suffix string
param operatorId string
param owner string
param assignRoles bool

var name = 'dd${org}${suffix}'
var tags = { scenario: 'concept-data-diode', demoId: suffix, owner: owner, organization: org }
resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = {
  name: 'diode-${org}'
  location: location
  tags: tags
}
resource worker 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = if (org == 'regulator') {
  name: 'diode-worker'
  location: location
  tags: tags
}
resource storage 'Microsoft.Storage/storageAccounts@2025-06-01' = {
  name: name
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowSharedKeyAccess: false
    allowBlobPublicAccess: false
    publicNetworkAccess: 'Disabled'
    networkAcls: { bypass: 'None', defaultAction: 'Deny' }
    encryption: { keySource: 'Microsoft.Storage', services: { blob: { enabled: true }, queue: { enabled: true } } }
  }
}
resource blobs 'Microsoft.Storage/storageAccounts/blobServices@2025-06-01' = {
  parent: storage
  name: 'default'
  properties: { isVersioningEnabled: true, deleteRetentionPolicy: { enabled: true, days: 7 } }
}
var containers = org == 'regulator' ? ['audit', 'receipts', 'jobs', 'completed', 'config'] : ['files']
resource blobContainers 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-06-01' = [for container in containers: {
  parent: blobs
  name: container
  properties: { publicAccess: 'None' }
}]
resource vault 'Microsoft.KeyVault/vaults@2026-05-15' = {
  name: name
  location: location
  tags: tags
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'premium' }
    enableRbacAuthorization: true
    enablePurgeProtection: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    publicNetworkAccess: 'Enabled'
  }
}
// Only the deployer gets key administration, and only on the new lab vault.
resource operator 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (assignRoles) {
  name: guid(vault.id, operatorId, 'key-officer')
  scope: vault
  properties: {
    principalId: operatorId
    principalType: 'User'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '14b46e9e-c2b7-41b4-b07b-48a6ebf60603')
  }
}
output account string = storage.name
output storageId string = storage.id
output vaultUrl string = vault.properties.vaultUri
output vaultId string = vault.id
output identity object = { id: identity.id, clientId: identity.properties.clientId, principalId: identity.properties.principalId }
output workerIdentity object = org == 'regulator' ? {
  id: worker!.id, clientId: worker!.properties.clientId, principalId: worker!.properties.principalId
} : {}
