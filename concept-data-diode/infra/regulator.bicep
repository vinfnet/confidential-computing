param location string
param suffix string
param owner string
var tags = { scenario: 'concept-data-diode', demoId: suffix, owner: owner, organization: 'regulator' }
resource registry 'Microsoft.ContainerRegistry/registries@2025-11-01' = {
  name: 'ddregulator${suffix}'
  location: location
  tags: tags
  sku: { name: 'Basic' }
  properties: { adminUserEnabled: false, anonymousPullEnabled: false, publicNetworkAccess: 'Enabled' }
}
resource maa 'Microsoft.Attestation/attestationProviders@2021-06-01' = {
  name: 'ddregulator${suffix}'
  location: location
  tags: tags
  properties: {}
}
output registry string = registry.name
output registryId string = registry.id
output maa string = maa.properties.attestUri
