targetScope = 'subscription'

param location string = 'westeurope'
param suffix string
param operatorId string
param owner string
param assignRoles bool = true

var organizations = ['tailspin', 'contoso', 'regulator']
var groupNames = ['sgall-diode-exp-tailspin', 'sgall-diode-exp-contoso', 'sgall-diode-regulator']
resource groups 'Microsoft.Resources/resourceGroups@2024-03-01' = [for (org, i) in organizations: {
  name: groupNames[i]
  location: location
  tags: { scenario: 'concept-data-diode', demoId: suffix, organization: org, owner: owner }
}]
module orgs './organization.bicep' = [for (org, i) in organizations: {
  name: 'diode-${org}-${suffix}'
  scope: groups[i]
  params: {
    location: location
    org: org
    suffix: suffix
    operatorId: operatorId
    owner: owner
    assignRoles: assignRoles
  }
}]
module services './regulator.bicep' = {
  name: 'diode-services-${suffix}'
  scope: resourceGroup('sgall-diode-regulator')
  dependsOn: [groups]
  params: { location: location, suffix: suffix, owner: owner }
}
output organizations array = [for (org, i) in organizations: {
  org: org
  groupId: groups[i].id
  resources: orgs[i].outputs
}]
output regulator object = services.outputs
