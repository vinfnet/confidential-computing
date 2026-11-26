param location string
param suffix string
param storageIds array
param egressFqdns array
param owner string
var tags = { scenario: 'concept-data-diode', demoId: suffix, owner: owner }
resource publicIp 'Microsoft.Network/publicIPAddresses@2026-07-01' = {
  name: 'diode-ingress'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static', dnsSettings: { domainNameLabel: 'diode-${suffix}' } }
}
resource outboundIp 'Microsoft.Network/publicIPAddresses@2026-07-01' = {
  name: 'diode-egress'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}
resource nat 'Microsoft.Network/natGateways@2026-07-01' = {
  name: 'diode-nat'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { publicIpAddresses: [{ id: outboundIp.id }], idleTimeoutInMinutes: 10 }
}
resource vnet 'Microsoft.Network/virtualNetworks@2026-07-01' = {
  name: 'diode-network'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: ['10.42.0.0/16'] }
    subnets: [
      {
        name: 'containers'
        properties: {
          addressPrefix: '10.42.0.0/23'
          defaultOutboundAccess: false
          natGateway: { id: nat.id }
          delegations: [{ name: 'aci', properties: { serviceName: 'Microsoft.ContainerInstance/containerGroups' } }]
        }
      }
      { name: 'private-endpoints', properties: { addressPrefix: '10.42.2.0/24', defaultOutboundAccess: false, privateEndpointNetworkPolicies: 'Disabled' } }
      { name: 'AzureFirewallSubnet', properties: { addressPrefix: '10.42.3.0/26', defaultOutboundAccess: false, natGateway: { id: nat.id } } }
    ]
  }
}
resource dns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.blob.${environment().suffixes.storage}'
  location: 'global'
  tags: tags
}
resource link 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: dns
  name: 'diode'
  location: 'global'
  properties: { virtualNetwork: { id: vnet.id }, registrationEnabled: false }
}
resource endpoints 'Microsoft.Network/privateEndpoints@2026-07-01' = [for (id, i) in storageIds: {
  name: 'diode-storage-${i}'
  location: location
  tags: tags
  properties: {
    subnet: { id: '${vnet.id}/subnets/private-endpoints' }
    privateLinkServiceConnections: [{ name: 'blob', properties: { privateLinkServiceId: id, groupIds: ['blob'] } }]
  }
}]
resource zones 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2026-07-01' = [for (id, i) in storageIds: {
  parent: endpoints[i]
  name: 'blob'
  properties: { privateDnsZoneConfigs: [{ name: 'blob', properties: { privateDnsZoneId: dns.id } }] }
}]
module firewall './firewall.bicep' = {
  name: 'diode-firewall'
  params: {
    location: location
    suffix: suffix
    owner: owner
    subnetId: '${vnet.id}/subnets/AzureFirewallSubnet'
    publicIpId: publicIp.id
    publicIp: publicIp.properties.ipAddress
    egressFqdns: egressFqdns
  }
}
output subnetId string = '${vnet.id}/subnets/containers'
output vnetId string = vnet.id
output natId string = nat.id
output ingressIp string = publicIp.properties.ipAddress
output ingressFqdn string = publicIp.properties.dnsSettings.fqdn
output ingressIpId string = publicIp.id
output firewallSubnetId string = '${vnet.id}/subnets/AzureFirewallSubnet'
output firewallIp string = firewall.outputs.privateIp
