param location string
param vnetName string
param firewallIp string
param natId string
resource routes 'Microsoft.Network/routeTables@2026-07-01' = {
  name: 'diode-routes'
  location: location
  properties: {
    disableBgpRoutePropagation: false
    routes: [{ name: 'tls-firewall', properties: { addressPrefix: '0.0.0.0/0', nextHopType: 'VirtualAppliance', nextHopIpAddress: firewallIp } }]
  }
}
resource vnet 'Microsoft.Network/virtualNetworks@2026-07-01' existing = { name: vnetName }
resource subnet 'Microsoft.Network/virtualNetworks/subnets@2026-07-01' = {
  parent: vnet
  name: 'containers'
  properties: {
    addressPrefix: '10.42.0.0/23'
    defaultOutboundAccess: false
    natGateway: { id: natId }
    routeTable: { id: routes.id }
    delegations: [{ name: 'aci', properties: { serviceName: 'Microsoft.ContainerInstance/containerGroups' } }]
  }
}
