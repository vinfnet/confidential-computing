param location string
param suffix string
param owner string
param subnetId string
param publicIpId string
param publicIp string
param egressFqdns array
param backends array = []
var dnatRules = [for backend in backends: {
  name: backend.org
  protocols: ['TCP']
  sourceAddresses: ['*']
  destinationAddresses: [publicIp]
  destinationPorts: [string(backend.port)]
  translatedAddress: backend.ip
  translatedPort: '8443'
}]
resource firewall 'Microsoft.Network/azureFirewalls@2026-07-01' = {
  name: 'diode-firewall'
  location: location
  tags: { scenario: 'concept-data-diode', demoId: suffix, owner: owner }
  properties: {
    sku: { name: 'AZFW_VNet', tier: 'Standard' }
    ipConfigurations: [{ name: 'primary', properties: { subnet: { id: subnetId }, publicIPAddress: { id: publicIpId } } }]
    applicationRuleCollections: [{
      name: 'approved-https-egress'
      properties: {
        priority: 200
        action: { type: 'Allow' }
        rules: [{
          name: 'attestation-vault-registry'
          sourceAddresses: ['10.42.0.0/23']
          protocols: [{ protocolType: 'Https', port: 443 }]
          targetFqdns: egressFqdns
        }]
      }
    }]
    natRuleCollections: empty(backends) ? [] : [{
      name: 'confidential-https'
      properties: {
        priority: 100
        action: { type: 'Dnat' }
        rules: dnatRules
      }
    }]
  }
}
output privateIp string = firewall.properties.ipConfigurations[0].properties.privateIPAddress
