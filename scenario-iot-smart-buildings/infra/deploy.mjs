import { readFile, readdir } from 'node:fs/promises';
import { randomBytes, generateKeyPairSync } from 'node:crypto';
import { gzipSync, gunzipSync } from 'node:zlib';
import path from 'node:path';
import { arm, request, cli, root, save, load, wait, runVm, assertOwner } from './azure.mjs';
import { verifyPolicy } from '../../ip-protection-sample/infra/policy.mjs';

const phase = process.argv[2] || 'all';
let config;
try { config = await load(); }
catch (error) {
  if (error.code !== 'ENOENT') throw error;
  const account = JSON.parse(cli(['account', 'show', '-o', 'json']));
  const token = JSON.parse(cli(['account', 'get-access-token', '-o', 'json'])).accessToken;
  const oid = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8')).oid;
  const suffix = randomBytes(4).toString('hex');
  config = { suffix, subscriptionId: account.id, tenantId: account.tenantId, operatorId: oid,
    location: process.env.AZURE_LOCATION || 'westeurope', resourceGroup: `rg-iot-smart-${suffix}`,
    registry: `iotsmart${suffix}`, vault: `iot-key-${suffix}`, aciName: `iot-tee-${suffix}`, vmName: `iot-sql-${suffix}` };
  config.groupId = `/subscriptions/${config.subscriptionId}/resourceGroups/${config.resourceGroup}`;
  config.vmId = `${config.groupId}/providers/Microsoft.Compute/virtualMachines/${config.vmName}`;
  config.aciId = `${config.groupId}/providers/Microsoft.ContainerInstance/containerGroups/${config.aciName}`;
  config.dashboardUrl = `https://iot-smart-${suffix}.${config.location}.cloudapp.azure.com`;
  await save('deployment.json', config);
}
const selectedAccount = JSON.parse(cli(['account', 'show', '-o', 'json']));
if (selectedAccount.id !== config.subscriptionId) throw new Error('Select the recorded existing RnD subscription before deploying');
console.log(`Using existing subscription ${config.subscriptionId}; no subscription, directory or management-group creation`);
const id = (type, name) => `${config.groupId}/providers/${type}/${name}`;
const tags = { scenario: 'iot-smart-buildings', demoId: config.suffix, data: 'synthetic-only' };
async function put(type, name, api, properties, other = {}) {
  if (type === 'Microsoft.Network/networkSecurityGroups') {
    const existing = await arm('GET', id(type, name), api, undefined, true);
    const names = new Set(properties.securityRules.map(rule => rule.name));
    properties = { ...properties, securityRules: [
      ...(existing?.properties.securityRules || []).filter(rule => !names.has(rule.name)),
      ...properties.securityRules
    ] };
  }
  const result = await arm('PUT', id(type, name), api, { location: config.location, tags, properties, ...other });
  return type.startsWith('Microsoft.Network/') || type.startsWith('Microsoft.Compute/')
    ? wait(id(type, name), api) : result;
}
async function foundation() {
  const existing = await arm('GET', config.groupId, '2024-03-01', undefined, true);
  if (existing && existing.tags?.demoId !== config.suffix) throw new Error('Refusing unrelated resource group');
  await arm('PUT', config.groupId, '2024-03-01', { location: config.location, tags });
  await Promise.all(['Microsoft.ContainerInstance', 'Microsoft.Compute', 'Microsoft.Network',
    'Microsoft.KeyVault', 'Microsoft.Attestation', 'Microsoft.ContainerRegistry'].map(async provider => {
    const current = await arm('GET', `/subscriptions/${config.subscriptionId}/providers/${provider}`, '2021-04-01');
    if (current.registrationState !== 'Registered') {
      await arm('POST', `/subscriptions/${config.subscriptionId}/providers/${provider}/register`, '2021-04-01');
    }
  }));
  const identity = await put('Microsoft.ManagedIdentity/userAssignedIdentities', 'iot-tee', '2023-01-31', {});
  const [, , maa] = await Promise.all([
    put('Microsoft.ContainerRegistry/registries', config.registry, '2023-07-01', {
      adminUserEnabled: true, publicNetworkAccess: 'Enabled' }, { sku: { name: 'Basic' } }),
    put('Microsoft.KeyVault/vaults', config.vault, '2023-07-01', {
      tenantId: config.tenantId, sku: { family: 'A', name: 'premium' }, enableRbacAuthorization: false,
      enableSoftDelete: true, enablePurgeProtection: true, softDeleteRetentionInDays: 7,
      publicNetworkAccess: 'Enabled', accessPolicies: [
        { tenantId: config.tenantId, objectId: config.operatorId, permissions: { keys: ['get', 'create', 'update'] } },
        { tenantId: config.tenantId, objectId: identity.properties.principalId, permissions: { keys: ['get', 'release'] } }
      ] }),
    put('Microsoft.Attestation/attestationProviders', `iotmaa${config.suffix}`, '2021-06-01', {})
  ]);
  const [, vault] = await Promise.all([
    wait(id('Microsoft.ContainerRegistry/registries', config.registry), '2023-07-01'),
    wait(id('Microsoft.KeyVault/vaults', config.vault), '2023-07-01')
  ]);
  config.identity = { id: identity.id, ...identity.properties };
  config.vaultUrl = vault.properties.vaultUri.replace(/\/$/, '');
  config.maaEndpoint = maa.properties.attestUri;
  await save('deployment.json', config);
  const networkApi = '2024-05-01';
  await Promise.all([
    put('Microsoft.Network/publicIPAddresses', 'web-ip', networkApi, { publicIPAllocationMethod: 'Static',
      dnsSettings: { domainNameLabel: `iot-smart-${config.suffix}` } }, { sku: { name: 'Standard' } }),
    put('Microsoft.Network/publicIPAddresses', 'aci-egress-ip', networkApi,
      { publicIPAllocationMethod: 'Static' }, { sku: { name: 'Standard' } }),
    put('Microsoft.Network/networkSecurityGroups', 'aci-boundary', networkApi, { securityRules: [
      { name: 'gateway-and-simulator-to-tee', properties: { priority: 100, protocol: 'Tcp', access: 'Allow', direction: 'Inbound',
        sourcePortRange: '*', destinationPortRange: '8443', sourceAddressPrefix: '10.50.2.4', destinationAddressPrefix: '*' } },
      { name: 'deny-other-inbound', properties: { priority: 4096, protocol: '*', access: 'Deny', direction: 'Inbound',
        sourcePortRange: '*', destinationPortRange: '*', sourceAddressPrefix: '*', destinationAddressPrefix: '*' } }
    ] }),
    put('Microsoft.Network/networkSecurityGroups', 'sql-boundary', networkApi, { securityRules: [
      { name: 'deny-public-non-web', properties: { priority: 100, protocol: 'Tcp', access: 'Deny', direction: 'Inbound',
        sourcePortRange: '*', destinationPortRanges: ['1-79', '81-442', '444-65535'], sourceAddressPrefix: 'Internet', destinationAddressPrefix: '*' } },
      { name: 'public-dashboard', properties: { priority: 120, protocol: 'Tcp', access: 'Allow', direction: 'Inbound',
        sourcePortRange: '*', destinationPortRanges: ['80', '443'], sourceAddressPrefix: 'Internet', destinationAddressPrefix: '*' } },
      { name: 'tee-to-sql-and-evidence', properties: { priority: 110, protocol: 'Tcp', access: 'Allow', direction: 'Inbound',
        sourcePortRange: '*', destinationPortRanges: ['1433', '9444'], sourceAddressPrefix: '10.50.1.0/24', destinationAddressPrefix: '*' } },
      { name: 'deny-other-inbound', properties: { priority: 4096, protocol: '*', access: 'Deny', direction: 'Inbound',
        sourcePortRange: '*', destinationPortRange: '*', sourceAddressPrefix: '*', destinationAddressPrefix: '*' } }
    ] })
  ]);
  await put('Microsoft.Network/natGateways', 'aci-egress', networkApi, {
    idleTimeoutInMinutes: 4, publicIpAddresses: [{ id: id('Microsoft.Network/publicIPAddresses', 'aci-egress-ip') }]
  }, { sku: { name: 'Standard' } });
  await put('Microsoft.Network/virtualNetworks', 'building-vnet', networkApi, {
    addressSpace: { addressPrefixes: ['10.50.0.0/16'] }, subnets: [
      { name: 'aci', properties: { addressPrefix: '10.50.1.0/24',
        networkSecurityGroup: { id: id('Microsoft.Network/networkSecurityGroups', 'aci-boundary') },
        natGateway: { id: id('Microsoft.Network/natGateways', 'aci-egress') },
        delegations: [{ name: 'aci', properties: { serviceName: 'Microsoft.ContainerInstance/containerGroups' } }] } },
      { name: 'database', properties: { addressPrefix: '10.50.2.0/24',
        networkSecurityGroup: { id: id('Microsoft.Network/networkSecurityGroups', 'sql-boundary') } } }
    ]
  });
  await arm('PUT', id('Microsoft.Network/privateDnsZones', 'building.internal'), '2020-06-01', {
    location: 'global', tags, properties: {} });
  await wait(id('Microsoft.Network/privateDnsZones', 'building.internal'), '2020-06-01');
  await arm('PUT', `${id('Microsoft.Network/privateDnsZones', 'building.internal')}/virtualNetworkLinks/building`, '2020-06-01', {
    location: 'global', properties: { registrationEnabled: false,
      virtualNetwork: { id: id('Microsoft.Network/virtualNetworks', 'building-vnet') } } });
  await arm('PUT', `${id('Microsoft.Network/privateDnsZones', 'building.internal')}/A/sql`, '2020-06-01', {
    properties: { ttl: 30, aRecords: [{ ipv4Address: '10.50.2.4' }] } });
  await put('Microsoft.Network/networkInterfaces', 'sql-nic', networkApi, { ipConfigurations: [
    { name: 'primary', properties: { privateIPAllocationMethod: 'Static', privateIPAddress: '10.50.2.4',
      subnet: { id: `${id('Microsoft.Network/virtualNetworks', 'building-vnet')}/subnets/database` },
      publicIPAddress: { id: id('Microsoft.Network/publicIPAddresses', 'web-ip') } } }
  ] });
  const jwk = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' });
  function sshPart(bytes) { const size = Buffer.alloc(4); size.writeUInt32BE(bytes.length); return Buffer.concat([size, bytes]); }
  const modulus = Buffer.from(jwk.n, 'base64url');
  const sshKey = 'ssh-rsa ' + Buffer.concat([sshPart(Buffer.from('ssh-rsa')),
    sshPart(Buffer.from(jwk.e, 'base64url')), sshPart(Buffer.concat([Buffer.from([0]), modulus]))]).toString('base64');
  const vmExisting = await arm('GET', config.vmId, '2024-07-01', undefined, true);
  if (!vmExisting) {
    await put('Microsoft.Compute/virtualMachines', config.vmName, '2024-07-01', {
      hardwareProfile: { vmSize: 'Standard_DC4as_v5' },
      securityProfile: { securityType: 'ConfidentialVM', uefiSettings: { secureBootEnabled: true, vTpmEnabled: true } },
      storageProfile: {
        imageReference: { publisher: 'Canonical', offer: 'ubuntu-24_04-lts', sku: 'cvm', version: 'latest' },
        osDisk: { createOption: 'FromImage', diskSizeGB: 64,
          managedDisk: { storageAccountType: 'Premium_LRS',
            securityProfile: { securityEncryptionType: 'DiskWithVMGuestState' } } }
      },
      osProfile: { computerName: config.vmName, adminUsername: 'demobuilder',
        linuxConfiguration: { disablePasswordAuthentication: true, provisionVMAgent: true,
          ssh: { publicKeys: [{ path: '/home/demobuilder/.ssh/authorized_keys', keyData: sshKey }] } } },
      networkProfile: { networkInterfaces: [{ id: id('Microsoft.Network/networkInterfaces', 'sql-nic') }] }
    }, { identity: { type: 'SystemAssigned' } });
  }
  const vm = await wait(config.vmId, '2024-07-01');
  config.guestVmId = vm.properties.vmId;
  await save('deployment.json', config);
  console.log(`Foundation ready: ${config.resourceGroup}; SQL CVM ${config.vmName}`);
}
async function key(hostdata = '0'.repeat(64)) {
  const policy = { version: '1.0.0', anyOf: [{ authority: config.maaEndpoint, allOf: [
    { claim: 'x-ms-attestation-type', equals: 'sevsnpvm' },
    { claim: 'x-ms-compliance-status', equals: 'azure-compliant-uvm' },
    { claim: 'x-ms-sevsnpvm-is-debuggable', equals: 'false' },
    { claim: 'x-ms-sevsnpvm-hostdata', equals: hostdata }
  ] }] };
  const keyUrl = `${config.vaultUrl}/keys/building-runtime`;
  const existing = await request('GET', `${keyUrl}?api-version=7.4`, undefined, 'https://vault.azure.net', true);
  const release = { contentType: 'application/json; charset=utf-8', data: Buffer.from(JSON.stringify(policy)).toString('base64url') };
  if (existing) await request('PATCH', `${keyUrl}?api-version=7.4`, { release_policy: release }, 'https://vault.azure.net');
  else await request('POST', `${keyUrl}/create?api-version=7.4`, {
    kty: 'RSA-HSM', key_size: 2048, key_ops: ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey'],
    attributes: { enabled: true, exportable: true }, release_policy: release
  }, 'https://vault.azure.net');
  const result = await request('GET', `${keyUrl}?api-version=7.4`, undefined, 'https://vault.azure.net');
  config.publicKey = result.key;
  await save('deployment.json', config);
}
async function readPublicVmFile(filename) {
  if (!['/opt/iot/envelope.json', '/opt/iot/aci.json'].includes(filename)) {
    throw new Error('Only ciphertext and public policy artifacts may be downloaded');
  }
  const result = await runVm(config, `set -eu\ngzip -c '${filename}' | base64 -w0 > /opt/iot/public-transfer.txt\nprintf 'IOT_SIZE:'\nwc -c < /opt/iot/public-transfer.txt\nprintf 'IOT_COMMAND_OK\\n'`);
  const size = Number(result.split('\n').find(line => line.startsWith('IOT_SIZE:'))?.slice(9));
  if (!Number.isInteger(size) || size <= 0 || size > 200000) throw new Error('Invalid public artifact size');
  console.log(`Transferring public/ciphertext artifact ${filename}: ${Math.ceil(size / 2400)} bounded chunks`);
  let encoded = '';
  for (let offset = 0; offset < size; offset += 2400) {
    const part = await runVm(config, `set -eu\nprintf 'IOT_CHUNK:'\ndd if=/opt/iot/public-transfer.txt bs=1 skip=${offset} count=2400 status=none\nprintf '\\nIOT_COMMAND_OK\\n'`);
    const chunk = part.split('\n').find(line => line.startsWith('IOT_CHUNK:'))?.slice(10);
    if (!chunk) throw new Error('Public artifact chunk missing');
    encoded += chunk;
  }
  return JSON.parse(gunzipSync(Buffer.from(encoded, 'base64')));
}
async function sourceBundle() {
  const files = {};
  for (const dir of ['src', 'public', 'infra']) {
    for (const name of await readdir(path.join(root, dir))) {
      if (/\.(mjs|js|html|css|py|sh|svg)$/.test(name)) {
        files[`${dir}/${name}`] = (await readFile(path.join(root, dir, name), 'utf8')).replaceAll('\r\n', '\n');
      }
    }
  }
  for (const name of ['package.json', 'package-lock.json', 'Dockerfile', '.dockerignore']) {
    files[name] = await readFile(path.join(root, name), 'utf8');
  }
  return gzipSync(Buffer.from(JSON.stringify(files))).toString('base64');
}
async function upload() {
  const bundle = await sourceBundle();
  await runVm(config, `set -eu\numask 077\nmkdir -p /opt/iot/source\npython3 - <<'PY'\nimport base64,gzip,json,pathlib\nfiles=json.loads(gzip.decompress(base64.b64decode('${bundle}')))\nfor name,content in files.items():\n p=pathlib.Path('/opt/iot/source')/name\n p.parent.mkdir(parents=True,exist_ok=True)\n p.write_text(content)\nPY\nchmod -R a+rX /opt/iot/source\nprintf 'IOT_COMMAND_OK\\n'`);
}
async function prepare() {
  await assertOwner(config);
  if (!config.publicKey) await key();
  await upload();
  const metadata = Buffer.from(JSON.stringify({ ...config, publicKey: config.publicKey })).toString('base64');
  await runVm(config, `set -eu\nexport IOT_METADATA='${metadata}'\nbash /opt/iot/source/infra/bootstrap-vm.sh > /var/log/iot-bootstrap.log 2>&1 || { tail -c 2600 /var/log/iot-bootstrap.log; exit 1; }\nprintf '\\nIOT_COMMAND_OK\\n'`);
  config.envelope = await readPublicVmFile('/opt/iot/envelope.json');
  await save('deployment.json', config);
  console.log('SQL CVM provisioned; runtime credentials returned only as encrypted ciphertext');
}
async function workload() {
  await assertOwner(config);
  if (!config.envelope) throw new Error('Run prepare first');
  await upload();
  const registryCredentials = await arm('POST', `${id('Microsoft.ContainerRegistry/registries', config.registry)}/listCredentials`, '2023-07-01');
  let output = await runVm(config, `set -eu\nprintf '%s' '${registryCredentials.passwords[0].value}' | docker login '${config.registry}.azurecr.io' --username '${registryCredentials.username}' --password-stdin >/dev/null 2>&1\ncd /opt/iot/source\ndocker build -t '${config.registry}.azurecr.io/building:demo' . > /var/log/iot-build.log 2>&1 || { tail -c 2000 /var/log/iot-build.log; exit 1; }\ndocker push '${config.registry}.azurecr.io/building:demo' > /var/log/iot-push.log 2>&1\ndocker pull mcr.microsoft.com/aci/skr:2.12 >/dev/null 2>&1\nprintf 'IOT_IMAGE:'\ndocker image inspect '${config.registry}.azurecr.io/building:demo' --format '{{index .RepoDigests 0}}'\nprintf 'IOT_SIDECAR:'\ndocker image inspect mcr.microsoft.com/aci/skr:2.12 --format '{{index .RepoDigests 0}}'\ndocker logout '${config.registry}.azurecr.io' >/dev/null 2>&1\nprintf 'IOT_COMMAND_OK\\n'`);
  config.image = output.split('\n').find(line => line.startsWith('IOT_IMAGE:'))?.slice(10).trim();
  config.sidecar = output.split('\n').find(line => line.startsWith('IOT_SIDECAR:'))?.slice(12).trim();
  if (![config.image, config.sidecar].every(image => image?.includes('@sha256:'))) throw new Error('Missing immutable image digest');
  const api = '2025-09-01';
  const environment = { MAA_ENDPOINT: config.maaEndpoint, VAULT_URL: config.vaultUrl, KEY_NAME: 'building-runtime',
    RUNTIME_ENVELOPE: Buffer.from(JSON.stringify(config.envelope)).toString('base64') };
  const template = { $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#',
    contentVersion: '1.0.0.0', resources: [{
      type: 'Microsoft.ContainerInstance/containerGroups', apiVersion: api, name: config.aciName,
      location: config.location, tags, identity: { type: 'UserAssigned', userAssignedIdentities: { [config.identity.id]: {} } },
      properties: { sku: 'Confidential', osType: 'Linux', restartPolicy: 'Always',
        subnetIds: [{ id: `${id('Microsoft.Network/virtualNetworks', 'building-vnet')}/subnets/aci` }],
        ipAddress: { type: 'Private', ports: [{ port: 8443, protocol: 'TCP' }] },
        containers: [
          { name: 'building-tee', properties: { image: config.image, command: ['node', 'src/tee.mjs'],
            ports: [{ port: 8443, protocol: 'TCP' }], resources: { requests: { cpu: 1, memoryInGB: 2 } },
            environmentVariables: Object.entries(environment).map(([name, value]) => ({ name, value })) } },
          { name: 'attestation', properties: { image: config.sidecar, command: ['/skr.sh'],
            resources: { requests: { cpu: 1, memoryInGB: 2 } },
            environmentVariables: [{ name: 'Port', value: '8080' }, { name: 'LogLevel', value: 'error' }] } }
        ], confidentialComputeProperties: { ccePolicy: '' } }
    }] };
  await save('aci-template-input.json', template);
  const encoded = gzipSync(Buffer.from(JSON.stringify(template))).toString('base64');
  await runVm(config, `set -eu\npython3 - <<'PY'\nimport base64,gzip\nopen('/opt/iot/aci.json','wb').write(gzip.decompress(base64.b64decode('${encoded}')))\nPY\naz confcom acipolicygen -a /opt/iot/aci.json --disable-stdio --approve-wildcards > /var/log/iot-policy.log 2>&1 || { tail -c 2400 /var/log/iot-policy.log; exit 1; }\nprintf 'IOT_COMMAND_OK\\n'`);
  const measured = await readPublicVmFile('/opt/iot/aci.json');
  const resource = measured.resources[0];
  config.policyHash = verifyPolicy(resource.properties.confidentialComputeProperties.ccePolicy, 3).hash;
  config.apiVersion = api;
  await save('aci-template.json', measured);
  await key(config.policyHash);
  await save('deployment.json', config);
  const publicConfig = Buffer.from(JSON.stringify({ policyHash: config.policyHash, aciName: config.aciName,
    vmName: config.vmName, exec: { status: 'not-tested', testedAt: null, detail: 'Deployment verification has not run' } })).toString('base64');
  await runVm(config, `set -eu\nprintf '%s' '${publicConfig}' | base64 -d > /etc/iot/evidence-public.json\nchmod 644 /etc/iot/evidence-public.json\nsystemctl restart iot-evidence\nprintf 'IOT_COMMAND_OK\\n'`);
  const { type: _type, apiVersion: _api, name: _name, ...body } = resource;
  body.properties.imageRegistryCredentials = [{ server: `${config.registry}.azurecr.io`,
    username: registryCredentials.username, password: registryCredentials.passwords[0].value }];
  await arm('PUT', config.aciId, api, body);
  const aci = await wait(config.aciId, api);
  config.aciPrivateIp = aci.properties.ipAddress.ip;
  await arm('PUT', `${id('Microsoft.Network/privateDnsZones', 'building.internal')}/A/tee`, '2020-06-01', {
    properties: { ttl: 30, aRecords: [{ ipv4Address: config.aciPrivateIp }] } });
  await save('deployment.json', config);
  await runVm(config, `set -eu\ncd /opt/iot/source\nnpm ci --omit=dev --ignore-scripts >/var/log/iot-npm.log 2>&1\nsystemctl restart iot-web iot-simulator caddy\nprintf 'IOT_COMMAND_OK\\n'`);
  console.log(`Dashboard: ${config.dashboardUrl}`);
}
if (phase === 'all' || phase === 'foundation') await foundation();
if (phase === 'all' || phase === 'prepare') await prepare();
if (phase === 'all' || phase === 'workload') await workload();
if (!['all', 'foundation', 'prepare', 'workload'].includes(phase)) throw new Error('Use all, foundation, prepare or workload');
