import { readFile, writeFile, mkdir, access } from 'node:fs/promises';
import os from 'node:os';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import selfsigned from 'selfsigned';
import { encrypt, sha256 } from '../src/crypto.mjs';
import { passwordHash } from '../src/web.mjs';
import { cli, run, root, generated, protectCredentials } from './cli.mjs';
import { releasePolicy, verifyPolicy, policyInput, verifyJobBinding } from './policy.mjs';

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const groupNames = { tailspin: 'sgall-diode-exp-tailspin', contoso: 'sgall-diode-exp-contoso', regulator: 'sgall-diode-regulator' };
const api = '2026-07-01';
const schema = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#';
const configPath = path.join(generated, 'deployment.json');
let config;
const tokens = new Map();
async function save(name, value) {
  await writeFile(path.join(generated, name), typeof value === 'string' ? value : JSON.stringify(value, null, 2));
}
async function request(method, url, body, audience = 'https://management.azure.com/', missingOk = false) {
  const previous = tokens.get(audience);
  if (!previous || previous.expires < Date.now() + 60000) {
    const token = JSON.parse(cli(['account', 'get-access-token', '--resource', audience, '-o', 'json']));
    tokens.set(audience, { value: token.accessToken, expires: Number(token.expires_on) * 1000 });
  }
  let response;
  for (let attempt = 0; ; attempt++) {
    try {
      response = await fetch(url, {
        method, headers: { Authorization: `Bearer ${tokens.get(audience).value}`, 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(90000)
      });
      break;
    } catch (error) {
      const code = error.cause?.code ?? error.code;
      if (method !== 'GET' || attempt === 2 || !['ECONNABORTED', 'ECONNRESET', 'ETIMEDOUT'].includes(code)) throw error;
      console.warn(`Retrying read ${new URL(url).pathname} after ${code}`);
      await sleep(1000 * 2 ** attempt);
    }
  }
  if (missingOk && response.status === 404) return null;
  const text = await response.text();
  if (!response.ok) throw new Error(`${method} ${new URL(url).pathname}: HTTP ${response.status}: ${text.slice(0, 1800)}`);
  return text ? JSON.parse(text) : {};
}
const arm = (method, id, version, body, missingOk) =>
  request(method, `https://management.azure.com${id}?api-version=${version}`, body, undefined, missingOk);
async function role(scope, principalId, roleId) {
  const existing = await request('GET', `https://management.azure.com${scope}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()`);
  const match = existing.value.find(item => item.properties.principalId === principalId &&
    item.properties.scope.toLowerCase() === scope.toLowerCase() &&
    item.properties.roleDefinitionId.endsWith(`/${roleId}`));
  if (match) {
    if (match.properties.condition) throw new Error('Existing scoped role has conditions requiring review');
    return;
  }
  const hash = sha256(Buffer.from(`${scope}:${principalId}:${roleId}`)).slice(0, 32);
  const name = `${hash.slice(0, 8)}-${hash.slice(8, 12)}-${hash.slice(12, 16)}-${hash.slice(16, 20)}-${hash.slice(20)}`;
  await arm('PUT', `${scope}/providers/Microsoft.Authorization/roleAssignments/${name}`, '2022-04-01', {
    properties: { principalId, principalType: principalId === config.operatorId ? 'User' : 'ServicePrincipal',
      roleDefinitionId: `/subscriptions/${config.subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/${roleId}` }
  });
}
async function init() {
  await mkdir(generated, { recursive: true });
  const account = JSON.parse(cli(['account', 'show', '-o', 'json']));
  const operator = JSON.parse(cli(['ad', 'signed-in-user', 'show', '-o', 'json']));
  try { config = JSON.parse(await readFile(configPath, 'utf8')); }
  catch (error) {
    if (error.code !== 'ENOENT') throw error;
    config = { subscriptionId: account.id, tenantId: account.tenantId, operatorId: operator.id,
      owner: operator.userPrincipalName, location: process.env.AZURE_LOCATION || 'westeurope',
      suffix: randomBytes(4).toString('hex'), groups: groupNames };
    config.auth = {};
    const credentials = {};
    for (const org of Object.keys(groupNames)) {
      const password = randomBytes(32).toString('base64url');
      credentials[org] = { username: `${org}.operator`, password };
      config.auth[org] = { username: credentials[org].username, hash: passwordHash(password) };
    }
    await save('credentials.dpapi', protectCredentials(JSON.stringify(credentials)));
    await save('deployment.json', config);
  }
  if (account.id !== config.subscriptionId || operator.id !== config.operatorId) throw new Error('Deployment owner/subscription mismatch; refusing to touch resources');
}
async function foundation(assignRoles = true) {
  for (const name of Object.values(groupNames)) {
    const existing = await arm('GET', `/subscriptions/${config.subscriptionId}/resourceGroups/${name}`, '2024-03-01', undefined, true);
    if (existing && existing.tags?.demoId !== config.suffix) throw new Error(`Existing resource group ${name} is not owned by this deployment`);
  }
  const template = path.join(root, 'infra', 'main.bicep');
  const args = ['--location', config.location, '--name', `diode-foundation-${config.suffix}`, '--template-file', template,
    '--parameters', `location=${config.location}`, `suffix=${config.suffix}`, `operatorId=${config.operatorId}`,
    `owner=${config.owner}`, 'assignRoles=false'];
  cli(['deployment', 'sub', 'what-if', ...args], { stdio: 'inherit' });
  cli(['deployment', 'sub', 'create', ...args, '-o', 'none'], { stdio: 'inherit' });
  const outputs = JSON.parse(cli(['deployment', 'sub', 'show', '--name', `diode-foundation-${config.suffix}`,
    '--query', 'properties.outputs', '-o', 'json']));
  config.resources = {};
  config.accounts = {};
  for (const item of outputs.organizations.value) {
    config.resources[item.org] = Object.fromEntries(Object.entries(item.resources).map(([key, value]) => [key, value.value]));
    config.resources[item.org].groupId = item.groupId;
    config.accounts[item.org] = config.resources[item.org].account;
  }
  Object.assign(config, Object.fromEntries(Object.entries(outputs.regulator.value).map(([key, value]) => [key, value.value])));
  config.maa = config.maa.replace(/\/$/, '');
  config.regulatorGroupId = config.resources.regulator.groupId;
  config.rbacConfigured = false;
  await save('deployment.json', config);
  if (!assignRoles) {
    console.log('Foundation resources only: no key access, no workload endpoints, no security fallback. RBAC deployment still required.');
    return;
  }
  const controller = config.resources.regulator.identity;
  const worker = config.resources.regulator.workerIdentity;
  const blobContributor = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe';
  const blobReader = '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1';
  for (const org of Object.keys(groupNames)) {
    await role(config.resources[org].vaultId, config.operatorId, '14b46e9e-c2b7-41b4-b07b-48a6ebf60603');
  }
  for (const org of ['tailspin', 'contoso']) {
    const scope = `${config.resources[org].storageId}/blobServices/default/containers/files`;
    await role(scope, config.resources[org].identity.principalId, blobContributor);
    await role(scope, worker.principalId, blobContributor);
    await role(scope, controller.principalId, blobReader);
  }
  for (const container of ['audit', 'config', 'jobs', 'completed']) {
    await role(`${config.resources.regulator.storageId}/blobServices/default/containers/${container}`, controller.principalId, blobContributor);
  }
  const receipts = `${config.resources.regulator.storageId}/blobServices/default/containers/receipts`;
  await role(receipts, worker.principalId, blobContributor);
  await role(receipts, controller.principalId, blobReader);
  await role(`${config.resources.regulator.storageId}/blobServices/default/containers/jobs`, worker.principalId, blobReader);
  for (const identity of [controller, worker, config.resources.tailspin.identity, config.resources.contoso.identity]) {
    await role(config.registryId, identity.principalId, '7f951dda-4ed3-4680-a7ca-43fe172d538d');
  }
  // Use the existing ACI-specific role; this tenant has no custom-role capacity.
  // It includes ARM exec authorization, but the measured guest policy independently denies exec.
  config.dispatchRoleId = '5d977122-f97e-4b4d-a52f-6b43003ddb4d';
  await role(config.regulatorGroupId, controller.principalId, config.dispatchRoleId);
  await role(worker.id, controller.principalId, 'f1a07417-d97a-45cb-824c-7a7467783830');
  config.rbacConfigured = true;
  await save('deployment.json', config);
}
function groupDeployment(template, parameters, name) {
  const file = path.join(generated, `${name}-parameters.json`);
  return save(`${name}-parameters.json`, {
    $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#', contentVersion: '1.0.0.0',
    parameters: Object.fromEntries(Object.entries(parameters).map(([key, value]) => [key, { value }]))
  }).then(async () => {
    const args = ['--resource-group', groupNames.regulator, '--name', name,
      '--template-file', path.join(root, 'infra', template), '--parameters', `@${file}`];
    cli(['deployment', 'group', 'what-if', ...args], { stdio: 'inherit' });
    cli(['deployment', 'group', 'create', ...args, '-o', 'none'], { stdio: 'inherit' });
    const deployment = await arm('GET', `${config.regulatorGroupId}/providers/Microsoft.Resources/deployments/${name}`, '2025-04-01');
    if (deployment.properties.provisioningState !== 'Succeeded') throw new Error(`Deployment ${name} did not succeed`);
    return deployment.properties.outputs ?? {};
  });
}
async function network() {
  if (!config.rbacConfigured) throw new Error('Complete foundation first');
  config.egressFqdns = [
    'management.azure.com',
    new URL(config.maa).hostname, `${config.registry}.azurecr.io`, `${config.registry}.${config.location}.data.azurecr.io`,
    'mcr.microsoft.com', '*.data.mcr.microsoft.com', '*.blob.core.windows.net',
    ...Object.values(config.resources).map(org => new URL(org.vaultUrl).hostname)
  ];
  const output = await groupDeployment('network.bicep', {
    location: config.location, suffix: config.suffix, owner: config.owner,
    storageIds: Object.values(config.resources).map(org => org.storageId), egressFqdns: config.egressFqdns
  }, `diode-network-${config.suffix}`);
  config.network = Object.fromEntries(Object.entries(output).map(([key, value]) => [key, value.value]));
  await save('deployment.json', config);
  await groupDeployment('routes.bicep', {
    location: config.location, vnetName: 'diode-network', firewallIp: config.network.firewallIp, natId: config.network.natId
  }, `diode-routes-${config.suffix}`);
  await role(config.network.subnetId, config.resources.regulator.identity.principalId, '4d97b98b-1d4f-4787-a291-c67834d212e7');
}
async function createKeys() {
  config.keys ||= {};
  for (const org of Object.keys(groupNames)) {
    const url = `${config.resources[org].vaultUrl.replace(/\/$/, '')}/keys/diode-${org}`;
    const existing = await request('GET', `${url}?api-version=7.4`, undefined, 'https://vault.azure.net', true);
    const key = existing || await request('POST', `${url}/create?api-version=7.4`, {
      kty: 'RSA-HSM', key_size: 2048, key_ops: ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey', 'sign', 'verify'],
      attributes: { enabled: true, exportable: true },
      release_policy: { data: Buffer.from(JSON.stringify(releasePolicy(config.maa, ['0'.repeat(64)]))).toString('base64url'),
        contentType: 'application/json; charset=utf-8', immutable: false }
    }, 'https://vault.azure.net');
    config.keys[org] = key.key;
  }
  config.urls ||= {};
  config.tls ||= {};
  for (const org of Object.keys(groupNames)) {
    const hostname = config.network.ingressFqdn;
    const port = { tailspin: 8443, contoso: 8444, regulator: 8445 }[org];
    config.urls[org] = `https://${hostname}:${port}`;
    if (config.tls[org]) continue;
    const certs = await selfsigned.generate([{ name: 'commonName', value: hostname }], {
      keySize: 2048, algorithm: 'sha256', days: 30,
      extensions: [{ name: 'basicConstraints', cA: false },
        { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
        { name: 'extKeyUsage', serverAuth: true },
        { name: 'subjectAltName', altNames: [{ type: 2, value: hostname }] }]
    });
    const privateBytes = Buffer.from(certs.private);
    try {
      config.tls[org] = { cert: Buffer.from(certs.cert).toString('base64'), envelope: encrypt(privateBytes, 'transport.pem', config.keys[org]) };
    } finally { privateBytes.fill(0); certs.private = undefined; }
    await save(`${org}.crt`, certs.cert);
  }
  await save('deployment.json', config);
}
function runtimeConfig(roleName) {
  if (roleName === 'worker') return { maa: config.maa, accounts: config.accounts, keys: config.keys };
  if (roleName !== 'regulator') return {
    maa: config.maa, accounts: { [roleName]: config.accounts[roleName] },
    keys: { [roleName]: config.keys[roleName] }, tls: { [roleName]: config.tls[roleName] },
    auth: { [roleName]: config.auth[roleName] }, urls: { [roleName]: config.urls[roleName] }
  };
  return { maa: config.maa, accounts: config.accounts, keys: config.keys, regulatorGroupId: config.regulatorGroupId,
    workerTemplate: config.workerTemplate, workerPolicyHash: config.workerPolicyHash,
    tls: { regulator: config.tls.regulator }, auth: { regulator: config.auth.regulator }, urls: { regulator: config.urls.regulator } };
}
async function generateTemplate(roleName) {
  const identity = roleName === 'worker' ? config.resources.regulator.workerIdentity : config.resources[roleName].identity;
  const web = roleName !== 'worker';
  const name = web ? `diode-${roleName}-${config.suffix}` : `diode-worker-${config.suffix}`;
  const resource = {
    type: 'Microsoft.ContainerInstance/containerGroups', apiVersion: api, name, location: config.location,
    tags: { scenario: 'concept-data-diode', demoId: config.suffix, owner: config.owner, organization: roleName },
    identity: { type: 'UserAssigned', userAssignedIdentities: { [identity.id]: {} } },
    properties: {
      sku: 'Confidential', osType: 'Linux', restartPolicy: web ? 'Always' : 'Never',
      imageRegistryCredentials: [{ server: `${config.registry}.azurecr.io`, identity: identity.id }],
      containers: [
        { name: 'diode-app', properties: { image: config.image, command: ['node', 'src/main.mjs'],
          resources: { requests: { cpu: 1, memoryInGB: 2 } },
          ...(web ? { ports: [{ port: 8443, protocol: 'TCP' }] } : {}),
          environmentVariables: [
            { name: 'AZURE_CLIENT_ID', value: identity.clientId }, { name: 'DIODE_ROLE', value: roleName },
            { name: 'DIODE_CONFIG', value: JSON.stringify(runtimeConfig(roleName)) },
            ...(!web ? [{ name: 'DIODE_JOB_ID', value: '00000000-0000-4000-8000-000000000000' }] : [])
          ]
        } },
        { name: 'skr', properties: { image: config.sidecarImage, command: ['/skr.sh'],
          resources: { requests: { cpu: 1, memoryInGB: 2 } },
          environmentVariables: [{ name: 'Port', value: '8080' }, { name: 'LogLevel', value: 'error' }] } }
      ],
      subnetIds: [{ id: config.network.subnetId }],
      ...(web ? { ipAddress: { type: 'Private', ports: [{ port: 8443, protocol: 'TCP' }] } } : {}),
      confidentialComputeProperties: { ccePolicy: '' }
    }
  };
  const file = path.join(generated, `${roleName}-arm.json`);
  await save(`${roleName}-arm.json`, { $schema: schema, contentVersion: '1.0.0.0', resources: [resource] });
  const inputFile = path.join(generated, `${roleName}-policy-input.json`);
  await save(`${roleName}-policy-input.json`, policyInput(resource.properties.containers));
  const encoded = cli(['confcom', 'acipolicygen', '-i', inputFile, '--disable-stdio', '--print-policy']).trim();
  resource.properties.confidentialComputeProperties.ccePolicy = encoded;
  await save(`${roleName}-arm.json`, { $schema: schema, contentVersion: '1.0.0.0', resources: [resource] });
  const approved = resource;
  const { source, hash } = verifyPolicy(approved.properties.confidentialComputeProperties.ccePolicy);
  if (!web) verifyJobBinding(encoded);
  await save(`${roleName}.rego`, source);
  config[`${roleName}PolicyHash`] = hash;
  const { type: _type, apiVersion: _api, name: _name, ...body } = approved;
  if (roleName === 'worker') config.workerTemplate = body;
  await save('deployment.json', config);
}
async function sealPolicies() {
  for (const org of Object.keys(groupNames)) {
    const hashes = org === 'regulator' ? [config.regulatorPolicyHash] : [config[`${org}PolicyHash`], config.workerPolicyHash];
    const policy = releasePolicy(config.maa, hashes);
    // SKR release policies apply to the whole key, unlike version-specific attributes.
    const url = config.keys[org].kid.split('/').slice(0, -1).join('/');
    await request('PATCH', `${url}?api-version=7.4`, {
      release_policy: { data: Buffer.from(JSON.stringify(policy)).toString('base64url'),
        contentType: 'application/json; charset=utf-8', immutable: false }
    }, 'https://vault.azure.net');
    await save(`${org}-release-policy.json`, policy);
    const ids = [config.resources[org].identity.principalId];
    if (org !== 'regulator') ids.push(config.resources.regulator.workerIdentity.principalId);
    for (const id of ids) await role(`${config.resources[org].vaultId}/keys/diode-${org}`, id, '08bbd89e-9f13-488c-ac41-acfcb10c90ab');
  }
}
async function deploy() {
  if (!config.resources || !config.rbacConfigured || !config.network) throw new Error('Complete foundation and network before confidential app deployment');
  await access(path.join(generated, 'credentials.dpapi'));
  config.egressFqdns = [...new Set([...config.egressFqdns, 'management.azure.com'])];
  run('docker', ['info', '--format', '{{.OSType}}']);
  const dockerConfig = JSON.parse(await readFile(path.join(process.env.DOCKER_CONFIG || path.join(os.homedir(), '.docker'), 'config.json'), 'utf8'));
  if (!['desktop', 'wincred', 'osxkeychain', 'pass', 'secretservice'].includes(dockerConfig.credsStore)) {
    throw new Error('Docker must use an OS credential helper before ACR login; refusing plaintext registry tokens');
  }
  await createKeys();
  cli(['acr', 'login', '--name', config.registry], { stdio: 'inherit' });
  const tag = `${config.registry}.azurecr.io/data-diode:${config.suffix}`;
  run('docker', ['build', '--platform', 'linux/amd64', '-t', tag, '-f', path.join(root, 'infra', 'Dockerfile'), root], { stdio: 'inherit' });
  run('docker', ['run', '--rm', '--entrypoint', 'node', tag, '--test'], { stdio: 'inherit' });
  run('docker', ['push', tag], { stdio: 'inherit' });
  config.image = JSON.parse(run('docker', ['image', 'inspect', tag]))[0].RepoDigests.find(digest => digest.startsWith(`${config.registry}.azurecr.io/`));
  if (!config.image) throw new Error('Immutable application image digest missing');
  run('docker', ['pull', '--platform', 'linux/amd64', 'mcr.microsoft.com/aci/skr:2.12'], { stdio: 'inherit' });
  config.sidecarImage = JSON.parse(run('docker', ['image', 'inspect', 'mcr.microsoft.com/aci/skr:2.12']))[0].RepoDigests
    .find(digest => digest.startsWith('mcr.microsoft.com/aci/skr@'));
  if (!config.sidecarImage) throw new Error('Immutable SKR digest missing');
  for (const roleName of ['worker', 'tailspin', 'contoso', 'regulator']) await generateTemplate(roleName);
  await sealPolicies();
  const backends = [];
  for (const org of Object.keys(groupNames)) {
    const file = path.join(generated, `${org}-arm.json`);
    const planned = JSON.parse(await readFile(file, 'utf8')).resources[0];
    const id = `${config.resources[org].groupId}/providers/Microsoft.ContainerInstance/containerGroups/${planned.name}`;
    const existing = await arm('GET', id, api, undefined, true);
    if (existing) {
      if (existing.tags?.demoId !== config.suffix || existing.properties.sku !== 'Confidential') {
        throw new Error(`Refusing to replace ACI ${org}: deployment ownership or confidential SKU mismatch`);
      }
      if (existing.properties.provisioningState !== 'Succeeded' ||
          existing.properties.confidentialComputeProperties?.ccePolicy !== planned.properties.confidentialComputeProperties.ccePolicy) {
        console.log(`Recreating owned ${org} group for its new measured policy`);
        cli(['container', 'delete', '--resource-group', groupNames[org], '--name', planned.name, '--yes', '-o', 'none'], { stdio: 'inherit' });
      }
    }
    const args = ['--resource-group', groupNames[org], '--name', `diode-${org}-${config.suffix}`, '--template-file', file];
    cli(['deployment', 'group', 'what-if', ...args], { stdio: 'inherit' });
    cli(['deployment', 'group', 'create', ...args, '-o', 'none'], { stdio: 'inherit' });
  }
  for (const org of Object.keys(groupNames)) {
    const id = `${config.resources[org].groupId}/providers/Microsoft.ContainerInstance/containerGroups/diode-${org}-${config.suffix}`;
    let ready = false;
    for (let attempt = 0; attempt < 60; attempt++) {
      const group = await arm('GET', id, api);
      if (group.properties.provisioningState === 'Failed') throw new Error(`ACI ${org} failed: ${JSON.stringify(group.properties.instanceView)}`);
      if (group.properties.containers[0].properties.instanceView?.currentState?.state === 'Running') { ready = true; break; }
      await sleep(10000);
    }
    if (!ready) throw new Error(`ACI ${org} app did not start; no success claim`);
    const group = await arm('GET', id, api);
    backends.push({ org, ip: group.properties.ipAddress.ip, port: { tailspin: 8443, contoso: 8444, regulator: 8445 }[org] });
    console.log(`${org}: ${config.urls[org]}`);
  }
  await groupDeployment('firewall.bicep', {
    location: config.location, suffix: config.suffix, owner: config.owner,
    subnetId: config.network.firewallSubnetId, publicIpId: config.network.ingressIpId,
    publicIp: config.network.ingressIp, egressFqdns: config.egressFqdns, backends
  }, `diode-ingress-${config.suffix}`);
  await save('deployment.json', config);
}
await init();
const phase = process.argv[2] || 'foundation';
if (phase === 'foundation') await foundation();
else if (phase === 'foundation-base') await foundation(false);
else if (phase === 'network') await network();
else if (phase === 'deploy') await deploy();
else throw new Error('Usage: node infra\\deploy.mjs foundation|foundation-base|network|deploy');
console.log(`Phase ${phase} finished. Only DPAPI-encrypted login credentials and public/encrypted artifacts are retained locally.`);
