import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import https from 'node:https';
import assert from 'node:assert/strict';
import { sha256 } from '../src/crypto.mjs';
import { verifyEvidence } from '../src/attestation.mjs';
import { generated, readCredentials, cli } from '../infra/cli.mjs';
import { verifyExecDenied } from './exec-check.mjs';

const config = JSON.parse(await readFile(path.join(generated, 'deployment.json'), 'utf8'));
const credentials = readCredentials(await readFile(path.join(generated, 'credentials.dpapi'), 'utf8'));
const cookies = {};
const evidence = { testedAt: new Date().toISOString(), cases: [] };
async function keyRequest(method, org, attributes) {
  const token = JSON.parse(cli(['account', 'get-access-token', '--resource', 'https://vault.azure.net', '-o', 'json'])).accessToken;
  const response = await fetch(`${config.keys[org].kid}?api-version=7.4`, {
    method, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: attributes ? JSON.stringify({ attributes }) : undefined,
    signal: AbortSignal.timeout(30000)
  });
  assert.equal(response.status, 200, `${org} key metadata ${method} failed: HTTP ${response.status}`);
  return response.json();
}
async function api(org, route, value, anonymous = false) {
  const cert = Buffer.from(config.tls[org].cert, 'base64');
  const data = value === undefined ? undefined : Buffer.from(JSON.stringify(value));
  return new Promise((resolve, reject) => {
    const request = https.request(new URL(route, config.urls[org]), {
      method: value === undefined ? 'GET' : 'POST', ca: cert, timeout: route === '/healthz' ? 5000 : 90000,
      headers: {
        Origin: config.urls[org], ...(data ? { 'Content-Type': 'application/json', 'Content-Length': data.length } : {}),
        ...(!anonymous && cookies[org] ? { Cookie: cookies[org] } : {})
      }
    }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => {
        try {
          if (response.headers['set-cookie']) cookies[org] = response.headers['set-cookie'][0].split(';')[0];
          resolve({ status: response.statusCode, body: JSON.parse(Buffer.concat(chunks).toString()) });
        } catch (error) { reject(error); }
      });
    });
    request.on('error', reject);
    request.on('timeout', () => request.destroy(new Error('HTTPS request timeout')));
    request.end(data);
  });
}
for (const org of ['tailspin', 'contoso', 'regulator']) {
  let health;
  for (let attempt = 0; attempt < 30; attempt++) {
    try { health = await api(org, '/healthz'); if (health.status === 200) break; }
    catch (error) { if (attempt === 29) throw error; }
    await new Promise(resolve => setTimeout(resolve, 5000));
  }
  assert.equal(health?.body.state, 'attested', `${org} did not become attested`);
  assert.equal((await api(org, '/api/status', undefined, true)).status, 401);
  assert.equal((await api(org, '/api/login', credentials[org])).status, 200);
  assert.equal((await api(org, '/api/status')).status, 200);
}
assert.equal((await api('tailspin', '/api/transfers', {})).status, 404);
assert.equal((await api('contoso', '/api/login', credentials.tailspin)).status, 401);
evidence.cases.push({ name: 'HTTPS, attested startup, anonymous denial and organization credential separation', passed: true });
for (const org of ['tailspin', 'contoso']) {
  const resource = config.resources[org];
  const expected = [
    [`${resource.vaultId}/keys/diode-${org}`, '08bbd89e-9f13-488c-ac41-acfcb10c90ab'],
    [`${resource.storageId}/blobServices/default/containers/files`, 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'],
    [config.registryId, '7f951dda-4ed3-4680-a7ca-43fe172d538d']
  ];
  const grants = JSON.parse(cli(['role', 'assignment', 'list', '--assignee-object-id', resource.identity.principalId, '--all', '-o', 'json']));
  assert.equal(grants.length, expected.length, `${org} has missing or unexpected role grants`);
  for (const [scope, roleId] of expected) {
    assert.ok(grants.some(grant => grant.scope.toLowerCase() === scope.toLowerCase() &&
      grant.roleDefinitionId.endsWith(`/${roleId}`)), `${org} key/storage/registry scope differs from the approved isolation boundary`);
  }
}
evidence.cases.push({ name: 'Organization identities have only own-key, own-file and ACR-pull role grants', passed: true });
const priorAudit = await api('regulator', '/api/audit');
assert.equal(priorAudit.status, 200);
const verifiedAuditProofs = new Set(priorAudit.body.map(line => line.proof));
async function verifyNewAudit() {
  const response = await api('regulator', '/api/audit');
  assert.equal(response.status, 200);
  for (const line of response.body) {
    if (verifiedAuditProofs.has(line.proof)) continue;
    await verifyEvidence(line, config.maa, config.regulatorPolicyHash, 'regulator');
    verifiedAuditProofs.add(line.proof);
  }
  return response;
}
const cases = [
  { source: 'tailspin', target: 'contoso', name: 'toy-blueprint.json', data: '{"toy":"train","parts":12,"material":"wood"}', expected: 'transfer-completed' },
  { source: 'contoso', target: 'tailspin', name: 'production-report.json', data: '{"batch":42,"produced":250,"defects":2}', expected: 'transfer-completed' },
  { source: 'tailspin', target: 'contoso', name: 'secret-blueprint.step', data: 'ISO-10303-21; SECRET DESIGN IP; END-ISO-10303-21;', expected: 'blocked' },
  { source: 'tailspin', target: 'contoso', name: 'disguised.jpg', data: '%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n', expected: 'transfer-rejected', reason: /Content\/type mismatch/ },
  { source: 'tailspin', target: 'contoso', name: 'corrupt-blueprint.json', data: 'synthetic-private-toy-design', expected: 'transfer-rejected', reason: /Invalid JSON content/ }
];
for (const item of cases) {
  const upload = await api(item.source, '/api/upload', { name: item.name, data: Buffer.from(item.data).toString('base64') });
  assert.equal(upload.status, 201, JSON.stringify(upload.body));
  const before = await api(item.target, '/api/files');
  const approval = await api('regulator', '/api/transfers', {
    source: item.source, target: item.target, name: item.name, sourceBlob: upload.body.blob
  });
  const approvalAudit = await verifyNewAudit();
  if (item.expected === 'blocked') {
    assert.equal(approval.status, 400);
    assert.match(approval.body.error, /Blocked file type/);
    const after = await api(item.target, '/api/files');
    assert.equal(after.body.length, before.body.length);
    const blocked = approvalAudit.body.findLast(line => line.record.event === 'transfer-blocked' && line.record.name === item.name);
    assert.equal(blocked.record.workerCreated, false);
    evidence.cases.push({ name: item.name, result: 'blocked-before-worker', passed: true, audit: blocked });
    continue;
  }
  assert.equal(approval.status, 202, JSON.stringify(approval.body));
  let receipt;
  for (let attempt = 0; attempt < 100; attempt++) {
    const response = await api('regulator', `/api/receipt/${approval.body.jobId}`);
    if (response.status === 200) { receipt = response.body; break; }
    await new Promise(resolve => setTimeout(resolve, 5000));
  }
  assert.ok(receipt, 'No verified worker receipt within 500 seconds');
  const record = await verifyEvidence(receipt, config.maa, config.workerPolicyHash, approval.body.jobId);
  await verifyNewAudit();
  assert.equal(record.event, item.expected, JSON.stringify(record));
  if (item.expected === 'transfer-completed') {
    const target = await api(item.target, '/api/decrypt', { blob: record.targetBlob });
    assert.equal(target.status, 200, JSON.stringify(target.body));
    assert.equal(Buffer.from(target.body.data, 'base64').toString(), item.data);
    assert.equal(record.plaintextSha256, sha256(Buffer.from(item.data)));
    assert.equal(target.body.sha256, record.plaintextSha256);
    assert.notEqual(record.sourceCiphertextSha256, record.targetCiphertextSha256);
    assert.equal((await keyRequest('GET', item.target)).attributes.enabled, true);
    await keyRequest('PATCH', item.target, { enabled: false });
    try {
      const denied = await api(item.target, '/api/decrypt', { blob: record.targetBlob });
      assert.equal(denied.status, 400, 'A disabled organization key must block a fresh portal key release');
      assert.ok(denied.body.error);
      assert.equal(denied.body.data, undefined, 'Disabled-key response must not contain plaintext');
    } finally {
      await keyRequest('PATCH', item.target, { enabled: true });
    }
    const recovered = await api(item.target, '/api/decrypt', { blob: record.targetBlob });
    assert.equal(recovered.status, 200);
    assert.equal(Buffer.from(recovered.body.data, 'base64').toString(), item.data);
    evidence.cases.push({ name: `${item.target} live disabled-key release denied and restored`, passed: true });
    // The source organization cannot use its portal to read the target's blob.
    assert.equal((await api(item.source, '/api/decrypt', { blob: record.targetBlob })).status, 400);
  } else {
    assert.match(record.reason, item.reason);
    assert.equal(JSON.stringify(record).includes(item.data), false, 'Rejected plaintext must not appear in signed logs');
    assert.equal((await api(item.target, '/api/files')).body.length, before.body.length);
  }
  evidence.cases.push({ name: item.name, result: record.event, passed: true, receipt });
  // Verify the controller removes the now-completed worker (including its SKR sidecar).
  await new Promise(resolve => setTimeout(resolve, 10000));
}
let groups;
for (let attempt = 0; attempt < 12; attempt++) {
  groups = JSON.parse(cli(['container', 'list', '-g', config.groups.regulator, '-o', 'json']));
  if (!groups.some(group => group.name.startsWith('diode-job-'))) break;
  await new Promise(resolve => setTimeout(resolve, 5000));
}
assert.equal(groups.filter(group => group.name.startsWith('diode-job-')).length, 0, 'Completed workers were not removed');
const audit = await verifyNewAudit();
let previousHash = '0'.repeat(64);
for (const line of audit.body) {
  assert.equal(line.record.previousHash, previousHash);
  previousHash = sha256(Buffer.from(JSON.stringify(line)));
}
evidence.cases.push({ name: 'Signed audit hash chain and completed worker cleanup', passed: true });
for (const org of ['tailspin', 'contoso', 'regulator']) {
  evidence.cases.push({ name: `${org} actual guest exec denied`, passed: true, ...await verifyExecDenied(config, org) });
}
await writeFile(path.join(generated, 'verification.json'), JSON.stringify(evidence, null, 2));
console.log(JSON.stringify({ passed: evidence.cases.length, urls: config.urls, evidence: 'verification.json' }, null, 2));
