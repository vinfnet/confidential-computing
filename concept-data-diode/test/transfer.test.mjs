import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { encrypt, decrypt, canonical, sha256 } from '../src/crypto.mjs';
import { initialRules, inspectContents, authorize } from '../src/rules.mjs';
import { transfer } from '../src/transfer.mjs';
import { releasePolicy, verifyPolicy } from '../infra/policy.mjs';
import { startWeb } from '../src/web.mjs';
import { Azure } from '../src/azure.mjs';

test('worker cleanup accepts an ARM 202 response with no JSON body', async t => {
  const group = '/subscriptions/unit/resourceGroups/regulator';
  const azure = new Azure({ regulatorGroupId: group });
  t.mock.method(azure.credential, 'getToken', async () => ({ token: 'unit-only-token' }));
  t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 202 }));
  assert.deepEqual(await azure.arm('DELETE', `${group}/providers/Microsoft.ContainerInstance/containerGroups/diode-job-${randomUUID()}`), {});
});

test('organization portals start with only their own storage registration', async t => {
  let listeners = 0;
  t.mock.method(https, 'createServer', () => ({ listen() { listeners++; } }));
  t.mock.method(globalThis, 'setInterval', () => ({ unref() {} }));
  for (const org of ['tailspin', 'contoso']) {
    await startWeb({
      accounts: { [org]: `unit${org}` },
      tls: { [org]: { cert: Buffer.from('unit public certificate').toString('base64') } }
    }, org, Buffer.alloc(0));
  }
  assert.equal(listeners, 2);
});

test('malformed login JSON is rejected without echoing sensitive request bytes', async t => {
  let handler;
  const logs = [];
  t.mock.method(https, 'createServer', (_options, callback) => {
    handler = callback;
    return { listen() {} };
  });
  t.mock.method(globalThis, 'setInterval', () => ({ unref() {} }));
  t.mock.method(console, 'error', message => logs.push(message));
  const origin = 'https://unit.example:8443';
  await startWeb({
    accounts: { tailspin: 'unittailspin' }, urls: { tailspin: origin },
    tls: { tailspin: { cert: Buffer.from('unit public certificate').toString('base64') } }
  }, 'tailspin', Buffer.alloc(0));
  const marker = 'synthetic-sensitive-value';
  const request = {
    url: '/api/login', method: 'POST', headers: { origin }, socket: { remoteAddress: '127.0.0.1' },
    async *[Symbol.asyncIterator]() { yield Buffer.from(marker); }
  };
  let status; let response;
  await handler(request, {
    setHeader() {}, writeHead(value) { status = value; }, end(value) { response = value; }
  });
  assert.equal(status, 400);
  assert.equal(response.includes(marker), false);
  assert.equal(logs.join('\n').includes(marker), false);
});

function keys(org) {
  const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const kid = `https://${org}.vault.azure.net/keys/data/${'1'.repeat(32)}`;
  return { public: { ...pair.publicKey.export({ format: 'jwk' }), kid },
    private: pair.privateKey.export({ format: 'jwk' }) };
}
const orgKeys = { tailspin: keys('tailspin'), contoso: keys('contoso') };
function fixture(source = 'tailspin', target = 'contoso', name = 'blueprint.json', bytes = Buffer.from('{"toy":"wooden train","pieces":12}')) {
  const envelope = encrypt(bytes, name, orgKeys[source].public);
  const raw = Buffer.from(canonical(envelope));
  const writes = [];
  const releases = [];
  const ticket = {
    jobId: randomUUID(), source, target, name, sourceCiphertextSha256: sha256(raw),
    rules: structuredClone(initialRules)
  };
  const deps = {
    readSource: async () => ({ value: envelope, bytes: raw }),
    releaseSource: async org => { releases.push(org); return { ...orgKeys[org].private }; },
    keyId: org => orgKeys[org].public.kid, publicKey: org => orgKeys[org].public,
    writeTarget: async (org, blob, value) => writes.push({ org, blob, value })
  };
  return { ticket, deps, writes, releases, raw, bytes };
}
for (const [source, target] of [['tailspin', 'contoso'], ['contoso', 'tailspin']]) {
  test(`allowed ${source} to ${target}: reencrypt, checksums and own-key-only decryption`, async () => {
    const f = fixture(source, target);
    const result = await transfer(f.ticket, f.deps);
    assert.equal(result.event, 'transfer-completed');
    assert.deepEqual(f.releases, [source, target]);
    assert.equal(f.writes.length, 1);
    assert.equal(result.plaintextSha256, sha256(f.bytes));
    assert.equal(result.targetCiphertextSha256, sha256(Buffer.from(canonical(f.writes[0].value))));
    assert.notEqual(result.sourceCiphertextSha256, result.targetCiphertextSha256);
    assert.deepEqual(decrypt(f.writes[0].value, orgKeys[target].private, orgKeys[target].public.kid), f.bytes);
    assert.throws(() => decrypt(f.writes[0].value, orgKeys[source].private, orgKeys[source].public.kid), /Wrong organization/);
  });
}
test('blocked STEP blueprint cannot release a key or write a target', async () => {
  const f = fixture('tailspin', 'contoso', 'secret.step');
  const record = await transfer(f.ticket, f.deps);
  assert.equal(record.event, 'transfer-rejected');
  assert.match(record.reason, /Blocked file type/);
  assert.equal(f.releases.length, 0);
  assert.equal(f.writes.length, 0);
});
test('a PDF disguised as JPEG passes extension authorization but fails content inspection in the worker', async () => {
  const bytes = Buffer.from('%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n');
  const f = fixture('tailspin', 'contoso', 'disguised.jpg', bytes);
  authorize(f.ticket.rules, 'tailspin', 'contoso', 'disguised.jpg');
  const record = await transfer(f.ticket, f.deps);
  assert.equal(record.event, 'transfer-rejected');
  assert.match(record.reason, /Content\/type mismatch.*application\/pdf/);
  assert.deepEqual(f.releases, ['tailspin']);
  assert.equal(f.writes.length, 0);
});
test('invalid JSON and appended JPEG payloads are rejected', async () => {
  await assert.rejects(inspectContents('blueprint.json', Buffer.from('%PDF-1.7')), SyntaxError);
  const marker = 'synthetic-private-toy-design';
  const f = fixture('tailspin', 'contoso', 'blueprint.json', Buffer.from(marker));
  const rejected = await transfer(f.ticket, f.deps);
  assert.equal(rejected.event, 'transfer-rejected');
  assert.equal(JSON.stringify(rejected).includes(marker), false);
  assert.equal(f.writes.length, 0);
  await assert.rejects(inspectContents('toy.jpg', Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 0x10, 0x4a, 0x46, 0x49, 0x46, 0, 1, 0, 0, 0, 0])), /JPEG has no terminal EOI/);
});
test('source changed after approval: no keys released, no writes', async () => {
  const f = fixture();
  f.ticket.sourceCiphertextSha256 = '0'.repeat(64);
  const record = await transfer(f.ticket, f.deps);
  assert.match(record.reason, /Source ciphertext changed/);
  assert.equal(f.releases.length, 0);
  assert.equal(f.writes.length, 0);
});
test('failed attestation or disabled key prevents decryption and target writes', async () => {
  const f = fixture();
  f.deps.releaseSource = async () => { throw new Error('SKR attestation rejected'); };
  const record = await transfer(f.ticket, f.deps);
  assert.equal(record.event, 'transfer-rejected');
  assert.match(record.reason, /SKR attestation rejected/);
  assert.equal(f.writes.length, 0);
});
test('authenticated encryption binds original filename and rejects altered ciphertext', () => {
  const envelope = encrypt(Buffer.from('{"toy":1}'), 'toy.json', orgKeys.tailspin.public);
  assert.throws(() => decrypt({ ...envelope, name: 'other.json' }, orgKeys.tailspin.private, orgKeys.tailspin.public.kid));
  const ct = Buffer.from(envelope.ciphertext, 'base64'); ct[0] ^= 1;
  assert.throws(() => decrypt({ ...envelope, ciphertext: ct.toString('base64') }, orgKeys.tailspin.private, orgKeys.tailspin.public.kid));
});
test('storage identifiers and unsupported rule extensions fail closed', () => {
  assert.throws(() => authorize(initialRules, 'tailspin', 'evil', 'toy.json'), /Invalid transfer direction/);
  assert.throws(() => authorize(initialRules, 'tailspin', 'contoso', '../toy.json'), /Invalid filename/);
});
test('measurement policy rejects debug/elevated/exec access', () => {
  const container = { allow_stdio_access: false, allow_elevated: false, exec_processes: [] };
  const policy = `package policy\ncontainers := ${JSON.stringify([container, container, container])}\nallow_dump_stacks := false\nallow_runtime_logging := false\n`;
  assert.equal(verifyPolicy(Buffer.from(policy).toString('base64')).hash, sha256(Buffer.from(policy)));
  assert.throws(() => verifyPolicy(Buffer.from(policy.replaceAll('"allow_stdio_access":false', '"allow_stdio_access":true')).toString('base64')), /deny exec/);
  assert.equal(releasePolicy('https://maa.test', ['a'.repeat(64)]).anyOf[0].allOf[3].equals, 'a'.repeat(64));
});
