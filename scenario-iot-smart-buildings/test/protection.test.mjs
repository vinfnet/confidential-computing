import { test } from 'node:test';
import assert from 'node:assert/strict';
import { constants, createCipheriv, generateKeyPairSync, publicEncrypt, randomBytes } from 'node:crypto';
import { decryptEnvelope } from '../src/envelope.mjs';
import { validateClaims, Evidence } from '../src/attestation.mjs';

test('runtime secrets decrypt only with the released key and authenticated ciphertext', () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const dek = randomBytes(32);
  const iv = randomBytes(12);
  const aad = Buffer.from('test deployment');
  const cipher = createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update('{"sqlPassword":"synthetic-test-value"}'), cipher.final()]);
  const envelope = { algorithm: 'A256GCM', ciphertext: ciphertext.toString('base64'), iv: iv.toString('base64'),
    aad: aad.toString('base64'), tag: cipher.getAuthTag().toString('base64'),
    wrappedKey: publicEncrypt({ key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256' }, dek).toString('base64') };
  assert.deepEqual(decryptEnvelope(envelope, privateKey.export({ format: 'jwk' })), { sqlPassword: 'synthetic-test-value' });
  assert.throws(() => decryptEnvelope({ ...envelope, aad: Buffer.from('other deployment').toString('base64') },
    privateKey.export({ format: 'jwk' })));
  const wrong = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'jwk' });
  assert.throws(() => decryptEnvelope(envelope, wrong));
});

test('ACI verification requires an exact policy, compliant hardware and no debug mode', () => {
  const claims = { 'x-ms-attestation-type': 'sevsnpvm', 'x-ms-compliance-status': 'azure-compliant-uvm',
    'x-ms-sevsnpvm-is-debuggable': false, 'x-ms-sevsnpvm-hostdata': 'approved-policy' };
  const expected = { kind: 'aci', expectedPolicyHash: 'approved-policy' };
  assert.doesNotThrow(() => validateClaims(claims, expected));
  for (const change of [{ 'x-ms-sevsnpvm-is-debuggable': true }, { 'x-ms-sevsnpvm-hostdata': 'other' },
    { 'x-ms-compliance-status': 'not-compliant' }]) {
    assert.throws(() => validateClaims({ ...claims, ...change }, expected));
  }
});

test('CVM verification binds the signed guest evidence to the expected VM and fresh challenge', () => {
  const claims = { 'x-ms-attestation-type': 'azurevm', 'x-ms-azurevm-vmid': 'EXPECTED-VM',
    secureboot: true, 'x-ms-runtime': { 'client-payload': { nonce: 'one-use-nonce' } },
    'x-ms-isolation-tee': { 'x-ms-attestation-type': 'sevsnpvm', 'x-ms-compliance-status': 'azure-compliant-cvm',
      'x-ms-sevsnpvm-is-debuggable': false } };
  const expected = { kind: 'database', vmId: 'expected-vm', nonce: 'one-use-nonce' };
  assert.doesNotThrow(() => validateClaims(claims, expected));
  assert.throws(() => validateClaims(claims, { ...expected, nonce: 'replayed-nonce' }));
  assert.throws(() => validateClaims(claims, { ...expected, vmId: 'other-vm' }));
  assert.throws(() => validateClaims({ ...claims, secureboot: false }, expected));
});

test('expired or failed evidence never retains a verified status', () => {
  const evidence = new Evidence('https://example.invalid', 'aci', 'hash');
  evidence.current = { status: 'verified', expiresAt: new Date(Date.now() - 1000).toISOString() };
  assert.equal(evidence.snapshot().status, 'unavailable');
  evidence.fail(new Error('Verification failed'));
  assert.equal(evidence.snapshot().status, 'unavailable');
});
