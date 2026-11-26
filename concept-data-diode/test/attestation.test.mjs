import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { SignJWT } from 'jose';
import { verifyEvidence, verifyTicket } from '../src/attestation.mjs';

test('attestation-backed receipt verifies signer/nonce/policy binding and rejects tampering', async t => {
  // Unit-only issuer: these tokens are explicitly not Azure hardware attestation evidence.
  const maaKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const maaPublic = { ...maaKey.publicKey.export({ format: 'jwk' }), kid: 'unit-issuer', alg: 'RS256', use: 'sig' };
  const issuer = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ keys: [maaPublic] }));
  });
  await new Promise(resolve => issuer.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => issuer.close(resolve)));
  const maa = `http://127.0.0.1:${issuer.address().port}`;
  const signer = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const publicJwk = { ...signer.publicKey.export({ format: 'jwk' }), kid: 'unit-worker', alg: 'RS256', use: 'sig' };
  const jobId = randomUUID(); const nonce = randomUUID(); const policyHash = 'a'.repeat(64);
  const record = { event: 'transfer-completed', jobId, plaintextSha256: 'b'.repeat(64) };
  const proof = await new SignJWT({ record, publicJwk, nonce, jobId })
    .setProtectedHeader({ alg: 'RS256', kid: publicJwk.kid }).setIssuedAt().setExpirationTime('90s').sign(signer.privateKey);
  const token = await new SignJWT({
    'x-ms-attestation-type': 'sevsnpvm', 'x-ms-compliance-status': 'azure-compliant-uvm',
    'x-ms-sevsnpvm-is-debuggable': false, 'x-ms-sevsnpvm-hostdata': policyHash,
    'x-ms-runtime': { keys: [publicJwk], nonce, jobId }
  }).setProtectedHeader({ alg: 'RS256', kid: maaPublic.kid }).setIssuer(maa).setIssuedAt()
    .setExpirationTime('90s').sign(maaKey.privateKey);
  const evidence = { record, proof, attestationToken: token };
  assert.deepEqual(await verifyEvidence(evidence, maa, policyHash, jobId), record);
  const reordered = await new SignJWT({
    'x-ms-attestation-type': 'sevsnpvm', 'x-ms-compliance-status': 'azure-compliant-uvm',
    'x-ms-sevsnpvm-is-debuggable': false, 'x-ms-sevsnpvm-hostdata': policyHash,
    'x-ms-runtime': { keys: [Object.fromEntries(Object.entries(publicJwk).reverse())], nonce, jobId }
  }).setProtectedHeader({ alg: 'RS256', kid: maaPublic.kid }).setIssuer(maa).setIssuedAt()
    .setExpirationTime('90s').sign(maaKey.privateKey);
  assert.deepEqual(await verifyEvidence({ ...evidence, attestationToken: reordered }, maa, policyHash, jobId), record);
  await assert.rejects(verifyEvidence({ ...evidence, record: { ...record, event: 'forged' } }, maa, policyHash, jobId), /modified/);
  await assert.rejects(verifyEvidence(evidence, maa, '0'.repeat(64), jobId), /claims, measurement/);
  await assert.rejects(verifyEvidence(evidence, maa, policyHash, randomUUID()), /job mismatch/);
  const wrongNonce = await new SignJWT({ record, publicJwk, nonce: randomUUID(), jobId })
    .setProtectedHeader({ alg: 'RS256' }).setIssuedAt().setExpirationTime('90s').sign(signer.privateKey);
  await assert.rejects(verifyEvidence({ ...evidence, proof: wrongNonce }, maa, policyHash, jobId), /bind this signer/);
});

test('workers reject unsigned or forged transfer tickets', async () => {
  const controller = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const attacker = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ticket = { jobId: randomUUID(), name: 'toy.json' };
  const publicJwk = controller.publicKey.export({ format: 'jwk' });
  const approved = await new SignJWT({ ticket }).setProtectedHeader({ alg: 'RS256' })
    .setIssuedAt().setExpirationTime('10m').sign(controller.privateKey);
  assert.deepEqual(await verifyTicket(approved, publicJwk), ticket);
  assert.deepEqual(await verifyTicket(approved, {
    ...publicJwk, kty: 'RSA-HSM',
    key_ops: ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey', 'sign', 'verify']
  }), ticket);
  const forged = await new SignJWT({ ticket }).setProtectedHeader({ alg: 'RS256' })
    .setIssuedAt().setExpirationTime('10m').sign(attacker.privateKey);
  await assert.rejects(verifyTicket(forged, publicJwk));
});
