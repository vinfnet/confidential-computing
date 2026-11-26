import { generateKeyPairSync, createPrivateKey, randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { createRemoteJWKSet, importJWK, jwtVerify, SignJWT } from 'jose';
import { forget } from './crypto.mjs';

const keysByIssuer = new Map();
export async function sidecar(route, body) {
  const response = await fetch(`http://127.0.0.1:8080/${route}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(30000)
  });
  if (!response.ok) throw new Error(`Attestation/SKR ${route}: HTTP ${response.status}`);
  return response.json();
}
export async function verifyAttestation(token, issuer, expectedHash, binding) {
  if (!keysByIssuer.has(issuer)) keysByIssuer.set(issuer, createRemoteJWKSet(new URL(`${issuer}/certs`)));
  const { payload } = await jwtVerify(token, keysByIssuer.get(issuer), {
    issuer, algorithms: ['RS256'], requiredClaims: ['iat', 'exp'], clockTolerance: 5
  });
  if (payload['x-ms-attestation-type'] !== 'sevsnpvm' ||
      payload['x-ms-compliance-status'] !== 'azure-compliant-uvm' ||
      ![false, 'false'].includes(payload['x-ms-sevsnpvm-is-debuggable']) ||
      (expectedHash && payload['x-ms-sevsnpvm-hostdata'] !== expectedHash) ||
      !Number.isInteger(payload.iat) || Math.abs(Date.now() / 1000 - payload.iat) > 120) {
    throw new Error('Attestation claims, measurement or freshness rejected');
  }
  if (binding) {
    const runtime = payload['x-ms-runtime'];
    if (runtime?.nonce !== binding.nonce || runtime?.jobId !== binding.jobId ||
        !isDeepStrictEqual(runtime?.keys, [binding.publicJwk])) {
      throw new Error('Attestation does not bind this signer and job nonce');
    }
  }
  return payload;
}
export async function release(keyId, maa) {
  const key = new URL(keyId);
  const result = await sidecar('key/release', {
    maa_endpoint: new URL(maa).hostname, akv_endpoint: key.hostname,
    kid: key.pathname.split('/').slice(-2).join('/')
  });
  const jwk = typeof result.key === 'string' ? JSON.parse(result.key) : result.key;
  if (!jwk?.d) throw new Error('SKR did not return an in-enclave RSA private key');
  return jwk;
}
export async function attestedSigner(maa, jobId = 'regulator') {
  const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const publicJwk = { ...pair.publicKey.export({ format: 'jwk' }), alg: 'RS256', use: 'sig', kid: randomUUID() };
  const binding = { publicJwk, nonce: randomUUID(), jobId };
  const response = await sidecar('attest/maa', {
    maa_endpoint: new URL(maa).hostname,
    runtime_data: Buffer.from(JSON.stringify({ keys: [publicJwk], nonce: binding.nonce, jobId })).toString('base64')
  });
  const claims = await verifyAttestation(response.token, maa, undefined, binding);
  return {
    token: response.token, binding, hostdata: claims['x-ms-sevsnpvm-hostdata'],
    async sign(record) {
      const proof = await new SignJWT({ record, ...binding })
        .setProtectedHeader({ alg: 'RS256', kid: publicJwk.kid }).setIssuedAt().setExpirationTime('90s').sign(pair.privateKey);
      return { record, proof, attestationToken: response.token };
    }
  };
}
export async function verifyEvidence(evidence, maa, policyHash, jobId) {
  const untrusted = JSON.parse(Buffer.from(evidence.proof.split('.')[1], 'base64url').toString());
  if (untrusted.jobId !== jobId) throw new Error('Evidence job mismatch');
  await verifyAttestation(evidence.attestationToken, maa, policyHash, untrusted);
  const { payload } = await jwtVerify(evidence.proof, await importJWK(untrusted.publicJwk, 'RS256'),
    { algorithms: ['RS256'], maxTokenAge: '120s', clockTolerance: 5 });
  if (JSON.stringify(payload.record) !== JSON.stringify(evidence.record)) throw new Error('Evidence record modified');
  return payload.record;
}
export async function signTicket(ticket, keyId, maa) {
  const jwk = await release(keyId, maa);
  try {
    return await new SignJWT({ ticket }).setProtectedHeader({ alg: 'RS256' })
      .setIssuedAt().setExpirationTime('10m').sign(createPrivateKey({ key: jwk, format: 'jwk' }));
  } finally { forget(jwk); }
}
export async function verifyTicket(proof, publicJwk) {
  const verificationKey = { kty: 'RSA', n: publicJwk.n, e: publicJwk.e };
  const { payload } = await jwtVerify(proof, await importJWK(verificationKey, 'RS256'),
    { algorithms: ['RS256'], maxTokenAge: '10m' });
  return payload.ticket;
}
