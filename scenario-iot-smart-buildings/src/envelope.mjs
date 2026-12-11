import { createDecipheriv, createPrivateKey, privateDecrypt, constants } from 'node:crypto';

export function decryptEnvelope(envelope, jwk) {
  if (envelope.algorithm !== 'A256GCM' || typeof envelope.ciphertext !== 'string') {
    throw new Error('Invalid runtime envelope');
  }
  const key = privateDecrypt({ key: createPrivateKey({ key: { ...jwk, kty: 'RSA' }, format: 'jwk' }),
    padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(envelope.wrappedKey, 'base64'));
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(envelope.iv, 'base64'));
    decipher.setAAD(Buffer.from(envelope.aad, 'base64'));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
    const plaintext = Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, 'base64')), decipher.final()]);
    try { return JSON.parse(plaintext.toString('utf8')); } finally { plaintext.fill(0); }
  } finally { key.fill(0); }
}
