import {
  constants, createCipheriv, createDecipheriv, createHash, createPrivateKey,
  createPublicKey, privateDecrypt, publicEncrypt, randomBytes
} from 'node:crypto';

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
export const canonical = (value) => JSON.stringify(value);
export const maxBytes = 5 * 1024 * 1024;

export function filename(name) {
  if (typeof name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$/.test(name) ||
      name.includes('..')) throw new Error('Invalid filename');
  return name;
}

export function encrypt(bytes, name, publicJwk) {
  filename(name);
  if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > maxBytes) throw new Error('File size must be 1 byte to 5 MiB');
  const dek = randomBytes(32);
  const nonce = randomBytes(12);
  const aad = Buffer.from(canonical({ version: 1, name, keyId: publicJwk.kid }));
  try {
    const cipher = createCipheriv('aes-256-gcm', dek, nonce);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(bytes), cipher.final()]);
    return {
      version: 1, name, keyId: publicJwk.kid,
      wrappedKey: publicEncrypt({
        key: createPublicKey({ key: { ...publicJwk, kty: 'RSA' }, format: 'jwk' }),
        padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256'
      }, dek).toString('base64'),
      nonce: nonce.toString('base64'), tag: cipher.getAuthTag().toString('base64'),
      ciphertext: ciphertext.toString('base64')
    };
  } finally { dek.fill(0); }
}

export function decrypt(envelope, privateJwk, expectedKeyId) {
  filename(envelope.name);
  if (envelope.version !== 1 || envelope.keyId !== expectedKeyId) throw new Error('Wrong organization key or envelope version');
  const nonce = Buffer.from(envelope.nonce, 'base64');
  const tag = Buffer.from(envelope.tag, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');
  if (nonce.length !== 12 || tag.length !== 16 || ciphertext.length === 0 || ciphertext.length > maxBytes) {
    throw new Error('Invalid encrypted envelope');
  }
  const dek = privateDecrypt({
    key: createPrivateKey({ key: privateJwk, format: 'jwk' }),
    padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256'
  }, Buffer.from(envelope.wrappedKey, 'base64'));
  try {
    if (dek.length !== 32) throw new Error('Invalid data key');
    const decipher = createDecipheriv('aes-256-gcm', dek, nonce);
    decipher.setAAD(Buffer.from(canonical({ version: 1, name: envelope.name, keyId: envelope.keyId })));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } finally { dek.fill(0); }
}

export function forget(jwk) {
  for (const field of ['d', 'p', 'q', 'dp', 'dq', 'qi']) delete jwk[field];
}
