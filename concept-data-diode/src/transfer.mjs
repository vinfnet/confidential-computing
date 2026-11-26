import { randomUUID } from 'node:crypto';
import { authorize, inspectContents } from './rules.mjs';
import { canonical, decrypt, encrypt, filename, forget, sha256 } from './crypto.mjs';

export async function transfer(ticket, deps) {
  const record = { event: 'transfer-rejected', jobId: ticket.jobId, source: ticket.source,
    target: ticket.target, name: ticket.name, rulesRevision: ticket.rules.revision, steps: [] };
  let plaintext;
  try {
    authorize(ticket.rules, ticket.source, ticket.target, ticket.name);
    filename(ticket.name);
    record.steps.push('rules-allowed');
    const source = await deps.readSource(ticket);
    if (sha256(source.bytes) !== ticket.sourceCiphertextSha256) throw new Error('Source ciphertext changed after approval');
    record.sourceCiphertextSha256 = sha256(source.bytes);
    if (source.value.name !== ticket.name) throw new Error('Filename and encrypted metadata disagree');
    const jwk = await deps.releaseSource(ticket.source);
    try { plaintext = decrypt(source.value, jwk, deps.keyId(ticket.source)); }
    finally { forget(jwk); }
    record.steps.push('source-key-released-and-decrypted');
    record.plaintextSha256 = sha256(plaintext);
    record.content = await inspectContents(ticket.name, plaintext);
    record.steps.push('contents-match-declared-type');
    // A fresh target key release proves the target key is still enabled before encryption.
    const targetPrivate = await deps.releaseSource(ticket.target);
    forget(targetPrivate);
    const target = encrypt(plaintext, ticket.name, deps.publicKey(ticket.target));
    record.targetCiphertextSha256 = sha256(Buffer.from(canonical(target)));
    record.targetBlob = `${ticket.jobId}-${ticket.name}.sealed.json`;
    await deps.writeTarget(ticket.target, record.targetBlob, target);
    record.steps.push('target-reencrypted-and-written');
    record.event = 'transfer-completed';
  } catch (error) {
    record.reason = error.message;
    record.steps.push('fail-closed-no-further-writes');
  } finally { plaintext?.fill(0); }
  record.receiptNonce = randomUUID();
  record.completedAt = new Date().toISOString();
  return record;
}
