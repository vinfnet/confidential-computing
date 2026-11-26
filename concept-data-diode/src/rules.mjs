import { fileTypeFromBuffer } from 'file-type';
import { filename, maxBytes } from './crypto.mjs';

export const supported = ['.pdf', '.jpg', '.jpeg', '.png', '.json'];
export const initialRules = {
  revision: 1,
  directions: { 'tailspin:contoso': ['.pdf', '.png', '.jpg', '.jpeg', '.json'], 'contoso:tailspin': ['.pdf', '.json'] }
};
export function extension(name) {
  filename(name);
  return name.slice(name.lastIndexOf('.')).toLowerCase();
}
export function validateRules(rules) {
  if (!Number.isSafeInteger(rules.revision) || rules.revision < 1 ||
      !rules.directions || Object.keys(rules.directions).sort().join(',') !== 'contoso:tailspin,tailspin:contoso') {
    throw new Error('Rules require a positive revision and exactly the two organization directions');
  }
  for (const types of Object.values(rules.directions)) {
    if (!Array.isArray(types) || new Set(types).size !== types.length || types.some(type => !supported.includes(type))) {
      throw new Error('Rules contain unsupported or duplicate extensions');
    }
  }
  return rules;
}
export function authorize(rules, source, target, name) {
  validateRules(rules);
  if (!['tailspin', 'contoso'].includes(source) || !['tailspin', 'contoso'].includes(target) || source === target) {
    throw new Error('Invalid transfer direction');
  }
  const type = extension(name);
  if (!rules.directions[`${source}:${target}`].includes(type)) throw new Error(`Blocked file type: ${type}`);
  return type;
}

export async function inspectContents(name, bytes) {
  const ext = extension(name);
  if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > maxBytes) throw new Error('Invalid plaintext size');
  if (ext === '.json') {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    try { JSON.parse(text); }
    catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      throw new SyntaxError('Invalid JSON content');
    }
    return { extension: ext, detected: 'application/json' };
  }
  const detected = await fileTypeFromBuffer(bytes);
  const expected = { '.pdf': 'application/pdf', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png' }[ext];
  if (!expected || detected?.mime !== expected) throw new Error(`Content/type mismatch: ${ext} contains ${detected?.mime || 'unknown data'}`);
  // Reject common truncation and trailing-payload disguises, not just a matching prefix.
  if (ext === '.pdf' && !/%%EOF\s*$/.test(bytes.subarray(-1024).toString('latin1'))) throw new Error('PDF has no terminal EOF marker');
  if ((ext === '.jpg' || ext === '.jpeg') && !bytes.subarray(-2).equals(Buffer.from([0xff, 0xd9]))) throw new Error('JPEG has no terminal EOI marker');
  if (ext === '.png' && !bytes.subarray(-12).equals(Buffer.from('0000000049454e44ae426082', 'hex'))) throw new Error('PNG has no terminal IEND chunk');
  return { extension: ext, detected: detected.mime };
}
