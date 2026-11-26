import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const generated = path.join(root, '.generated');
export function run(file, args, options = {}) {
  if (process.platform === 'win32' && file.endsWith('.cmd')) {
    const command = `"${[file, ...args].map(arg => `"${String(arg).replaceAll('"', '\\"')}"`).join(' ')}"`;
    return execFileSync(process.env.ComSpec, ['/d', '/s', '/c', command], {
      cwd: root, encoding: 'utf8', windowsVerbatimArguments: true, maxBuffer: 20 * 1024 * 1024, ...options
    });
  }
  return execFileSync(file, args, { cwd: root, encoding: 'utf8', maxBuffer: 20 * 1024 * 1024, ...options });
}
export function cli(args, options) {
  const az = process.env.AZ_PATH || (process.platform === 'win32' ? 'C:\\Program Files\\Microsoft SDKs\\Azure\\CLI2\\wbin\\az.cmd' : 'az');
  return run(az, [...args, '--only-show-errors'], {
    env: { ...process.env, AZURE_EXTENSION_DIR: path.join(generated, 'cli-extensions') }, ...options
  });
}
export function protectCredentials(json) {
  if (process.platform !== 'win32') throw new Error('This lab credential export requires Windows DPAPI; never write plaintext credentials');
  return run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    "Add-Type -AssemblyName System.Security; $raw=[Console]::In.ReadToEnd(); $bytes=[Text.Encoding]::UTF8.GetBytes($raw); $sealed=[Security.Cryptography.ProtectedData]::Protect($bytes,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser); [Convert]::ToBase64String($sealed)"],
  { input: json });
}
export function readCredentials(sealed) {
  return JSON.parse(run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    "Add-Type -AssemblyName System.Security; $raw=[Console]::In.ReadToEnd(); $bytes=[Convert]::FromBase64String($raw.Trim()); $plain=[Security.Cryptography.ProtectedData]::Unprotect($bytes,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser); [Text.Encoding]::UTF8.GetString($plain)"],
  { input: sealed }));
}
