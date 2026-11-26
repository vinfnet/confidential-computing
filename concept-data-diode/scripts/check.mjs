import { readdir } from 'node:fs/promises';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { root } from '../infra/cli.mjs';

for (const directory of ['src', 'infra', 'scripts', 'test', 'public']) {
  for (const file of await readdir(path.join(root, directory))) {
    if (/\.(mjs|js)$/.test(file)) execFileSync(process.execPath, ['--check', path.join(root, directory, file)], { stdio: 'inherit' });
  }
}
console.log('All JavaScript syntax checks passed.');
