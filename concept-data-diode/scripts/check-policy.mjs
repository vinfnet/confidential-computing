import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { cli, generated, run } from '../infra/cli.mjs';
import { policyInput, verifyPolicy, verifyJobBinding } from '../infra/policy.mjs';

await mkdir(generated, { recursive: true });
run('docker', ['pull', '--platform', 'linux/amd64', 'mcr.microsoft.com/aci/skr:2.12'], { stdio: 'inherit' });
const containers = [
  { name: 'diode-app', properties: { image: 'concept-data-diode:local', command: ['node', 'src/main.mjs'],
    environmentVariables: [{ name: 'DIODE_JOB_ID', value: '00000000-0000-4000-8000-000000000000' },
      { name: 'DIODE_ROLE', value: 'worker' }, { name: 'DIODE_CONFIG', value: '{"localPolicyCheckOnly":true}' }] } },
  { name: 'skr', properties: { image: 'mcr.microsoft.com/aci/skr:2.12', command: ['/skr.sh'],
    environmentVariables: [{ name: 'Port', value: '8080' }, { name: 'LogLevel', value: 'error' }] } }
];
const input = path.join(generated, 'local-policy-input.json');
await writeFile(input, JSON.stringify(policyInput(containers), null, 2));
const encoded = cli(['confcom', 'acipolicygen', '-i', input, '--disable-stdio', '--print-policy']).trim();
const { source, hash } = verifyPolicy(encoded);
verifyJobBinding(encoded);
await writeFile(path.join(generated, 'local-policy.rego'), source);
console.log(JSON.stringify({ policyGenerated: true, denyExecAndStdio: true, measuredContainers: 3,
  constrainedJobId: true, sha256: hash, hardwareAttestationTested: false }, null, 2));
