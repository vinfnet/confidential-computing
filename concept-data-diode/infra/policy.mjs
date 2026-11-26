import { sha256 } from '../src/crypto.mjs';

export const jobIdPattern = '[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
export function policyInput(containers) {
  return {
    version: '1.0',
    containers: containers.map(container => ({
      name: container.name, containerImage: container.properties.image,
      command: container.properties.command,
      environmentVariables: container.properties.environmentVariables.map(env => ({
        name: env.name, value: env.name === 'DIODE_JOB_ID' ? jobIdPattern : env.value,
        strategy: env.name === 'DIODE_JOB_ID' ? 're2' : 'string', required: true
      }))
    }))
  };
}
export function verifyPolicy(encoded) {
  const bytes = Buffer.from(encoded, 'base64');
  const source = bytes.toString();
  const match = /^containers\s*:=\s*(\[.*\])\s*$/m.exec(source);
  if (!/^package policy\s*$/m.test(source) || !match) throw new Error('Unrecognized CCE Rego format');
  const containers = JSON.parse(match[1]);
  if (containers.length !== 3 || containers.some(container =>
    container.allow_stdio_access !== false || container.allow_elevated !== false ||
    !Array.isArray(container.exec_processes) || container.exec_processes.length !== 0)) {
    throw new Error('CCE must deny exec, stdio and elevation for every container');
  }
  for (const field of ['allow_dump_stacks', 'allow_runtime_logging']) {
    if (!new RegExp(`^${field}\\s*:=\\s*false\\s*$`, 'm').test(source)) throw new Error(`Unsafe policy: ${field}`);
  }
  return { source, hash: sha256(bytes) };
}
export function verifyJobBinding(encoded) {
  const source = verifyPolicy(encoded).source;
  const containers = JSON.parse(/^containers\s*:=\s*(\[.*\])\s*$/m.exec(source)[1]);
  const rules = containers.flatMap(container => container.env_rules || []);
  const rule = rules.find(item => item.pattern?.startsWith('DIODE_JOB_ID='));
  if (!rule || rule.pattern !== `DIODE_JOB_ID=${jobIdPattern}` || rule.strategy !== 're2') {
    throw new Error('Worker policy does not constrain the per-transfer job ID');
  }
}
export function releasePolicy(maa, hashes) {
  if (!hashes.length || hashes.some(hash => !/^[0-9a-f]{64}$/.test(hash))) throw new Error('Exact measurements required for SKR');
  return { version: '1.0.0', anyOf: hashes.map(hash => ({ authority: maa, allOf: [
    { claim: 'x-ms-attestation-type', equals: 'sevsnpvm' },
    { claim: 'x-ms-compliance-status', equals: 'azure-compliant-uvm' },
    { claim: 'x-ms-sevsnpvm-is-debuggable', equals: 'false' },
    { claim: 'x-ms-sevsnpvm-hostdata', equals: hash }
  ] })) };
}
