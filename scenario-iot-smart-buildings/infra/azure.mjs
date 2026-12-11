import { execFileSync } from 'node:child_process';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';

export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const generated = path.join(root, '.generated');
export const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
export function cli(args) {
  const az = process.env.AZ_PATH || (process.platform === 'win32'
    ? 'C:\\Program Files\\Microsoft SDKs\\Azure\\CLI2\\wbin\\az.cmd' : 'az');
  if (process.platform === 'win32') {
    return execFileSync(process.env.ComSpec, ['/d', '/s', '/c',
      `"${[az, ...args, '--only-show-errors'].map(value => `"${value.replaceAll('"', '\\"')}"`).join(' ')}"`],
    { windowsVerbatimArguments: true, cwd: root, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  }
  return execFileSync(az, [...args, '--only-show-errors'], { cwd: root, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
}
const tokens = new Map();
async function accessToken(resource) {
  if (!tokens.has(resource) || tokens.get(resource).expires < Date.now() + 120000) {
    const result = JSON.parse(cli(['account', 'get-access-token', '--resource', resource, '-o', 'json']));
    tokens.set(resource, { value: result.accessToken, expires: Date.parse(result.expiresOn + 'Z') || Date.now() + 1800000 });
  }
  return tokens.get(resource).value;
}
export async function request(method, url, body, resource = 'https://management.azure.com/', missingOk = false, attempt = 0) {
  const response = await fetch(url, { method, headers: { Authorization: `Bearer ${await accessToken(resource)}`,
    'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(120000) });
  const text = await response.text();
  if (missingOk && response.status === 404) return null;
  if (attempt < 8 && ((response.status === 429 && text.includes('RetryableError')) ||
      (response.status === 409 && /Another operation is pending|AnotherOperationInProgress/.test(text)))) {
    console.log(`Waiting for dependent Azure operation: ${new URL(url).pathname}`);
    await sleep(20000);
    return request(method, url, body, resource, missingOk, attempt + 1);
  }
  if (!response.ok) throw new Error(`${method} ${new URL(url).pathname}: ${response.status} ${text.slice(0, 3000)}`);
  return text ? JSON.parse(text) : {};
}
export const arm = (method, id, api, body, missingOk = false) =>
  request(method, `https://management.azure.com${id}?api-version=${api}`, body, undefined, missingOk);
export async function save(name, value) {
  await mkdir(generated, { recursive: true });
  await writeFile(path.join(generated, name), JSON.stringify(value, null, 2));
}
export async function load() {
  return JSON.parse(await readFile(path.join(generated, 'deployment.json'), 'utf8'));
}
export async function wait(id, api, attempts = 180) {
  for (let i = 0; i < attempts; i++) {
    const value = await arm('GET', id, api, undefined, true);
    if (!value) { await sleep(10000); continue; }
    const status = value.properties?.provisioningState;
    if (['Failed', 'Canceled'].includes(status)) throw new Error(`Provisioning ${status}: ${id}`);
    if (status === 'Succeeded') return value;
    await sleep(10000);
  }
  throw new Error(`Timed out waiting for ${id}; resources retained for diagnosis`);
}
export async function role(scope, principalId, roleId, principalType = 'ServicePrincipal') {
  const hex = createHash('sha256').update(`${scope}:${principalId}:${roleId}`).digest('hex').slice(0, 32);
  const guid = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  await arm('PUT', `${scope}/providers/Microsoft.Authorization/roleAssignments/${guid}`, '2022-04-01', {
    properties: { principalId, principalType,
      roleDefinitionId: `/subscriptions/${scope.split('/')[2]}/providers/Microsoft.Authorization/roleDefinitions/${roleId}` }
  });
}
export async function assertOwner(config) {
  const account = JSON.parse(cli(['account', 'show', '-o', 'json']));
  if (account.id !== config.subscriptionId) throw new Error('Current subscription differs from recorded deployment');
  const rg = await arm('GET', config.groupId, '2024-03-01');
  if (rg.tags?.scenario !== 'iot-smart-buildings' || rg.tags?.demoId !== config.suffix) {
    throw new Error('Resource group ownership tags do not match; refusing changes');
  }
}
export async function runVm(config, script) {
  const response = await fetch(`https://management.azure.com${config.vmId}/runCommand?api-version=2024-07-01`, {
    method: 'POST', headers: { Authorization: `Bearer ${await accessToken('https://management.azure.com/')}`,
      'Content-Type': 'application/json' }, body: JSON.stringify({ commandId: 'RunShellScript', script: [script] }),
    signal: AbortSignal.timeout(120000) });
  const text = await response.text();
  if (!response.ok) throw new Error(`VM command start: HTTP ${response.status}: ${text.slice(0, 2000)}`);
  let result = text ? JSON.parse(text) : {};
  const poll = response.headers.get('azure-asyncoperation') || response.headers.get('location');
  if (poll) {
    for (let i = 0; i < 240; i++) {
      await sleep(10000);
      result = await request('GET', poll);
      if (['Failed', 'Canceled'].includes(result.status)) throw new Error(`VM command ${result.status}: ${JSON.stringify(result).slice(0, 3500)}`);
      if (result.status === 'Succeeded' || result.value) break;
      if (i === 239) throw new Error('VM command timed out; inspect Azure Run Command');
    }
    if (!result.value && result.properties?.output) result = result.properties.output;
    if (!result.value) {
      const location = response.headers.get('location');
      if (location && location !== poll) result = await request('GET', location);
    }
  }
  const output = (result.value || []).map(item => item.message).join('\n');
  if (!output.includes('IOT_COMMAND_OK')) throw new Error(`VM command did not report success: ${output || JSON.stringify(result)}`);
  return output;
}
