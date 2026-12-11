import assert from 'node:assert/strict';
import net from 'node:net';
import { arm, cli, load, save, sleep, runVm, assertOwner } from './azure.mjs';
import { verifyPolicy } from '../../ip-protection-sample/infra/policy.mjs';

const config = await load();
await assertOwner(config);
const report = { testedAt: new Date().toISOString(), dashboardUrl: config.dashboardUrl,
  resourceGroup: config.resourceGroup, checks: [] };
const check = (name, detail) => { report.checks.push({ name, passed: true, detail }); console.log(`PASS ${name}`); };
async function json(route) {
  const response = await fetch(config.dashboardUrl + route, { signal: AbortSignal.timeout(30000) });
  assert.equal(response.status, 200, `${route} should be publicly readable over validated HTTPS`);
  return response.json();
}
const aci = await arm('GET', config.aciId, config.apiVersion);
assert.equal(aci.properties.sku, 'Confidential');
assert.equal(aci.properties.ipAddress.type, 'Private');
assert.equal(verifyPolicy(aci.properties.confidentialComputeProperties.ccePolicy, 3).hash, config.policyHash);
assert.ok(aci.properties.containers.every(container => container.properties.image.includes('@sha256:')));
check('Private confidential ACI with measured, immutable, no-exec/no-stdio policy', config.policyHash);
const vm = await arm('GET', config.vmId, '2024-07-01');
assert.equal(vm.properties.securityProfile.securityType, 'ConfidentialVM');
assert.equal(vm.properties.securityProfile.uefiSettings.secureBootEnabled, true);
assert.equal(vm.properties.securityProfile.uefiSettings.vTpmEnabled, true);
check('SQL server VM has ConfidentialVM, Secure Boot and vTPM enabled', vm.name);
const handshake = await arm('POST', `${config.aciId}/containers/building-tee/exec`, config.apiVersion,
  { command: '/bin/sh', terminalSize: { rows: 10, cols: 40 } });
assert.ok(handshake.webSocketUri && handshake.password, 'ARM must authorize the exec handshake; a 403 is not proof of guest denial');
await new Promise((resolve, reject) => {
  const socket = new WebSocket(handshake.webSocketUri);
  let text = '';
  let pending = Promise.resolve();
  const timer = setTimeout(() => { socket.close(); reject(new Error('Guest exec policy denial not observed')); }, 30000);
  socket.addEventListener('open', () => { socket.send(handshake.password); handshake.password = undefined; });
  socket.addEventListener('message', event => {
    pending = pending.then(async () => {
      text += typeof event.data === 'string' ? event.data : await event.data.text();
      if (text.length > 100000) throw new Error('Unexpected exec response size');
      if (/exec in container denied due to policy/i.test(text)) {
        clearTimeout(timer); socket.close(); resolve();
      }
    }).catch(error => { clearTimeout(timer); socket.close(); reject(error); });
  });
  socket.addEventListener('error', () => { clearTimeout(timer); reject(new Error('Exec WebSocket transport failed')); });
  socket.addEventListener('close', async () => {
    await pending; clearTimeout(timer);
    if (!/exec in container denied due to policy/i.test(text)) reject(new Error('Exec closed without explicit CCE denial'));
  });
});
check('Actual authorized shell attempt denied inside guest by CCE policy', '/bin/sh');
const exec = { status: 'blocked', testedAt: new Date().toISOString(),
  detail: 'ARM authorized the /bin/sh request. The guest explicitly returned: exec in container denied due to policy.' };
const encoded = Buffer.from(JSON.stringify(exec)).toString('base64');
await runVm(config, `set -eu\npython3 - <<'PY'\nimport json,base64,pathlib\np=pathlib.Path('/etc/iot/evidence-public.json')\nc=json.loads(p.read_text())\nc['exec']=json.loads(base64.b64decode('${encoded}'))\np.write_text(json.dumps(c))\np.chmod(0o644)\nPY\nprintf 'IOT_COMMAND_OK\\n'`);
let first;
for (let attempt = 0; attempt < 30; attempt++) {
  const response = await fetch(`${config.dashboardUrl}/api/stats`, { signal: AbortSignal.timeout(30000) });
  if (response.ok) { first = await response.json(); break; }
  await sleep(10000);
}
assert.ok(first, 'Dashboard did not expose a SQL-backed snapshot');
await sleep(10000);
const second = await json('/api/stats');
assert.ok(Date.parse(second.generatedAt) > Date.parse(first.generatedAt), 'Live timestamps must advance');
assert.ok(second.pipeline.database.snapshots > first.pipeline.database.snapshots, 'SQL snapshot count must increase');
assert.ok(second.simulation.eventsProcessed > first.simulation.eventsProcessed, 'Sensors must keep delivering');
assert.equal(second.floors.length, 4);
assert.equal(second.floors.flatMap(floor => floor.rooms).length, 24);
assert.equal(second.building.occupancy, 180);
assert.ok(second.floors.flatMap(floor => floor.rooms).every(room => Number.isFinite(room.temperature)));
assert.equal(second.pipeline.ingestion, 'healthy');
check('Live simulator -> ACI -> SQL -> anonymous dashboard flow advances', {
  from: first.generatedAt, to: second.generatedAt, snapshots: second.pipeline.database.snapshots,
  events: second.simulation.eventsProcessed
});
const admin = await json('/api/admin');
assert.equal(admin.aci.attestation.status, 'verified', admin.aci.attestation.error);
assert.equal(admin.database.attestation.status, 'verified', admin.database.attestation.error);
assert.equal(admin.aci.policyMatches, true);
assert.equal(admin.aci.exec.status, 'blocked');
check('Both live Microsoft Azure Attestation tokens pass signature, freshness and hardware checks', {
  aciVerifiedAt: admin.aci.attestation.verifiedAt, databaseVerifiedAt: admin.database.attestation.verifiedAt
});
for (const value of [first, second, admin]) {
  assert.doesNotMatch(JSON.stringify(value), /"(badgeId|occupants|sqlPassword|ingestToken|teeKey|wrappedKey|MSSQL_SA_PASSWORD)"\s*:/);
}
for (const route of ['/ingest', '/api/raw', '/api/devices', '/api/occupants']) {
  const response = await fetch(config.dashboardUrl + route, { signal: AbortSignal.timeout(15000) });
  assert.equal(response.status, 404, `Private route ${route} must not be public`);
}
const post = await fetch(`${config.dashboardUrl}/api/stats`, { method: 'POST' });
assert.equal(post.status, 405);
check('Public interface exposes aggregates and read-only evidence, never raw IDs or credentials');
const publicHost = new URL(config.dashboardUrl).hostname;
await new Promise((resolve, reject) => {
  const socket = net.createConnection({ host: publicHost, port: 1433 });
  socket.setTimeout(8000);
  socket.on('connect', () => { socket.destroy(); reject(new Error('SQL is publicly reachable')); });
  socket.on('timeout', () => { socket.destroy(); resolve(); });
  socket.on('error', error => {
    if (['ECONNREFUSED', 'ETIMEDOUT', 'EHOSTUNREACH'].includes(error.code)) resolve();
    else reject(error);
  });
});
check('SQL port 1433 is not publicly reachable');
const sidecarCheck = await runVm(config, `set -eu\npython3 - <<'PY'\nimport socket\ns=socket.socket()\ns.settimeout(5)\ntry:\n s.connect(('${config.aciPrivateIp}',8080))\nexcept (TimeoutError,ConnectionRefusedError,OSError):\n print('SKR_NETWORK_BLOCKED')\nelse:\n raise RuntimeError('SKR sidecar must not be reachable outside its container group')\nfinally:\n s.close()\nPY\nprintf 'IOT_COMMAND_OK\\n'`);
assert.ok(sidecarCheck.includes('SKR_NETWORK_BLOCKED'));
check('SKR sidecar port is unreachable even from the database subnet');
const sqlAudit = await runVm(config, `set -eu\npython3 - <<'PY'\nimport os,pathlib,subprocess\nsecret=next(x.split('=',1)[1] for x in pathlib.Path('/etc/iot/sql.env').read_text().splitlines() if x.startswith('MSSQL_SA_PASSWORD='))\nenv=dict(os.environ,SQLCMDPASSWORD=secret)\nquery=\"SET NOCOUNT ON; SELECT COUNT_BIG(*) AS Snapshots, SUM(CASE WHEN CHARINDEX('badgeId',Payload)>0 OR CHARINDEX('sqlPassword',Payload)>0 THEN 1 ELSE 0 END) AS ForbiddenRows FROM BuildingInsights.dbo.Snapshots;\"\nr=subprocess.run(['docker','exec','-e','SQLCMDPASSWORD','iot-sql','/opt/mssql-tools18/bin/sqlcmd','-S','localhost','-U','sa','-C','-b','-h','-1','-W','-Q',query],env=env,capture_output=True,text=True,check=True)\nvalues=r.stdout.split()\nassert len(values)==2 and int(values[0])>0 and int(values[1])==0, 'SQL aggregate audit failed'\nprint('SQL_AUDIT: '+r.stdout.strip())\nPY\nprintf 'IOT_COMMAND_OK\\n'`);
check('Independent SQL query confirms persisted snapshots contain no badge IDs or SQL secrets',
  sqlAudit.split('\n').find(line => line.startsWith('SQL_AUDIT:')));
await save('verification.json', report);
console.log(`Verified ${report.checks.length} live checks: ${config.dashboardUrl}`);
