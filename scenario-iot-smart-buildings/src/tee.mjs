import http from 'node:http';
import https from 'node:https';
import { randomUUID, timingSafeEqual } from 'node:crypto';
import { aggregate } from './building.mjs';
import { decryptEnvelope } from './envelope.mjs';
import { Evidence } from './attestation.mjs';
import { SqlStore } from './store.mjs';
import { readJson, requestJson, sendJson } from './network.mjs';

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const env = process.env;
for (const name of ['MAA_ENDPOINT', 'VAULT_URL', 'KEY_NAME', 'RUNTIME_ENVELOPE']) {
  if (!env[name]) throw new Error(`Missing ${name}`);
}
async function sidecar(route, body) {
  return new Promise((resolve, reject) => {
    const request = http.request(`http://127.0.0.1:8080/${route}`, { method: 'POST', timeout: 45000,
      headers: { 'Content-Type': 'application/json' } }, response => {
      let data = '';
      response.on('data', chunk => { data += chunk; });
      response.on('end', () => {
        if (response.statusCode !== 200) { reject(new Error(`Attestation sidecar HTTP ${response.statusCode}`)); return; }
        try { resolve(JSON.parse(data)); } catch { reject(new Error('Invalid sidecar response')); }
      });
    });
    request.on('timeout', () => request.destroy(new Error('Sidecar timed out')));
    request.on('error', reject);
    request.end(JSON.stringify(body));
  });
}
let config;
for (let attempt = 0; attempt < 90; attempt++) {
  try {
    const released = await sidecar('key/release', {
      maa_endpoint: new URL(env.MAA_ENDPOINT).hostname,
      akv_endpoint: new URL(env.VAULT_URL).hostname, kid: env.KEY_NAME
    });
    const jwk = typeof released.key === 'string' ? JSON.parse(released.key) : released.key;
    try { config = decryptEnvelope(JSON.parse(Buffer.from(env.RUNTIME_ENVELOPE, 'base64').toString('utf8')), jwk); }
    finally { for (const field of ['d', 'p', 'q', 'dp', 'dq', 'qi']) delete jwk[field]; }
    break;
  } catch (error) {
    console.error(JSON.stringify({ event: 'secure-bootstrap-retry', reason: error.message }));
    await sleep(10000);
  }
}
if (!config) throw new Error('Secure key release did not succeed; no unprotected startup is permitted');
const publicConfig = await requestJson(`${config.evidenceUrl}/config`, { ca: config.ca });
const aciEvidence = new Evidence(env.MAA_ENDPOINT, 'aci', publicConfig.policyHash);
const dbEvidence = new Evidence(env.MAA_ENDPOINT, 'database', null, config.vmId);
const store = new SqlStore(config);
let latest = null;
let history = [];
let activity = [];
let busy = false;
let connecting = false;
let processingMs = 0;
const startedAt = Date.now();
const counters = { ticks: 0, eventsProcessed: 0, badgeScans: 0, motionReadings: 0, temperatureReadings: 0 };
let dependencyError = 'Database is connecting';

async function refreshEvidence() {
  await Promise.all([
    (async () => {
      try {
        const result = await sidecar('attest/maa', { maa_endpoint: new URL(env.MAA_ENDPOINT).hostname,
          runtime_data: Buffer.from(JSON.stringify({ purpose: 'contoso-building-insights', nonce: randomUUID() })).toString('base64') });
        await aciEvidence.accept(result.token);
      } catch (error) { aciEvidence.fail(error); console.error(JSON.stringify({ event: 'aci-evidence-error', reason: error.message })); }
    })(),
    (async () => {
      try {
        const nonce = randomUUID();
        const result = await requestJson(`${config.evidenceUrl}/attestation?nonce=${nonce}`, { ca: config.ca, timeout: 90000 });
        await dbEvidence.accept(result.token, nonce);
      } catch (error) { dbEvidence.fail(error); console.error(JSON.stringify({ event: 'db-evidence-error', reason: error.message })); }
    })()
  ]);
}
function authorized(header) {
  const expected = Buffer.from(`Bearer ${config.ingestToken}`);
  const actual = Buffer.from(header || '');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
async function handler(request, response) {
  const url = new URL(request.url, 'https://tee.internal');
  if (request.method === 'GET' && url.pathname === '/health') {
    const ready = Boolean(latest && store.connected && !connecting &&
      Date.now() - Date.parse(latest.generatedAt) < 20000 &&
      aciEvidence.snapshot().status === 'verified' && dbEvidence.snapshot().status === 'verified');
    sendJson(response, ready ? 200 : 503, { ready, error: dependencyError }); return;
  }
  if (request.method === 'GET' && url.pathname === '/api/stats') {
    if (!latest || !store.connected) { sendJson(response, 503, { error: 'Aggregate database unavailable' }); return; }
    const fresh = Date.now() - Date.parse(latest.generatedAt) < 20000;
    sendJson(response, 200, { ...latest,
      simulation: { ...counters, synthetic: true, intervalSeconds: 3, people: 180, devices: 76,
        uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000) },
      history, activity, pipeline: { mode: 'direct', iotCentral: 'not-deployed',
        ingestion: fresh ? 'healthy' : 'unavailable', database: store.status(),
        lastBatchAt: latest.generatedAt, processingMs } }); return;
  }
  if (request.method === 'GET' && url.pathname === '/api/admin') {
    const attestation = aciEvidence.snapshot();
    const liveConfig = await requestJson(`${config.evidenceUrl}/config`, { ca: config.ca });
    sendJson(response, 200, { generatedAt: new Date().toISOString(),
      aci: { resourceName: liveConfig.aciName, sku: 'Confidential', policyHash: attestation.claims['x-ms-sevsnpvm-hostdata'] || null,
        expectedPolicyHash: publicConfig.policyHash, policyMatches: attestation.status === 'verified',
        exec: liveConfig.exec, stdioDisabled: true, imagesPinned: true, attestation },
      database: { vmName: liveConfig.vmName, securityType: 'ConfidentialVM', privateAddress: config.sqlHost,
        sqlPortPublic: false,
        credentials: 'SQL credentials are generated on the CVM and encrypted to a policy-bound HSM key. Only the attested ACI can release that key; no SQL credentials reach the browser.',
        attestation: dbEvidence.snapshot() },
      boundaries: ['Only aggregate snapshots leave the ACI processor; no raw badge, occupant or trajectory API exists.',
        'SQL, attestation and ingestion use private VNet addresses and validated TLS.',
        'Azure Key Vault Secure Key Release requires this exact non-debug CCE policy measurement.',
        'Admin is a public, read-only evidence view. It grants no Azure or SQL permissions.'],
      limitations: ['All occupants and sensor readings are synthetic.',
        'CVM guest/SQL administrators remain trusted. Confidential VMs do not replace Always Encrypted separation from DB administrators.',
        'Department suppression is not differential privacy; repeated aggregate observations can permit inference.',
        'Attestation proves hardware and configuration claims, not application correctness or absence of all vulnerabilities.',
        'The simulator and public web gateway share the database CVM in this cost-conscious demonstrator. They are separate OS services.']
    }); return;
  }
  if (request.method === 'POST' && url.pathname === '/ingest') {
    if (!authorized(request.headers.authorization)) { sendJson(response, 401, { error: 'Device authorization required' }); return; }
    if (!store.connected || connecting || aciEvidence.snapshot().status !== 'verified' || dbEvidence.snapshot().status !== 'verified') {
      sendJson(response, 503, { error: 'SQL or verified hardware evidence unavailable' }); return;
    }
    if (busy) { sendJson(response, 429, { error: 'Ingestion busy' }); return; }
    busy = true;
    const start = performance.now();
    try {
      const batch = await readJson(request);
      let snapshot;
      try { snapshot = aggregate(batch); } catch (error) { error.status = 400; throw error; }
      if (!await store.write(batch.batchId, snapshot)) {
        sendJson(response, 409, { error: 'Duplicate batch' }); return;
      }
      latest = snapshot;
      counters.ticks++;
      counters.badgeScans += batch.sensors.reduce((sum, item) => sum + item.badgeScans, 0);
      counters.motionReadings += batch.sensors.length;
      counters.temperatureReadings += batch.sensors.length;
      counters.eventsProcessed = counters.badgeScans + counters.motionReadings + counters.temperatureReadings;
      history = [...history, { at: snapshot.generatedAt, occupancy: snapshot.building.occupancy,
        temperature: snapshot.building.averageTemperature }].slice(-120);
      const sensor = batch.sensors[counters.ticks % batch.sensors.length];
      const room = snapshot.floors.flatMap(floor => floor.rooms).find(item => item.id === sensor.roomId);
      activity = [{ at: snapshot.generatedAt, floor: room.floor, room: room.name,
        event: 'temperature', message: `${room.name}: ${room.occupancy} occupants / ${room.temperature} C. Aggregate only.` },
      ...activity].slice(0, 12);
      processingMs = Math.round(performance.now() - start);
      dependencyError = null;
      sendJson(response, 202, { accepted: true });
    } finally { busy = false; }
    return;
  }
  sendJson(response, 404, { error: 'Not found' });
}
const server = https.createServer({ key: config.teeKey, cert: config.teeCert, minVersion: 'TLSv1.2' },
  (request, response) => handler(request, response).catch(error => {
    console.error(JSON.stringify({ event: 'request-error', code: error.code || null, reason: error.status ? error.message : 'Dependency failure' }));
    if (!error.status) dependencyError = 'Dependency operation failed';
    if (!response.headersSent) sendJson(response, error.status || 503, { error: error.status ? error.message : 'Dependency operation failed' });
    else response.destroy();
  }));
server.requestTimeout = 15000;
server.headersTimeout = 10000;
server.listen(8443, '0.0.0.0');
await refreshEvidence();
setInterval(refreshEvidence, 120000).unref();
async function connect() {
  if (connecting) return;
  connecting = true;
  try { await store.connect(); latest = await store.latest(); dependencyError = null; }
  catch (error) {
    console.error(JSON.stringify({ event: 'database-connect-error', code: error.code || null }));
    dependencyError = 'Database connection failed';
  } finally { connecting = false; }
}
await connect();
setInterval(() => { if (!store.connected && !busy) connect(); }, 15000).unref();
