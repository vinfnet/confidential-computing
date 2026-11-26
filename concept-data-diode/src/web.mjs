import https from 'node:https';
import { readFile } from 'node:fs/promises';
import { randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import { Azure } from './azure.mjs';
import { attestedSigner, release, verifyEvidence, signTicket } from './attestation.mjs';
import { canonical, decrypt, encrypt, filename, forget, sha256 } from './crypto.mjs';
import { authorize, initialRules, validateRules } from './rules.mjs';

export function passwordHash(password, salt = randomBytes(16).toString('hex')) {
  return `${salt}:${scryptSync(password, salt, 64).toString('hex')}`;
}
export function checkPassword(password, hash) {
  if (typeof password !== 'string' || password.length > 200) return false;
  const [salt, expected] = hash.split(':');
  const actual = scryptSync(password, salt, 64);
  const bytes = Buffer.from(expected, 'hex');
  return bytes.length === actual.length && timingSafeEqual(bytes, actual);
}
export async function startWeb(config, role, tlsKey) {
  const azure = new Azure(config);
  const isRegulator = role === 'regulator';
  const cookieName = `diode-${role}`;
  const sessions = new Map();
  const failures = new Map();
  const pending = new Map();
  let rules = structuredClone(initialRules);
  let chain = '0'.repeat(64);
  let logPosition = 0;
  let busy = false;
  let auditBlob;
  let rulesBlob;
  if (isRegulator) {
    auditBlob = azure.container('regulator', 'audit').getAppendBlobClient('diode.jsonl');
    rulesBlob = azure.container('regulator', 'config').getBlockBlobClient('rules.json');
    await auditBlob.createIfNotExists();
    const properties = await auditBlob.getProperties();
    logPosition = properties.contentLength;
    if (logPosition) {
      const bytes = await auditBlob.downloadToBuffer();
      for (const line of bytes.toString().trim().split('\n')) {
        const evidence = JSON.parse(line);
        if (evidence.record.previousHash !== chain) throw new Error('Audit chain is corrupt');
        chain = sha256(Buffer.from(line));
      }
    }
    if (await rulesBlob.exists()) rules = validateRules((await azure.read(rulesBlob)).value);
    // Recover queued/running jobs after a controller restart.
    for await (const blob of azure.container('regulator', 'jobs').listBlobsFlat()) {
      const task = (await azure.read(azure.container('regulator', 'jobs').getBlockBlobClient(blob.name))).value.ticket;
      const done = azure.container('regulator', 'completed').getBlockBlobClient(`${task.jobId}.json`);
      if (!await done.exists()) pending.set(task.jobId, task);
    }
  }
  async function audit(record) {
    const signer = await attestedSigner(config.maa);
    const evidence = await signer.sign({ ...record, timestamp: new Date().toISOString(), previousHash: chain });
    const line = Buffer.from(canonical(evidence) + '\n');
    await auditBlob.appendBlock(line, line.length, { conditions: { appendPosition: logPosition } });
    chain = sha256(line.subarray(0, -1));
    logPosition += line.length;
    return evidence;
  }
  async function exclusive(action) {
    if (busy) throw new Error('Regulator operation in progress; retry');
    busy = true;
    try { return await action(); } finally { busy = false; }
  }
  async function approve(body) {
    let job;
    try {
      authorize(rules, body.source, body.target, body.name);
      if (typeof body.sourceBlob !== 'string' || !/^[A-Za-z0-9_.-]{1,180}$/.test(body.sourceBlob)) throw new Error('Invalid source blob');
      const source = await azure.read(azure.container(body.source).getBlockBlobClient(body.sourceBlob));
      if (source.value.name !== body.name) throw new Error('Source metadata name mismatch');
      const jobId = randomUUID();
      const groupName = `diode-job-${jobId}`;
      job = {
        jobId, groupName, source: body.source, target: body.target, name: body.name,
        sourceBlob: body.sourceBlob, sourceEtag: source.etag, sourceCiphertextSha256: sha256(source.bytes),
        rules: structuredClone(rules), approvedAt: new Date().toISOString()
      };
      const proof = await signTicket(job, config.keys.regulator.kid, config.maa);
      // Durable, signed approval precedes ARM dispatch; the worker accepts only its own ticket.
      await azure.write(azure.container('regulator', 'jobs').getBlockBlobClient(`${jobId}.json`), { ticket: job, proof });
      await audit({ event: 'transfer-approved', ...job });
      pending.set(jobId, job);
      const worker = structuredClone(config.workerTemplate);
      worker.properties.containers[0].properties.environmentVariables.find(env => env.name === 'DIODE_JOB_ID').value = jobId;
      await azure.arm('PUT', `${config.regulatorGroupId}/providers/Microsoft.ContainerInstance/containerGroups/${groupName}`, worker);
      return { status: 'dispatched', ...job };
    } catch (error) {
      await audit({ event: job ? 'dispatch-failed' : 'transfer-blocked', jobId: job?.jobId,
        source: body.source, target: body.target, name: body.name, reason: error.message, workerCreated: false });
      throw error;
    }
  }
  async function collect() {
    await exclusive(async () => {
      for (const [jobId, job] of pending) {
        const blob = azure.container('regulator', 'receipts').getBlockBlobClient(`${jobId}.json`);
        if (!await blob.exists()) continue;
        const evidence = (await azure.read(blob)).value;
        const record = await verifyEvidence(evidence, config.maa, config.workerPolicyHash, jobId);
        if (record.source !== job.source || record.target !== job.target || record.name !== job.name ||
            record.rulesRevision !== job.rules.revision ||
            !['transfer-completed', 'transfer-rejected'].includes(record.event)) {
          throw new Error('Receipt does not match approved job');
        }
        const completed = azure.container('regulator', 'completed').getBlockBlobClient(`${jobId}.json`);
        if (!await completed.exists()) {
          await audit({ event: 'worker-receipt-verified', jobId, workerEvidence: evidence });
          await azure.write(completed, evidence);
        }
        await azure.arm('DELETE', `${config.regulatorGroupId}/providers/Microsoft.ContainerInstance/containerGroups/${job.groupName}`);
        pending.delete(jobId);
      }
    });
  }
  async function body(req) {
    const parts = [];
    let size = 0;
    for await (const part of req) {
      size += part.length;
      if (size > 8 * 1024 * 1024) throw new Error('Request exceeds 8 MiB');
      parts.push(part);
    }
    try { return JSON.parse(Buffer.concat(parts).toString()); }
    catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      throw new SyntaxError('Invalid JSON request');
    }
  }
  function respond(res, status, value) {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(value));
  }
  const server = https.createServer({ key: tlsKey, cert: Buffer.from(config.tls[role].cert, 'base64'),
    minVersion: 'TLSv1.2', requestTimeout: 45000, headersTimeout: 15000 }, async (req, res) => {
    const url = new URL(req.url, config.urls[role]);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Strict-Transport-Security', 'max-age=31536000');
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    try {
      if (req.method === 'GET' && url.pathname === '/healthz') return respond(res, 200, { state: 'attested', role });
      if (req.method === 'GET' && ['/', '/app.js', '/style.css'].includes(url.pathname)) {
        const name = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
        const content = await readFile(new URL(`../public/${name}`, import.meta.url));
        res.writeHead(200, { 'Content-Type': name.endsWith('html') ? 'text/html' : name.endsWith('js') ? 'text/javascript' : 'text/css' });
        return res.end(content);
      }
      if (req.method !== 'GET' && req.headers.origin !== config.urls[role]) return respond(res, 403, { error: 'Origin rejected' });
      if (req.method === 'POST' && url.pathname === '/api/login') {
        const remote = req.socket.remoteAddress;
        const failure = failures.get(remote);
        if (failure && failure.until > Date.now() && failure.count >= 5) return respond(res, 429, { error: 'Too many failed logins; wait 5 minutes' });
        const credentials = await body(req);
        if (credentials.username !== config.auth[role].username || !checkPassword(credentials.password, config.auth[role].hash)) {
          const count = failure?.until > Date.now() ? failure.count + 1 : 1;
          failures.set(remote, { count, until: Date.now() + 300000 });
          return respond(res, 401, { error: 'Invalid credentials' });
        }
        failures.delete(remote);
        const token = randomBytes(32).toString('base64url');
        sessions.set(token, Date.now() + 30 * 60 * 1000);
        res.setHeader('Set-Cookie', `${cookieName}=${token}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=1800`);
        return respond(res, 200, { role });
      }
      const cookie = new RegExp(`(?:^|;\\s*)${cookieName}=([A-Za-z0-9_-]+)`).exec(req.headers.cookie || '')?.[1];
      if (!cookie || !(sessions.get(cookie) > Date.now())) return respond(res, 401, { error: 'Sign in to this organization' });
      if (req.method === 'POST' && url.pathname === '/api/logout') {
        sessions.delete(cookie);
        res.setHeader('Set-Cookie', `${cookieName}=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
        return respond(res, 200, { loggedOut: true });
      }
      if (isRegulator) {
        const gate = await release(config.keys.regulator.kid, config.maa);
        forget(gate);
      }
      if (req.method === 'GET' && url.pathname === '/api/status') return respond(res, 200, {
        role, organizations: { tailspin: config.accounts.tailspin, contoso: config.accounts.contoso },
        rules: isRegulator ? rules : null, pending: isRegulator ? [...pending.values()] : [],
        security: 'AMD SEV-SNP + MAA + exact-policy SKR; no exec or stdio'
      });
      if (isRegulator) {
        if (req.method === 'POST' && url.pathname === '/api/rules') {
          const next = validateRules(await body(req));
          return respond(res, 200, await exclusive(async () => {
            if (next.revision !== rules.revision + 1) throw new Error('Rule revision conflict');
            await audit({ event: 'rules-updated', rules: next });
            await rulesBlob.uploadData(Buffer.from(canonical(next)), { blobHTTPHeaders: { blobContentType: 'application/json' } });
            rules = next;
            return rules;
          }));
        }
        if (req.method === 'POST' && url.pathname === '/api/transfers') return respond(res, 202, await exclusive(() => body(req).then(approve)));
        if (req.method === 'GET' && url.pathname === '/api/files') {
          if (!['tailspin', 'contoso'].includes(url.searchParams.get('org'))) throw new Error('Invalid organization');
          const files = [];
          for await (const blob of azure.container(url.searchParams.get('org')).listBlobsFlat()) files.push({ name: blob.name });
          return respond(res, 200, files);
        }
        if (req.method === 'GET' && url.pathname === '/api/audit') {
          const bytes = await auditBlob.downloadToBuffer();
          return respond(res, 200, bytes.toString().trim().split('\n').filter(Boolean).map(line => JSON.parse(line)));
        }
        if (req.method === 'GET' && url.pathname.startsWith('/api/receipt/')) {
          const jobId = url.pathname.slice('/api/receipt/'.length);
          if (!/^[0-9a-f-]{36}$/.test(jobId)) throw new Error('Invalid job ID');
          const completed = azure.container('regulator', 'completed').getBlockBlobClient(`${jobId}.json`);
          if (!await completed.exists()) return respond(res, 202, { state: 'pending' });
          return respond(res, 200, (await azure.read(completed)).value);
        }
      } else {
        if (req.method === 'GET' && url.pathname === '/api/files') {
          const files = [];
          for await (const blob of azure.container(role).listBlobsFlat()) {
            const envelope = (await azure.read(azure.container(role).getBlockBlobClient(blob.name))).value;
            files.push({ blob: blob.name, name: envelope.name, keyId: envelope.keyId, ciphertext: envelope.ciphertext });
          }
          return respond(res, 200, files);
        }
        if (req.method === 'POST' && url.pathname === '/api/upload') {
          const upload = await body(req);
          const name = filename(upload.name);
          const bytes = Buffer.from(upload.data, 'base64');
          try {
            const jwk = await release(config.keys[role].kid, config.maa);
            forget(jwk);
            const envelope = encrypt(bytes, name, config.keys[role]);
            const blob = `${randomUUID()}-${name}.sealed.json`;
            await azure.write(azure.container(role).getBlockBlobClient(blob), envelope);
            return respond(res, 201, { blob, name, ciphertextSha256: sha256(Buffer.from(canonical(envelope))) });
          } finally { bytes.fill(0); }
        }
        if (req.method === 'POST' && url.pathname === '/api/decrypt') {
          const input = await body(req);
          if (typeof input.blob !== 'string' || !/^[A-Za-z0-9_.-]{1,180}$/.test(input.blob)) throw new Error('Invalid blob');
          const envelope = (await azure.read(azure.container(role).getBlockBlobClient(input.blob))).value;
          const jwk = await release(config.keys[role].kid, config.maa);
          let bytes;
          try {
            bytes = decrypt(envelope, jwk, config.keys[role].kid);
            return respond(res, 200, { name: envelope.name, data: bytes.toString('base64'), sha256: sha256(bytes) });
          } finally { forget(jwk); bytes?.fill(0); }
        }
      }
      return respond(res, 404, { error: 'No such operation for this organization' });
    } catch (error) {
      console.error(JSON.stringify({ event: 'request-failed', role, path: url.pathname, reason: error.message }));
      if (!res.headersSent) respond(res, 400, { error: error.message });
      else res.destroy();
    }
  });
  server.listen(8443, '0.0.0.0');
  setInterval(() => {
    for (const [session, expiry] of sessions) if (expiry <= Date.now()) sessions.delete(session);
    for (const [remote, failure] of failures) if (failure.until <= Date.now()) failures.delete(remote);
    if (isRegulator && !busy) collect().catch(error => console.error(JSON.stringify({ event: 'receipt-collection-failed', reason: error.message })));
  }, 5000).unref();
}
