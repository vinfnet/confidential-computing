import http from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { requestJson, sendJson } from './network.mjs';
import { Simulation } from './simulation.mjs';

const role = process.argv[2];
const config = JSON.parse(await readFile(process.env.IOT_CONFIG, 'utf8'));
if (role === 'simulator') {
  const simulation = new Simulation();
  async function cycle() {
    try {
      await requestJson(`${config.teeUrl}/ingest`, { method: 'POST', ca: config.ca,
        headers: { Authorization: `Bearer ${config.ingestToken}` }, body: simulation.next() });
    } catch (error) { console.error(JSON.stringify({ event: 'sensor-delivery-failed', reason: error.message })); }
    setTimeout(cycle, 3000);
  }
  await cycle();
} else if (role === 'web') {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../public');
  const files = new Map([
    ['/', ['index.html', 'text/html; charset=utf-8']],
    ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
    ['/styles.css', ['styles.css', 'text/css; charset=utf-8']]
  ]);
  const server = http.createServer(async (request, response) => {
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.setHeader('Referrer-Policy', 'no-referrer');
    response.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
    try {
      if (request.method !== 'GET') { sendJson(response, 405, { error: 'Read-only dashboard' }); return; }
      if (['/api/stats', '/api/admin'].includes(request.url)) {
        sendJson(response, 200, await requestJson(`${config.teeUrl}${request.url}`, { ca: config.ca }));
      } else if (files.has(request.url)) {
        const [filename, type] = files.get(request.url);
        response.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-cache' });
        response.end(await readFile(path.join(root, filename)));
      } else { sendJson(response, 404, { error: 'Not found' }); }
    } catch (error) {
      console.error(JSON.stringify({ event: 'web-upstream-failed', reason: error.message }));
      if (!response.headersSent) sendJson(response, 503, { error: 'Confidential insights service is unavailable. No replacement data is shown.' });
      else response.destroy();
    }
  });
  server.requestTimeout = 15000;
  server.listen(8088, '127.0.0.1');
} else throw new Error('Expected web or simulator role');
