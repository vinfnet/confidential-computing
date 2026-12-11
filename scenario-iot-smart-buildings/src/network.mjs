import https from 'node:https';

export function requestJson(url, { method = 'GET', body, headers = {}, ca, timeout = 15000 } = {}) {
  return new Promise((resolve, reject) => {
    const request = https.request(url, { method, ca, timeout,
      headers: { ...headers, ...(body ? { 'Content-Type': 'application/json' } : {}) } }, response => {
      let data = '';
      response.setEncoding('utf8');
      response.on('data', chunk => {
        data += chunk;
        if (data.length > 2000000) request.destroy(new Error('Dependency response too large'));
      });
      response.on('end', () => {
        if (response.statusCode < 200 || response.statusCode >= 300) {
          reject(new Error(`Dependency ${new URL(url).pathname}: HTTP ${response.statusCode}`));
          return;
        }
        try { resolve(JSON.parse(data)); } catch { reject(new Error('Dependency returned invalid JSON')); }
      });
    });
    request.on('timeout', () => request.destroy(new Error('Dependency timed out')));
    request.on('error', reject);
    request.end(body ? JSON.stringify(body) : undefined);
  });
}

export async function readJson(request, maxBytes = 65536) {
  if (!/^application\/json(?:;|$)/i.test(request.headers['content-type'] || '')) {
    const error = new Error('Content-Type must be application/json'); error.status = 415; throw error;
  }
  const chunks = [];
  let bytes = 0;
  for await (const chunk of request) {
    bytes += chunk.length;
    if (bytes > maxBytes) { const error = new Error('Payload too large'); error.status = 413; throw error; }
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { const error = new Error('Invalid JSON'); error.status = 400; throw error; }
}
export function sendJson(response, status, value) {
  response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff' });
  response.end(JSON.stringify(value));
}
