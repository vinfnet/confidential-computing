import assert from 'node:assert/strict';
import { cli } from '../infra/cli.mjs';

export async function verifyExecDenied(config, org) {
  const token = JSON.parse(cli(['account', 'get-access-token', '--resource', 'https://management.azure.com/', '-o', 'json'])).accessToken;
  const id = `${config.resources[org].groupId}/providers/Microsoft.ContainerInstance/containerGroups/diode-${org}-${config.suffix}`;
  const response = await fetch(`https://management.azure.com${id}/containers/diode-app/exec?api-version=2026-07-01`, {
    method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ command: '/bin/true', terminalSize: { rows: 10, cols: 40 } }),
    signal: AbortSignal.timeout(30000)
  });
  assert.equal(response.status, 200, 'Exec test requires ARM authorization; an ARM 403 is not proof of guest denial');
  const handshake = await response.json();
  const denied = await new Promise((resolve, reject) => {
    const socket = new WebSocket(handshake.webSocketUri);
    let text = '';
    let pending = Promise.resolve();
    const timer = setTimeout(() => { socket.close(); reject(new Error('Guest exec denial not observed within 30 seconds')); }, 30000);
    socket.addEventListener('open', () => { socket.send(handshake.password); handshake.password = undefined; });
    socket.addEventListener('message', event => {
      pending = pending.then(async () => {
        text += typeof event.data === 'string' ? event.data : await event.data.text();
        if (text.length > 1024 * 1024) throw new Error('Unexpectedly large exec response');
        if (/exec in container denied due to policy/i.test(text)) {
          clearTimeout(timer); socket.close(); resolve(true);
        }
      }).catch(error => { clearTimeout(timer); socket.close(); reject(error); });
    });
    socket.addEventListener('error', () => { clearTimeout(timer); reject(new Error('Exec WebSocket connection failed')); });
    socket.addEventListener('close', async event => {
      await pending;
      clearTimeout(timer);
      if (!/exec in container denied due to policy/i.test(text)) {
        const flags = ['denied', 'policy', 'exec', 'Forbidden', 'Unauthorized', 'not running'].filter(word => text.includes(word) || event.reason.includes(word));
        reject(new Error(`Exec closed without explicit guest policy denial: code ${event.code}, bytes ${text.length}, flags ${flags.join(',')}`));
      }
    });
  });
  return { org, armAuthorized: true, guestExecDenied: denied, command: '/bin/true' };
}
