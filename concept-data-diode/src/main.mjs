import { decrypt, forget } from './crypto.mjs';
import { attestedSigner, release } from './attestation.mjs';
import { runWorker } from './worker.mjs';
import { startWeb } from './web.mjs';

const config = JSON.parse(process.env.DIODE_CONFIG);
const role = process.env.DIODE_ROLE;
if (!['tailspin', 'contoso', 'regulator', 'worker'].includes(role)) throw new Error('Invalid runtime role');
for (let attempt = 0; ; attempt++) {
  try {
    await attestedSigner(config.maa, role);
    break;
  } catch (error) {
    console.error(JSON.stringify({ event: 'startup-attestation-failed', attempt, reason: error.message }));
    if (attempt === 11) {
      const code = error.message.startsWith('Attestation claims') ? 42 :
        error.message.startsWith('Attestation does not bind') ? 43 :
        error.message.startsWith('Attestation/SKR') ? 44 :
        error.code?.startsWith('ERR_J') ? 45 : 46;
      process.exit(code);
    }
    await new Promise(resolve => setTimeout(resolve, 5000));
  }
}
if (role === 'worker') {
  await runWorker(config);
} else {
  const jwk = await release(config.keys[role].kid, config.maa);
  let key;
  try {
    key = decrypt(config.tls[role].envelope, jwk, config.keys[role].kid);
    await startWeb(config, role, key);
  } finally { forget(jwk); key?.fill(0); }
}
