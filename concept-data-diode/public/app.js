const $ = id => document.getElementById(id);
async function api(path, value) {
  const response = await fetch(path, value === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(value)
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || `HTTP ${response.status}`);
  return result;
}
function action(fn) {
  return async event => {
    event?.preventDefault();
    const button = event?.submitter || (event?.target.tagName === 'BUTTON' ? event.target : null);
    if (button) button.disabled = true;
    try { await fn(event); }
    catch (error) { $('message').textContent = error.message; }
    finally { if (button) button.disabled = false; }
  };
}
const pretty = value => JSON.stringify(value, null, 2);
async function refresh() {
  const state = await api('/api/status');
  $('login').hidden = true; $('workspace').hidden = false;
  $('title').textContent = { tailspin: 'Tailspin Toys | Design IP', contoso: 'Contoso | Manufacturing', regulator: 'Regulator | Attested Transfer Control' }[state.role];
  $('security').textContent = state.security;
  $('accounts').textContent = pretty(state.organizations);
  $('regulator-panel').hidden = state.role !== 'regulator';
  $('org-panel').hidden = state.role === 'regulator';
  if (state.role === 'regulator') {
    $('rules').value = pretty(state.rules);
    $('pending').textContent = pretty(state.pending);
  } else {
    const files = await api('/api/files');
    $('files').replaceChildren();
    for (const file of files) {
      const item = document.createElement('div'); item.className = 'file';
      const heading = document.createElement('p'); heading.textContent = `${file.name} | ${file.blob}`;
      const button = document.createElement('button'); button.textContent = 'Attest, decrypt and preview';
      button.addEventListener('click', action(async () => {
        $('preview').replaceChildren();
        const result = await api('/api/decrypt', { blob: file.blob });
        const bytes = Uint8Array.from(atob(result.data), char => char.charCodeAt(0));
        $('preview').textContent = `${result.name}\nSHA-256: ${result.sha256}\n\n${/\.(json|txt)$/i.test(result.name) ? new TextDecoder().decode(bytes.subarray(0, 100000)) : '[Binary file decrypted. No active-content rendering.]'}`;
        const download = document.createElement('button'); download.textContent = 'Download decrypted file';
        download.addEventListener('click', () => {
          const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
          const link = document.createElement('a'); link.href = url; link.download = result.name;
          link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
        });
        $('preview').append(document.createElement('br'), download);
      }));
      item.append(heading, button); $('files').append(item);
    }
  }
}
$('login-form').addEventListener('submit', action(async event => {
  await api('/api/login', Object.fromEntries(new FormData(event.target)));
  $('login-form').reset(); $('message').textContent = 'Signed in.'; await refresh();
}));
$('refresh').addEventListener('click', action(refresh));
$('logout').addEventListener('click', action(async () => { await api('/api/logout', {}); location.reload(); }));
$('upload-form').addEventListener('submit', action(async event => {
  const file = new FormData(event.target).get('file');
  if (file.size > 5 * 1024 * 1024) throw new Error('Maximum file size: 5 MiB');
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = ''; for (const byte of bytes) binary += String.fromCharCode(byte);
  const result = await api('/api/upload', { name: file.name, data: btoa(binary) });
  $('message').textContent = `Encrypted upload: ${result.blob}`; await refresh();
}));
$('save-rules').addEventListener('click', action(async () => {
  const rules = JSON.parse($('rules').value); rules.revision++;
  await api('/api/rules', rules); $('message').textContent = 'New rules saved. Existing approvals retain their recorded rule revision.'; await refresh();
}));
$('transfer-form').addEventListener('submit', action(async event => {
  const result = await api('/api/transfers', Object.fromEntries(new FormData(event.target)));
  $('message').textContent = `Sealed worker dispatched: ${result.jobId}`; await refresh();
}));
$('inventory').addEventListener('click', action(async () => {
  const result = {};
  for (const org of ['tailspin', 'contoso']) result[org] = await api(`/api/files?org=${org}`);
  $('inventory-data').textContent = pretty(result);
}));
$('audit').addEventListener('click', action(async () => { $('audit-data').textContent = pretty(await api('/api/audit')); }));
refresh().catch(error => { $('message').textContent = error.message; });
