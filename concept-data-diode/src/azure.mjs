import { ManagedIdentityCredential } from '@azure/identity';
import { BlobServiceClient } from '@azure/storage-blob';
import { maxBytes } from './crypto.mjs';

export class Azure {
  constructor(config, clientId = process.env.AZURE_CLIENT_ID) {
    this.config = config;
    this.credential = new ManagedIdentityCredential({ clientId });
  }
  blobs(account) {
    if (!Object.values(this.config.accounts).includes(account)) throw new Error('Unregistered storage account');
    return new BlobServiceClient(`https://${account}.blob.core.windows.net`, this.credential);
  }
  container(org, name = 'files') { return this.blobs(this.config.accounts[org]).getContainerClient(name); }
  async read(blob, etag) {
    const properties = await blob.getProperties();
    if (properties.contentLength > 2 * maxBytes) throw new Error('Stored object exceeds limit');
    const data = await blob.downloadToBuffer(0, undefined, { conditions: { ifMatch: etag || properties.etag } });
    return { value: JSON.parse(data.toString()), etag: properties.etag, bytes: data };
  }
  async write(blob, value) {
    await blob.uploadData(Buffer.from(JSON.stringify(value)), {
      conditions: { ifNoneMatch: '*' }, blobHTTPHeaders: { blobContentType: 'application/json' }
    });
  }
  async arm(method, id, body) {
    if (!id.startsWith(this.config.regulatorGroupId + '/providers/Microsoft.ContainerInstance/containerGroups/diode-')) {
      throw new Error('ARM target outside regulator worker scope');
    }
    const token = await this.credential.getToken('https://management.azure.com/.default');
    const response = await fetch(`https://management.azure.com${id}?api-version=2026-07-01`, {
      method, headers: { Authorization: `Bearer ${token.token}`, 'Content-Type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(90000)
    });
    if (!response.ok) throw new Error(`Worker ARM ${method}: HTTP ${response.status}: ${(await response.text()).slice(0, 500)}`);
    return method === 'DELETE' || response.status === 204 ? {} : response.json();
  }
}
