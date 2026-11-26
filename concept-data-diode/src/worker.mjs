import { Azure } from './azure.mjs';
import { attestedSigner, release, verifyTicket } from './attestation.mjs';
import { transfer } from './transfer.mjs';

export async function runWorker(config) {
  const azure = new Azure(config);
  const jobId = process.env.DIODE_JOB_ID;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(jobId)) throw new Error('Invalid job ID');
  const job = (await azure.read(azure.container('regulator', 'jobs').getBlockBlobClient(`${jobId}.json`))).value;
  const ticket = await verifyTicket(job.proof, config.keys.regulator);
  if (ticket.jobId !== jobId) throw new Error('Signed ticket does not match this isolated worker');
  const signer = await attestedSigner(config.maa, ticket.jobId);
  const record = await transfer(ticket, {
    readSource: task => azure.read(azure.container(task.source).getBlockBlobClient(task.sourceBlob), task.sourceEtag),
    releaseSource: org => release(config.keys[org].kid, config.maa),
    keyId: org => config.keys[org].kid,
    publicKey: org => config.keys[org],
    writeTarget: (org, name, value) => azure.write(azure.container(org).getBlockBlobClient(name), value)
  });
  const evidence = await signer.sign(record);
  await azure.write(azure.container('regulator', 'receipts').getBlockBlobClient(`${ticket.jobId}.json`), evidence);
  if (record.event !== 'transfer-completed') console.error(JSON.stringify({ event: record.event, reason: record.reason }));
}
