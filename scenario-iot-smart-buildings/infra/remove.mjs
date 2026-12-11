import { arm, assertOwner, load } from './azure.mjs';

const config = await load();
await assertOwner(config);
if (process.argv[2] !== '--confirm' || process.argv[3] !== config.resourceGroup) {
  throw new Error(`To remove ONLY this tagged demo group, run: npm run remove -- --confirm ${config.resourceGroup}`);
}
await arm('DELETE', config.groupId, '2024-03-01');
console.log(`Deletion requested for ${config.resourceGroup}. Key Vault soft-delete and purge protection remain in force.`);
