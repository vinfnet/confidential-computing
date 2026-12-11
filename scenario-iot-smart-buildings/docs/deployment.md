# Deployment guide

## Scope and prerequisites

Everything is deployed into the **currently selected, existing RnD Azure subscription**. The deployment does not create subscriptions, Microsoft Entra tenants/directories or management groups. A workload managed identity is created as an ordinary Azure resource; no directory-wide application registration or administrative grant is requested.

Required locally:

- Azure CLI, already signed in to the intended subscription.
- Node.js 22 or later, npm.
- Read/deploy permissions for Compute, Network, Container Instances, Container Registry, Attestation, Managed Identity and Key Vault in a new resource group.
- Permission to create a Premium Key Vault with the documented workload access policy.
- DCASv5 regional quota for `Standard_DC4as_v5`, plus confidential ACI capacity.
- Outbound HTTPS from this machine to Azure APIs.

Docker is **not** required locally. Images and CCE policies are built on the newly created CVM. This also avoids changing a shared developer machine's Docker or Azure CLI installation.

The deployed Linux VM downloads its packages, public SQL image and pinned attestation tools from their upstream sources. Provisioning depends on those endpoints being reachable.

## Check the selected subscription

```powershell
az account show --query "{name:name,id:id,tenantId:tenantId}" -o json
az vm list-usage --location westeurope --query "[?name.value=='standardDCASv5Family']" -o json
```

If needed, select an **existing** RnD subscription with `az account set --subscription <existing-id>` before running the demo.

Once state exists, the tooling refuses to operate against a different subscription or a resource group whose scenario/deployment tags do not match.

## Deploy and verify

From the sample directory:

```powershell
npm ci --ignore-scripts
npm test
npm run deploy
npm run verify
```

The deploy command creates a random deployment suffix, saves non-secret state under `.generated/`, and prints:

```text
Dashboard: https://iot-smart-<suffix>.<region>.cloudapp.azure.com
```

Open that address. No account or password is required for either dashboard or read-only Admin tab.

Deployment waits for Azure resource readiness; image building and policy generation run through Azure VM Run Command. Failed commands retain their resources and provide diagnostic errors. Do not rerun repeatedly while a previous command is still running.

## Resumable phases

```powershell
node infra\deploy.mjs foundation
node infra\deploy.mjs prepare
node infra\deploy.mjs workload
node infra\verify.mjs
```

| Phase | Result |
|---|---|
| `foundation` | Tagged resource group, managed identity, private registry, vault, attestation provider, VNet/DNS/NSG/NAT/public IPs and confidential VM |
| `prepare` | SQL, TLS material, device simulator, evidence service, web gateway, cloud-only credentials and encrypted runtime envelope |
| `workload` | Updated source, immutable image digests, CLI-generated CCE policy, exact key-release policy, private confidential ACI and final DNS |
| `verify` | Live end-to-end checks, genuine exec-denial evidence and saved validation report |

First creation can use another supported region:

```powershell
$env:AZURE_LOCATION = 'westeurope'
npm run deploy
```

The selected region is recorded and does not silently change when resuming.

## Generated files and secrets

`.generated/deployment.json` holds resource IDs, public configuration, public key, immutable image digests, CCE measurement and an **encrypted** runtime envelope. Generated ARM inputs contain no SQL password or TLS private key in plaintext.

Encrypted envelope and policy artifacts are copied from the VM through bounded Run Command output chunks; the deployment does not require public artifact storage or storage-account SAS access.

The CVM persists its secrets in root-restricted files under `/etc/iot/` so services can restart. These are cloud guest files, not plaintext secret files on the developer machine. The simulator's private configuration is readable only by its own service group. The public gateway's configuration contains only a CA and TEE URL.

Registry authentication is obtained only in deployment-process memory and is supplied to the cloud build and ACI deployment. It is not saved in local deployment state. Do not add verbose tracing that prints credentials.

## Expected live verification

The verifier requires all of the following:

1. Private ACI with Confidential SKU, approved no-exec/no-stdio policy and digest-pinned images.
2. Database VM with ConfidentialVM, Secure Boot and vTPM.
3. An actual `/bin/sh` exec attempt rejected by the guest's CCE policy after ARM authorizes the attempt.
4. Two public HTTPS snapshots whose timestamps, sensor-event counters and SQL row counts advance.
5. Four floors, 24 rooms and numeric temperature readings.
6. Both hardware-evidence checks verified, with expected ACI policy match.
7. No raw identifiers or credential fields in public responses.
8. No public raw/ingestion route or mutation endpoint.
9. Public SQL port unreachable.
10. An independent SQL query confirming persisted snapshots contain no badge IDs or SQL secrets.
11. The SKR sidecar port is unreachable from outside its container group, including from the database subnet.

The timestamped report is saved as `.generated/verification.json`. A network timeout, denied ARM permission or unavailable attestation token is not accepted as successful hardware isolation.

## Cleanup

See [operations](operations.md#cleanup). Costs continue until the tagged resource group has been deleted. Premium Key Vault soft-delete and purge protection remain enabled after cleanup.
