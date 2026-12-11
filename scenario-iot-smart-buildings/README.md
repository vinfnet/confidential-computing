# Contoso Meridian: confidential smart buildings

A working, synthetic IoT demonstrator inspired by the [Microsoft Learn smart-building topology](https://learn.microsoft.com/azure/confidential-computing/use-cases-scenarios#protecting-privacy-with-iot-and-smart-building-solutions).

Contoso facilities management sees room occupancy, temperatures and department-level statistics across a four-floor office, **not names, badge identifiers or individual movement histories**. Processing runs in confidential Azure Container Instances (ACI); aggregate snapshots are stored in SQL Server on an AMD SEV-SNP confidential VM (CVM).

The public HTTPS dashboard requires **no sign-in**. Its Admin tab is a read-only evidence display, not an administrative control plane.

## What the demo includes

- Four selectable floors, 24 rooms, animated department-coloured aggregate markers and live temperature overlays.
- 180 synthetic staff moving between rooms and floors; temperature, motion and badge-device simulation.
- A new input batch approximately every three seconds, continuously processed and persisted in real SQL Server.
- A data-journey view explaining the privacy boundary.
- Microsoft Azure Attestation claims for both the ACI TEE and SQL CVM, verified cryptographically on the server.
- A measured CCE policy denying exec, stdio, runtime logging and stack dumps.
- An actual Azure-authorized `/bin/sh` attempt used to verify guest-policy enforcement.
- SQL credentials generated **on the CVM**, encrypted into a runtime envelope, and decrypted only inside the policy-approved ACI through Azure Key Vault Secure Key Release.
- Public management APIs containing aggregates only; private ingestion and SQL endpoints.

### Deliberate topology changes

1. **Direct ingestion, not IoT Central.** This implementation uses the fallback permitted in the request. It does not create an IoT Central application or imply that service was deployed. The simulator makes authenticated, TLS-protected calls directly to private ACI.
2. **SQL Server Developer on a confidential VM, not Azure SQL Always Encrypted.** This is a different trust model: a CVM protects against the host/hypervisor, but an authorized **guest or database administrator remains trusted**. The UI and documentation explicitly disclose this.
3. **A cost-conscious shared CVM.** SQL, the synthetic device simulator, the public reverse proxy and a read-only hardware-evidence service share the CVM as separate processes/OS users. The ACI processor remains a separate hardware-isolated workload.

## Quick start

Prerequisites: an existing Azure CLI login, Node.js 22+, and deployment permissions in an **existing RnD subscription**. No subscription, Microsoft Entra tenant or management group is created. Workload managed identities are Azure resources in that existing subscription.

From this directory:

```powershell
az account show --query "{name:name,id:id}" -o json
npm ci --ignore-scripts
npm test
npm run deploy
npm run verify
```

The deploy command prints the public HTTPS address. Initial provisioning includes Linux package installation, SQL startup, image building and CCE-policy measurement; allow sufficient time for Azure operations and certificate issuance.

**Costs continue until resources are removed.** This deploys a DC4as_v5 CVM, confidential ACI, NAT gateway, public IPs, a private container registry, a Premium Key Vault and an attestation provider. This is a demonstrator, not a production-ready anonymous building-monitoring product.

## Documentation

| Guide | Contents |
|---|---|
| [Architecture and privacy](docs/architecture.md) | Components, trust boundaries, threat model, secret flow and topology |
| [Deployment](docs/deployment.md) | Prerequisites, exact commands, resumable phases and configuration |
| [Demo walkthrough](docs/demo-walkthrough.md) | A guided presentation, including security evidence |
| [API reference](docs/api.md) | Public and private routes, payloads, validation and suppression |
| [Operations and troubleshooting](docs/operations.md) | Diagnostics, updates, retention, recovery and cleanup |
| [Deployed instance and validation](docs/live-validation.md) | Live URL, executed checks, results and deployment qualifications |

## Source map

| Location | Responsibility |
|---|---|
| `public/` | Dependency-free dashboard; no credentials or raw-device state |
| `src/building.mjs` | Building layout, strict batch validation and privacy projection |
| `src/simulation.mjs` | Synthetic badge and sensor generation |
| `src/tee.mjs` | Policy-gated startup, hardware verification, ingestion and aggregate API |
| `src/store.mjs` | Encrypted SQL connection and aggregate-only persistence |
| `src/attestation.mjs` | Signature, freshness, hardware, policy, VM and nonce verification |
| `src/envelope.mjs` | Authenticated decryption of the protected runtime envelope |
| `src/host.mjs` | Separate simulator and aggregate-only public gateway roles |
| `infra/` | Azure deployment, cloud bootstrap, verification and scoped cleanup |
| `test/` | Focused privacy, simulation and protection tests |

The policy validator is reused from `../ip-protection-sample/infra/policy.mjs`; run this sample within the repository.

## Important privacy and security limits

All data is synthetic. Department counts of one to four are suppressed, but exact room occupancy and repeated aggregates can still permit inference in a real building. Animated markers are illustrations, not released individual trajectories. No differential-privacy or legal-compliance guarantee is made.

Attestation proves particular hardware/configuration claims, not application correctness. The deployment operator controls infrastructure and the key-release policy; separation of duties and independently controlled release-policy ownership are production requirements.

Never put real staff information into this demonstrator. Do not add a raw-data API or publish credentials to make a demonstration easier.
