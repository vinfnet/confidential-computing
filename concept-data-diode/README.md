# Regulator-controlled data transfer with confidential containers

Tailspin Toys owns toy designs and blueprint IP. Contoso manufactures toys for
Tailspin. A regulator independently operates the rules engine and every transfer
worker, controlling what can move between the two organizations.

**Share approved files without opening up each other's systems.** The regulator
owns and manages the confidential Azure Container Instances (**C-ACI**) that
handle transfers. Its operator portal controls the rules and sees audit
evidence, but has no file-content preview or decryption interface.

**This is a bidirectional, application-layer policy gateway, not a physical
one-way data diode.** It simulates three organizations in three resource groups
in one subscription/tenant. It is a concept lab, not a certified cross-domain
solution. Use synthetic toy data only.

## Watch the demo

**2 minutes 40 seconds, full HD, with natural narration.** The final video uses
Aptos throughout and explicitly shows regulator ownership, temporary C-ACI
creation, attestation, protected file processing and worker deletion.

https://github.com/user-attachments/assets/260d5538-654e-4d31-91db-0df57f139709

[![Play the demo: regulator-owned C-ACI workers protect file sharing between Tailspin Toys and Contoso](docs/media/data-diode-poster.png)](docs/media/data-diode-walkthrough.mp4)

[Open or download the MP4](docs/media/data-diode-walkthrough.mp4) |
[Narration transcript](docs/media/data-diode-walkthrough.txt) |
[Video provenance and SHA-256](docs/media/video-provenance.json)

If GitHub requires sign-in for the inline attachment, select the poster or MP4
link to open the versioned repository copy instead.

The video is a simplified animation based on the verified deployment, **not a
live portal recording or live worker telemetry**. It illustrates the trust
boundary: approved code processes plaintext inside protected memory; regulator
operators do not receive a plaintext viewer. Infrastructure administrators who
can change permissions or release policies remain trusted.

## What the solution does

| Participant | Owns and controls | Cannot do through its portal |
|---|---|---|
| Tailspin Toys | Its encrypted design files and organization key | Read Contoso's storage or use Contoso's key |
| Contoso | Its encrypted manufacturing files and organization key | Read Tailspin's storage or use Tailspin's key |
| Independent regulator | Rules engine, directional allowlists, C-ACI worker lifecycle and audit | Preview or decrypt file contents as an operator |

The regulator-owned **worker identity**, unlike the regulator's operator
interface, can obtain both organizations' keys through attestation-gated secure
key release. This is how approved code decrypts the source and produces a copy
encrypted for the recipient without sharing organization keys between partners.

### One approved file, one temporary C-ACI worker

1. **Upload encrypted.** An organization's attested portal encrypts the file
   under its own key before storing it.
2. **Apply the rules.** The regulator assesses file type, source, destination and
   direction. A blocked extension creates no worker and no destination file.
3. **Create and attest.** The regulator creates a new sealed C-ACI worker for
   that approved job. Exact measured-code policies gate key release and deny
   interactive guest access.
4. **Decrypt, examine, re-encrypt, transfer.** Inside protected memory, the
   worker decrypts with the source key, checks actual file contents against the
   allowed type, and re-encrypts an approved file with the recipient's key.
   A disguised PDF named `.jpg` is rejected before any target write.
5. **Verify the receipt; delete the worker.** The regulator verifies the signed,
   attestation-bound receipt, records hashes and outcome, and removes the entire
   C-ACI group. The source copy and durable audit evidence remain.

| Protection | How it is provided |
|---|---|
| **At rest** | AES-256-GCM file envelopes in Blob Storage; organization data keys are wrapped by RSA-HSM keys |
| **In transit** | HTTPS/TLS to portals, storage, attestation and key-release endpoints; the firewall preserves application TLS |
| **In use** | AMD SEV-SNP hardware-protected, encrypted memory in C-ACI, attestation and exact-code key-release policies |

Plaintext is processed in memory, not persisted to worker disks or application
logs. Authorized source and recipient users can preview their own plaintext
through their respective attested portals; the regulator's operator portal
cannot. [Security model](#security-model) and [operational limits](#operations-and-limits)
describe the administrative, inspection and audit guarantees precisely.

## Deployment status

The lab was deployed in West Europe in the three requested resource groups.
The recorded hosted validation on **2026-11-25** passed **13 hosted checks**;
**15 local tests** also passed on Windows and Linux. These cover transfers in
both directions, blocked/disguised files, key isolation and revocation, signed
receipts and actual guest-exec denial. These are historical validation results,
not a promise of an always-available shared instance. Deploy your own lab and
use its generated endpoints. Temporary elevation used for deployment and
narration was released.

Deployment requires Azure permission to create scoped role assignments.
An active **Contributor** role is insufficient; an authorized administrator must
activate or provide the appropriate access. No unapproved privilege escalation,
standard-container fallback, unconditional key release, shared storage keys or
plaintext local credentials are used.

See [validation status](docs/validation.md) for what was actually executed, not
just what the sample is designed to do.

## Data flow diagram

```mermaid
flowchart TB
  subgraph T["sgall-diode-exp-tailspin — Tailspin Toys"]
    TU["Authorized Tailspin browser"]
    TP["Tailspin C-ACI portal"]
    TS[("Tailspin encrypted Blob files")]
    TK["Tailspin RSA-HSM key"]
    TU <-->|"HTTPS: upload / own-key decrypt"| TP
    TP <-->|"Ciphertext only"| TS
    TK -->|"SKR: Tailspin policy only"| TP
  end
  subgraph R["sgall-diode-regulator — independent regulator"]
    RU["Regulator browser"]
    RA["Regulator-owned C-ACI rules engine"]
    RJ[("Signed approvals — immutable job IDs")]
    RW["Regulator-owned and managed C-ACI<br/>New sealed worker for ONE transfer"]
    RL[("Signed JSONL audit + worker receipts")]
    RK["Regulator RSA-HSM approval / bootstrap key"]
    RU <-->|"HTTPS: allowlist / approval / audit"| RA
    RK -->|"Exact-policy SKR"| RA
    RA -->|"Sign ticket; source ETag + SHA-256"| RJ
    RA -->|"Own and manage: create no-ingress worker"| RW
    RJ -->|"Own job ID; verify regulator signature"| RW
    RW -->|"Attested signer; hashes; step-by-step receipt"| RL
    RL -->|"Verify MAA signature, code measurement, nonce and receipt"| RA
    RA -->|"Append chained audit; delete finished worker"| RL
  end
  subgraph C["sgall-diode-exp-contoso — Contoso manufacturing"]
    CU["Authorized Contoso browser"]
    CP["Contoso C-ACI portal"]
    CS[("Contoso encrypted Blob files")]
    CK["Contoso RSA-HSM key"]
    CU <-->|"HTTPS: upload / own-key decrypt"| CP
    CP <-->|"Ciphertext only"| CS
    CK -->|"SKR: Contoso policy only"| CP
  end
  MAA["Microsoft Azure Attestation — SEV-SNP evidence"]
  MAA -.->|"Attest before HTTPS starts"| TP
  MAA -.->|"Attest before HTTPS starts"| CP
  MAA -.->|"Attest before HTTPS starts"| RA
  MAA -.->|"Bind receipt signing key + nonce + job"| RW
  TK -->|"Regulator worker exact-policy SKR"| RW
  CK -->|"Regulator worker exact-policy SKR"| RW
  TS <-->|"Read source / write re-encrypted target"| RW
  CS <-->|"Read source / write re-encrypted target"| RW
```

Inside the worker: **read ciphertext -> verify approval/hash/ETag -> release
source key -> decrypt -> check actual content/type -> release target key ->
encrypt with target public key -> write target -> sign receipt -> regulator
verifies and records it -> remove worker**. The source is retained; this is a
copy, not a move.

### Network flow

All C-ACI groups use the regulator's delegated private subnet. Storage public
network access remains **Disabled**; three Blob private endpoints and a linked
private DNS zone supply the only data path. Azure Firewall forwards TCP ports
8443 (Tailspin), 8444 (Contoso) and 8445 (regulator) to the appropriate private
C-ACI address on port 8443. It does **not** terminate or inspect TLS; certificates
and plaintext remain in the attested applications and authorized browsers.
All three public URLs share the firewall DNS name but use distinct ports and
distinct role-specific cookies. Origin checks prevent cross-port mutation.

The delegated subnet has an explicit NAT gateway and a route through the
firewall; the firewall subnet also uses NAT for egress. HTTPS application rules
restrict public egress to the configured attestation/vault/registry endpoints.
Blob private endpoint traffic stays inside the VNet. No subscription policy
exemption or public-storage fallback is created.

## Security model

* **Attested startup:** all three HTTPS apps and every worker first obtain and
  verify fresh MAA SEV-SNP evidence. The portals and regulator must then release
  their own bootstrap key and unseal their TLS private key before listening.
  The container itself necessarily boots to obtain evidence; the *web app*
  does not serve requests before that check succeeds.
* **Measured code only:** private ACR images are pinned by digest. `confcom`
  builds CCE policies with no container exec, stdio, elevation, runtime logging
  or stack dumps. The application and SKR sidecar are both measured.
* **Exact-policy key release:** RSA-HSM keys are generated in Premium Key Vault,
  never imported from local private-key files. Release requires SEV-SNP,
  Azure-compliant UVM, non-debug state and an approved CCE SHA-256 measurement.
  Portals can release only their own organization's key. The regulator-owned
  worker identity can release both organization keys, but not the regulator
  signing key. The regulator controls that worker and thereby its cross-org key
  access; it does not expose a key download API.
* **No cross-org decryption:** Tailspin's portal identity has no Contoso key or
  storage grant, and vice versa. Recipient users can decrypt approved received
  data with their own key. This deliberately grants the recipient the approved
  file's plaintext; it is not the separate "manufacture without seeing IP"
  scenario in the neighboring sample.
* **Envelope encryption:** every upload uses a fresh AES-256-GCM key and nonce.
  Its data key is RSA-OAEP-SHA256 wrapped by its organization's versioned HSM
  key. Authenticated metadata binds filename, envelope version and key ID.
  Plaintext is handled in memory, not written to a worker disk or application
  log. Buffer keys and plaintext are cleared when practical; JavaScript cannot
  guarantee erasure of every GC-managed or TLS-library copy.
* **Fresh release on use:** portal decrypt operations require a new SKR
  operation. The regulator refreshes its own release gate on authenticated
  operations. Each transfer releases both source and destination keys. A
  disabled key or failed attestation blocks the corresponding operation.
* **Per-transfer sealing:** each approval creates a new confidential group with
  no public worker ports, from the same approved immutable image. It is not a
  rebuild of application code per file. The only variable policy input is a
  constrained UUIDv4 job ID; all code, commands and endpoint configuration remain
  measured. The worker accepts only a regulator-signed, time-limited ticket
  matching that ID. It processes one file and exits. The regulator removes the
  entire group after receipt verification, including the otherwise-live sidecar.
  `confcom` emits application environment rules as optional; the application
  independently requires its configuration, role and valid job ID and exits if
  any is missing. Missing environment variables never grant a permissive mode.
* **Audit signatures:** MAA does not sign arbitrary log files. Instead a
  worker-generated RSA signing public key, random nonce and job ID are bound
  into MAA's signed runtime claims. The worker signs the receipt with that
  private key. The regulator verifies the MAA issuer/signature, freshness,
  exact worker measurement, nonce, job ID and receipt signature before accepting
  it. Its own entries are also signed with MAA-bound ephemeral keys and chained
  with SHA-256. The worker cannot write the regulator's audit container.
* **Management permissions:** the existing Azure Container Instances Contributor
  role is scoped to the regulator group; identity assignment is scoped to the
  worker identity, and network permissions are scoped to the delegated subnet.
  This tenant reached its custom-role limit. That role includes management
  exec and deployment permissions, but not unrestricted resource Contributor or
  key/RBAC administration. The guest CCE policy independently denies exec.
  ARM group-write alone is not proof that a different workload can obtain keys.
* **Browser security:** separate organization logins, salted scrypt password
  hashes, HttpOnly/Secure/SameSite cookies, origin checks, failed-login
  throttling, HTTPS and restrictive CSP. Lab passwords are stored only in a
  Windows CurrentUser **DPAPI-encrypted** file; never printed by deployment or
  embedded in the CCE policy. Certificate private keys are encrypted locally.

Resource groups and managed identities are not independent tenants. The lab
deployer administrates all three vaults and resource groups. Subscription
administrators can change permissions and mutable release policies; do not claim
protection against every tenant/subscription administrator attack. Production
requires real tenant separation, reviewed identity trust, Entra authentication,
separate administrative boundaries, further network hardening and an independently
managed, locked retention policy.

## Rules and file inspection

The regulator defines directional extension allowlists. Default deny applies to
every other extension. The two storage account registrations come from reviewed
deployment configuration and are visible in the dashboard; arbitrary web-entered
storage URLs are not accepted. Provision and review new account mappings before
regenerating policy, rather than allowing an SSRF/key-exfiltration endpoint.

| Direction | Initial allowed file types |
|---|---|
| Tailspin -> Contoso | PDF, PNG, JPG/JPEG, JSON |
| Contoso -> Tailspin | PDF, JSON |

Files are limited to **5 MiB**. The worker uses `file-type` binary detection,
not a browser-supplied MIME type. JSON must parse as strict UTF-8 JSON. PDF,
JPEG and PNG must match their detected MIME type and terminate with their expected
EOF/EOI/IEND markers. A PDF named `disguised.jpg` is denied *after in-enclave
decryption and before any destination key release or write*.

**Not malware scanning or full document sanitization:** magic/type checks and
terminal markers do not prove that all internal structures are well formed,
that content is harmless, or that a complex polyglot cannot exist. No active
binary content is rendered in the browser. Production needs full format parsing,
content-disarm/reconstruction and malware/DLP scanning inside the approved worker.

Rule edits have optimistic revision checks. An approved ticket captures the
complete rules and revision at approval; later edits affect *new* approvals.
Disable an organization key to stop in-flight decryption rather than assuming a
later rule change retroactively changes an already-signed ticket.

## Deploy

Prerequisites:

* Windows with Node.js 22.16+, npm, Linux Docker Desktop and Azure CLI.
* Docker configured with an OS credential helper (Desktop's `desktop` helper
  works); the deployer refuses plaintext Docker registry credential storage.
* Azure creation permissions plus authorized scoped role-assignment
  permissions. Activate eligible PIM access explicitly, honoring approval/MFA.
* C-ACI quota in the target region (default West Europe), Premium
  Key Vault, private ACR and Microsoft Attestation availability.
* A working `confcom` extension in `.generated/cli-extensions`; use an isolated
  extension directory rather than modifying another user's tools.

From this directory, in PowerShell:

```powershell
npm ci --no-audit --no-fund
npm test
npm run check
$env:AZURE_EXTENSION_DIR = Join-Path (Get-Location) '.generated\cli-extensions'
az extension add --name confcom --yes
node infra\deploy.mjs foundation
node infra\deploy.mjs network
node infra\deploy.mjs deploy
npm run verify
```

Foundation, networking, routing, ingress and C-ACI deployments run ARM `what-if` first. The script refuses
to modify an existing named resource group without the matching deployment tag
or to resume under a different user/subscription.

`foundation-base` intentionally provisions **resources only** when an
administrator is not available. No key release grants, apps or test transfer
success are implied. `deploy` refuses to proceed until `foundation` has actually
completed RBAC. Run the full `foundation` phase again after access is provided.

HTTPS uses short-lived, deployment-specific self-signed certificates. Public
certificates are retained in `.generated`; the verifier explicitly trusts those
exact certificates, validates hostnames and **never disables TLS verification**.
For browser use, verify and explicitly trust the relevant lab public certificate
in a test browser environment. Do not bypass a certificate warning or weaken
machine-wide trust. Deployment URLs are in `.generated/deployment.json`.

To retrieve an organization's password without printing it, use
`readCredentials` from [the CLI helpers](infra/cli.mjs) in a local trusted tool.
It decrypts the DPAPI file only under the Windows user that created it. Treat
any browser password entry/clipboard as sensitive; never publish the credential
file, plaintext or an authenticated recording.

## Demonstration and tests

Run `npm run fixtures` to create five synthetic files in
`.generated/sample-files`, including a one-page PDF and an identical copy
misnamed `disguised.jpg`. The generator checks that the PDF is detected and that
the JPEG disguise is rejected. No real design IP is included.

1. Tailspin uploads `toy-blueprint.json` through its portal.
2. The regulator selects Tailspin -> Contoso and supplies its original filename
   and encrypted blob identifier from the inventory.
3. A new worker transfers and re-encrypts it; the regulator accepts a signed
   receipt with source ciphertext, plaintext and target ciphertext SHA-256.
4. Contoso decrypts the received file using its own key.
5. Reverse the flow with `production-report.json`.
6. Upload `secret-blueprint.step`: regulator approval must fail, with
   `transfer-blocked` in the audit, **no worker creation and no target write**.
7. Upload a PDF payload under `disguised.jpg`: extension approval succeeds, but
   the isolated worker produces a signed `transfer-rejected` receipt with
   `Content/type mismatch`, **no target write**.

`npm test` includes positive transfers both ways, actual encryption/decryption,
cross-key denial, blocked types, disguises, source tampering, failed release,
signature forgery and nonce/measurement binding. Test-issued MAA-like tokens are
explicitly local unit fixtures, never presented as real hardware evidence.

`npm run verify` requires the real deployed apps. It checks pinned HTTPS,
attested health, anonymous and cross-org denial, both positive flows, blocked
STEP files, PDF/JPEG disguises, invalid JSON without plaintext in rejection logs,
receipt/audit signatures and hashes, and worker cleanup. It also temporarily
disables and restores each organization key to test fresh-release denial, and
checks actual guest exec denial in all three portals after ARM authorization.
Evidence is written
to `.generated/verification.json` only if the full run passes.

## Operations and limits

* **Logs:** transfer step summaries, approved rule revision, job ID, source ETag,
  file hashes, content detection, outcome and rejection reason are persisted in
  signed receipts; regulator decisions go to `audit/diode.jsonl`. CCE suppresses
  control-plane stdout, so application blob telemetry is authoritative.
  Malformed JSON errors never echo decrypted file or login request bytes.
* **Restart/failures:** outstanding approvals are reloaded from durable jobs.
  Failed dispatch is audited, not silently retried as a successful transfer.
  There is no automatic expired-ticket replay; review and approve a fresh job.
  A worker/runtime failure before receipt persistence may leave a pending job
  and group requiring operator diagnosis.
* **Atomicity:** source read uses approval ETag and SHA-256; destination blobs
  are unique per job and written with `If-None-Match: *`. Target persistence and
  receipt persistence are not a distributed transaction. A storage outage after
  target upload can leave a target without a verified receipt; investigate the
  pending job, do not infer success or automatically transfer again.
* **Audit retention:** append-position checks prevent concurrent chain forks,
  and versioning/soft delete aid recovery. The audit is tamper-evident, **not
  locked WORM storage**, and cloud administrators remain in the trust boundary.
  Live receipt acceptance enforces fresh tokens; long-term verification needs
  independently retained issuer keys and trustworthy receipt timestamps.
* **Key rotation:** envelopes reference exact versions. This concept does not
  yet implement historical-version migration. Preserve old keys until stored
  files are deliberately re-encrypted with a new reviewed version.
* **Cost/cleanup:** Azure Firewall, NAT, private endpoints, storage/vault/ACR resources and running confidential
  web groups incur charges. Delete only the three explicitly named lab groups
  after verifying their `demoId`; never sweep shared subscription resources.
  Premium vault purge protection remains enabled and prevents immediate purge.

## References

* [Confidential containers on Azure Container Instances](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-confidential-overview)
* [Confidential container deployment and policy](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-tutorial-deploy-confidential-containers-cce-arm)
* [Secure Key Release](https://learn.microsoft.com/en-us/azure/confidential-computing/concept-skr)
* [Azure confidential sidecar containers](https://github.com/microsoft/confidential-sidecar-containers)
* [Azure SDK for JavaScript: Identity](https://learn.microsoft.com/en-us/javascript/api/overview/azure/identity-readme)
* [Azure SDK for JavaScript: Blob Storage](https://learn.microsoft.com/en-us/javascript/api/overview/azure/storage-blob-readme)
* [ACI ingress/egress using Azure Firewall](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-egress-ip-address)
* [ACI NAT gateway networking](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-nat-gateway)
