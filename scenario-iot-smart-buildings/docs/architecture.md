# Architecture, privacy and trust boundaries

## Topology

```mermaid
flowchart LR
  subgraph VM["Existing RnD subscription / SQL confidential VM (AMD SEV-SNP)"]
    SIM["Synthetic devices\nbadge / motion / temperature"]
    SQL["SQL Server 2022 Developer\naggregate snapshots only"]
    EV["Private CVM evidence endpoint\nvTPM + Azure Guest attestation"]
    WEB["Caddy HTTPS + read-only gateway\nseparate unprivileged OS user"]
  end
  subgraph ACI["Confidential ACI / separate SEV-SNP TEE"]
    PROC["Validate inputs\naggregate by room / department\nsuppress small department groups"]
    SKR["Attestation + Secure Key Release sidecar"]
  end
  KV["Premium Azure Key Vault\nexportable RSA-HSM key\nexact CCE measurement release policy"]
  MAA["Microsoft Azure Attestation"]
  USER["Contoso facilities management\nanonymous browser"]
  SIM -->|"private TLS + device bearer"| PROC
  PROC <-->|"private SQL TLS / scoped SQL login"| SQL
  PROC -->|"private TLS + one-use challenge"| EV
  EV -->|"guest hardware evidence"| MAA
  SKR -->|"SNP evidence"| MAA
  SKR <-->|"attested policy-bound key release"| KV
  PROC -->|"aggregate-only JSON"| WEB
  WEB -->|"public HTTPS / no sign-in"| USER
```

The source diagram places IoT Central ahead of ACI and uses Azure SQL with Always Encrypted enclaves. This demo uses direct-to-ACI ingestion and SQL on a CVM as requested. It does not represent those substitutions as equivalent security guarantees.

## Network

- VNet `10.50.0.0/16`.
- Delegated ACI subnet `10.50.1.0/24`; private ACI ingress on TCP 8443.
- An ACI-subnet NSG permits only the CVM to TCP 8443 and denies all other inbound traffic, including direct access to the SKR sidecar.
- Database subnet `10.50.2.0/24`; CVM private address `10.50.2.4`.
- Private DNS zone `building.internal`, with `tee` and `sql` records.
- SQL TCP 1433 and hardware-evidence TCP 9444 accept traffic from the ACI subnet only.
- Only TCP 80/443 are permitted from the Internet to the CVM. Caddy redirects HTTP and terminates publicly trusted HTTPS.
- A priority-100 rule explicitly denies public non-web TCP ports, including SQL. This precedes automatically added corporate-network allow rules; a low-priority default deny alone is insufficient in this subscription.
- No public SQL, SSH, direct ACI or ingestion route is offered.
- NAT provides outbound connectivity from private ACI to its registry, attestation and Key Vault endpoints.

The CVM's public gateway can proxy **only** the two explicitly allowed aggregate/evidence GET routes. It cannot turn a browser-supplied path into an arbitrary upstream request.

## Workloads and least privilege

| Workload | Access |
|---|---|
| Browser | Static UI, aggregate snapshots, public hardware evidence |
| `iot-web` OS user | Public CA and TEE URL; no ingestion token, SQL password or private TLS key |
| `iot-simulator` OS user | Synthetic state and a private ingestion token; no SQL credentials |
| ACI `building-tee` | Released runtime envelope; limited `building_tee` SQL login |
| ACI attestation sidecar | Hardware evidence and policy-gated key release |
| SQL engine | SQL database and SQL TLS key |
| Root-only CVM evidence service | vTPM/hardware access and evidence TLS key; no public management API |
| Deployment operator / CVM root / SQL sysadmin | Trusted infrastructure/guest/database administration |

SQL permissions granted to `building_tee` are `SELECT` on the snapshots table and `EXECUTE` on the save procedure. It is not a sysadmin and does not receive schema-management permissions.

## Credential lifecycle

1. The CVM generates its private CA, SQL/ACI TLS keys, SQL passwords and simulator token. No SQL or TLS private material is generated on the developer machine.
2. The CVM constructs a runtime configuration containing only what ACI needs.
3. That configuration is encrypted with a random AES-256-GCM key. The AES key is wrapped with the public part of an exportable RSA-HSM key held in Premium Key Vault.
4. Only the encrypted envelope and public HSM key are returned to deployment tooling. Local generated state contains ciphertext and non-secret configuration.
5. Azure CLI `confcom` measures the immutable application and sidecar images and generates the enforced CCE policy. The policy is never manually authored or patched.
6. The HSM key's release policy requires `sevsnpvm`, `azure-compliant-uvm`, debug disabled and the **exact SHA-256 CCE policy measurement**.
7. Inside ACI, the SKR sidecar obtains the attested HSM key. The app unwraps the AES key and authenticates/decrypts the envelope in memory.
8. ACI uses the scoped SQL login over validated private TLS. Neither its runtime configuration nor a connection string is exposed by any HTTP response.

The initial release policy uses an impossible placeholder measurement until the generated CCE hash is available. Startup cannot silently fall back to plaintext credentials or a standard container.

For this subscription's deployment permissions, Key Vault uses explicit access policies: the operator can create/read/update keys, while the ACI identity can get/release keys. The private registry uses its admin credential for image push/pull; deployment tooling obtains that credential in memory and injects it into the ARM request without writing it into local templates. SQL credentials do not follow that route. Production should use scoped ACR identities and independently owned key-release administration where permitted.

## Attestation evidence

### ACI

The sidecar produces actual SNP evidence and obtains a signed MAA JWT. The processor verifies:

- Signature against the configured issuer's JWKS; only RS256 accepted.
- Issuer, issued-at freshness and token expiry.
- `x-ms-attestation-type = sevsnpvm`.
- `x-ms-compliance-status = azure-compliant-uvm`.
- Debugging is disabled.
- `x-ms-sevsnpvm-hostdata` matches the approved CCE hash.

### SQL CVM

The private evidence service uses the upstream Azure CVM attestation tools, pinned to commit `47b0485e6663ff60be42add3c8ec3f3b0d4984ac`. It reads real vTPM/SNP evidence and calls the Azure Guest attestation endpoint.

ACI verifies the signature, issuer, freshness, expiry, `azurevm` outer type, nested SEV-SNP/compliant-CVM claims, Secure Boot, debug-disabled state, expected VM ID and a fresh random challenge in the signed runtime client payload.

Evidence refreshes every two minutes. Failed or expired evidence is reported as unavailable; new ingestion is refused when either required hardware check is unavailable. SQL availability is also required before a snapshot is accepted.

### No-login demonstration

The generated CCE policy has no permitted exec processes for any measured container, including the sidecar and infrastructure container. Stdio access, runtime logging and stack dumps are disabled. The live verifier first obtains an authorized ARM exec handshake, then opens its WebSocket and waits for the guest's explicit policy-denial message. An ARM permission error, timeout or transport failure is **not** reported as a successful denial.

The Admin tab distinguishes verified, unavailable and not-yet-tested evidence.

## Data minimization

- No real people, names, email addresses, photos or employee records.
- Synthetic badge IDs exist only in the simulator and transient ingestion batches inside ACI.
- Strict input shapes reject additional identity fields, unknown departments/rooms, duplicated IDs, stale input and over-capacity populations.
- No raw input logs or raw-record database table.
- Only room/floor/building counts, temperatures and thresholded department counts are persisted.
- Department counts from one to four become JSON `null`; zero remains zero.
- Browser markers are independently rendered illustrations of aggregate room counts, not stable identities or paths.
- Aggregate snapshots have a rolling 24-hour SQL retention policy, enforced during writes.

Exact occupancy, small-group totals and repeated observations still carry inference risk. This is not a formal anonymity mechanism. For production consider aggregation windows, stronger cohort rules, query budgets and differential privacy appropriate to the legal and threat model.

## What this does not protect against

- Authorized CVM root or SQL sysadmins reading SQL data, files or guest memory.
- An infrastructure operator changing application code, release policy or access policies under its existing permissions.
- Compromised simulator software submitting plausible false readings.
- Application-layer bugs, denial of service, traffic analysis or aggregate inference.
- Expired demonstration certificates or a misconfigured production identity/network policy.

Confidential hardware narrows the trust boundary. It does not remove every administrator from that boundary.
