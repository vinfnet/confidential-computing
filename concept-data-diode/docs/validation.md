# Validation record

## Scope and actual status

The final hosted run started on **2026-11-25 at 18:01 UTC** and completed
successfully: **13 checks passed**, alongside **15 local/Linux tests**.
The persisted `.generated/verification.json` contains the signed worker receipts
and individual outcomes. This is real Azure SEV-SNP/MAA/SKR evidence, not the
local unit-test issuer.

| Check | Status |
|---|---|
| Local encrypted transfer tests in both directions | Passed |
| Blocked STEP type: no source release and no target write | Passed |
| PDF disguised as JPEG: detected after decrypt, no target write | Passed |
| Tampered ciphertext/name and post-approval source hash | Passed |
| Failed key release: no target write | Passed |
| CCE no-exec/no-stdio policy validation | Passed with real local image policy generation; all three containers deny exec, stdio and elevation; constrained job ID verified |
| Actual guest exec denial in all three portals | Passed: ARM authorized `/bin/true`; authenticated WebSocket returned explicit guest policy denial for Tailspin, Contoso and regulator |
| Linux container build and tests | Passed, 15 tests |
| Bicep compilation | Passed; newest Key Vault API lacks local Bicep type metadata |
| Full Azure foundation with role assignments | Completed after user-authorized, one-hour User Access Administrator activation |
| Three resource groups and base resources | Created and verified; foundation deployment `Succeeded` |
| Private networking | Blob private endpoints/DNS, NAT, firewall, delegated-subnet routes and all three TLS-preserving DNAT backends deployed |
| Hosted portals, actual SKR and real transfer receipts | Passed: both directions decrypt to the original bytes, with verified MAA-bound signatures and source/plaintext/target SHA-256 hashes |
| Hosted negative transfers | STEP blocked before worker creation; PDF/JPEG disguise and invalid JSON rejected by separate workers; no target writes or plaintext in rejection logs |
| Organization key isolation and live revocation | Exact own-key/own-file/ACR role grants verified; disabled keys deny decryption without plaintext; restored keys decrypt again |
| Signed audit and worker cleanup | New audit signatures and the hash chain verified; all four final-run transfer workers removed |

The user explicitly authorized required PIM elevation. A one-hour User Access
Administrator activation was provisioned, with its existing delegation conditions
preserved. Conditional delegation allowed direct, scoped native role assignment;
nested ARM role-assignment creation was denied. The deployment now keeps base
resource IaC separate from those explicitly scoped RBAC operations.
The temporary activation has expired; an active-role query at 17:54 UTC returned
no User Access Administrator assignment at or above this subscription.

The tenant has reached its custom-role definition limit. The dispatcher uses the
existing ACI-specific Contributor role, scoped only to the regulator group.
It includes ARM exec permission; guest access must still be denied by CCE.

Subscription policy disables public storage networking. The sample honors it
with private endpoints instead of granting exemptions or weakening storage.

An expired approval from an earlier failed rehearsal is retained in the durable
job/audit history; its failed worker was explicitly removed before the final run.
It is not automatically replayed. The final run's approvals, receipts and cleanup
all passed; no transfer worker groups remain.

## Reproducible validation

```powershell
npm test
npm run check
docker build --platform linux/amd64 -t concept-data-diode:local -f infra\Dockerfile .
docker run --rm --entrypoint node concept-data-diode:local --test
npm run check:policy
npm run fixtures
az bicep build --file infra\main.bicep --stdout
```

After authorized access and the full deployment:

```powershell
node infra\deploy.mjs foundation
node infra\deploy.mjs network
node infra\deploy.mjs deploy
npm run verify
```

## Hosted test expectations

| Case | Required result |
|---|---|
| Tailspin blueprint JSON -> Contoso | Signed `transfer-completed`; destination decrypts the exact original bytes with Contoso key |
| Contoso report JSON -> Tailspin | Signed `transfer-completed`; destination decrypts with Tailspin key |
| Tailspin STEP blueprint -> Contoso | Regulator denies approval; signed blocked event; zero workers/target writes |
| PDF payload uploaded with `.jpg` extension | Regulator approves extension, worker signs `transfer-rejected`; no target write |
| Non-JSON plaintext uploaded as `.json` | Signed rejection contains a generic format error, not source plaintext; no target write |
| Anonymous request | HTTP 401 |
| Tailspin credentials at Contoso | HTTP 401 |
| Source portal tries destination blob | Decryption/read denied |
| Organization managed-identity RBAC | Exactly own key-release, own file-container and ACR-pull grants; no other organization's key/storage grant |
| Completed worker group | Removed by regulator after receipt acceptance |
| MAA/receipt validation | Correct issuer signature, measurement, nonce/job binding, freshness and SHA-256 hashes |
| Live organization key temporarily disabled | Fresh portal decryption denied with no plaintext; key restored in `finally`, then original bytes decrypt again |
| Authorized ARM `/bin/true` exec against each portal | ARM authorization succeeds, then the guest explicitly denies exec because of CCE; ARM 403, timeout or a closed socket alone does not pass |

Local attestation unit fixtures test cryptographic verification paths, not actual
SEV-SNP operation. Real host evidence must come from MAA and the deployed worker.

With guest stdio disabled, startup failures are observable through ARM container
exit codes without exposing logs or opening the HTTPS listener: 42 means rejected
attestation claims, 43 signer/runtime binding, 44 sidecar HTTP failure, 45 JWT
verification and 46 another attestation transport failure. These are diagnostic
failure codes, not evidence of successful attestation. JSON key property order
does not affect signer binding; key fields, nonce and job ID must still match.

Redeploying a changed measurement recreates the corresponding confidential ACI
group, rather than trying to repair an old crash-looping UVM in place. The
deployment checks the group's demo ownership tag and Confidential SKU before
replacing that named group. Storage, keys and audit records are retained;
portals have a maintenance outage while the new policies and DNAT addresses
are installed.

All **15 local tests** passed both on Windows and in the built Linux image,
including organization-only portal startup, HSM public-key metadata handling,
sanitized JSON errors and asynchronous ARM deletion responses.
The three resource groups contain three Premium RBAC/Purge-Protected vaults,
three storage accounts, four managed identities, a private ACR and an attestation
provider. Verified storage settings disable shared-key access and public blobs;
ACR admin and anonymous pull are disabled.

## Documentation and media verification (2026-11-26)

The final narrated video is **160.230 seconds**, 1920x1080 H.264/AAC, with seven
chapters, Aptos typography and explicit regulator-owned C-ACI diagrams.
The full video/audio decode, lifecycle animation frames and three-minute limit
passed validation. Its GitHub attachment was downloaded under the publishing
identity and matched the versioned MP4's SHA-256 exactly; GitHub's Markdown API
rendered it as a video player. The README also links a repository copy for
viewers who cannot access the attachment.

All **15 local tests** and the JavaScript syntax checks were rerun successfully
in the isolated publication worktree. The staged files passed the repository
secret scan. This documentation publication does **not** rerun or refresh the
13 historical hosted checks above. Deployment state, credentials, private keys,
local Azure configuration and dependency directories are not published.
