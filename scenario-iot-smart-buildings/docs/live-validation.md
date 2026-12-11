# Deployed instance and validation

## Live demonstrator

- **Dashboard:** <https://iot-smart-aef32b71.westeurope.cloudapp.azure.com>
- **Branch:** `scenario-iot`
- **Existing subscription:** Azure Core Security PM RnD.
- **Resource group:** `rg-iot-smart-aef32b71`.
- **Region:** West Europe.
- **ACI:** `iot-tee-aef32b71`, Confidential SKU, private address.
- **SQL CVM:** `iot-sql-aef32b71`, `Standard_DC4as_v5`, ConfidentialVM, Secure Boot and vTPM.
- **Routing:** simulated devices directly to private ACI; IoT Central is not deployed.

No subscription, directory/tenant or management group was created. Workload identities and application resources are in the existing subscription.

This address incurs ongoing Azure charges while deployed. Use the documented [cleanup procedure](operations.md#cleanup) when the demonstration is no longer needed.

## Verification results

Live verification started **2026-12-11 15:39:24 UTC** and completed successfully.

| Validation | Command / method | Result |
|---|---|---|
| Privacy, strict input validation, moving staff, protected envelope and attestation rules | `npm test` | **Passed: 7 tests** |
| JavaScript syntax | `node --check` for application/deployment modules and browser application | **Passed** |
| End-to-end deployed verification | `npm run verify` | **Passed: 9 live checks** |
| Whitespace errors | `git diff --check -- .` | **Passed** |
| Relative documentation links | Node filesystem check | **Passed** |
| Browser navigation | All four floor tabs, data journey and Admin | **Passed** |
| Browser claims visibility | Both expandable claims panels contain the actual ACI/CVM claims | **Passed** |
| Mobile layout | 390px viewport, no horizontal overflow | **Passed** |

### Nine live checks

1. Private confidential ACI with approved, digest-pinned images and no-exec/no-stdio policy.
2. Confidential SQL VM with Secure Boot and vTPM enabled.
3. ARM-authorized `/bin/sh` attempt explicitly rejected by the guest CCE policy.
4. Advancing simulator/ACI/SQL/dashboard flow: snapshots advanced between `15:40:07` and `15:40:16` UTC, with 96 committed snapshots and 6,123 processed sensor events at that point.
5. Both Microsoft Azure Attestation results verified, including signature, issuer, freshness, hardware and expected measurement/VM identity.
6. Public API contains no raw badge identities or credential fields; raw ingestion routes are absent and mutation is refused.
7. SQL TCP 1433 is not reachable through the public host.
8. SKR sidecar TCP 8080 is unreachable from the database subnet.
9. Independent SQL audit found **123 persisted aggregate snapshots and zero rows containing forbidden badge-ID/SQL-password fields**.

The counters continue increasing after validation. The saved per-deployment machine-readable report is `.generated/verification.json`; it contains no credentials.

### Approved ACI policy measurement

```text
08b720f2c9fd709f25bd5a8c4e2af73021872ef443651b568bdaf29f14ca8798
```

The Admin tab shows the corresponding signed host-data claim, current verification/expiry times and actual shell-denial evidence.

## Iteration performed before declaring success

- Corrected asynchronous Azure dependency readiness and Linux source line endings.
- Corrected SQL certificate-directory traversal permissions without disabling SQL TLS validation.
- The initial live external probe found that organization-managed corporate-network NSG allows outranked a conventional low-priority deny. An explicit priority-100 public non-web deny fixed the exposure while preserving those managed rules. The full live suite then passed.
- Removed verified-empty initial-attempt vault/storage resources.

## Security qualifications

All staff and readings are synthetic. The public dashboard receives only aggregates. Small department groups are suppressed, but this is not differential privacy.

SQL is on a confidential VM, **not Always Encrypted**. Guest-root and SQL administrators remain trusted. Attestation proves the stated hardware/configuration claims, not application correctness or exclusion of all privileged administrators.
