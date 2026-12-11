# Presenter walkthrough

## Preparation

1. Complete [deployment and live verification](deployment.md).
2. Open the printed HTTPS dashboard address. Do not sign in; no sign-in is required.
3. Keep the read-only Admin tab available for the security portion.
4. Confirm the live feed is healthy, event counters advance, SQL snapshot counts increase and both attestation panels are verified.

Do not present stale data, an unavailable token or an untested exec check as a successful live security demonstration.

## 1. Set the scene

> Contoso wants a comfortable, energy-efficient office without exposing employee identities to facilities managers. This four-floor building is synthetic. The management interface receives room and department statistics, not badge IDs or personal movement histories.

Point out the synthetic-data and privacy indicators. Explain that no real employee information has been loaded.

## 2. Explore the building

- Select each of the four floors.
- Point to the six rooms per floor and their current temperature/occupancy overlays.
- Watch the counts and illustrated department-coloured markers change.
- Explain the marker legend: the dots illustrate aggregate room counts, **not trackable individuals**.
- Expand the accessible room-by-room readings and compare environmental readings with the department-coloured aggregate markers.
- Explain that small department groups are suppressed rather than being displayed as exact one-person cohorts.

The simulator maintains 180 synthetic staff and moves them between rooms and floors. Total building population is intentionally constant; room/floor distributions, badge scans, motion and temperatures change continuously.

## 3. Follow the data journey

Open the data-journey view:

1. Simulated badges, motion sensors and temperature devices generate readings.
2. In this deployment, devices send directly to private confidential ACI over TLS. IoT Central is **not deployed**.
3. The processor validates a complete batch inside an AMD SEV-SNP TEE.
4. It removes badge identity from the output, aggregates by room/floor/department, and suppresses small department counts.
5. Only aggregate snapshots are written to SQL Server on another SEV-SNP confidential workload, the database VM.
6. The management gateway returns only committed aggregate insights to the public browser.

Point to live sensor events, ingestion latency and growing SQL snapshot count.

## 4. Explain credentials and the no-login policy

Open **Admin & attestation**:

> This is a public evidence view. It is not an Azure admin session and exposes no SQL connection string.

- Show the measured CCE hash and the match against signed ACI hardware evidence.
- Show the exec check and its timestamp.
- Explain that the verifier obtained ARM authorization, then the **guest** explicitly refused `/bin/sh` because of its CCE policy.
- Explain that the policy disallows exec/stdio and pins the application and attestation sidecar to image digests.
- Explain the credential path: generated on the SQL CVM, encrypted to an HSM-backed key, released only to the exact approved confidential-container policy, then used over private SQL TLS.

Do not display cloud root configuration files, registry passwords, decrypted envelopes or SQL credentials in a presentation.

## 5. Show both sets of hardware claims

Expand the ACI and database attestation claims:

- ACI: SEV-SNP, Azure-compliant utility VM, debug disabled and policy host-data measurement.
- Database CVM: Azure Guest attestation, nested SEV-SNP isolation, compliant CVM, Secure Boot and expected VM identity.
- Both: issuer, verified-at time and expiry.

These are real, signed Microsoft Azure Attestation results. ACI verifies their signatures and required claims; the UI is not manufacturing success values.

## 6. Be precise about the limits

> Confidential VMs protect the SQL workload from the host/hypervisor. Unlike Always Encrypted, this implementation does not exclude an authorized SQL sysadmin or guest root administrator from reading the database. Those administrators remain trusted. The management dashboard nevertheless has neither their privileges nor a raw-data API.

Also disclose:

- All staff and sensor data are synthetic.
- Suppression and aggregation are not a formal anonymity or regulatory-compliance guarantee.
- An infrastructure operator capable of changing the release policy remains part of the trust model.
- The simulator and management gateway share the database CVM in this demonstrator.

## Optional live enforcement recheck

Run from the sample directory:

```powershell
npm run verify
```

The Admin tab will pick up the new exec-test timestamp on its next evidence refresh. Do not enable a debug policy or exec allowance just to obtain screenshots or diagnostics.
