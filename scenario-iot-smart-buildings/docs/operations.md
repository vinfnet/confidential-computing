# Operations and troubleshooting

## Service inventory

On the newly created SQL CVM:

| Service | Role |
|---|---|
| Docker container `iot-sql` | SQL Server 2022 Developer, TLS forced |
| `iot-evidence` | Root-only hardware/vTPM attestation endpoint, private port 9444 |
| `iot-simulator` | Synthetic device batches to private ACI |
| `iot-web` | Read-only aggregate proxy and static files on loopback 8088 |
| `caddy` | Public HTTPS and HTTP-to-HTTPS redirection |

The ACI group contains the application and SKR attestation sidecar. CCE policy deliberately prevents shell access and runtime stdio. Do not weaken that policy for normal operations.

## Routine checks

From the sample directory:

```powershell
npm test
npm run verify
```

The live verifier checks real traffic, SQL persistence and hardware evidence. The UI also reports stale feeds and unavailable dependencies.

For Azure control-plane status, obtain resource names from `.generated/deployment.json`:

```powershell
$state = Get-Content .generated\deployment.json -Raw | ConvertFrom-Json
az container show --resource-group $state.resourceGroup --name $state.aciName --query "{state:provisioningState,instances:containers[].instanceView}" -o json
az vm get-instance-view --resource-group $state.resourceGroup --name $state.vmName --query "instanceView.statuses" -o json
```

Never print the CVM private configuration, SQL environment file, decrypted runtime envelope or registry credentials.

## Cloud-only diagnostics

Use Azure VM Run Command against **only the newly created demo CVM**. Useful read-only commands:

```text
systemctl --no-pager --full status iot-web iot-simulator iot-evidence caddy
journalctl --no-pager -u iot-web -u iot-simulator -u iot-evidence -n 50
docker ps --filter name=iot-sql
docker logs --tail 50 iot-sql
tail -n 50 /var/log/iot-bootstrap.log
tail -n 50 /var/log/iot-build.log
tail -n 50 /var/log/iot-policy.log
```

The evidence service suppresses upstream INFO-level token logging. Application error logs contain dependency/status diagnostics, not raw batches or connection strings.

## Common failures

### Azure denies an operation

Keep the existing subscription's policy and permission boundaries intact. Do not create another subscription, tenant or management group, disable organizational policy or grant yourself directory-wide permissions.

- Verify the selected existing RnD subscription.
- Use only resources tagged for this deployment.
- Quota/capacity errors require available regional DCASv5/confidential-ACI capacity.
- A Key Vault permission-model change can require permissions beyond Contributor. This sample creates its intended access-policy model at vault creation; it does not switch an existing unrelated vault's model.
- The deployment does not require storage shared keys or SAS. Public build artifacts are transferred in bounded Run Command output chunks.
- A failed ARM role assignment or denied exec authorization is not proof of guest isolation.

### Organization-managed NSG rules expose more than expected

This subscription automatically adds corporate-network allow rules at higher priority than a conventional deny-all rule. The first live TCP/TDS probe caught SQL access from the corporate network despite a low-priority default deny.

The demo therefore places an explicit priority-100 **Internet-source deny for every non-web TCP port**, while keeping private ACI-to-SQL access and public 80/443 access. Organizational rules are retained, not deleted or modified. Deployment reruns merge unrelated/managed NSG rules instead of replacing them.

Always run the external port probe in `npm run verify`; inspecting the intended NSG template is not sufficient proof of isolation.

### Run Command bootstrap fails

Read the bounded bootstrap error, fix the root cause, then rerun:

```powershell
node infra\deploy.mjs prepare
```

Source shipping normalizes Linux line endings. Existing cloud credentials are reused, not silently regenerated on every retry.

### Dashboard certificate is not ready

Confirm public DNS resolves to the new VM and NSG permits TCP 80/443. Caddy needs outbound access to its certificate authority and inbound challenge traffic. Inspect Caddy's service logs. Do not disable browser TLS validation to claim a successful deployment.

### No live aggregate snapshots

Check in order:

1. SQL container is running and accepting encrypted connections.
2. Private `sql.building.internal` and `tee.building.internal` records resolve inside the VNet.
3. ACI provisioning and container instance states are healthy.
4. Both attestation results pass their required checks.
5. Simulator logs show successful delivery rather than dependency/authorization failures.
6. The public gateway can reach the private ACI TLS endpoint.

When either attestation fails, ACI refuses new input; this is intentional fail-closed behaviour. Previously committed snapshots are not relabelled as fresh.

### Secure Key Release fails

Confirm the ACI measured policy equals the release policy's host-data claim, the non-debug/compliance requirements hold, the managed identity is attached and its vault access policy permits `get`/`release`.

Changing image digests, commands or measured environment changes the CCE hash. Rebuild and regenerate the policy using the deployment workflow; do not edit the generated Rego or replace it with an allow-all policy.

### Database CVM evidence unavailable

Check vTPM availability, Secure Boot, the private evidence service and the configured MAA issuer. Inspect evidence logs for TPM or attestation errors. The evidence service uses pinned upstream code and has no mocked-token fallback.

### SQL TLS fails

Check the SQL certificate/key permissions for UID 10001, SQL network configuration, DNS name and private CA. The app uses `encrypt: true` and `trustServerCertificate: false`; do not turn off validation.

### Exec recheck fails

Differentiate:

- ARM 403: operator lacks exec authorization; no guest-denial evidence was obtained.
- WebSocket failure/timeout: transport issue, not verified enforcement.
- Explicit guest message `exec in container denied due to policy`: successful enforcement demonstration.
- Unexpectedly allowed shell: stop presenting the workload as no-exec and correct the measured policy before continuing.

## Updating the sample

After source or UI changes:

```powershell
npm test
node infra\deploy.mjs workload
npm run verify
```

`workload` ships updated source, rebuilds the application image, pins its digest, regenerates the policy and updates the exact HSM release requirement. The database and existing synthetic aggregate history are retained. The gateway and simulator are restarted.

An application/ACI restart resets process counters, in-memory charts and recent activity. Persisted SQL rows remain. A CVM restart restarts its enabled services and SQL container; ongoing processes depend on their private configuration under `/etc/iot/`.

## Retention and certificate lifecycle

- Raw inputs are not persisted.
- SQL aggregate retention is rolling 24 hours, pruned by each successful save.
- When ingestion is stopped, old rows remain until writes resume or an operator explicitly applies retention.
- Internal demo TLS certificates are valid for 90 days. This is intentionally a bounded demo, not an unattended long-lived certificate lifecycle solution.
- Caddy manages the public certificate automatically while DNS/network access remain valid.
- Key Vault soft-delete and purge protection remain enabled.

For a demonstration running beyond 90 days, implement a planned internal certificate-rotation/envelope-resealing workflow or redeploy a fresh demo. Do not delete keys or private files blindly from a running database.

## Production hardening

Before any real building use, separate simulator/gateway/database roles, use a real authenticated device ingestion service and device identities, establish independently owned key-release policy, enforce tighter secret-administration boundaries, add DDoS/rate controls, backups/HA, certificate rotation, audited operational access, privacy review and inference-resistant release rules.

SQL Developer edition is for development/testing. Select an appropriate production SQL licence and supported operational architecture for production use.

## Cleanup

The cleanup script checks subscription and deployment tags, and requires the exact recorded group name:

```powershell
$state = Get-Content .generated\deployment.json -Raw | ConvertFrom-Json
npm run remove -- --confirm $state.resourceGroup
```

This requests deletion of only the demo's tagged resource group. It does not delete subscriptions, tenants, management groups or any other sample's resources. Confirm completion separately:

```powershell
az group exists --name $state.resourceGroup
```

The expected result after completion is `false`. Protected/soft-deleted vault names may remain reserved. Do not purge them or weaken purge protection to speed up a demo rerun.
