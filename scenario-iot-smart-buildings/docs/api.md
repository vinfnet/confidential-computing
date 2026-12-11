# API reference

## Public browser interface

Public HTTPS is terminated by Caddy and forwarded to an unprivileged, path-allowlisted gateway. No authentication is required. Only GET is supported; other methods return 405.

| Route | Meaning |
|---|---|
| `/` | Dashboard HTML |
| `/app.js` | Dashboard application |
| `/styles.css` | Dashboard styling |
| `/api/stats` | Latest successfully committed aggregate snapshot and live counters |
| `/api/admin` | Read-only deployment and hardware-attestation evidence |

Other routes return 404, including `/ingest`, `/api/raw`, `/api/devices` and `/api/occupants`.

Responses are not a staff-tracking API. No badge ID, personal name, identity-to-room mapping or individual trajectory is released.

### GET /api/stats

Top-level shape:

```text
generatedAt: ISO timestamp of the last committed sensor batch
simulation:
  synthetic: true
  intervalSeconds: 3
  people: 180
  devices: 76
  ticks, eventsProcessed, badgeScans, motionReadings, temperatureReadings
  uptimeSeconds
building:
  name, floors, capacity, occupancy, averageTemperature
departments: [{id, name, color, count}]
floors: [{
  id, name, occupancy, capacity, averageTemperature,
  rooms: [{
    id, floor, name, type, capacity,
    x, y, width, height,
    occupancy, temperature, motion,
    departments: [{id, name, color, count}]
  }]
}]
history: [{at, occupancy, temperature}]
activity: [{at, floor, room, event, message}]
pipeline:
  mode: "direct"
  iotCentral: "not-deployed"
  ingestion: "healthy" | "unavailable"
  database: {connected, engine, confidentialVm, snapshots, lastWriteAt}
  lastBatchAt, processingMs
privacy:
  minimumDepartmentGroup: 5
  rawRetentionSeconds: 0
  storedData: "aggregate snapshots only"
  identityFieldsReleased: 0
  notice
```

Temperatures are Celsius, rounded to one decimal place. Room geometry uses a `1000 x 560` SVG view box.

Department `count` is `null` for groups of one to four; zero is retained as zero. Consumers must display `null` as suppressed, not zero. Exact room/floor totals are still visible; this is a demonstration of data minimization, not a formal inference-proof output mechanism.

History contains at most 120 in-memory points and activity at most 12 aggregate notices. Counters/history reset on processor restart. SQL snapshots survive an ACI restart, and the latest committed snapshot is reloaded from SQL.

`devices = 76` represents 24 each of temperature, motion and room badge devices, plus four floor gateways. The snapshot simulator submits a complete room-state batch rather than maintaining 76 independent network sockets.

If no committed snapshot or SQL connection is available, the service returns 503. If the last committed batch becomes older than 20 seconds, `ingestion` changes to unavailable; the UI labels old values rather than inventing replacement data.

### GET /api/admin

```text
generatedAt
aci:
  resourceName, sku
  policyHash, expectedPolicyHash, policyMatches
  exec: {status, testedAt, detail}
  stdioDisabled, imagesPinned
  attestation: {status, verifiedAt, expiresAt, issuer, claims, error}
database:
  vmName, securityType, privateAddress, sqlPortPublic
  credentials: explanatory text, never a secret
  attestation: {status, verifiedAt, expiresAt, issuer, claims, error}
boundaries: [explanatory text]
limitations: [explanatory text]
```

Attestation `status` is `verified` or `unavailable`. Claims are decoded **only after server-side cryptographic verification**. On a subsequent failure, last-known claims may remain for diagnosis but status is unavailable and the error is displayed. Expired evidence cannot retain verified status.

Exec `status` is `not-tested`, `blocked` or `unexpectedly-allowed`. The normal verification command records `blocked` only after observing an explicit guest-policy denial.

## Private ACI interface

These routes are reachable over the private VNet, not through the public gateway.

### POST /ingest

Requires validated TLS and `Authorization: Bearer <simulator-token>`. The token exists only in cloud runtime configuration.

```json
{
  "batchId": "c1b49257-12f3-4f90-bd06-75cf9ec301ea",
  "at": "2026-12-11T15:00:00.000Z",
  "occupants": [
    {
      "badgeId": "sim-0123456789abcdef",
      "department": "engineering",
      "roomId": "f1-studio"
    }
  ],
  "sensors": [
    {
      "roomId": "f1-studio",
      "temperature": 22.1,
      "motion": 5,
      "badgeScans": 2
    }
  ]
}
```

This abbreviated example shows one entry; an accepted batch must contain exactly 180 distinct synthetic occupants and one sensor object for each of the 24 rooms.

Validation:

- UUID v4 batch ID; timestamp within 60 seconds of processor time.
- Exact field sets at every level; extra fields, including personal names, are rejected.
- Synthetic badge format, unique IDs, known departments and rooms.
- Populations no higher than each room's capacity.
- Finite temperature from 10 to 40 Celsius.
- Integral motion readings from 0 to 200 and badge-scan counts from 0 to 180.
- JSON request, maximum 64 KiB.

Successful acceptance returns `202 {"accepted":true}` only **after SQL commit**. Duplicate committed batch IDs return 409. Invalid input returns 400, invalid content type 415, oversize input 413, missing/bad device authorization 401, concurrent ingestion 429 and unavailable SQL or attestation 503.

### GET /health

Returns 200 only when a fresh snapshot, SQL connectivity and both verified hardware-evidence checks are available. Otherwise returns 503. It is not publicly proxied.

## Private CVM evidence interface

TCP 9444, TLS certificate verified against the demo's private CA:

- `GET /config`: public deployment measurement and exec-test result; no credentials.
- `GET /attestation?nonce=<uuid>`: real, freshly challenged Azure Guest attestation token.

The endpoint is read-only and network-restricted to ACI. It does not expose a SQL query endpoint, command execution or secret-retrieval API.

## SQL persistence

Database `BuildingInsights`, table `dbo.Snapshots`:

| Column | Type | Meaning |
|---|---|---|
| `BatchId` | `uniqueidentifier`, primary key | Replay/deduplication identifier for a sensor batch, not a person |
| `CapturedAt` | `datetime2` | Batch capture time |
| `Payload` | `nvarchar(max)` with JSON constraint | Aggregate projection only |

`dbo.SaveSnapshot` performs transactional deduplication, insertion and rolling 24-hour retention. There is no raw-badge or staff table.
