# Recoverable creation with create intents

Ordinary `POST /v2/sandboxes` (and SDK `Sandbox.create()`) is non-idempotent: if the HTTP response disappears mid-flight, replaying it starts a second VM. A **create intent** (`POST /v1/create-intents` and `GET /v1/create-intents/{descriptor}`) solves this by binding one creation to a durable, owner-scoped identity saved *before* submission.

## How recovery works

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/create-intent-recovery-light.svg#gh-light-mode-only" alt="A saved full intent is submitted once. A received descriptor is queried with GET; a completely lost reply is recovered with the identical saved POST. Both routes observe the same owner and operation before returning an outcome, without inventing a new key or sandbox." />
  <img src="../diagrams/create-intent-recovery-dark.svg#gh-dark-mode-only" alt="A saved full intent is submitted once. A received descriptor is queried with GET; a completely lost reply is recovered with the identical saved POST. Both routes observe the same owner and operation before returning an outcome, without inventing a new key or sandbox." />
</p>

1. **Before sending**: save the complete intent JSON (`version`, `clusterId`, `owner`, `key`, `spec`) in durable private storage.
2. **Submit once**: send `POST /v1/create-intents` (or `cellglen sandbox create-intent --request-file intent.json`). Save the returned `descriptor`, HTTP status, `acceptance`, and `state`.
3. **If pending, unknown, or reply lost**:
   - Have `descriptor`? Poll read-only `GET /v1/create-intents/{descriptor}` (or `cellglen sandbox intent-get --descriptor ...`). `GET` never submits work.
   - Reply lost before receiving `descriptor`? Re-send the **exact unchanged** saved POST (or `cellglen sandbox intent-get --request-file intent.json` to inspect first). The server checks the deterministic operation identity before submitting.
4. **When `accepted / ready` with `sandbox`**: connect using `sandboxID` (and `envdAccessToken`). Delete the exact owned `sandboxID` when finished.

An already-uncertain ordinary `POST /v2/sandboxes` cannot be converted retroactively into a create intent—opt in before submitting.

## Prerequisites and exact request shape

Obtain the target cluster ID, pinned execution owner (`nodeId`, `incarnation`, `generation: 1`—inspectable by operators via `cellglen node list`), template ID, and configured `storageBindingID`. Each intent stays pinned to that owner; there is no cross-node failover.

```json
{
  "version": 1,
  "clusterId": "example-cluster",
  "owner": {
    "nodeId": "node-a",
    "incarnation": "example-current-birth",
    "generation": 1
  },
  "key": "invoice-job-20261206-001",
  "spec": {
    "templateID": "base",
    "storageBindingID": "dataset-a",
    "timeout": 300,
    "metadata": { "applicationOperation": "invoice-job-20261206-001" },
    "envVars": { "JOB_MODE": "finite" },
    "network": { "allowOut": ["api.example.com"] }
  }
}
```

Strict decoding rules (see [create-intent API reference](../reference/api.md#create-intent-protocol) for byte limits):
- Field names are **case-sensitive**; unknown, duplicate, or null `owner`/`spec` fields are rejected.
- `spec.storageBindingID` is required (create intents do not accept `storageMode: "none"`).
- `spec` supports the exact same immutable, node-bounded [egress selectors](../reference/api.md#immutable-node-bounded-egress) as ordinary create: `allow_internet_access`, numeric or canonical domain/wildcard `network.allowOut` / `denyOut`, or mutually exclusive native `egress`. Malformed patterns, URLs, ports in E2B entries, and unrelated fields (`autoPause`, `iam`, `mcp`) are rejected.

## Scope and conflict rules

The operation scope is `(version, clusterId, nodeId, incarnation, generation, key)`. The server deterministically derives an operation ID (`ci1-...`) and `sandboxID`, and hashes the accepted spec:

- **Same scope + same spec**: observes the original operation, never starts a second VM.
- **Same scope + changed spec**: returns `409 operation_conflict`.
- **Wrong cluster, generation, or owner**: returns `409 owner_mismatch`.
- **Same key on a different owner/cluster**: treated as a **separate** logical operation. Never switch owners to recover an uncertain request.

## CLI and HTTP examples

### Using `cellglen` CLI

```sh
# Submit once (writes a private operation receipt before dispatch)
cellglen -o json sandbox create-intent --request-file /private/intent.json

# Read-only lookup by saved descriptor or original request file
cellglen -o json sandbox intent-get --descriptor "$DESCRIPTOR"
cellglen -o json sandbox intent-get --request-file /private/intent.json
```

### Using HTTPS directly

<details>
<summary>JavaScript submit and read-only requery helper</summary>

```js
import { readFile, writeFile } from 'node:fs/promises';

// Submit once (keep request and reply in an owned 0700 directory, mode 0600)
const request = JSON.parse(await readFile(process.env.CELLGLEN_INTENT_FILE, 'utf8'));
const response = await fetch(`${connection.apiUrl}/v1/create-intents`, {
  method: 'POST',
  redirect: 'error',
  headers: { 'X-API-KEY': connection.apiKey, 'Content-Type': 'application/json' },
  body: JSON.stringify(request),
  signal: AbortSignal.timeout(30_000),
});
const envelope = await response.json();
await writeFile(
  process.env.CELLGLEN_INTENT_REPLY_FILE,
  JSON.stringify({ status: response.status, envelope }) + '\n',
  { mode: 0o600, flag: 'wx' },
);
// Ready envelopes contain envdAccessToken—never log them.

// Read-only requery by saved descriptor (never submits work or extends lease)
const poll = await fetch(
  `${connection.apiUrl}/v1/create-intents/${encodeURIComponent(envelope.descriptor)}`,
  {
    redirect: 'error',
    headers: { 'X-API-KEY': connection.apiKey },
    signal: AbortSignal.timeout(15_000),
  },
);
const observed = await poll.json();
```

</details>

## Reading `acceptance` and `state` together

Check **both** the HTTP status and the envelope's `acceptance` + `state` fields—`200` can mean `failed` or `unknown`:

| `acceptance / state` | POST status | GET status | Meaning and next action |
| --- | --- | --- | --- |
| `accepted / ready` (with `sandbox`) | `201` | `200` | Ready under its original owner and `expiresAt`; connect to `sandboxID` |
| `accepted / ready` (`runtime_version_unavailable`, no `sandbox`) | `409` | `409` | Execution is ready, but guest `envd` version metadata is unavailable; inspect the original SID/owner, never recreate |
| `accepted / pending` | `202` | `200` | Durably accepted; poll `GET /v1/create-intents/{descriptor}` |
| `accepted / unknown` or `unknown / unknown` | `202` or `503` | `200` or `503` | Unresolved; preserve original scope and inspect via diagnostics |
| `unaccepted / not_accepted` | `404` (or `400`/`409`/`429` refusal) | `404` | Absent at observation time or refused pre-acceptance |
| `accepted / failed` | `200` | `200` | Startup failed and cleanup confirmed; no usable sandbox |
| `accepted / gone` | `410` | `410` | Expired, cancelled, or deleted; terminal (no replacement token or lease) |

Envelope `code` values include `runtime_version_unavailable`, `owner_unavailable`, `journal_unavailable`, `admission_unknown`, `evidence_inconsistent`, `operation_pending`, `storage_binding_missing`, `invalid_request`, `node_draining`, `policy_unavailable`, `policy_version_conflict`, and `node_capacity`.

## Source contract

- [Strict decoding, identity derivation, and outcome mapping](https://github.com/cwj2001/cellglen/blob/main/internal/server/create_intent.go)
- [Read-only node acceptance/result projection](https://github.com/cwj2001/cellglen/blob/main/internal/nodeagent/create_result.go)
- [Deterministic execution IDs](https://github.com/cwj2001/cellglen/blob/main/internal/core/execution.go)
