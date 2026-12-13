# Recoverable creation with create intents

A lost response to `POST /v2/sandboxes` (also used by SDK `Sandbox.create()`) does not tell you whether a sandbox started. Repeating ordinary create can start a second one. A **create intent** ties creation to a saved request and one execution node, so you can recover the original outcome without changing either.

## How recovery works

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/create-intent-recovery-light.svg#gh-light-mode-only" alt="A saved full intent is submitted once. A received descriptor is queried with GET; a completely lost reply is recovered with the identical saved POST. Both routes observe the same owner and operation before returning an outcome, without inventing a new key or sandbox." />
  <img src="../diagrams/create-intent-recovery-dark.svg#gh-dark-mode-only" alt="A saved full intent is submitted once. A received descriptor is queried with GET; a completely lost reply is recovered with the identical saved POST. Both routes observe the same owner and operation before returning an outcome, without inventing a new key or sandbox." />
</p>

1. **Save the request:** Keep the full intent JSON (`version`, `clusterId`, `owner`, `key`, `spec`) in a private regular file with mode `0600`.
2. **Submit it:** Send `POST /v1/create-intents`. Save the HTTP status and complete response privately. A protocol response includes `descriptor`, `acceptance`, and `state`; a request error may contain no descriptor.
3. **Resolve pending or unknown outcomes:** If you received a descriptor, check it with read-only `GET /v1/create-intents/{descriptor}`. If you lost the reply, the CLI can derive a descriptor for a read-only lookup from the saved request. To resubmit after a lost reply, send only the **unchanged saved POST**. The server checks for the original operation before submitting work.
4. **Use a ready sandbox:** Proceed only on `accepted / ready` with a `sandbox` object in a successful response. `Sandbox.connect(sandboxID)` uses the management API; direct data requests use the returned `envdAccessToken`. Delete that exact owned ID when finished.

An already-uncertain ordinary `POST /v2/sandboxes` cannot be converted retroactively into a create intent—opt in before submitting.

## Prerequisites and exact request shape

Get the cluster ID from your operator and the target node ID and current incarnation from `cellglen node list` using an operator mTLS profile. Use `generation: 1`, a template available on that node, and a configured [read-only dataset binding](storage.md). Replace the example values below with those from your deployment. This example uses the `base` template from the cluster guide; use the actual template ID for your node. There is no automatic failover to a different node.

```json
{
  "version": 1,
  "clusterId": "example-cluster",
  "owner": {
    "nodeId": "node-a",
    "incarnation": "example-node-incarnation",
    "generation": 1
  },
  "key": "invoice-job-20261206-001",
  "spec": {
    "templateID": "base",
    "storageBindingID": "dataset-a",
    "timeout": 300,
    "metadata": { "applicationOperation": "invoice-job-20261206-001" },
    "envVars": { "JOB_MODE": "finite" }
  }
}
```

| Object | Required fields | Optional fields |
| --- | --- | --- |
| Request | `version` (`1`), `clusterId`, `owner`, `key`, `spec` | None |
| `owner` | `nodeId`, `incarnation`, `generation` (`1`) | None |
| `spec` | `templateID`, `storageBindingID`, `timeout` (seconds, `1..maxTimeoutSeconds`) | `metadata`, `envVars`, and the egress selectors below |

Names are case-sensitive. The decoder rejects unknown or duplicate fields and null `owner` or `spec` objects. `key` is `1..128` characters from `[A-Za-z0-9._~-]`; `clusterId` is `1..256` bytes. `storageMode`, `volumeMounts`, `autoPause`, `iam`, and `mcp` are not accepted.

For optional [node-bounded egress](../reference/api.md#node-bounded-egress), choose one of these forms:

- `allow_internet_access` (boolean) and/or `network` with `allowOut`, `denyOut`, and `allowPublicTraffic` (only `false` is accepted). `allowOut` and `denyOut` accept IP addresses, CIDRs, and supported exact or wildcard domain patterns, not URLs or entries with a port.
- Native `egress` with `mode`, `rules`, `domains`, or `credentialRoutes` for named operator-configured routes. Do not combine it with `network` or `allow_internet_access`.

**Dynamic `network.rules` is not accepted in a create intent.** It belongs to [ordinary create or running policy updates](../reference/api.md#update-a-running-sandbox), not to this request schema. Any requested egress must fit the node's ceiling.

## Scope and conflict rules

The operation scope is `(version, clusterId, nodeId, incarnation, generation, key)`. The server deterministically derives an operation ID (`ci1-...`) and `sandboxID`, and hashes the accepted spec:

- **Same scope and spec:** Once an operation is recorded, the request observes that operation instead of starting a second VM.
- **Same scope with a different spec:** If an operation is already recorded, the server rejects the change (`409`, `operation_conflict`).
- **Wrong cluster, generation, or mismatched owner:** The server refuses the request (`409`, `owner_mismatch`). An owner the controller cannot observe can instead produce `503`.
- **Same key under another valid owner or cluster:** This is a separate operation. Never switch scope to recover an uncertain request.

## CLI and HTTP examples

### Using `cellglen` CLI

Set `CELLGLEN_INTENT_FILE` to your saved private request path. The CLI writes an operation receipt before dispatching the create:

```sh
cellglen -o json sandbox create-intent --request-file "$CELLGLEN_INTENT_FILE"
```

For a read-only lookup, give the CLI either the original file or `--descriptor` with the actual nonempty descriptor from `.data.descriptor` in the reply. The request-file form also works when you did not receive a descriptor:

```sh
cellglen -o json sandbox intent-get --request-file "$CELLGLEN_INTENT_FILE"
```

### Using HTTPS directly

<details>
<summary>JavaScript submission and read-only lookup</summary>

Use Node.js 22+ and trust the deployment CA. Set `CELLGLEN_API_URL` and `CELLGLEN_API_KEY`, point `CELLGLEN_INTENT_FILE` to the saved request, and set `CELLGLEN_INTENT_REPLY_FILE` to a new path in an owned `0700` directory.

```js
import { open, readFile } from 'node:fs/promises';

const { CELLGLEN_API_URL, CELLGLEN_API_KEY, CELLGLEN_INTENT_FILE,
  CELLGLEN_INTENT_REPLY_FILE } = process.env;
if (!CELLGLEN_API_URL || !CELLGLEN_API_KEY || !CELLGLEN_INTENT_FILE ||
    !CELLGLEN_INTENT_REPLY_FILE) {
  throw new Error('Set the API origin, management key, request file, and reply file');
}

async function observe(method, path, replyPath, body) {
  const output = await open(replyPath, 'wx', 0o600);
  try {
    const response = await fetch(new URL(path, CELLGLEN_API_URL), {
      method,
      redirect: 'error',
      headers: { 'X-API-KEY': CELLGLEN_API_KEY, 'Content-Type': 'application/json' },
      body,
      signal: AbortSignal.timeout(30_000),
    });
    const result = { status: response.status, envelope: await response.json() };
    await output.writeFile(JSON.stringify(result) + '\n');
    return result;
  } finally {
    await output.close();
  }
}

async function submitAndObserve() {
  // Send the original saved bytes, not a rebuilt request.
  const request = await readFile(CELLGLEN_INTENT_FILE);
  let result = await observe('POST', '/v1/create-intents', CELLGLEN_INTENT_REPLY_FILE, request);
  const { descriptor, state } = result.envelope ?? {};
  if (typeof descriptor !== 'string' || !descriptor) {
    throw new Error(`No intent descriptor in HTTP ${result.status}; inspect the saved reply`);
  }
  if (state === 'pending' || state === 'unknown') {
    result = await observe('GET', `/v1/create-intents/${encodeURIComponent(descriptor)}`,
      `${CELLGLEN_INTENT_REPLY_FILE}.lookup`);
  }
  const { status, envelope } = result;
  if ((status === 200 || status === 201) && envelope?.descriptor === descriptor &&
      envelope.acceptance === 'accepted' && envelope.state === 'ready' &&
      typeof envelope.sandbox?.sandboxID === 'string' && envelope.sandbox.sandboxID) {
    return envelope.sandbox;
  }
  throw new Error(`No ready sandbox in HTTP ${status}; use the saved reply and status table`);
}

const sandboxDescriptor = await submitAndObserve();
// Contains envdAccessToken. Do not log it.
```

The example makes at most one lookup. To check an unresolved result again, use the saved descriptor or the CLI's read-only request-file form; do not rerun submission blindly.

</details>

## Reading `acceptance` and `state` together

Check **both** the HTTP status and the envelope's `acceptance` + `state` fields—`200` can mean `failed` or `unknown`:

| `acceptance / state` | POST status | GET status | Meaning and next action |
| --- | --- | --- | --- |
| `accepted / ready` (with `sandbox`) | `201` | `200` | Ready under its original owner and `expiresAt`; connect to `sandboxID` |
| `accepted / ready` (`runtime_version_unavailable`, no `sandbox`) | `409` | `409` | Execution is ready, but guest `envd` version metadata is unavailable; inspect the original SID/owner, never recreate |
| `accepted / pending` | `202` | `200` | Durably accepted; poll `GET /v1/create-intents/{descriptor}` |
| `accepted / unknown` or `unknown / unknown` | `202` or `503` | `200` or `503` | Unresolved; preserve original scope and inspect via diagnostics |
| `unaccepted / not_accepted` | `404` or a pre-acceptance refusal (`400`, `409`, `429`) | `404` | Absent at observation time or refused before acceptance. Absence alone does not settle an in-flight request. |
| `accepted / failed` | `200` | `200` | Startup failed and cleanup was confirmed. No usable sandbox. |
| `accepted / gone` | `410` | `410` | Expired, cancelled, or deleted. No replacement token or lease. |

The envelope may add a string `code` such as `node_capacity`, `storage_binding_missing`, `owner_unavailable`, or `journal_unavailable`. Errors that occur outside the intent protocol use the [standard error body](../reference/api.md#standard-errors-vs-protocol-envelopes) instead, with no `descriptor`, `acceptance`, or `state`. Examples include `400` for malformed input, `401` for an invalid API key, and `409` for a mismatched owner or conflicting operation.

## Source contract

- [Strict decoding, identity derivation, and outcome mapping](https://github.com/cwj2001/cellglen/blob/main/internal/server/create_intent.go)
- [Read-only node acceptance/result projection](https://github.com/cwj2001/cellglen/blob/main/internal/nodeagent/create_result.go)
- [Deterministic execution IDs](https://github.com/cwj2001/cellglen/blob/main/internal/core/execution.go)
