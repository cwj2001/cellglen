# HTTP API reference

Use this reference to look up registered CellGlen HTTP routes, request schemas, headers, and response semantics. All paths are relative to the controller's HTTPS management origin (`apiUrl`) unless marked as data-plane (`sandboxUrl`) or internal role-mTLS routes. Use HTTPS for all remote access; plaintext HTTP is restricted to loopback testing.

For SDK method parity, see [compatibility](compatibility.md); for CLI equivalents, see [CLI reference](cli.md).

## Route families at a glance

- **Templates and lifecycle**: [sandbox management](#sandbox-management-routes) and [template discovery](#template-discovery).
- **Network and credentials**: [network updates](#update-a-running-sandbox) and [secrets](#secrets).
- **Recoverable creation**: [create-intent protocol](#create-intent-protocol) (opt in before submitting).
- **Snapshots and checkpoints**: [local snapshots](#local-snapshots) and [shared checkpoints](#shared-full-checkpoints).
- **Read-only inspection & egress audit**: [diagnostics](#diagnostics).
- **Commands, files, PTY, watch & declared apps**: [fixed sandbox data plane](#fixed-sandbox-data-plane).

Do not apply retry rules across route families: `200` and `202` carry route-specific meanings.

## Authentication and framing

### Public management (`X-API-KEY`)

Public management routes require **exactly one** nonempty header:

```http
X-API-KEY: <raw management API key>
```

The key must match `apiKeySha256` or the optional `previousApiKeySha256` during rotation. The previous key remains valid until its digest is removed and every controller reloads its configuration. Missing, duplicate, or invalid keys return `401` with `{"code":401,"message":"invalid API key"}`. Cookie and Bearer-token authentication are not used for management routes.

- Send `Content-Type: application/json`. Management request bodies are capped at **64 KiB**, must contain one JSON object with no unknown fields, and are bounded by the operator's `managementBodyTimeoutSeconds`.
- JSON responses return `Content-Type: application/json` and `Cache-Control: no-store`. `204` responses have no body.
- Treat create, connect, restore, and resume responses as secrets—they include `envdAccessToken`.

### Standard errors vs. protocol envelopes

Ordinary public errors return:

```json
{ "code": 409, "message": "sandbox operation in progress" }
```

Create-intent responses use an envelope with an optional string `code`; accepted `202` checkpoint descriptors use their own continuation schema.

| Status | Meaning |
| --- | --- |
| `200` | Read/connect/suspend/resume result (for create intents, check `acceptance` and `state`—`200` can mean `failed` or `unknown`) |
| `201` | Created sandbox, resumed sandbox from `connect`, snapshot, fork result array, secret metadata, checkpoint receipt, or ready create-intent POST |
| `202` | Accepted/unknown continuation descriptor (not yet `ready`) |
| `204` | Completed deletion, pause, network replacement, storage refresh, lease extension, or `/healthz` liveness |
| `400` | Invalid JSON, unsupported option/egress selector, or missing required digest |
| `401` | Invalid or missing management key or sandbox access token |
| `403` | Internal mTLS role denied or data-plane port/path policy denied |
| `404` | Resource, template, or diagnostic identity not found (not proof of nonexecution) |
| `409` | Operation in progress, suspended state, owner/binding/egress/port conflict, or `runtime_version_unavailable` |
| `410` | Expired/gone create intent or expired sandbox data grant |
| `429` | Typed create-intent capacity refusal |
| `501` | Explicitly unsupported capability (for example unconfigured `checkpointStore`) |
| `502` | Execution or transport outcome unknown—do **not** replay ordinary create |
| `503` | Required service, policy, or observation temporarily unavailable, or confirmed pre-acceptance capacity refusal |

## Sandbox management routes

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/lifecycle-outcomes-light.svg#gh-light-mode-only" alt="An ordinary create request can yield an SDK-ready response, confirmed nonacceptance, or an unresolved outcome. Descriptor refusal after accepted execution is not nonacceptance. Inspect original work after uncertainty; explicitly delete an owned ready sandbox when finished or let its effective expiry enter removal." />
  <img src="../diagrams/lifecycle-outcomes-dark.svg#gh-dark-mode-only" alt="An ordinary create request can yield an SDK-ready response, confirmed nonacceptance, or an unresolved outcome. Descriptor refusal after accepted execution is not nonacceptance. Inspect original work after uncertainty; explicitly delete an owned ready sandbox when finished or let its effective expiry enter removal." />
</p>

| Method & Path | Request | Success |
| --- | --- | --- |
| `POST /v2/sandboxes` | [Create request](#create-request); a snapshot ID in `templateID` restores that snapshot | `201` descriptor (includes `envdAccessToken`) |
| `POST /v2/sandboxes/{id}/connect` | Optional `timeout` in seconds and `memory`; `memory: false` returns `400` | `200` if already running, `201` after resuming a paused, hibernated, or remote-hibernated sandbox. Both return a descriptor for the same ID. |
| `POST /sandboxes/{id}/pause` | Empty or optional `memory`; `memory: false` returns `400`. Optional `X-CellGlen-Suspend-Level`: `resident` (default), `hibernate`, or `remote`. | `204`; `409` if already suspended |
| `POST /sandboxes/{id}/fork` | Optional `count` (`1..20`, default `1`) and `timeout` in seconds | `201` array with one `{sandbox: <descriptor>}` or `{error: {code, message}}` per requested fork; inspect every item |
| `GET /sandboxes/{id}/metrics` | No body or query parameters | `200` array with one current sample, or `[]` for a suspended sandbox; `502` if guest metrics cannot be read or decoded |
| `POST /sandboxes/{id}/timeout` | `{"timeout": seconds}` | `204` (extend-only; never shortens or revives) |
| `POST /v1/sandboxes/{id}/suspend` | `{"level":"resident\|hibernate\|remote","operationID":"..."}` | `200` token-free details in `paused`, `hibernated`, or `remote-hibernated` |
| `POST /v1/sandboxes/{id}/resume` | `{"operationID":"..."}` | `200` running details + original `envdAccessToken` |
| `GET /sandboxes/{id}` | No body | `200` token-free sandbox details |
| `GET /v2/sandboxes` | [List filters](#details-and-list) | `200` JSON array; `X-Next-Token` when another page exists, `X-Total-Running` only when the state selection includes `running` |
| `DELETE /sandboxes/{id}` | No body | `204` after owned removal |
| `POST /v1/sandboxes/{id}/storage/refresh` | Empty or `{}` | `204` (`409` if mount busy or `storageMode: "none"`) |
| `PUT /sandboxes/{id}/network` | [Replacement network policy](#update-a-running-sandbox) | `204` for a running sandbox |

Details, timeout, and delete use unversioned `/sandboxes/{id}` paths. Forks use a temporary full snapshot and create new sandbox IDs on the source node. The metrics sample contains `timestamp` (RFC3339), `timestampUnix` (seconds), `cpuCount`, `cpuUsedPct`, `memTotal`, `memUsed`, `memCache`, `diskTotal`, and `diskUsed`. Fleet-wide `GET /sandboxes/metrics` returns `501`.

### Create request

```json
{
  "templateID": "base",
  "storageMode": "none",
  "timeout": 300,
  "metadata": { "applicationOperation": "job-001" },
  "envVars": { "EXAMPLE_MODE": "finite" },
  "allow_internet_access": false
}
```

- **`templateID`**: ID of a prebuilt template (`404` if all nodes are observed and none holds it; `503` if availability is unknown or no matching node can accept work). Omission uses controller `templateId`, or returns `400` if there is no default. A snapshot ID restores on its owning node into a new identity, using its captured workload policy rather than new allow/deny selectors.
- **`storageMode` / `storageBindingID`**: `"none"` (no binding ID), `"binding"` + `storageBindingID`, or omit both to select `defaultStorageBindingID` if configured, else `"none"` if `defaultStorageMode: "none"` (emitted by `cellglen init` and `cellglen cluster init`), else `400`.
- **`volumeMounts`**: alternative to `storageMode` and `storageBindingID`. A nonempty array must contain one `{"name":"<binding ID>","path":"/dataset"}` entry selecting a configured read-only dataset binding.
- **`timeout`**: integer seconds (`1..maxTimeoutSeconds`, hard ceiling `86400`); omission uses `defaultTimeoutSeconds`.
- **`metadata` / `envVars`**: up to `64` entries each; keys `1..128` bytes (`envVars` keys match `[A-Za-z_][A-Za-z0-9_]{0,127}`), values up to `4096` bytes without NUL.
- **Rejected overrides**: `autoPause: true`, `autoPauseMemory`, enabled or malformed `autoResume` (no-op `false`, `null`, and `{"enabled": false}` are accepted), `iam`, and `mcp` return `400`.
- **Non-idempotent**: each `POST /v2/sandboxes` starts a separate sandbox. Set SDK `retries: 0` and do not replay on lost reply.

### Node-bounded egress

Workload egress defaults to **deny**. Choose **either** the E2B selector fields **or** the mutually exclusive native `egress` object:

- **E2B selectors**: `allow_internet_access` (`bool`) and/or `network: {"allowOut": [...], "denyOut": [...], "allowPublicTraffic": false}`.
  - Entries accept numeric IP/CIDRs and canonical exact FQDNs (`api.example.com`) or subdomain wildcards (`*.cdn.example.com`, at least two suffix labels—`*` and `*.com` are rejected). URLs, ports, and zone IDs return `400`.
  - Requested set is `(baseline - denyOut) union allowOut`, where `baseline` is all TCP/UDP only when `allow_internet_access: true` (otherwise empty).
  - `allowPublicTraffic` accepts only `false`. If specifying a Python SDK create network object, set `allow_public_traffic=False`. Unsupported fields include `egressProxy`, `maskRequestHost`, and `httpsPorts`.
  - `network.rules` maps HTTPS host patterns to arrays of `{"transform":{"headers":{...}}}`. Header values can reference `${e2b.secrets.<name>}`; the controller resolves references and rejects unknown secrets with `400`. Use placeholders rather than putting credential values in rules.
- **Native `egress` selector** (for per-transport/port precision and [credential brokering](../guides/credentials.md)):
  ```json
  {
    "mode": "allowlist",
    "rules": [{"cidr": "203.0.113.0/24", "protocol": "tcp", "ports": [[443, 443]]}],
    "domains": [{"domain": "api.example.com", "protocol": "tcp", "ports": [[443, 443]]}],
    "credentialRoutes": ["openai"]
  }
  ```
  Modes: `deny`, `allow`, `allowlist` (omitting `mode` defaults to `deny` when `credentialRoutes` is set without `rules`/`domains`). Cannot be combined with `allow_internet_access` or `network` (even `{}`).

The owning node intersects the requested workload destinations with its root ceiling (`/etc/cellglen/vmm-helper.json`) and enforces protected-destination rules. Out-of-ceiling destinations are dropped from ordinary workload selectors; a nonempty request with no permitted intersection returns `400` (`egress_not_permitted`). Each named credential route must be in the ceiling. Responses expose `egress: {version, digest, effective, dns, ipv6}` and, when present, `domains`, `domainDeny`, `credentialRoutes`, and `brokerHosts`. These are policy metadata, not credential values. Updating a running sandbox does not modify the policy stored in an existing snapshot.

### Update a running sandbox

`PUT /sandboxes/{id}/network` replaces the policy rather than merging it. The HTTP body takes `allow_internet_access`, `allowOut`, `denyOut`, and `rules` at the top level, not inside `network`. Alternatively, use the native `egress` selector in place of the E2B allow/deny selectors. `rules` uses the same shape as `network.rules` on ordinary create. Omitted fields are cleared; `{}` resets workload egress to deny and removes broker grants. Configured storage access is handled separately.

Success returns `204`. As on create, workload selectors are intersected with the node ceiling. Invalid selectors, a nonempty request with no permitted intersection, or a disallowed credential route return `400`. A missing or expired sandbox returns `404`; a suspended sandbox returns `409`; an execution backend without runtime update support returns `501`. Updating a secret does not change its value in an active rule: reapply the complete intended network policy to each affected running sandbox.

### Creation and connect response

```text
clientID: string           cluster identity
sandboxID: string          exact sandbox identity
templateID: string
envdVersion: string        execution-observed guest envd version
envdAccessToken: string    secret data-plane capability
egress: object             effective policy and digest
```

`network` and `volumeMounts` are returned in sandbox details, not in this descriptor. If guest `envdVersion` is unavailable, create or connect can return `409` with a message beginning `runtime_version_unavailable` even after the operation took effect. Inspect the original sandbox rather than creating a replacement.

### Lease extension and operation identity

`POST /sandboxes/{id}/timeout` and `POST /v2/sandboxes/{id}/connect` (with `timeout`) are **extend-only** journal commits: `endAt = max(endAt, now + timeout)`. A shorter deadline succeeds without changing `endAt`. `maxTimeoutSeconds` caps each requested timeout, not total elapsed time since creation. A fresh request for an expired or removed sandbox returns `404`.

- For `/timeout` or an explicit-timeout connect to an already-running sandbox, save a single `X-CellGlen-Operation-ID` (`1..200` characters from `[A-Za-z0-9_.:-]`) with the sandbox ID and timeout before sending. Replaying with the same inputs reuses the recorded lease result; changing the timeout under the same ID returns `409`. A historical `/timeout` success can replay as `204` after expiry or removal; it neither revives the sandbox nor proves it still exists. Connect still checks current descriptor availability.
- Connect that resumes a sandbox uses the suspension format instead: `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`. Use this narrower format if the sandbox might be suspended. The same format applies to the optional header on `/pause`.
- On these operation paths the server generates an ID when omitted and echoes the chosen ID in `X-CellGlen-Operation-ID`. A no-timeout connect to an already-running sandbox does not record an operation.
- On explicit-timeout `connect`, `X-CellGlen-Lifetime-Outcome: succeeded` records authoritative lease extension separately from descriptor availability.
- Confirmed extensions re-arm active HTTP/Connect streams to the new `endAt`; ambiguous commits revoke active streams rather than extending them.

### Explicit suspension and same-identity resume

Both routes require `X-API-KEY` and a caller-persisted `operationID` matching `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`. Choose a fresh ID for each distinct operation:

- `POST /v1/sandboxes/{id}/suspend` with `{"level": "resident" | "hibernate" | "remote", "operationID": "..."}` transitions to `paused`, `hibernated`, or `remote-hibernated`.
- `POST /v1/sandboxes/{id}/resume` with `{"operationID": "..."}` resumes the **same** SID, `envdAccessToken`, owner, port set, and original `endAt` (never extends the lease).
- Management `connect` also resumes these states and returns `201`. Without a timeout it preserves the lease; an explicit timeout can extend it after resume. Expired sandboxes cannot be revived. Ordinary data-plane requests never wake a suspended sandbox. Unsupported remote suspension returns `501` when the execution node confirms it did not accept the operation.

### Details and list

`GET /sandboxes/{id}` and items in `GET /v2/sandboxes` return:

```text
clientID, sandboxID, templateID, envdVersion,
cpuCount, memoryMB, diskSizeMB,
startedAt, endAt, state ("running" | "paused" | "hibernated" | "remote-hibernated"),
metadata, allowInternetAccess, egress, network, volumeMounts
```

`network` is the E2B view of the effective policy, not a copy of the request. It has `allowPublicTraffic: false`, may include `allowOut` or `denyOut`, and shows only broker rule hosts with empty header maps. `volumeMounts` is `[]` or one `{name, path}` entry for a `/dataset` binding. Suspended details can omit `envdVersion` when it is unavailable.

List query parameters (`GET /v2/sandboxes`):

| Parameter | Contract |
| --- | --- |
| `limit` | Integer `1..1000` (default `100`) |
| `order` | `desc` (default) or `asc` |
| `state` | Comma-separated `running`, `paused`, `hibernated`, `remote-hibernated` (default: all four) |
| `metadata` | URL-query-encoded `k=v&...` filter inside the parameter value |
| `startedAfter` | RFC3339Nano timestamp |
| `template` | Exact template ID |
| `nextToken` | Opaque `X-Next-Token` from the previous page (keep same filters/order) |

`X-Next-Token` is present when another page exists. `X-Total-Running` is returned only when the state selection includes `running` (including the default selection); it counts matching running sandboxes before pagination. Pending, unknown, and terminal records are omitted.

## Template discovery

| Method and path | Response |
| --- | --- |
| `GET /v1/templates` | `200` object: optional `defaultTemplateID`, `complete`, and `templates`. Entries contain `templateID`, `cpuCount`, `memoryMB`, `diskSizeMB`, `readyNodes`, and optional `default` and `manifestSHA256`. |
| `GET /v2/templates` | `200` array of observed node templates; no query filtering or pagination. Rows contain `templateID`, `buildID`, `aliases`, `names`, `public`, `cpuCount`, `memoryMB`, `diskSizeMB`, `createdAt`, `updatedAt`, `createdBy`, `lastSpawnedAt`, `spawnCount`, `buildCount`, `buildStatus`, and `envdVersion`. Catalog compatibility fields are not build or usage history. |
| `GET /templates/aliases/{alias}` | `200` `{templateID, public}` for an observed template ID (`public: true`) or a ready snapshot ID (`public: false`); otherwise `404`. This route still requires the management key. |
| `DELETE /templates/{templateID}` | `204` after snapshot removal; `501` for an observed static node template; `404` for an unknown ID. |

## Secrets

The vault is write-only with respect to values. Each metadata record contains `secretID`, `name`, `currentVersion`, `metadata`, `createdAt`, and `updatedAt`; it never returns `value`. The `{secretID}` parameter accepts the generated ID or the secret name.

| Method and path | Input | Response |
| --- | --- | --- |
| `POST /secrets` | `{name, value, metadata?}` | `201` metadata |
| `GET /secrets` | Query `limit` (`1..1000`, default `100`), `nextToken` | `200` metadata array; `X-Next-Token` if another page exists |
| `GET /secrets/{secretID}` | No body | `200` metadata |
| `POST /secrets/{secretID}` | `{value, metadata?}`; omitting `metadata` preserves it, `metadata: {}` clears it | `200` metadata with a new `currentVersion` |
| `DELETE /secrets/{secretID}` | No body | `204` |

Names are normalized to lowercase. Values must be nonempty UTF-8, at most 16 KiB, without NUL. Invalid input returns `400`, missing secrets return `404`, and duplicate names return `409`. The cap is 1,000 live secrets; exceeding it returns `409` with `error_code: "secret_limit_reached"` alongside `code` and `message`. Store failures can return `500`, or `503` if the vault is unavailable.

## Create-intent protocol

| Method & Path | Request | Result |
| --- | --- | --- |
| `POST /v1/create-intents` | Strict `{version: 1, clusterId, owner, key, spec}` | Scoped submission/result envelope |
| `GET /v1/create-intents/{descriptor}` | Opaque canonical base64url locator (`<=4096` B) | Read-only same-owner envelope |

Constraints:
- `owner`: `{nodeId, incarnation, generation: 1}`. Scope is `(version, clusterId, nodeId, incarnation, generation, key)`.
- `key`: `1..128` chars from `[A-Za-z0-9._~-]`; `clusterId`: `1..256` bytes.
- `spec`: requires explicit `templateID`, `storageBindingID`, and `timeout` (`1..maxTimeoutSeconds`). Optional: `metadata`, `envVars`, `allow_internet_access`, and `network` with `allowOut`, `denyOut`, or `allowPublicTraffic: false`; alternatively use native `egress`. Create intents do not extract dynamic `network.rules`; those rules are rejected. `storageMode`, `volumeMounts`, and pause overrides are not accepted.
- Field names are case-sensitive; duplicate/unknown fields and null `owner`/`spec` are refused.

Envelope: `{version, descriptor, operationId, sandboxID, acceptance, state, code?, expiresAt?, sandbox?}`. See [create intents](../guides/create-intents.md#reading-acceptance-and-state-together) for the complete status table.

## Local snapshots

The E2B-compatible API exposes full snapshots:

| Method and path | Input | Response |
| --- | --- | --- |
| `POST /sandboxes/{id}/snapshots` | Empty or optional `memory` and `name`; `memory: false` or a nonblank `name` returns `400` | `201` `{snapshotID, names: [snapshotID]}` |
| `GET /snapshots` | Query `sandboxID` (source), `name` (exact snapshot ID), `limit` (`1..1000`, default `100`), `nextToken` | `200` array of ready snapshots as `{snapshotID, names: [snapshotID]}`; `X-Next-Token` if another page exists |

The list is newest first and can be partial if a node catalog is unavailable. Restore through `POST /v2/sandboxes` using the snapshot ID as `templateID`; delete through `DELETE /templates/{templateID}`.

The CellGlen-specific API uses separate paths and response fields:

| Method and path | Request | Success |
| --- | --- | --- |
| `POST /v1/sandboxes/{id}/snapshots` | Empty or `{}` | `201` `{id, sourceId, state, createdAt}` |
| `GET /v1/snapshots/{id}` | No body | `200` snapshot record |
| `DELETE /v1/snapshots/{id}` | No body | `204` local removal |
| `POST /v1/snapshots/{id}/restore` | Optional `{timeout, storageMode, storageBindingID, credentialRoutes}` | `201` new sandbox creation response (inherits zero credential routes unless `credentialRoutes` is explicitly granted) |

## Shared full checkpoints

| Method & Path | Request / Query | Success |
| --- | --- | --- |
| `POST /v1/snapshots/{id}/publish` | Optional `operationID` (`<=200` B) or saved `202` descriptor | `201` `{version: 1, id, manifestSHA256}` or `202` unknown descriptor |
| `GET /v1/checkpoints/{id}` | Required query `manifestSHA256`; optional `nodeID` | `200` `{id, templateID, guestPorts, runtime, archiveBytes, archiveSHA256}` |
| `POST /v1/checkpoints/{id}/restore` | Required `manifestSHA256`, optional target/timeout/`credentialRoutes`/`operationID` (`<=180` B) or saved `202` descriptor | `201` new sandbox or `202` unknown descriptor |

An initial restore that supplies `operationID` must pin the receiver with `nodeID` (`--node` with CLI `--operation-id`). To continue a `202`, submit the saved descriptor unchanged; the API requires a `nodeID` or saved `sandboxID` when `operationID` is present.

Shared list, delete, and GC endpoints are not exposed in v0.1.0. Unconfigured `checkpointStore` returns `501`.

## Diagnostics

All diagnostic routes require `X-API-KEY` and are strictly read-only (never reconcile, replay, or release resources):

| GET Path | Query | Response |
| --- | --- | --- |
| `/v1/diagnostics/nodes/{nodeID}` | None | Node summary, availability, `admissionReasonCode`, capacity |
| `/v1/diagnostics/nodes/{nodeID}/metrics` | None (body rejected `400`) | Bounded Prometheus text gauges (`text/plain; version=0.0.4`, `<=64 KiB`) |
| `/v1/diagnostics/nodes/{nodeID}/operations` | `limit` (`1..100`, default `25`), `cursor` | Paginated node operation records |
| `/v1/diagnostics/nodes/{nodeID}/backlog` | `limit`, `cursor` | Paginated unsettled bindings, cancellations, and operations |
| `/v1/diagnostics/nodes/{nodeID}/operation` | Required `key` (`<=256` B) | Exact node-scoped operation observation |
| `/v1/diagnostics/sandboxes/{sandboxID}` | `limit`, `cursor` | Sandbox binding/operation diagnostics |
| `/v1/diagnostics/sandboxes/{sandboxID}/egress` | `limit` (`0..100`; omitted or `0` uses `25`), `cursor` | Bounded NFLOG and non-secret `broker_request` (`broker:<route>`) egress audit records, drop/gap/suppression counters, `persistenceAvailable` |
| `/v1/diagnostics/sandboxes/{sandboxID}/egress/metrics` | Same query parser as audit: `limit` (`0..100`; omitted or `0` uses `25`), `cursor` | Node-wide egress audit Prometheus gauges, not paginated event records (no sandbox/destination labels) |

Controller diagnostics enforce a 5-second RPC budget, 16 concurrent slots, and a 64 KiB response cap. Missing optional numeric fields mean **unknown**, never zero.

## Fixed sandbox data plane

Send **exactly one** of each header to `sandboxUrl` (controller proxy or standalone `data-gateway`):

```http
E2b-Sandbox-Id: <sandboxID>
E2b-Sandbox-Port: 49983        # or an operator-declared guest httpPort
X-Access-Token: <envdAccessToken>
```

Any of these headers dispatches directly to data routing before management or health probes.

### `envd` target (port `49983`)

Allowed normalized paths (internal `/init`, `/broker`, `/broker/*` such as `/broker/ca`, `/identity/rotate`, `/upgrade`, `/freeze`, and `/unfreeze` are always blocked):

| Method | Allowed Paths |
| --- | --- |
| `GET` | `/health`, `/files`, `/envs`, `/metrics` |
| `POST` | `/files`, `/files/compose`, `/process.Process/{method}`, `/filesystem.Filesystem/{method}` |

Optional Basic `Authorization` selects the guest username (empty password, `<=128` B) rather than management auth.

### Declared application HTTP (`httpPorts`)

When a node's immutable `httpPorts` includes a guest port (e.g., `8080`), set `E2b-Sandbox-Port: 8080`. The relay strips platform headers (`E2b-Sandbox-Id`, `E2b-Sandbox-Port`, `X-Access-Token`, `X-API-KEY`, node authority headers), rewrites `Host`, and forwards application method, path, query, and `Authorization` to the guest. `CONNECT` and HTTP `Upgrade` (WebSocket) are refused (`403`).

Active HTTP/Connect streams on both targets follow the committed lease (`endAt`) and are revoked on expiry, deletion, capture, suspension, storage refresh, an ambiguous lease extension, or a network integrity failure. Data-plane requests never auto-resume a sandbox.

## Internal operator and transport routes

Internal routes require verified TLS 1.3 role-mTLS certificates (never `X-API-KEY`):

| Endpoint | Required Role & Purpose |
| --- | --- |
| `POST /internal/nodes/heartbeat` | Node role + matching `clusterId`/node/incarnation headers |
| `GET /internal/nodes` | Controller role: registered nodes, incarnations, leases, and `accepting` state (`cellglen node list`) |
| `GET /internal/nodes/{id}/sandboxes` | Controller role, no query parameters: `200` `{nodeId, items}`; `404` for an unknown node, `503` if its catalog cannot be read. |
| `GET /internal/nodes/{id}/policy` | Controller role: joined desired policy `{id, incarnation, revision, state, maxInstances, maxSnapshots}` (`cellglen node policy get`) |
| `POST /internal/nodes/{id}/drain` | Controller role: strict 5-field CAS policy action `{actionId, incarnation, expectedRevision, maxInstances, maxSnapshots}` (`cellglen node drain`) |
| `POST /internal/nodes/{id}/ready` | Controller role: same 5-field CAS body + fresh lease requirement (`cellglen node ready`) |
| `GET /internal/node-policy-actions/{actionId}` | Controller role: durable `decision`, historical `application`, and current `relevance` (`cellglen node action`) |
| Node `POST /v1/commands` | Controller role only: private execution RPC over mTLS |
| Node `/v1/executions/{id}/...` | Controller or authorized data-gateway role: private sandbox data relay over mTLS |

Node sandbox items include `sandboxID`, `templateID`, `state`, `startedAt`, `endAt`, `cpuCount`, `memoryMB`, `diskSizeMB`, and optional `metadata`. Only running or suspended sandboxes are listed; access tokens are not returned.

## Health and readiness

Neither probe requires a management key or request parameters:

| Route | Response |
| --- | --- |
| `GET /healthz` | Controller and gateway: `204` process liveness. Does not inspect execution nodes. |
| `GET /readyz` | Controller: `200` when ready, `503` otherwise. JSON: `{ready, admitting, totalNodes, eligibleNodes, reason?}`. |

Readiness uses current node observations without synchronous database or node requests. A ready controller can return `admitting: false` when all nodes are draining. When not ready, `reason` is `configuration_superseded` or `no_eligible_nodes`.

## Source anchors

- [Public routes and handlers](https://github.com/cwj2001/cellglen/blob/main/internal/server/server.go), [list pagination](https://github.com/cwj2001/cellglen/blob/main/internal/server/list.go), [create intents](https://github.com/cwj2001/cellglen/blob/main/internal/server/create_intent.go), [checkpoints](https://github.com/cwj2001/cellglen/blob/main/internal/server/checkpoints.go), [diagnostics](https://github.com/cwj2001/cellglen/blob/main/internal/server/diagnostics.go)
- [Data-plane policy](https://github.com/cwj2001/cellglen/blob/main/internal/guestproxy/policy.go) and [gateway handler](https://github.com/cwj2001/cellglen/blob/main/internal/datagateway/handler.go)
