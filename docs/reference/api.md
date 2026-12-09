# HTTP API reference

Use this reference to look up registered CellGlen HTTP routes, request schemas, headers, and response semantics. All paths are relative to the controller's HTTPS management origin (`apiUrl`) unless marked as data-plane (`sandboxUrl`) or internal role-mTLS routes. Use HTTPS for all remote access; plaintext HTTP is restricted to loopback testing.

For SDK method parity, see [compatibility](compatibility.md); for CLI equivalents, see [CLI reference](cli.md).

## Route families at a glance

- **Templates & sandbox lifecycle**: [sandbox management routes](#sandbox-management-routes) (ordinary create is non-idempotent).
- **Recoverable creation**: [create-intent protocol](#create-intent-protocol) (opt in before submitting).
- **Snapshots & shared checkpoints**: [local snapshots](#local-snapshots) and [shared Full checkpoints](#shared-full-checkpoints).
- **Read-only inspection & egress audit**: [diagnostics](#diagnostics).
- **Commands, files, PTY, watch & declared apps**: [fixed sandbox data plane](#fixed-sandbox-data-plane).

Do not apply retry rules across route families: `200` and `202` carry route-specific meanings.

## Authentication and framing

### Public management (`X-API-KEY`)

Public management routes require **exactly one** nonempty header:

```http
X-API-KEY: <raw management API key>
```

The controller compares its SHA-256 digest with configured `apiKeySha256`. Missing, duplicate, or invalid keys return `401` with `{"code":401,"message":"invalid API key"}`. Cookie and Bearer-token authentication are not used for management routes.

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
| `201` | Created sandbox, captured snapshot, committed checkpoint receipt, or ready create-intent POST |
| `202` | Accepted/unknown continuation descriptor (not yet `ready`) |
| `204` | Completed deletion, storage refresh, lease extension, or `/healthz` liveness |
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
| `GET /v1/templates` | No body | `200` observed template catalog (`defaultTemplateID`, `complete`, `templates[]`) |
| `POST /v2/sandboxes` | [Create request](#create-request) | `201` creation response (includes `envdAccessToken`) |
| `POST /v2/sandboxes/{id}/connect` | `{}` or `{"timeout": seconds}`; `memory` rejected | `200` creation response for same running ID; explicit timeout is extend-only |
| `POST /sandboxes/{id}/timeout` | `{"timeout": seconds}` | `204` (extend-only; never shortens or revives) |
| `POST /v1/sandboxes/{id}/suspend` | `{"level":"resident\|hibernate\|remote","operationID":"..."}` | `200` token-free details in `paused`, `hibernated`, or `remote-hibernated` |
| `POST /v1/sandboxes/{id}/resume` | `{"operationID":"..."}` | `200` running details + original `envdAccessToken` |
| `GET /sandboxes/{id}` | No body | `200` token-free sandbox details |
| `GET /v2/sandboxes` | [List filters](#details-and-list) | `200` JSON array + `X-Next-Token` / `X-Total-Running` headers |
| `DELETE /sandboxes/{id}` | No body | `204` after owned removal |
| `POST /v1/sandboxes/{id}/storage/refresh` | Empty or `{}` | `204` (`409` if mount busy or `storageMode: "none"`) |
| `PUT /sandboxes/{id}/network` | — | Always `400` (egress policy is immutable after capture) |

Note the unversioned `/sandboxes/{id}` path for details, timeout, and delete (`GET /v2/sandboxes/{id}` is not registered).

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

- **`templateID`**: logical ID of an offline-built template (`404` if all nodes are observed and none holds it; `503` if unobserved/unavailable). Uses controller `templateId` default if omitted.
- **`storageMode` / `storageBindingID`**: `"none"` (no binding ID), `"binding"` + `storageBindingID`, or omit both to select `defaultStorageBindingID` if configured, else `"none"` if `defaultStorageMode: "none"` (emitted by `cellglen init` and `cellglen cluster init`), else `400`.
- **`timeout`**: integer seconds (`1..maxTimeoutSeconds`, hard ceiling `86400`).
- **`metadata` / `envVars`**: up to `64` entries each; keys `1..128` bytes (`envVars` keys match `[A-Za-z_][A-Za-z0-9_]{0,127}`), values up to `4096` bytes without NUL.
- **Rejected overrides**: `autoPause: true`, `autoPauseMemory`, enabled or malformed `autoResume` (no-op `false`, `null`, and `{"enabled": false}` are accepted), `iam`, and `mcp` return `400`.
- **Non-idempotent**: each `POST /v2/sandboxes` starts a separate sandbox. Set SDK `retries: 0` and do not replay on lost reply.

### Immutable, node-bounded egress

Workload egress defaults to **deny**. Choose **either** the E2B selector fields **or** the mutually exclusive native `egress` object:

- **E2B selectors**: `allow_internet_access` (`bool`) and/or `network: {"allowOut": [...], "denyOut": [...], "allowPublicTraffic": false}`.
  - Entries accept numeric IP/CIDRs and canonical exact FQDNs (`api.example.com`) or subdomain wildcards (`*.cdn.example.com`, at least two suffix labels—`*` and `*.com` are rejected). URLs, ports, and zone IDs return `400`.
  - Requested set is `(baseline - denyOut) union allowOut`, where `baseline` is all TCP/UDP only when `allow_internet_access: true` (otherwise empty).
  - `allowPublicTraffic` accepts **only `false`** (the official Python E2B SDK v2 sends `true` when omitted, so always pass `'allow_public_traffic': False`). Unknown network fields (`egressProxy`, `maskRequestHost`, `httpsPorts`, `rules`) return `400`.
- **Native `egress` selector** (for per-transport/port precision and [secretless credential brokering](../guides/credentials.md)):
  ```json
  {
    "mode": "allowlist",
    "rules": [{"cidr": "203.0.113.0/24", "protocol": "tcp", "ports": [[443, 443]]}],
    "domains": [{"domain": "api.example.com", "protocol": "tcp", "ports": [[443, 443]]}],
    "credentialRoutes": ["openai"]
  }
  ```
  Modes: `deny`, `allow`, `allowlist` (omitting `mode` defaults to `deny` when `credentialRoutes` is set without `rules`/`domains`). Cannot be combined with `allow_internet_access` or `network` (even `{}`).

The owning node intersects the request with its root ceiling (`/etc/cellglen/vmm-helper.json`) and mandatory protected-destination rules (RFC1918, loopback, link-local, metadata `169.254.169.254` / `fd00:ec2::254`, `controlAddresses`). A nonempty request with an empty intersection returns `400 egress_not_permitted`. Responses expose `egress: {version, digest, effective, dns, ipv6}` (plus `domains` / `domainDeny` / canonical `credentialRoutes` when set—never broker secrets, origins, or placeholders). Egress policy is immutable once captured.

### Creation and connect response

```text
clientID: string           cluster identity
sandboxID: string          exact sandbox identity
templateID: string
envdVersion: string        execution-observed guest envd version
envdAccessToken: string    secret data-plane capability
egress: object             immutable effective policy and digest
```

If retained guest `envdVersion` is unavailable, create/connect returns `409` with `runtime_version_unavailable` without altering accepted execution—inspect the original SID rather than creating a replacement.

### Lease extension and operation identity

`POST /sandboxes/{id}/timeout` and `POST /v2/sandboxes/{id}/connect` (with `timeout`) are **extend-only** journal commits: `endAt = max(endAt, now + timeout)`. Shorter values succeed as a no-op; expired/removed sandboxes return `404`.

- Supply a single optional `X-CellGlen-Operation-ID` header (`1..200` chars from `[A-Za-z0-9_.:-]`) saved with the SID and timeout before sending. Replaying the exact same SID, ID, and timeout returns the original outcome; changing timeout under the same ID returns `409`.
- If omitted, the server generates an ID once per HTTP invocation and echoes it in `X-CellGlen-Operation-ID`.
- On explicit-timeout `connect`, `X-CellGlen-Lifetime-Outcome: succeeded` records authoritative lease extension separately from descriptor availability.
- Confirmed extensions re-arm active HTTP/Connect streams to the new `endAt`; ambiguous commits revoke active streams rather than extending them.

### Explicit suspension and same-identity resume

Both routes require `X-API-KEY` and a caller-persisted `operationID` (`1..64` chars from `[A-Za-z0-9_.-]`, starting alphanumeric; fresh ID per cycle):

- `POST /v1/sandboxes/{id}/suspend` with `{"level": "resident" | "hibernate" | "remote", "operationID": "..."}` transitions to `paused`, `hibernated`, or `remote-hibernated`.
- `POST /v1/sandboxes/{id}/resume` with `{"operationID": "..."}` resumes the **same** SID, `envdAccessToken`, owner, port set, and original `endAt` (never extends the lease).
- `connect` returns `409` while suspended; traffic never wakes a suspended sandbox. Authenticated nonaccepted `remote_suspension_unsupported` maps to `501`.

### Details and list

`GET /sandboxes/{id}` and items in `GET /v2/sandboxes` return:

```text
clientID, sandboxID, templateID, envdVersion,
cpuCount, memoryMB, diskSizeMB,
startedAt, endAt, state ("running" | "paused" | "hibernated" | "remote-hibernated"),
metadata, allowInternetAccess, egress
```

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

Response headers include `X-Next-Token` and `X-Total-Running` (matching running count before pagination). Pending, unknown, and terminal records are omitted.

## Create-intent protocol

| Method & Path | Request | Result |
| --- | --- | --- |
| `POST /v1/create-intents` | Strict `{version: 1, clusterId, owner, key, spec}` | Scoped submission/result envelope |
| `GET /v1/create-intents/{descriptor}` | Opaque canonical base64url locator (`<=4096` B) | Read-only same-owner envelope |

Constraints:
- `owner`: `{nodeId, incarnation, generation: 1}`. Scope is `(version, clusterId, nodeId, incarnation, generation, key)`.
- `key`: `1..128` chars from `[A-Za-z0-9._~-]`; `clusterId`: `1..256` bytes.
- `spec`: requires explicit `templateID`, `storageBindingID`, `timeout` (`1..maxTimeoutSeconds`), optional `metadata`, `envVars`, and the same egress selectors as ordinary create. Rejects `storageMode` and pause overrides.
- Field names are case-sensitive; duplicate/unknown fields and null `owner`/`spec` are refused.

Envelope: `{version, descriptor, operationId, sandboxID, acceptance, state, code?, expiresAt?, sandbox?}`. See [create intents](../guides/create-intents.md#reading-acceptance-and-state-together) for the complete status table.

## Local snapshots

| Method & Path | Request | Success |
| --- | --- | --- |
| `POST /v1/sandboxes/{id}/snapshots` | Empty or `{}` | `201` `{id, sourceId, state, createdAt}` |
| `GET /v1/snapshots/{id}` | No body | `200` snapshot record |
| `DELETE /v1/snapshots/{id}` | No body | `204` local removal |
| `POST /v1/snapshots/{id}/restore` | Optional `{timeout, storageMode, storageBindingID, credentialRoutes}` | `201` new sandbox creation response (inherits zero credential routes unless `credentialRoutes` is explicitly granted) |

## Shared Full checkpoints

| Method & Path | Request / Query | Success |
| --- | --- | --- |
| `POST /v1/snapshots/{id}/publish` | Optional `operationID` (`<=200` B) or saved `202` descriptor | `201` `{version: 1, id, manifestSHA256}` or `202` unknown descriptor |
| `GET /v1/checkpoints/{id}` | Required query `manifestSHA256`; optional `nodeID` | `200` `{id, templateID, guestPorts, runtime, archiveBytes, archiveSHA256}` |
| `POST /v1/checkpoints/{id}/restore` | Required `manifestSHA256`, optional target/timeout/`credentialRoutes`/`operationID` (`<=180` B) or saved `202` descriptor | `201` new sandbox or `202` unknown descriptor |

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
| `/v1/diagnostics/sandboxes/{sandboxID}/egress` | `limit` (`1..100`, default `25`), `cursor` | Bounded NFLOG and non-secret `broker_request` (`broker:<route>`) egress audit records, drop/gap/suppression counters, `persistenceAvailable` |
| `/v1/diagnostics/sandboxes/{sandboxID}/egress/metrics` | None | Node-wide egress audit Prometheus gauges (no sandbox/destination labels) |

Controller diagnostics enforce a 5-second RPC budget, 16 concurrent slots, and a 64 KiB response cap. Missing optional numeric fields mean **unknown**, never zero.

## Fixed sandbox data plane

Send **exactly one** of each header to `sandboxUrl` (controller proxy or standalone `data-gateway`):

```http
E2b-Sandbox-Id: <sandboxID>
E2b-Sandbox-Port: 49983        # or an operator-declared guest httpPort
X-Access-Token: <envdAccessToken>
```

Any of these headers dispatches directly to data routing before management or `/healthz` routes.

### `envd` target (port `49983`)

Allowed normalized paths (internal `/init`, `/broker`, `/broker/*` such as `/broker/ca`, `/identity/rotate`, `/upgrade`, `/freeze`, and `/unfreeze` are always blocked):

| Method | Allowed Paths |
| --- | --- |
| `GET` | `/health`, `/files`, `/envs`, `/metrics` |
| `POST` | `/files`, `/files/compose`, `/process.Process/{method}`, `/filesystem.Filesystem/{method}` |

Optional Basic `Authorization` selects the guest username (empty password, `<=128` B) rather than management auth.

### Declared application HTTP (`httpPorts`)

When a node's immutable `httpPorts` includes a guest port (e.g., `8080`), set `E2b-Sandbox-Port: 8080`. The relay strips platform headers (`E2b-Sandbox-Id`, `E2b-Sandbox-Port`, `X-Access-Token`, `X-API-KEY`, node authority headers), rewrites `Host`, and forwards application method, path, query, and `Authorization` to the guest. `CONNECT` and HTTP `Upgrade` (WebSocket) are refused (`403`).

Active HTTP/Connect streams on both `envd` and declared application ports are bound to the owning node's committed journal lease (`endAt`) and revoked within milliseconds (**3–15 ms** observed) on expiry, deletion, capture, suspension, storage refresh, ambiguous lease commit, or integrity fence.

## Internal operator and transport routes

Internal routes require verified TLS 1.3 role-mTLS certificates (never `X-API-KEY`):

| Endpoint | Required Role & Purpose |
| --- | --- |
| `POST /internal/nodes/heartbeat` | Node role + matching `clusterId`/node/incarnation headers |
| `GET /internal/nodes` | Controller role: registered nodes, incarnations, leases, and `accepting` state (`cellglen node list`) |
| `GET /internal/nodes/{id}/policy` | Controller role: joined desired policy `{id, incarnation, revision, state, maxInstances, maxSnapshots}` (`cellglen node policy get`) |
| `POST /internal/nodes/{id}/drain` | Controller role: strict 5-field CAS policy action `{actionId, incarnation, expectedRevision, maxInstances, maxSnapshots}` (`cellglen node drain`) |
| `POST /internal/nodes/{id}/ready` | Controller role: same 5-field CAS body + fresh lease requirement (`cellglen node ready`) |
| `GET /internal/node-policy-actions/{actionId}` | Controller role: durable `decision`, historical `application`, and current `relevance` (`cellglen node action`) |
| `GET /healthz` | Unauthenticated `204` HTTP process liveness only (controller and gateway) |
| Node `POST /v1/commands` & `/v1/executions/{id}/...` | Private controller/gateway role mTLS RPC and data relay |

## Source anchors

- [Public routes and handlers](https://github.com/cwj2001/cellglen/blob/main/internal/server/server.go), [list pagination](https://github.com/cwj2001/cellglen/blob/main/internal/server/list.go), [create intents](https://github.com/cwj2001/cellglen/blob/main/internal/server/create_intent.go), [checkpoints](https://github.com/cwj2001/cellglen/blob/main/internal/server/checkpoints.go), [diagnostics](https://github.com/cwj2001/cellglen/blob/main/internal/server/diagnostics.go)
- [Data-plane policy](https://github.com/cwj2001/cellglen/blob/main/internal/guestproxy/policy.go) and [gateway handler](https://github.com/cwj2001/cellglen/blob/main/internal/datagateway/handler.go)
