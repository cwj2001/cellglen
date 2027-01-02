# HTTP API reference

HTTP routes, request schemas, headers, and response semantics for CellGlen. All paths are relative to the controller's HTTPS management origin (`apiUrl`) unless marked as data-plane (`sandboxUrl`) or internal role-mTLS routes. Use HTTPS for all remote access; plaintext HTTP is restricted to loopback testing.

For SDK method parity, see [compatibility](compatibility.md); for CLI equivalents, see [CLI reference](cli.md).

## Route families at a glance

- **Templates and lifecycle**: [sandbox management](#sandbox-management-routes), [template discovery](#template-discovery), and [online template builds](#online-template-builds).
- **Network and credentials**: [network updates](#update-a-running-sandbox) and [secrets](#secrets).
- **Recoverable creation**: [asynchronous create and readiness](#asynchronous-create-and-readiness) and the [create-intent protocol](#create-intent-protocol) (opt in before submitting).
- **Snapshots and checkpoints**: [local snapshots](#local-snapshots) and [shared checkpoints](#shared-full-checkpoints).
- **Rollouts**: [batch operations](#batch-sandbox-operations) and [fork from a step](#fork-from-a-step).
- **Fleet administration**: [dynamic node registry](#dynamic-node-registry) (controller-role mTLS).
- **Read-only inspection & egress audit**: [diagnostics](#diagnostics).
- **Commands, files, PTY, watch, `getHost` & declared apps**: [fixed sandbox data plane](#fixed-sandbox-data-plane).

Do not apply retry rules across route families: `200` and `202` carry route-specific meanings.

## Authentication and framing

### Public management (`X-API-KEY`)

Public management routes require **exactly one** nonempty admin header, except for the [scoped orchestrator](#scoped-orchestrators) operations below:

```http
X-API-KEY: <raw management API key>
```

- **Key verification**: matches `apiKeySha256` or optional `previousApiKeySha256` during rotation. Duplicate, empty or invalid keys return `401`, even if a valid spawn token is also present. Cookies and Bearer tokens never grant admin access.
- **Bodies & responses**: send `Content-Type: application/json` with a single strict JSON object (`<= 64 KiB` unless noted, bounded by `managementBodyTimeoutSeconds`; empty body allowed on routes like pause/connect). JSON replies include `Cache-Control: no-store`; `204` has no body.
- **Handle tokens as secrets**: create, connect, restore and resume descriptors include `envdAccessToken` and `trafficAccessToken`. List, inspect and suspend never issue them. Batch creates and step forks use `accessToken` in individual results; connect to the returned ID to obtain the application credential.

### Standard errors vs. protocol envelopes

Ordinary public errors return:

```json
{
  "code": 409,
  "message": "sandbox operation in progress",
  "error_code": "conflict",
  "hint": "Inspect the current resource state before retrying."
}
```

Create-intent responses use an envelope with an optional string `code`; accepted `202` checkpoint descriptors use their own continuation schema.

| Status | Meaning |
| --- | --- |
| `200` | Read/connect/suspend/resume result (for create intents, check `acceptance` and `state`—`200` can mean `failed` or `unknown`) |
| `201` | Created sandbox, resumed sandbox from `connect`, snapshot, fork result array, secret metadata, checkpoint receipt, or ready create-intent POST |
| `202` | Async create or batch admission, or a route-specific continuation descriptor; not proof of sandbox readiness |
| `204` | Completed deletion, pause, network replacement, storage refresh, lease extension, or `/healthz` liveness |
| `400` | Invalid JSON, unsupported option/egress selector, or missing required digest |
| `401` | Invalid or missing management key or sandbox access token |
| `403` | Internal mTLS role denied or data-plane port/path policy denied |
| `404` | Resource, template, or diagnostic identity not found (does not rule out earlier execution) |
| `409` | Operation in progress, suspended state, owner/binding/egress/port conflict, or `runtime_version_unavailable` |
| `410` | Failed sandbox, expired/gone create intent, or expired sandbox data grant |
| `429` | Typed create-intent capacity refusal |
| `501` | Explicitly unsupported capability (for example unconfigured `checkpointStore`) |
| `502` | Guest unavailable on E2B data routes, or execution or transport outcome unknown—do **not** replay ordinary create |
| `503` | Required service, policy, or observation temporarily unavailable, or confirmed pre-acceptance capacity refusal |

## Sandbox management routes

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/lifecycle-outcomes-light.svg#gh-light-mode-only" alt="An ordinary create request can yield an SDK-ready response, confirmed refusal, or an unresolved outcome. A 409 descriptor refusal after acceptance means the sandbox may still be running. Inspect original work after uncertainty; delete an owned sandbox when finished or let its lease expire." />
  <img src="../public/diagrams/lifecycle-outcomes-dark.svg#gh-dark-mode-only" alt="An ordinary create request can yield an SDK-ready response, confirmed refusal, or an unresolved outcome. A 409 descriptor refusal after acceptance means the sandbox may still be running. Inspect original work after uncertainty; delete an owned sandbox when finished or let its lease expire." />
</p>

| Method & Path | Request | Success |
| --- | --- | --- |
| `POST /v2/sandboxes` or `POST /sandboxes` | [Create request](#create-request); a snapshot ID in `templateID` restores that snapshot | `201` ready descriptor by default; `202` on [async admission](#asynchronous-create-and-readiness) |
| `POST /v2/sandboxes/batch` | [Batch](#batch-sandbox-operations) of `1..64` items | `200` with per-item results; `202` if at least one item was accepted asynchronously |
| `POST /v2/sandboxes/{id}/checkpoints/step/fork` | [Named step and branch count](#fork-from-a-step) | New sandbox IDs and per-branch outcomes |
| `POST /v2/sandboxes/{id}/connect` or `POST /sandboxes/{id}/connect` | Optional `timeout` in seconds and `memory`; `memory: false` returns `400` | `200` for running sandboxes (waits during startup); `201` after resuming a paused, hibernated, or remote-hibernated sandbox. Both return a descriptor for the same ID. |
| `POST /sandboxes/{id}/resume` | Connect body or `{"operationID":"..."}` | With `operationID`, uses native resume; otherwise uses connect. |
| `POST /sandboxes/{id}/pause` | Empty or optional `memory`; `memory: false` returns `400`. Optional `X-CellGlen-Suspend-Level`: `resident` (default), `hibernate`, or `remote`. | `204`; `409` if already suspended |
| `POST /sandboxes/{id}/fork` | Optional `count` (`1..20`, default `1`) and `timeout` in seconds | `201` array with one `{sandbox: <descriptor>}` or `{error: {code, message}}` per requested fork; inspect every item |
| `GET /sandboxes/{id}/metrics` | No body or query parameters | `200` array with one current sample, or `[]` for a suspended sandbox; `502` if guest metrics cannot be read or decoded |
| `GET /sandboxes/metrics` | Required `sandbox_ids`, repeated or comma-separated; at most `100` IDs before deduplication | `200` map from ID to sample array. Inactive sandboxes return `[]`; unavailable samples are omitted. |
| `POST /v2/sandboxes/{id}/ports/{port}/token` | Optional `{"ttlSeconds":300}` | `200` `{token, port, expiresAt}` for one [HTTP preview port](#declared-application-http-httpports) |
| `POST /v2/sandboxes/{id}/tcp-endpoint` | `{"port":6379,"ttlSeconds":300}` | `200` [TLS endpoint](#native-tls-endpoints) for an exposed TCP port |
| `POST /sandboxes/{id}/timeout` | `{"timeout": seconds}` | `204` (extend-only; never shortens or revives) |
| `POST /v1/sandboxes/{id}/suspend` | `{"level":"resident\|hibernate\|remote","operationID":"..."}` | `200` token-free details in `paused`, `hibernated`, or `remote-hibernated` |
| `POST /v1/sandboxes/{id}/resume` | `{"operationID":"..."}` | `200` running details + original `envdAccessToken` and `trafficAccessToken` |
| `GET /v2/sandboxes/{id}` or `GET /sandboxes/{id}` | No body | `200` token-free sandbox details; see [failure visibility](#details-and-list) |
| `GET /v2/sandboxes` | [List filters](#details-and-list) | `200` JSON array; `X-Next-Token` when another page exists, `X-Total-Running` only when the state selection includes `running` |
| `DELETE /sandboxes/{id}` | No body | `204` after owned removal |
| `POST /v1/sandboxes/{id}/storage/refresh` | Empty or `{}` | `204` (`409` if mount busy or `storageMode: "none"`) |
| `PUT /sandboxes/{id}/network` | [Replacement network policy](#update-a-running-sandbox) | `204` for a running sandbox |

- Create, list, timeout and delete also accept the corresponding `/sandboxes` or `/v2/sandboxes` path. The unversioned `/fork` captures a temporary full snapshot and creates new IDs on the source node; the step fork uses an existing named checkpoint.
- Metrics samples return `timestamp` (RFC3339), `timestampUnix`, `cpuCount`, `cpuUsedPct`, `memTotal`, `memUsed`, `memCache`, `diskTotal`, and `diskUsed`.

### Scoped orchestrators

With `spawnCapabilityKeyFile` configured, an admin can request a token for a running parent with `POST /v2/sandboxes/{id}/spawn-capability`:

```json
{
  "depth": 2,
  "maxChildren": 4,
  "allowedTemplates": ["base"],
  "networkCeiling": {"version": 1, "mode": "deny"}
}
```

The `201` response contains `spawnCapability`. Alternatively, pass the same options as `spawnCapability` on a synchronous fresh admin `POST /v2/sandboxes`. Deliver the returned token privately to the orchestrator. Never give it the admin key. Send **either** `X-CellGlen-Spawn-Token: <token>` **or** `Authorization: Bearer <token>` without `X-API-KEY`.

- The parent must remain running and unexpired. Access is limited to creating and listing direct children, and reading, deleting or setting timeouts on those children. Other IDs return `404`; startup inventory is unavailable. The `cellglen.spawn.` metadata prefix is reserved.
- Specify both an alias and its resolved template ID when using an alias. Omitted template grants allow no templates. Only synchronous fresh sandboxes without storage attachments, shared directories, deterministic execution, auto-pause or credential transforms are eligible. A request exceeding either the controller or delegated network ceiling returns `403` rather than silently dropping destinations.
- Creation timeouts are capped at the parent's deadline. Timeout extensions beyond it are rejected. `maxChildren` is `1..64` per parent; a tree may spawn at most `128` descendants. Deleting children or minting a replacement token does not refund quota. Exhaustion returns `429`.
- Children receive no token by default. To delegate, include `subSpawn` with the same option shape. Depth (`1..4`) decreases by at least one; child count, templates, network and lifetime cannot expand. A depth of `1` permits creation but not delegation.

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

- **`templateID`**: ID of a prebuilt template (`404` if all nodes are observed and none holds it; `503` if availability is unknown or no matching node can accept work). Omission uses controller `templateId`, or returns `400` if there is no default. A snapshot ID restores on its owning node into a new identity with the captured workload policy, `metadata`, and `envVars`. Nonempty `metadata` or `envVars`, or supplying `allow_internet_access`, `network`, `egress` or `qos` on this path returns `400`. Use [local snapshot restore](#local-snapshots) to grant named credential routes explicitly.
- **`qos`**: optional on fresh creates, batch create items and create-intent `spec`. For example, `"qos":{"driveRateLimit":{"opsPerSec":50},"networkConnLimit":{"newConnsPerSecond":10}}` caps each drive at 50 operations/s and new outbound connections at 10/s. See [workload QoS](configuration.md#workload-qos) for fields, units and burst rules. Omitted or zero rates inherit the [template and host ceilings](configuration.md#workload-qos). Widening either ceiling returns `400` with `error_code: "qos_exceeds_policy"`; the controller does not retry on a different node.
- **`storageMode` / `storageBindingID`**: `"none"` (no binding ID), `"binding"` + `storageBindingID`, or omit both to select `defaultStorageBindingID` if configured, else `"none"` if `defaultStorageMode: "none"` (emitted by `cellglen init` and `cellglen cluster init`), else `400`.
- **`volumeMounts`**: alternative to `storageMode` and `storageBindingID`. A nonempty array must contain one `{"name":"<binding ID>","path":"/dataset"}` entry selecting a configured read-only dataset binding.
- **`sharedDirs`**: request up to eight [shared directory mounts](../guides/shared-directories.md), for example `[{"name":"corpus","subPath":"texts","guestPath":"/mnt/texts","readOnly":true}]`. A `base-vsock` guest with no other network requirements stays air-gapped.
  - `name` selects an export, never a host path. `subPath` selects an existing directory relative to that export (no symlinks, empty components, `.` or `..`). Omit it or use `""` for the root. All `guestPath` values must be canonical absolute paths. No two may be equal or nested, even across different exports.
  - For each pair with the same `name`, disjoint `subPath` values are allowed. Equal values, including two roots, are invalid. If one directory is a strict ancestor of the other, the ancestor must set `readOnly: true`. The child can be writable or read-only. This applies in either order, including when the ancestor is the export root. All mounts of an export share its quota.
  - `mountID` is optional and case-sensitive (`[A-Za-z0-9][A-Za-z0-9_-]{0,63}`). For repeated exports, omitted IDs are assigned in request order. Otherwise the export name serves as the default ID. IDs must be unique across the sandbox, including default IDs. Create and details responses do not include `sharedDirs`.
  - `readOnly` applies per mount. Omitting it requests write access. A missing export, disabled sharing or a write request on a read-only export returns `409`; malformed mounts return `400`.
- **`httpPorts`**: restrict this sandbox to the specified application ports within the node policy. An empty array blocks all application HTTP traffic. Port `49983` is reserved for `envd`.
- **`timeout`**: integer seconds (`1..maxTimeoutSeconds`, hard ceiling `86400`); omission uses `defaultTimeoutSeconds`.
- **`deterministic`**: optional `{"seed":1,"fixedClockUnix":0}`. The node supplies `CELLGLEN_ROLLOUT_SEED` and `CELLGLEN_FIXED_CLOCK_UNIX` to the workload and records both values in sandbox metadata. `fixedClockUnix` is in whole seconds from `0` through `9223372036`; out-of-range values and unknown options return `400`. On restored branches, `/exec` and process starts inherit rollout defaults unless the caller overrides them or clears the environment.
- **`tolerations`**: optional array of up to 32 rules, for example `[{"key":"pool","value":"gpu","effect":"NoSchedule"}]`. A node must match a toleration for every `NoSchedule` taint. `PreferNoSchedule` lowers preference instead. The default operator is `Equal`; `Exists` matches any value and requires the value to be omitted or empty. Tolerations do not override unhealthy node conditions.
- **`metadata` / `envVars`**: up to `64` entries each; keys `1..128` bytes (`envVars` keys match `[A-Za-z_][A-Za-z0-9_]{0,127}`), values up to `4096` bytes without NUL.
- **`autoPause`**: optional boolean (`false` by default). When `true`, lease expiry automatically hibernates the sandbox (falling back to resident `paused` if `maxSnapshots` is full) for `autoPauseRetentionSeconds` (default 30 days) instead of deleting it. With traffic wake enabled, authenticated traffic arriving before suspension starts renews the original timeout in place. If suspension has started, callers wait for it to settle and share one same-identity resume.
- **`tcpPorts`**: optional array of distinct guest ports (`1..65535`, excluding `49983`) exposed through the authenticated [raw TCP tunnel](#raw-tcp-tunnels-tcpports). The grant is bound to the new sandbox ID: snapshots and forks do not inherit it, and snapshot restore cannot set it (`400`).
- **E2B SDK fields**: `secure` and `autoPauseMemory` are accepted. Set `autoResume` to `true` or `{"enabled":true}` with `autoPause: true`. Explicit `false` or `{"enabled":false}` keeps timeout suspension but disables traffic wake; manual resume still works. Non-null `iam` or `mcp`, unsupported options, and enabling auto-resume without auto-pause return `400`. Sandbox details include `lifecycle.onTimeout` (`pause` or `kill`) and `lifecycle.autoResume`.
- **Retries and `Idempotency-Key`**: without a key, each `POST /sandboxes` or `POST /v2/sandboxes` is independent, so set SDK `retries: 0` and do not retry after a lost reply. With a caller-generated key (`1..128` printable ASCII characters, else `400`), identical request bytes and create mode replay the original `201` or `202` response; a different body or mode returns `409`. Failures are not cached as successful admissions. Controllers sharing a PostgreSQL schema (`postgresDsnFile`) share the replay for `10m`, including across restarts. Without PostgreSQL, the cache is local to one controller process (`10m`, up to `8,192` keys). Do not rely on deduplication after expiry or eviction.

If a keyed create timed out after selecting an owner, retry the same bytes and key to reach that owner. Unresolved bindings expire after the longer of one hour or twice the worker operation timeout. Under pressure a local cache evicts settled entries before refusing new keys. Never treat an expired key as proof the original guest is absent.

### Live workspace volumes

Use the management API key. Enable volumes and build the template with enough `--volume-slots` before starting the sandbox.

| Method and path | Request and result |
| --- | --- |
| `POST /v2/sandboxes/{id}/volumes/attach` | `{"volumeID":"work","mountPath":"/mnt/work","readOnly":false}` → `201` with the attachment and slot. The default mount path is `/workspace`. |
| `GET /v2/sandboxes/{id}/volumes` | `200` with `{"volumes":[...]}` in slot order. |
| `POST /v2/sandboxes/{id}/volumes/detach` | `{"volumeID":"work"}` → `200` with `{"detached":true}`. Detaching does not delete the volume. |
| `POST /v1/volumes/{id}/force-detach` (also `/v2/volumes/{id}/force-detach`) | Admin recovery: `{"nodeID":"node-a","sandboxID":"..."}`. Omit `sandboxID` to evict all bindings for this owner, or `nodeID` when unambiguous. Returns `200` with `evictedCount` and `newFenceToken`. A registered, unfenced owner returns `409` even if its heartbeat expired. |

Use a guest image with native `envd` volume support. The mount path must not contain symbolic links. Close open files and release mounts in **all** guest mount namespaces before detaching. Busy mounts and conflicting leases return `409`. A disabled or unsupported live-volume service returns `501`.

If an attach fails and the node cannot verify rollback, it keeps the slot and lease reserved. Retry detach with the original volume ID or remove the sandbox; the list shows only confirmed attachments.

A volume can be shared when **all** attachments request `readOnly: true`. Writable access is exclusive. The same rule applies to synchronous and queued creates.

### Asynchronous create and readiness

Send `Prefer: respond-async` or append `?async=true` to `POST /v2/sandboxes`, `POST /sandboxes`, `POST /v2/sandboxes/batch`, or `POST /v1/create-intents`. Without opt-in, the E2B create routes wait for startup and return `201 Created` on success.

- **Sandbox create:** `202 Accepted` means the owning execution node committed admission to its SQLite journal, not that the guest is ready. The response includes `sandboxID`, `envdAccessToken`, `trafficAccessToken`, `state`, provisional timestamps, and `Location: /v2/sandboxes/{id}`. It can omit `envdVersion` before readiness. Accepted responses carry `Retry-After: 1`; the header form also returns `Preference-Applied: respond-async`.
- **Wait or poll:** Call `POST /v2/sandboxes/{id}/connect` with the management key, or send the first exec request with the sandbox access token. The owner waits on startup in `queued` or `starting` and rechecks readiness before serving the request. The same behavior applies through the local data path, controller relay, and standalone data gateway. Waiters are limited per node and time out after at most `30 s`; disconnecting releases the waiter, not the create. Guest `GET /health` bypasses the wait. To poll without waiting, use `GET /sandboxes/{id}` or `GET /v2/sandboxes/{id}`.
- **CellGlen Python SDK:** use `box = cg.create("python", respond_async=True)` then `box.wait_ready()` (await both calls with the async client). `cg.wait_ready(sandbox_id)` polls without connecting. Failed startup details include `errorCode`, exposed as `.error_code`.
- **Cancel:** `DELETE /sandboxes/{id}` can cancel a queued or starting sandbox. A `204` confirms removal; a subsequent details request returns `404`, not `state: failed`. Interrupted queued work is retired on node recovery rather than restarted.
- **QoS changes:** The node checks `qos` before acceptance. If policy tightens while work is queued, launch uses the stricter limits. Replaying an accepted request returns the recorded outcome without reassessing its override against new limits.
- **Batch and create intents:** Batch returns per-item admission results (see [batch operations](#batch-sandbox-operations)). Async create intents return the existing intent envelope with `acceptance: "accepted"` and `state: "pending"` on initial admission, with no provisional access token. Follow the intent `Location` to read the outcome and obtain the ready descriptor.

### Node-bounded egress

Workload egress defaults to **deny**. Choose **either** the E2B selector fields **or** the mutually exclusive native `egress` object:

- **E2B selectors**: `allow_internet_access` (or `allowInternetAccess`, not both) and/or `network: {"allowOut": [...], "denyOut": [...], "allowPublicTraffic": false}`.
  - Entries accept numeric IP/CIDRs and canonical exact FQDNs (`api.example.com`) or subdomain wildcards (`*.cdn.example.com`, at least two suffix labels—`*` and `*.com` are rejected). URLs, ports, and zone IDs return `400`.
  - Requested set is `(baseline - denyOut) union allowOut`, where `baseline` is all TCP/UDP only when `allow_internet_access: true` (otherwise empty).
  - `allowPublicTraffic` accepts only `false`. In an E2B Python SDK create network object, set `allow_public_traffic=False`; the CellGlen Python SDK takes wire keys inside `network`, e.g. `network={"allowPublicTraffic": False}`. Unsupported fields include `egressProxy`, `maskRequestHost`, and `httpsPorts`.
  - `network.rules` maps HTTPS host patterns to arrays of `transform` rules with fixed `headers`, [placeholder substitutions](#tier-2-placeholder-substitutions), or both. Values can reference `${e2b.secrets.<name>}`; the controller resolves references and rejects unknown secrets with `400`. Use vault references rather than putting credential values in rules.
- **Native `egress` selector** (for per-transport/port precision and [credential brokering](../guides/credentials.md)):
  ```json
  {
    "mode": "allowlist",
    "rules": [{"cidr": "203.0.113.0/24", "protocol": "tcp", "ports": [[443, 443]]}],
    "domains": [{"domain": "api.example.com", "protocol": "tcp", "ports": [[443, 443]]}],
    "credentialRoutes": ["upstream-api"]
  }
  ```
  Modes: `deny`, `allow`, `allowlist` (omitting `mode` defaults to `deny` when `credentialRoutes` is set without `rules`/`domains`). Cannot be combined with `allow_internet_access` or `network` (even `{}`).

- **Ceiling intersection**: the owning node intersects workload destinations with `/etc/cellglen/vmm-helper.json` (out-of-ceiling entries are dropped; a nonempty request with an empty intersection returns `400 egress_not_permitted`; named credential routes must appear in the ceiling).
- **Response metadata**: exposes `egress: {version, digest, effective, dns, ipv6}` plus `domains`, `domainDeny`, `credentialRoutes`, and `brokerHosts` when present (policy metadata only, never secrets). Live updates never modify existing snapshots.

#### Tier-2 placeholder substitutions

Use `network.rules` on `POST /v2/sandboxes` or top-level `rules` on `PUT /sandboxes/{id}/network`. Each `transform.substitutions` entry replaces a guest-visible `placeholder` with its resolved `value` on the execution host. One request can use several tokens. Replacements are not scanned again. See the [vault and rotation example](../guides/credentials.md#select-credentials-with-placeholders).

| Field or boundary | Contract |
| --- | --- |
| Compatibility | Upgrade node agents **before** the controller. Creation and retries require an observed `dynamicPlaceholderSubstitutions: true` for nonempty substitutions. A substitution update returns `503` if the owner is unobserved, replaced or fenced; `501` if an active, observed owner lacks support. Fixed headers alone do not require this capability. |
| Route selection | HTTPS port `443`. Exact host wins over wildcard; otherwise the longest suffix wins. Rules from different patterns do not merge. `match.methods` and `match.pathPrefixes` restrict substitutions only. A rule with `match` cannot set fixed headers. Every rule needs nonempty `headers` or `substitutions`. |
| Named grants | `credentialRoutes` retain exact single-header selection. On create, native `egress` and `network` are mutually exclusive. On update, native `egress` can accompany top-level `rules`, but a named grant and dynamic substitutions cannot claim the same exact host and port. |
| Quotas | Per host: 48 rules, 16 fixed headers, 32 substitutions. Per sandbox: 64 substitutions and 65,507 bytes of canonical rules JSON including base64-encoded values. |
| `placeholder`, `envVar` | Explicit tokens: 12–128 ASCII letters, digits or `._~-`; `cg_ph_` tokens need at least 30 characters. Omit `placeholder` only with `envVar` to generate `cg_ph_` plus 24 hex digits. Tokens cannot duplicate or contain one another, ignoring case. Broker environment names must be unique and unprotected; 64 keys total including named routes. |
| `value` | Required; 4–16,384 UTF-8 bytes after expansion, no ASCII controls. Header credentials cannot start or end with a space. Path credentials cannot contain `/` or `\`. |
| `surfaces` | Defaults to `["header"]`. Select distinct `header`, `query`, `path`, `body` surfaces. An unauthorized token in an inspected component returns `403`, including header names, query/form keys and JSON object keys. |
| Headers | `headerNames`: up to 32 case-insensitive names, only with `header`. An empty list matches eligible headers. Fixed headers, `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, connection-listed fields, `Keep-Alive`, `Proxy-*`, `TE`, `Upgrade`, `Trailer`, `Content-Type`, `Content-Encoding` and `Accept-Encoding` are excluded. A hit in a multi-value field or a rewritten value over 16 KiB returns `400`. |
| URL | `queryParams`: up to 32 case-sensitive decoded keys, only with `query`. An empty list matches all values. Changed values and path segments are URL-encoded. Query limit: 64 KiB (`414`); rewritten path limit: 16 KiB (`400`). |
| Body | Only a matching `body` rule enables inspection. Duplicate `Content-Type` is rejected (`400`); fixed headers cannot set `Content-Type` or `Content-Encoding` on a body route. JSON (`application/json` or `application/*+json`, UTF-8) string values and `application/x-www-form-urlencoded` values are eligible. Input and encoded output each have a limit of 1 MiB or `maxRequestBodyBytes`, whichever is smaller (`413`). Compressed, multipart and other opaque bodies stream unchecked and unchanged. |
| Response redaction | Protects substitution and file/provider values of at least 4 bytes and sensitive fixed header values of at least 8 bytes. Covers raw values, JSON string escapes with or without HTML escaping, and URL encodings used for substitutions. More than 128 distinct required patterns returns `403` before dispatch. Other transformations and WebSocket frames after upgrade are not covered. |
| Live replacement | Omitted rules are cleared. While brokering stays enabled, the sandbox retains its CA even if named grants change. Existing connections close; reconnect using the same explicit placeholder to pick up a rotated value. Only new processes receive updated environment defaults. Admission refusal leaves the old policy intact; uncertain failures after application starts require reconciliation. |
| Hibernation | Without `dynamicRulesKeyFile` at freeze time, reapply dynamic rules after hibernation. Sealed rules use v1 without substitutions and v2 with them. A node unable to authenticate the envelope version or key refuses resume; it does not restore a partial policy. |

### Update a running sandbox

- **Replace semantics**: `PUT /sandboxes/{id}/network` **replaces** the policy (`allow_internet_access`, `allowOut`, `denyOut`, and `rules` at top level, or native `egress`); omitted fields are cleared, and `{}` resets egress to deny and removes broker grants (storage access is separate).
- The wire API also accepts `allowInternetAccess` instead of `allow_internet_access`; supplying both returns `400`. On create and update, `allowPublicTraffic: false` asserts authenticated-only traffic. It never publishes a port or changes the operator's `publicAppPorts`. `true` and `maskRequestHost` return `400`.
- **CellGlen Python SDK**: `box.update_network(allow_out=["api.example.org"])` or `cg.update_network(box.id, ...)`.
- **Status & vault updates**: returns `204` on success, `400` on invalid/empty intersection or disallowed route, `404` if missing/expired, `409` if suspended, `410` if failed, and `501` if unsupported. An air-gapped `vsock` guest has no NIC: updates return `409` (`immutable_network_mode`). Create a networked sandbox instead. Reapply the complete network policy after updating `/secrets`.

### Creation and connect response

```text
clientID: string           cluster identity
sandboxID: string          exact sandbox identity
templateID: string
envdVersion: string        execution-observed guest envd version
envdAccessToken: string    sandbox master credential
trafficAccessToken: string application HTTP credential
domain: string             configured sandboxDomain (omitted when unset)
egress: object             effective policy and digest
```

`network` and `volumeMounts` are returned in sandbox details, not in this descriptor. If guest `envdVersion` is unavailable, create or connect can return `409` with a message beginning `runtime_version_unavailable` even after the operation took effect. Inspect the original sandbox rather than creating a replacement.

### Lease extension and operation identity

`POST /sandboxes/{id}/timeout` and `POST /v2/sandboxes/{id}/connect` (with `timeout`) are **extend-only** journal commits: `endAt = max(endAt, now + timeout)`. A shorter deadline succeeds without changing `endAt`. `maxTimeoutSeconds` caps each requested timeout, not total elapsed time since creation. A fresh request for an expired or removed sandbox returns `404`.

- **Running `/timeout` or running `connect`**: persist one `X-CellGlen-Operation-ID` (`1..200` chars from `[A-Za-z0-9_.:-]`) with the sandbox ID and timeout before sending. Replays reuse the recorded result; changing `timeout` under the same ID returns `409`.
- **Historical replay**: replaying a recorded `/timeout` after expiry returns the original `204` without reviving the sandbox; `connect` always rechecks current availability.
- **Resume / pause format**: `connect` resuming a suspended sandbox (and optional `/pause` header) uses the narrower pattern `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$` — use this format whenever the sandbox may be suspended.
- **Server echo & stream re-arming**: omitted IDs are server-generated and echoed in `X-CellGlen-Operation-ID` (no-timeout running `connect` records no op). Explicit-timeout `connect` sets `X-CellGlen-Lifetime-Outcome: succeeded` separately from descriptor readiness. Confirmed extensions re-arm active streams; ambiguous commits revoke them.

### Explicit suspension and same-identity resume

Both routes require `X-API-KEY` and a caller-persisted `operationID` matching `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`. Choose a fresh ID for each distinct operation:

- `POST /v1/sandboxes/{id}/suspend`: `{"level": "resident" | "hibernate" | "remote", "operationID": "..."}` transitions to `paused`, `hibernated`, or `remote-hibernated` (without `checkpointStore`, remote cluster workers return authenticated `501`, while an embedded single-host node returns `503`).
- `POST /v1/sandboxes/{id}/resume`: `{"operationID": "..."}` resumes the **same** SID, token, owner, and port set. Without `autoPause`, resume preserves `endAt`.
- `POST /v2/sandboxes/{id}/connect` also resumes suspended sandboxes (`201`). An explicit `timeout` can extend the lease after resume.

**`autoPause` wake-up:** Authenticated data-plane requests wake only sandboxes created with `autoPause: true`. After automatic pause, resume grants a fresh active lease of the sandbox's original creation `timeout`, which defaults to `defaultTimeoutSeconds` if omitted at creation. After manual suspension with `autoPause: true`, resume keeps the later of the existing `endAt` and `now + original timeout`.

On legacy nodes without a recorded timeout, traffic wake falls back to `defaultTimeoutSeconds` if the resumed lease has expired or has at most one second left. Expired non-`autoPause` sandboxes and sandboxes past `autoPauseRetentionSeconds` cannot be revived.

### Step checkpoints and rewind

Named step checkpoints roll a running sandbox back in place. Rewind keeps the sandbox ID, `envdAccessToken`, lease, and existing Firecracker slot and network namespace, so existing handles stay valid (CLI: `cellglen sandbox step|steps|rewind`). The captured egress digest and network mode must match the live sandbox.

Names, capture order, generation and the active step survive a node-agent restart with the same journal and native artifacts. Steps remain local to that sandbox; they are not shared checkpoints.

| Method & Path | Request | Success |
| --- | --- | --- |
| `POST /v2/sandboxes/{id}/checkpoints/step` | `{"step": "<name>", "overwrite": false}` | `201` `{name, sandboxID, createdAt, sequence, active, artifactRef, evictedSteps?}` |
| `GET /v2/sandboxes/{id}/checkpoints/steps` | No body | `200` `{sandboxID, generation, steps: [...]}` |
| `POST /v2/sandboxes/{id}/rewind` | `{"step": "<name>"}` | `200` `{sandboxID, step, generation, previousGeneration, restoredAt, identityPreserved: true, envdPort, templateID, leaseDeadline}` |

- **Names and bounds**: step names match `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`. Each sandbox keeps up to `8` steps by default; capturing past the bound evicts the oldest step and lists it in `evictedSteps`. Bodies are strict JSON (unknown fields return `400`).
- **Errors**: `400` invalid name or body, `404` unknown step or sandbox, and `409` when the step already exists (pass `"overwrite": true`), another capture or rewind is in progress, or writable volumes are attached (`step checkpoints and rewind are not supported while writable volumes are attached`, on both capture and rewind).
- **Read-only volumes**: rewind requires exactly the same volumes, slots, mount paths and image versions as at capture. A missing or changed volume, or an unverifiable identity, returns `409` (`rewind_volume_mismatch`) before the VM changes. Older steps without volume identity can be restored only if no volumes were attached at capture and none are attached now.
- **Not a clone**: rewind restores live process memory, including userspace random-number generator state (see [limits](limits.md#live-process-entropy-after-fork-and-rewind)).

### Fork from a step

`POST /v2/sandboxes/{id}/checkpoints/step/fork` (`X-API-KEY`) creates independent sandbox identities from an existing [step checkpoint](#step-checkpoints-and-rewind) without rewinding the source.

```json
{
  "step": "s1",
  "count": 4,
  "concurrency": 0,
  "rollbackOnError": false,
  "deterministic": { "seed": 1, "fixedClockUnix": 0 }
}
```

- `step` and `count` (`1..64`) are required. Omit `concurrency` or use `0` for the default of `8`, capped at `count`. Negative concurrency returns `400`. Omit `deterministic` for ordinary rollouts; when supplied, branch `i` uses `seed + i` and the shared Unix clock value in seconds.
- The result is `{sourceSandboxID, step, artifactRef, created, failed, branches}`. Entries are ordered by zero-based `branch` and can include `sandboxID`, `accessToken`, `error`, and `rolledBack`.
- In the CellGlen Python SDK, `box.fork_step("s1", count=4)` returns a `ForkStepResult`. For partial rollback failures, inspect `HTTPError.body` privately for surviving branches. The optional `timeout=` sets an HTTP timeout and isn't sent in the request body.
- By default, successful branches survive another branch's failure. With `rollbackOnError: true`, complete rollback returns `409` (`step fork rolled back`). If cleanup leaves live branches, the controller returns `500` with the result above when the node reports survivors. Check `branches` and retain the surviving IDs and credentials before retrying. `rolledBack: true` means the branch was destroyed; `created` counts only live branches. An embedded node without step-fork support returns `503`.

### Batch sandbox operations

`POST /v2/sandboxes/batch` (`X-API-KEY`) accepts one JSON object up to `256 KiB`. Supply `1..64` independent items. The optional top-level `deterministic` settings apply only to creates.

```json
{
  "deterministic": { "seed": 1, "fixedClockUnix": 0 },
  "items": [
    { "op": "create", "templateID": "base", "timeoutSeconds": 300, "metadata": { "run": "a" } },
    { "op": "rewind", "sandboxID": "sb1", "step": "s1" },
    { "op": "delete", "sandboxID": "sb2" }
  ]
}
```

- `create` requires `templateID`. Optional fields are `timeoutSeconds` (nonnegative), `metadata`, `envVars`, `qos`, `egress`, `network`, `allowInternetAccess` (or `allow_internet_access`, not both), `volumes`, `sharedDirs`, `httpPorts`, `tcpPorts`, `nodeSelector`, `tolerations`, and `autoPause`. The same create constraints apply; for example, an explicit `httpPorts: []` closes every app port.
- `rewind` requires `sandboxID` and `step`. `delete` requires `sandboxID`. Do not target the same sandbox twice.
- Malformed input returns `400` before any item runs. Valid items run concurrently (up to `16` at a time), **not** as a transaction. The response contains `{results, succeeded, failed}` in input order. A create exceeding QoS policy has per-item `status: 400` and `error_code: "qos_exceeds_policy"`. If every item is refused for that reason, the batch also returns `400` with that code. Otherwise it returns `202` if at least one item was accepted asynchronously, or `200` even if some items failed.
- Each result has `index` (zero-based), `op`, and HTTP `status`. A successful create (`201` synchronous or `202` asynchronous) returns `sandboxID`, `templateID`, `envdPort`, and `accessToken`. An async result also returns the state supplied by the create response, including on replay; it does not imply readiness. Rewind (`200`) returns `sandboxID`, `step`, and `generation`; delete (`204`) returns `sandboxID`. Failed items carry `error`. Check per-item outcomes before retrying.
- A batch `Idempotency-Key` scopes replay by create-item index, not to the entire batch. Keep create items in the same positions on replay; rewind and delete are not covered by the key.

### Details and list

Sandbox details and ordinary list items return:

```text
clientID, sandboxID, templateID, envdVersion, domain (when sandboxDomain set),
cpuCount, memoryMB, diskSizeMB,
startedAt, endAt, state ("running" | "paused" | "hibernated" | "remote-hibernated"),
autoPause, metadata, allowInternetAccess, egress, network, volumeMounts
```

`network` is the E2B view of the effective policy, not a copy of the request. It has `allowPublicTraffic: false`, may include `allowOut` or `denyOut`, and shows only broker rule hosts with empty header maps. `volumeMounts` is `[]` or one `{name, path}` entry for a `/dataset` binding. Suspended details can omit `envdVersion` when it is unavailable.

Direct details can also return `queued` or `starting` for asynchronous creates. For a retained failure, native `GET /v2/sandboxes/{id}` returns `200` with `state: "failed"` and `errorCode`, `failureReason`, and `exit` when available. The legacy `GET /sandboxes/{id}` returns `404` after abnormal runtime termination so E2B 2.55.0 clients do not receive an unsupported `failed` state. Asynchronous startup failure is the exception: both detail routes return `200` with `state: "failed"` for readiness polling.

Fresh connect, pause, suspend, resume, timeout, network update, sandbox volume, rewind, and fork requests against a failed sandbox return `410 Gone` with `error_code: "sandbox_oom_killed"` for OOM kills or `"sandbox_failed"` for other runtime or startup failures. These operations return `404` after explicit deletion or normal expiry. A `204` from `DELETE /sandboxes/{id}` (or its `/v2` equivalent) dismisses the failure: native details return `404`, but [`/logs` exit evidence](#diagnostics) remains available until garbage collection. These status rules do not change recorded operation replay.

List query parameters (`GET /v2/sandboxes`):

| Parameter | Contract |
| --- | --- |
| `limit` | Integer `1..1000` (default `100`) |
| `order` | `desc` (default) or `asc` |
| `state` | Comma-separated `running`, `paused`, `hibernated`, `remote-hibernated`, `failed` (default: the four nonterminal states). Use `?state=failed` to select failures only. For upgrade checks, request `state=queued,starting` separately. This returns only `sandboxID` and `state`, supports order and pagination, and returns `503` if a worker cannot be inspected. |
| `includeTerminal` | `true` adds retained `failed` sandboxes to the state selection (default `false`). Not supported with the startup-only selection. |
| `metadata` | URL-query-encoded `k=v&...` filter inside the parameter value |
| `startedAfter` | RFC3339Nano timestamp |
| `template` | Exact template ID |
| `nextToken` | Opaque `X-Next-Token` from the previous page (keep same filters/order) |

`X-Next-Token` is present when another page exists. `X-Total-Running` is returned only when the state selection includes `running` (including the default selection) and counts observed matching running sandboxes before pagination. A row missing `envdVersion` carries a `warning` instead of failing the page. The default list excludes startup, unknown, and terminal records.

A partial inventory still returns `200` with `X-CellGlen-Partial: true` and a sorted, comma-separated `X-CellGlen-Unreachable-Nodes` list. Workers missing any page, including those not reached before the deadline, contribute no rows. `X-Total-Running` is then partial; absence is not confirmation of deletion. Startup-only inventory fails closed instead.

E2B views report both hibernation levels as `state: "paused"` and preserve `hibernated` or `remote-hibernated` in `cellglenState`. Native suspension responses retain the original state. Async `queued` and `starting` are not running.

## Template discovery

| Method and path | Response |
| --- | --- |
| `GET /v1/templates` | `200` object: optional `defaultTemplateID`, `complete`, and `templates`. Entries contain `templateID`, `cpuCount`, `memoryMB`, `diskSizeMB`, `readyNodes`, and optional `default` and `manifestSHA256`. |
| `GET /v2/templates` | `200` array of observed node templates; no query filtering or pagination. Rows contain `templateID`, `buildID`, `aliases`, `names`, `public`, `cpuCount`, `memoryMB`, `diskSizeMB`, `createdAt`, `updatedAt`, `createdBy`, `lastSpawnedAt`, `spawnCount`, `buildCount`, `buildStatus`, and `envdVersion`. Compatibility fields (`buildID`, `spawnCount`, etc.) are static placeholders, not build history. |
| `GET /templates/aliases/{alias}` | `200` `{templateID, public}` for a visible template or [single-hop alias](configuration.md#controller-server-config) (`public: true`) or ready snapshot ID (`public: false`); `404` if absent. Incomplete catalogs or unavailable metadata block alias substitution with `503`. Requires the management key. |
| `DELETE /templates/{templateID}` | `204` after snapshot removal; `501` for an observed static node template; `404` for an unknown ID. |

## Online template builds

All routes require `X-API-KEY`. `GET /v3/templates` is a read-only catalog query even with builds disabled. Build and delete operations require `templateBuild.enabled: true` on the controller (`501` otherwise).

| Method and path | Request / Query | Response |
| --- | --- | --- |
| `GET /v3/templates` | No body | `200` catalog; `managed`, `tags` and recipe summary fields refer to the matching manifest generation. No Dockerfile body or build arguments. |
| `GET /v3/templates/{templateID}` | No body | `200` template details including `buildID`, aliases, geometry, `manifestSHA256` and `readyNodes`. Managed builds include recipe provenance and the Dockerfile when supplied. |
| `GET /v3/templates/{templateID}/builds/{buildID}` | No body | Same detail, restricted to the requested build; `404` if the generation does not match. |
| `POST /v3/templates/pull` | `{image, alias?, cpuCount?, memoryMB?, diskSizeMB?}` | `202` building or `200` ready. Returns `templateID`, `buildID`, `manifestDigest`, `status` and `cacheHit`. A registry miss returns `404 image_not_found`, distinct from `404 image_not_cached` on a create without automatic import. |
| `POST /v3/templates` | `{templateID?, alias\|name?, baseImage\|fromImage\|image?, dockerfile?, buildArgs?, cpuCount?, memoryMB?, diskSizeMB?, startCmd?, readyCmd?, withS3FS?, tags?}` | `202` `{templateID, buildID, status, alias, aliases, names, tags?, cpuCount, memoryMB, diskSizeMB, createdAt}`; `409` on ID/alias conflict |
| `POST /v3/templates/{templateID}/builds/{buildID}` | Empty or JSON object | `202` idempotent acknowledgment only; submission already queues the build (`404` if unknown) |
| `GET /v3/templates/{templateID}/builds/{buildID}/status` | Optional `?logsOffset=N` | `200` build info plus `logs`, `logEntries`, `logsOffset`, `manifestSHA256`, `bundleSHA256`, `bundleBytes`, `syncedNodes`, `syncErrors`, `updatedAt`, `finishedAt`, and optional `error`/`reason` |
| `DELETE /v3/templates/{templateID}` | No body | `204` after removing a managed template from store and synced nodes; `409` if a build is in progress or sandboxes use it |

Use `cellglen template inspect ID` or the Python client's `inspect_template(ID)` (also available asynchronously) to read details. Managed summaries include `baseImage`, `preset`, `hasDockerfile`, `dockerfileSHA256` and `hasBuildArgs`. Build argument values are not returned. Treat Dockerfile contents as sensitive and never embed secrets in recipes.

When `autoSyncNodes` is enabled (default), completed bundles are pushed to execution nodes over private controller-role mTLS (`SyncTemplate`) and registered without restarting nodes.

## Secrets

The vault never returns secret values after write. Each metadata record contains `secretID`, `name`, `currentVersion`, `metadata`, `createdAt`, and `updatedAt`. The `{secretID}` parameter accepts the generated ID or the secret name.

Both CellGlen Python clients expose `create_secret`, `list_secrets`, `get_secret`, `update_secret` and `delete_secret`. `list_secrets()` returns a page of `Secret` records; pass `.next_token` as `next_token=` to continue.

| Method and path | Input | Response |
| --- | --- | --- |
| `POST /secrets` | `{name, value, metadata?}` | `201` metadata |
| `GET /secrets` | Query `limit` (`1..1000`, default `100`), `nextToken` | `200` metadata array; `X-Next-Token` if another page exists |
| `GET /secrets/{secretID}` | No body | `200` metadata |
| `POST /secrets/{secretID}` | `{value, metadata?}`; omitting `metadata` preserves it, `metadata: {}` clears it | `200` metadata with a new `currentVersion` |
| `DELETE /secrets/{secretID}` | No body | `204` |

- **Validation & limits**: names normalize to lowercase; values must be nonempty UTF-8 (`<= 16 KiB`, no NUL). Limit is `1,000` live secrets (excess returns `409` with `error_code: "secret_limit_reached"`).
- **Errors**: `400` invalid input, `404` missing, `409` duplicate name, `500`/`503` store error or unavailable vault.

## Create-intent protocol

| Method & Path | Request | Result |
| --- | --- | --- |
| `POST /v1/create-intents` | Strict `{version: 1, clusterId, owner, key, spec}` | Scoped submission/result envelope |
| `GET /v1/create-intents/{descriptor}` | Opaque canonical base64url locator (`<=4096` B) | Read-only same-owner envelope |

Constraints:
- `owner`: `{nodeId, incarnation, generation: 1}`. Scope is `(version, clusterId, nodeId, incarnation, generation, key)`.
- `key`: `1..128` chars from `[A-Za-z0-9._~-]`; `clusterId`: `1..256` bytes.
- `spec` requires explicit `templateID`, `timeout` (`1..maxTimeoutSeconds`), and a `storageBindingID` or `"storageMode":"none"`. For a stateless sandbox, use `{"templateID":"base","timeout":300,"storageMode":"none"}` with no volumes and `storageBindingID` omitted or `""`. Controller storage defaults do not apply.
- Optional fields include `metadata`, `envVars`, [create-time `qos`](#create-request), and E2B (`allow_internet_access`, `network` without `rules`) or native `egress`. Dynamic `network.rules`, `volumeMounts`, and pause overrides are rejected; keys are case-sensitive with no duplicate/unknown fields or null `owner`/`spec`.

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

<a id="shared-full-checkpoints"></a>

## Shared checkpoints

| Method & Path | Request / Query | Success |
| --- | --- | --- |
| `POST /v1/snapshots/{id}/publish` | Optional `operationID` (`<=200` B) or saved `202` descriptor | `201` `{version: 1\|2, id, manifestSHA256}` or `202` unknown descriptor |
| `GET /v1/checkpoints` | Optional query `limit` (`1..200`, default `50`), `cursor` (checkpoint ID) | `200` `{items: [...], nextCursor?}` (`id`, `version`, `manifestSHA256`, `archiveBytes`, optional `baseArchiveBytes`, `totalBytes`, `createdAt`, optional `parentCheckpointID`, `pinnedCount`, `pinned`) |
| `GET /v1/checkpoints/{id}` | Required query `manifestSHA256`; optional `nodeID`, `manifestVersion` (`1` or `2`, default `1`) | `200` `{id, version?, parentCheckpointID?, baseArchiveBytes?, baseArchiveSHA256?, templateID, guestPorts?, runtime, archiveBytes, archiveSHA256}` |
| `DELETE /v1/checkpoints/{id}` | Empty body | `200` `{id, manifestSHA256, deletedAt, state: "tombstoned"}`; `409` if pinned by an active remote-hibernated sandbox; `404` if not published |
| `POST /v1/checkpoints/{id}/unpin` | `{"sandboxID":"...","nodeID":"node-a"}`; optional `nodeID` must match the pin | `200` removes that pin only. `404` if missing, `409` unless the owner is fenced or absent. `force: true` bypasses the owner-state check, not the identity check. |
| `POST /v1/checkpoints/{id}/plan` | Required `manifestSHA256`; optional `manifestVersion` (`1` or `2`, default `1`), `nodeID`, `templateID`, `templateManifestSHA256` | `200` `{nodeID, templateID, fidelity, reasons, downgradeReason}` |
| `POST /v1/checkpoints/{id}/restore` | Same receipt and target fields, optional `timeout`, `credentialRoutes`, `operationID` (`<=180` B), `minFidelity`, `allowDowngrade`, or saved `202` descriptor | `201` new sandbox with `fidelity` and `downgradeReason`, or `202` unknown descriptor |

- **Plan first:** Send the receipt to `/plan` with `X-API-KEY`. The specified node (or a candidate if omitted) checks its template and runtime ABI without reserving a slot, importing an archive or starting a VM. `reasons` lists blockers in order; `downgradeReason` is the first one, or `""` for memory. Planning does not reserve that node. Pin the returned `nodeID` and `templateID` on restore to target the same receiver.
- **Template selection:** If you omit `templateID` on a new plan or restore, the controller reads the captured template ID from the receipt before choosing a receiver. A pinned `nodeID` must offer that template or the request returns `409`. To target a different template, name it explicitly. Downgrade permission alone never selects a different template.
- **QoS:** A portable S3 checkpoint does not carry the caller's `qos`. A new restore or failover uses the receiving node's current template and host ceilings. Local snapshot restores, step forks, rewinds and same-instance hibernation wakes retain the original override, subject to current limits.
- **Authorize a cold boot explicitly:** The default is `memory` (resume the VM) or `409`. To permit a cold boot from the saved filesystem, include **both** `"allowDowngrade":true` and `"minFidelity":"rootfs"`. `"volumes_only"` also permits booting a fresh template without the saved root filesystem. The receiver chooses the highest compatible tier at admission; a plan alone grants no permission. Neither cold tier restores running processes.
- An initial restore that supplies `operationID` must pin the receiver with `nodeID` (`--node` with CLI `--operation-id`). To continue a `202`, submit the saved descriptor unchanged; the API requires a `nodeID` or saved `sandboxID` when `operationID` is present.
- `GET /v1/checkpoints` and `DELETE /v1/checkpoints/{id}` run directly against the controller's `checkpointStore` (returning `501` if `checkpointStore` is omitted on the controller). Publish, inspect, plan and restore require `checkpointStore` on the handling execution node (`501` if unconfigured).
- Active remote-hibernated sandboxes record S3 pins (`v1/pins/<checkpointID>/<sandboxID>.json`); `DELETE /v1/checkpoints/{id}` returns `409` (`checkpoint is pinned by active remote-hibernated sandbox`) until the sandbox is resumed or removed. Reclaiming expired tombstones and unreferenced objects runs directly against S3 via `cellglen checkpoint gc` (no HTTP GC endpoint; zero PostgreSQL rows).

## Diagnostics

All diagnostic routes require `X-API-KEY` and are strictly read-only (never reconcile, replay, or release resources):

| GET Path | Query | Response |
| --- | --- | --- |
| `/v1/diagnostics/red/metrics` | None | Prometheus text (`0.0.4`): controller operation rate, errors, duration and admission rejections. Resource and cache series come only from the embedded node; missing data is not a zero measurement. |
| `/v2/sandboxes/{id}/logs` or `/sandboxes/{id}/logs` | `limit` (1–100, default 25), `since` (RFC3339 or Unix seconds) | `sandboxID`, native `state`, optional `exit` (reason, timestamp, OOM evidence, observed exit code or signal) and `serialTail`. Only recognized diagnostic phrases from the last 16 KiB are shown. `since` filters the exit and the serial file's modification time independently. Live sandboxes show only the current run. |
| `/v1/diagnostics/nodes/{nodeID}` | None | Node summary, availability, `admissionReasonCode`, capacity |
| `/v1/diagnostics/nodes/{nodeID}/metrics` | None (body rejected `400`) | Bounded Prometheus text gauges (`text/plain; version=0.0.4`, `<=64 KiB`) |
| `/v1/diagnostics/nodes/{nodeID}/operations` | `limit` (`1..100`, default `25`), `cursor` | Paginated node operation records |
| `/v1/diagnostics/nodes/{nodeID}/backlog` | `limit`, `cursor` | Paginated unsettled bindings, cancellations, and operations |
| `/v1/diagnostics/nodes/{nodeID}/operation` | Required `key` (`<=256` B) | Exact node-scoped operation observation |
| `/v1/diagnostics/sandboxes/{sandboxID}` | `limit`, `cursor` | Sandbox binding/operation diagnostics |
| `/v1/diagnostics/sandboxes/{sandboxID}/egress` | `limit` (`0..100`; omitted or `0` uses `25`), `cursor` | Bounded NFLOG and non-secret `broker_request` (`broker:<route>`) egress audit records, drop/gap/suppression counters, `persistenceAvailable` |
| `/v1/diagnostics/sandboxes/{sandboxID}/egress/metrics` | Same query parser as audit: `limit` (`0..100`; omitted or `0` uses `25`), `cursor` | Node-wide egress audit Prometheus gauges, not paginated event records (no sandbox/destination labels) |

After removal, `/logs` prefers the node's in-memory tail (up to 15 minutes, 256 entries), then a compact summary that can survive an agent restart. Each node retains up to 512 summaries, newest first, with at most 32 lines and 4 KiB per summary. A summary expires with its sandbox record. Saving is asynchronous: a crash, overload or storage failure can leave no summary. For abnormal runtime exits, the `exit` evidence survives summary eviction and explicit dismissal until the sandbox record is collected.

Scrape `GET /v1/diagnostics/red/metrics` with `X-API-KEY`, not a node certificate. Use `sandbox_operation_duration_seconds_count` for operation rates, `sandbox_operation_errors_total` for failures, and `sandbox_operation_duration_seconds_bucket` for latency distributions by `operation`.

Node and sandbox responses can include `volumeRenewal`. Alert on `fenceRisk: true`: inspect `consecutiveFailures`, `lastErrorCode`, `lastFailureAt` and `lastSuccessAt` and restore catalog connectivity before the lease expires. `lease_authority_lost` means the original attachment is no longer authoritative; do not force a write with the old fence token. A successful renewal resets the failure count and risk, but retains the last failure for diagnosis.

Node diagnostic RPCs enforce a 5-second budget, 16 concurrent slots, and a 64 KiB response cap. Missing optional numeric fields mean **unknown**, never zero.

## Fixed sandbox data plane

Route requests to `sandboxUrl` (controller proxy or standalone `data-gateway`) using **either** explicit routing headers **or** `getHost` subdomain routing when `sandboxDomain` is configured:

```http
E2b-Sandbox-Id: <sandboxID>
E2b-Sandbox-Port: 49983
X-Access-Token: <envdAccessToken>
```

Or via `Host` authority `<port>-<sandboxID>.<sandboxDomain>` (returned as `domain` in sandbox descriptors). Set the target port to `49983` for `envd` or to an operator-declared guest `httpPort` (canonical decimal integer only). Explicit headers or a matching `sandboxDomain` `Host` dispatch directly to data routing before management or health probes.

For a failed sandbox, authenticated native `envd` requests (`/exec`, `/pty` and `/pty/...`) and authorized application HTTP requests return `410 Gone` with `code`, `error_code` (`"sandbox_oom_killed"` or `"sandbox_failed"`), `message`, and `hint`. E2B-compatible `envd` routes, including `/health`, `/files`, `/process.Process/*`, and `/filesystem.Filesystem/*`, return `502` instead. Authentication and port/path policy still apply.

The master `X-Access-Token` still authorizes both `envd` and declared application `httpPorts`. For applications only, use `E2b-Traffic-Access-Token: <trafficAccessToken>` instead. When both are supplied, **both must match**. On `49983` the traffic header always returns `401`, even with the master. It never authorizes TCP or falls back to anonymous, cookie or signed-file access. See the [credential matrix](../operations/security.md#what-each-credential-permits).

### `envd` target (port `49983`)

Only these normalized paths are forwarded. Guest bootstrap, broker CA, identity rotation, freeze/thaw and other host-only operations are never exposed.

| Method | Allowed Paths |
| --- | --- |
| `GET` | `/health`, `/files`, `/envs`, `/metrics`, `/pty`, `/pty/attach` |
| `POST` | `/files`, `/files/compose`, `/exec`, `/pty`, `/pty/input`, `/pty/resize`, `/process.Process/{method}`, `/filesystem.Filesystem/{method}` |
| `DELETE` | `/pty` |

- **Reconnectable PTY**: create or list shells at `/pty`; select one with `?shell_id=...` for attach, input, resize and delete. Attach accepts `replay=true`.
- **Directory transfers**: stream tar with `GET /files?path=DIR&format=tar` or `POST /files?path=DIR&extract=tar`. Use the sandbox token, not a signed single-file URL. The default limits are 4096 entries, 256 MiB total, 64 MiB per file, and 32 path components. Traversal, escaping symlinks and special devices are refused.
- **Directory downloads**: `Accept-Encoding: gzip` requests HTTP compression. The response is `application/x-tar`; failures after streaming starts leave the archive unfinished and set the `X-Cellglen-Tar-Error` trailer. Consume the [Python SDK download](../guides/commands-and-files.md#directory-downloads-with-the-cellglen-python-sdk) to EOF to check for an incomplete archive.
- **File history**: use Git for file revisions or [step checkpoints and rewind](#step-checkpoints-and-rewind) for VM state. Guest workspace checkpoint routes are no longer available.

- Optional Basic `Authorization` selects the guest username (empty password, `<=128` B) rather than management auth.
- **Signed file URLs (`GET` / `POST /files`)**: Instead of `X-Access-Token`, callers may supply query parameters `path`, `signature`, optional `username`, and `signature_expiration` (Unix seconds). Supports both E2B `v1_` (unpadded standard-base64 SHA-256) and `v2_` (HMAC-SHA256, requires `signature_expiration`) signatures without exposing `envdAccessToken` in the URL; expired or invalid signatures return `401`.

### Declared application HTTP (`httpPorts`)

To share a preview without sharing `envdAccessToken`, call `POST /v2/sandboxes/{id}/ports/{port}/token` with `X-API-KEY`. Set `ttlSeconds` to `10..3600` (default `300`). Pass the returned `v2_` token as `X-Access-Token` on that sandbox and HTTP port only. It does not authorize `envd`, another port, another sandbox or a raw TCP tunnel. Issuance requires a running, unexpired sandbox and an exposed application port. The live lease and node policy still apply.

- When both the node policy and the sandbox allow a guest port (e.g. `8080`), target it via `E2b-Sandbox-Port: 8080` or `Host: 8080-<sandboxID>.<sandboxDomain>`. The relay strips platform headers, preserves public `Host` and application `Authorization`, and replaces `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` with the observed ingress values.
- **Browser previews**: when [scoped cookies](../guides/application-http.md#browser-previews) are enabled, use `POST /_cellglen/auth` on the application subdomain with a scoped token to establish a host-only session.
- **Public application ports**: ports additionally listed in `publicAppPorts` (excluding `49983`) allow unauthenticated access. All other declared ports require a valid token.
- **WebSockets**: validated RFC 6455 WebSocket upgrades (`GET`, `Upgrade: websocket`, `Connection: upgrade`, `Sec-WebSocket-Version: 13`, 16-byte base64 `Sec-WebSocket-Key`, no request body) are forwarded on declared `httpPorts`. HTTP `CONNECT` and invalid/non-WebSocket upgrades return `403`.
- Active HTTP, Connect, and WebSocket streams on both `envd` and app targets follow committed `endAt` and close on expiry, delete, capture, suspension, storage refresh, ambiguous lease commits, or network integrity failures. Data requests wake suspended sandboxes only when created with `autoPause: true`.

### Raw TCP tunnels (`tcpPorts`)

Ports listed in the sandbox's `tcpPorts` accept an authenticated HTTP/1.1 upgrade to a raw byte stream (CLI: `cellglen tcp forward`):

```http
GET / HTTP/1.1
Connection: Upgrade
Upgrade: cellglen-tcp
X-CellGlen-TCP-Version: 1
E2b-Sandbox-Id: <sandboxID>
E2b-Sandbox-Port: <tcpPort>
X-Access-Token: <envdAccessToken>
```

- **Handshake**: success is `101 Switching Protocols` echoing `Upgrade: cellglen-tcp` and `X-CellGlen-TCP-Version: 1`; the guest then receives only the raw stream. `GET` or `POST` without a body is accepted, and `getHost` `Host` routing works as for HTTP.
- **Auth and policy**: `X-Access-Token` is always required (`publicAppPorts` and `httpPorts` never grant TCP access). Missing or wrong tokens return `401`; ports outside `tcpPorts`, `49983`, and malformed upgrades return `403`.
- **Setup timeout**: the gateway allows 10 seconds for target lookup and upgrade setup, including for WebSockets. A timeout returns `504` while an HTTP response is still possible; if the socket has already been handed off, the gateway closes it instead. The setup timeout does not limit an established stream.
- **Lifetime**: half-close is preserved in both directions. Tunnels close on lease expiry, delete, suspension, or route changes, and an `autoPause` sandbox is woken by a tunnel request.

### Native TLS endpoints

Send `POST /v2/sandboxes/{id}/tcp-endpoint` with the management key and `{"port":6379,"ttlSeconds":300}`. The port must be in the running sandbox's `tcpPorts` and allowed by its node. Lifetime is `10..3600` seconds (default `300`). The `200` response contains `host`, `port`, `sandboxPort`, `expiresAt`, and `tls: true`. The controller advertises `tcpPublicPort` or, by default, its local `tcpTlsListen` port. For a standalone data gateway, configure the public port and matching `tcpDomain` on the controller; only the gateway needs to listen.

Connect with TLS from the first byte, using the returned hostname as SNI. The gateway terminates TLS and forwards raw bytes to the sandbox. The hostname is a short-lived bearer credential: keep it out of logs and use trusted DNS. The node still enforces the live sandbox lease and port policy.

## Internal operator and transport routes

Internal routes require verified TLS 1.3 role-mTLS certificates (never `X-API-KEY`):

| Endpoint | Required Role & Purpose |
| --- | --- |
| `POST /internal/nodes/heartbeat` | Node role + matching `clusterId`/node/incarnation headers. While awaiting boot verification, send `X-CellGlen-Boot-Verify: 1` to check the current registry before reopening admission. |
| `POST /internal/volumes/{operation}` | Node role + matching cluster, installed incarnation, and generation `0`. Node-scoped catalog operations: `can-attach`, `attach` (begin/confirm), `renew`, `suspend`, `reattach`, `detach`, `list-node-attachments`, `inspect-node-volume`. Before registration, an authenticated, unfenced node may only list its own attachments and receives an empty list. No admin or sweep rights. |
| `GET /internal/nodes` | Controller role: nodes, incarnations, leases, `accepting` state and observed `tieredDemotionSource` (`config_file` or `persisted_policy` when known; `cellglen node list`) |
| `GET /internal/nodes/{id}/sandboxes` | Controller role, no query parameters: `200` `{nodeId, items}`; `404` for an unknown node, `503` if its catalog cannot be read. |
| `GET /internal/nodes/{id}/policy` | Controller role: joined desired policy `{id, incarnation, revision, state, maxInstances, maxSnapshots, httpPortPolicy?, tieredDemotion?}` (`cellglen node policy get`) |
| `POST /internal/nodes/{id}/policy` | Controller role: set `{"tieredDemotion":{"sweepInterval":"5s","tier1MaxIdleDuration":"15m"}}` or clear with `{"tieredDemotion":null}` to follow the node file again. `{}` as the demotion value enables defaults. For direct peers, also or separately set `{"httpPortPolicy":{"mode":"allowlist","ports":[6379],"ranges":[{"min":3000,"max":3009}]}}`. Mode `any_app` permits any application port except `49983`; `{"httpPortPolicy":{}}` restores the configured list. Omitted settings are preserved. This does not grant public access. |
| `POST /internal/nodes/{id}/drain` | Controller role: strict 5-field CAS policy action `{actionId, incarnation, expectedRevision, maxInstances, maxSnapshots}` (`cellglen node drain`) |
| `POST /internal/nodes/{id}/ready` | Controller role: same 5-field CAS body + fresh lease requirement (`cellglen node ready`) |
| `GET /internal/node-policy-actions/{actionId}` | Controller role: durable `decision`, historical `application`, and current `relevance` (`cellglen node action`) |
| Node `POST /v1/commands` | Controller role only: private execution RPC over mTLS |
| Node `/v1/executions/{id}/...` | Controller or authorized data-gateway role: private sandbox data relay over mTLS |

Node sandbox items include `sandboxID`, `templateID`, `state`, `startedAt`, `endAt`, `cpuCount`, `memoryMB`, `diskSizeMB`, and optional `metadata`. Only running or suspended sandboxes are listed; access tokens are not returned.

Node heartbeats can include `conditions`, for example `[{"type":"MemoryPressure","status":"True","reason":"LowMemory","message":"Low memory","lastTransitionTime":"2026-01-01T00:00:00Z"}]`. An active blocking condition stops new placements, not access to existing sandboxes. Each accepted heartbeat replaces the entire report; omitting `conditions` clears it. Invalid reports return `400`.

### Policy revision history

`GET /internal/admin/policy/revisions` accepts controller-role mTLS or the management API key. The response contains `nodes` (policy acknowledgements) and `revisions`. Each revision includes `revision`, `parentRevision`, `issuedAt`, `scope` and `digest`. A rollback also includes `rollbackToRevision` with the target revision. A canary assignment refresh includes `refreshOnly: true`. Both fields are omitted for ordinary declarations, even if `parentRevision` is nonzero.

### Dynamic node registry

These routes require **controller-role mTLS**. Workers cannot register themselves. Controllers and [standalone gateways](configuration.md#standalone-data-gateway-datagateway-config) watching the same PostgreSQL registry refresh without a restart. Registration describes an endpoint, not a heartbeat or proof of readiness. `identity` must match `nodeId`.

Draining preserves existing routes. **Fencing revokes routes and terminates running guests** once the worker receives an authenticated `409` with `error_code: "node_incarnation_fenced"` for its exact identity. A generic conflict, timeout or transient controller error is not a fence. Loss of an individual volume lease, including expiry while attached, stops only the guest using it. Do not rely on a disconnected worker receiving the fence: isolate it independently before recovery.

| Method & Path | Request | Success |
| --- | --- | --- |
| `GET /internal/nodes/registry` | No body | `200` `{revision, nodes}` |
| `POST /internal/nodes/register` | `{"nodeId":"worker-1","identity":"worker-1","address":"https://worker-1.example:9443","incarnation":"boot-1","labels":{"zone":"west"}}` | `201` node record for a new or identical registration; `200` for a revision-checked update |
| `PUT /internal/nodes/{id}/labels` | `{"expectedRevision":7,"labels":{"zone":"east"}}` replaces the entire label map; `{}` as the `labels` value clears it | `200` updated node record |
| `PUT /internal/nodes/{id}/taints` | `{"expectedRevision":7,"taints":[{"key":"pool","value":"gpu","effect":"NoSchedule"}]}` replaces all taints; `"taints":[]` clears them without changing labels or the fence | `200` updated node record |
| `POST /internal/nodes/{id}/fence` | `{"incarnation":"boot-1"}` must match the current incarnation | `200` node record with `fencedIncarnation`; repeating the same fence is safe |
| `DELETE /internal/nodes/{id}` | `{"expectedRevision":8}` or `?expectedRevision=8` with no body. Optional `force=true` in the query or `"force":true` in the body. | `204`; an unfenced incarnation returns `409 node_active_unfenced` unless forced, even if no heartbeat was ever received or the lease expired. |

Removing a node (including forced removal) or replacing its incarnation permanently retires that `(nodeId, incarnation)` in PostgreSQL. Register a **new** incarnation; reusing a retired one returns `409`. The development-only in-memory registry loses this history on restart. A retired worker receives `409 node_incarnation_fenced` on heartbeat and volume calls, including attachment discovery. Recent removals also appear in the bounded signed fence list for up to 48 hours. A registry change is not proof that a disconnected host has stopped.

A record contains `nodeId`, `identity` (certificate CN), `address` (fixed HTTPS origin), `incarnation`, `revision`, `updatedAt`, and optional `labels`, `taints`, and `fencedIncarnation`. Use the **record's** revision, not the top-level directory revision or policy revision, as `expectedRevision` for label or taint changes, removal, or replacement registration. Registration also accepts `revision`; if both nonzero values are supplied they must agree.

To restrict new placements, include `"taints":[{"key":"pool","value":"gpu","effect":"NoSchedule"}]` in registration. A revision-checked registration replaces taints; omitting them clears them. Relabeling and fencing preserve them. For statically configured nodes, use the controller's `nodeTaints` map keyed by node ID. See [create tolerations](#create-request).

Unknown fields or invalid inputs return `400`, a missing node returns `404`, and a stale revision, conflicting registration, or mismatched incarnation returns `409`. Re-read the registry before retrying a conflict.

## Health and readiness

Probes are unauthenticated:

| Route | Response |
| --- | --- |
| `GET /healthz` | Controller and gateway: `204` process liveness. Does not inspect execution nodes. |
| `GET /readyz` | Controller: `200` when ready, `503` otherwise. JSON: `{ready, admitting, totalNodes, eligibleNodes, reason?}`. |
| `GET /readyz` | Controller-backed gateway: `503` with `identity: false` until a fresh signed directory is installed, including after expiry. |

The controller checks current node observations and, when configured, PostgreSQL (`?exclude=pg` omits that check). A ready controller can return `admitting: false` when all nodes are draining. On shutdown, controller and gateway readiness immediately return `503` while liveness remains available during `--shutdown-drain-delay`. Controller reasons include `configuration_superseded`, `no_eligible_nodes`, `pg_unavailable`, and `shutting_down`.
