# Configuration reference

Field-by-field schema for controller, node-agent, gateway, and helper configuration files. Configuration is **trusted operator input**: it defines endpoints, native paths, credentials, and capacity; applications select only logical template and storage IDs.

The [configuration walkthrough](../getting-started/configuration.md) maps the SDK's `apiUrl` and `sandboxUrl` to service listeners and shows how to assemble a deployment.

Prepare deployment inputs in [installation](../getting-started/installation.md), then start services per [deployment](../operations/deployment.md).

- **Coordinated examples**: [controller](https://github.com/cwj2001/cellglen/blob/main/docs/examples/controller.example.json), [node](https://github.com/cwj2001/cellglen/blob/main/docs/examples/node.example.json), and optional [gateway](https://github.com/cwj2001/cellglen/blob/main/docs/examples/gateway.example.json) form one remote static-template, explicit-no-binding profile ([walkthrough checklist](../getting-started/configuration.md#assemble-the-coordinated-first-run-profile)). Keep their addresses separate from the standalone [node-agent](https://github.com/cwj2001/cellglen/blob/main/operations/node-agent.example.json) and [data-gateway](https://github.com/cwj2001/cellglen/blob/main/operations/data-gateway.example.json) examples.
- **Defaults & ceilings**: field names match Go structs (including capitalized keys in `checkpointStore`). Omitted numeric fields default to zero and fail validation unless a default is noted; validation ceilings are hard parser caps, not host sizing recommendations.
- **Helper policy (`egress`)**: configured only in root-owned `/etc/cellglen/vmm-helper.json`, never in service JSON ([Egress policy](../guides/egress.md)).
- **Management JSON**: `managementBodyTimeoutSeconds` defaults to `10` when omitted or zero. A negative value is invalid.
- **Durations**: `writeGuard`, `burstPressure`, `nodeFailover`, `tieredDemotion`, `balloonReclaim` and `egressBroker.credentialProvider` accept Go duration strings such as `"500ms"`, `"5s"` and `"2m"` in duration fields, or integer nanoseconds. Fields explicitly measured in seconds still take whole seconds.

## Files, loading and startup

| Component | Command | Configuration file requirements |
| --- | --- | --- |
| Controller | `cellglen serve controller -config /absolute/private/controller.json` | Single JSON object, no unknown fields, private file (<= 1 MiB) |
| Remote node | `cellglen serve node-agent -config /absolute/private/node.json` | Single JSON object, no unknown fields, private file (<= 2 MiB) |
| Optional data gateway | `cellglen serve gateway -config /absolute/private/gateway.json` | Single JSON object, no unknown fields, private file (<= 2 MiB) |

- **Private file rule** (applies to every config, key, DSN, and secret file on this page): nonsymlink, single-link regular `0600` file owned by the service UID inside a private `0700` directory. Keep startup logs private.
- **Startup mutates state**: starting a service can claim persistent ownership, recover accepted work, and run expiry. Use `cellglen config check` (never startup) to validate JSON; service binaries support `--version`/`-version` offline.

### Offline JSON and consistency checks

Run `cellglen config check` with deployment arguments to validate service files offline. Without deployment arguments, it checks only the selected client profile:

```sh
# Single-host local mode
cellglen config check --local --controller /private/config/sandboxd.json

# Multi-node cluster mode
cellglen config check \
  --controller /private/config/controller.json \
  --node /private/config/node-a.json \
  --node /private/config/node-b.json \
  --gateway /private/config/gateway.json
```

Omit `--gateway` when using the controller data proxy directly.

<details>
<summary>What offline config check validates (and what it does not)</summary>

- **Strict parsing**: Uses real `server.Config`, `nodeagent.Config`, and `datagateway.Config` validators. Rejects duplicate/unknown keys, wrong types, trailing content, invalid UTF-8, symlinks, JSON nesting > 64, controller > 1 MiB, or node/gateway > 2 MiB (does not replace service loader ownership/permission checks).
- **Cross-file consistency**: Compares cluster/role IDs, gateway allowlists, canonical fixed HTTPS origins, template catalogs & geometry (rejecting template dirs aliasing state/runtime dirs; at least one node must declare the controller's default `templateId`), matching `operationTimeoutSeconds`, node ports/limits, and full `storageBindings` catalog parity across every worker (by ID, endpoint, bucket, region, `addresses` order, and readiness digest; host-local credential/CA paths may vary).
- **Remote controller rules**: Top-level `portMin`, `portMax`, and `nodeResources` are unused in remote mode (`cluster init` still emits defaults), while nonempty `httpPorts`, nonzero `maxConcurrentGuestRequests`, and `egressBroker` are rejected — configure those on each worker.
- **Not checked offline**: Never opens referenced cert/key/credential/template files or journals, never contacts endpoints, and does not verify live capacity or registration ([starting services](../operations/deployment.md#start-the-services)). With `-o json`, emits the [CLI envelope](cli.md#output-modes-and-exit-codes) with `data.{ok,mode,checked,notChecked,problems}`.

</details>

Public examples require `--allow-example-placeholders`:

```sh
cellglen config check \
  --controller docs/examples/controller.example.json \
  --node docs/examples/node.example.json \
  --gateway docs/examples/gateway.example.json \
  --allow-example-placeholders
```

> [!NOTE]
> `--allow-example-placeholders` reports `mode: "example"` (never deployable) and transiently substitutes only the exact `REPLACE_WITH_SHA256_HEX_OF_EXACT_ISSUED_RAW_KEY_BYTES` digest and `REPLACE_WITH_REGISTERED_NODE_INCARNATION`. Files are never rewritten. Replace all example values before deployment.

## Management JSON input allowance

Controller, node-agent and data-gateway configs accept `managementBodyTimeoutSeconds` independently (`1..9223372036` whole seconds; omitted or `0` selects `10`). This setting does not add management routes or a transfer deadline to a data-only gateway.

- **Scope**: bounds pre-dispatch reading of management JSON bodies (`64 KiB` max at controller, `2 MiB` at private node commands). It is **not** a command-execution or response deadline and does not apply to guest data forwarding.
- **Deadline reset**: pre-dispatch read failures return `400` (`invalid_request` on private commands) before operation acceptance; successful JSON ingestion clears the read deadline so keep-alive connections never inherit stale deadlines.


<a id="controller-server-config"></a>

## Controller: `server.Config`

**Application authentication:** the master `X-Access-Token` remains valid on `envd` and declared `httpPorts`. `E2b-Traffic-Access-Token` is limited to application HTTP ports and always returns `401` on `49983`. Both headers must match when present together. `allowPublicTraffic: false` asserts authenticated-only access; it does not modify the separate operator opt-in `publicAppPorts`. Keep `49999` private. See the [credential matrix](../operations/security.md#what-each-credential-permits).

| JSON field | Required / default | Purpose and constraints |
| --- | --- | --- |
| `listen` | Required | Listener in `host:port` form. Without `tls`, only an explicit loopback IP is allowed. Use HTTPS for normal deployments and SDK clients. |
| `dataDir` | Required | Absolute private `0700` directory owned by the caller. Preserve its ownership and migration state. Local mode stores the execution journal under `dataDir/execution`. |
| `postgresDsnFile` | Optional in local mode (`nodes` empty); required in remote mode | Absolute path to a private `0600` DSN file inside an owned `0700` directory. When omitted in single-host local mode (`nodes` empty), `cellglen serve controller` automatically opens an embedded private SQLite policy store at `dataDir/policy.sqlite` (`postgresSchema` must be empty when `postgresDsnFile` is omitted). Multi-node clusters require PostgreSQL. |
| `postgresTlsPolicy` | `strict` when omitted | External PostgreSQL TLS policy: `strict` (default — remote DBs require `sslmode=verify-full`; `disable` allowed only on loopback or private Unix socket), `verify-ca` (accepts `verify-ca`/`verify-full` for private LAN CAs), or `insecure` (temporary LAN tests only, logs a warning). Private file and secret-redaction guards always stay active. |
| `postgresSchema` | `cellglen` (when `postgresDsnFile` is set) | PostgreSQL schema matching `[a-z_][a-z0-9_]{0,62}`. Must be omitted when using local SQLite policy mode. |
| `postgresMaxOpenConns` | `16` | Maximum open connections in each controller's shared PostgreSQL pool (`4`–`256`). Requires `postgresDsnFile`. Adaptive metadata admission uses at most three quarters of this limit per policy generation. |
| `postgresMaxIdleConns` | `4` | Maximum idle connections in that pool (`1`–`postgresMaxOpenConns`). Requires `postgresDsnFile`. Leave both pool settings unset until all controllers support them. |
| PostgreSQL failover | Explicit URI hosts | A private DSN can list multiple hosts, e.g. `postgres://operator@pg-a:5432,pg-b:5432/cellglen?sslmode=verify-full&target_session_attrs=read-write`. Every host must satisfy the TLS policy. Replace the file atomically to rotate the password for new connections; endpoint or policy changes require reconfiguration. |
| `templateId` | Required for local single-template mode; optional default in remote or multi-template mode | Logical default template ID in the controller's bounded identifier form. Requests to `POST /v2/sandboxes` that omit `templateID` use this default when configured, and are refused with `400` when omitted and no default is set. In local multi-template mode, a nonempty `templateId` must appear in `worker.templates` with matching baseline `worker` geometry. |
| `templateAliases` | Empty map | Up to 64 unique name-to-ID mappings, e.g. `{"base":"python"}`. No self-maps or chains. Exact managed or static names take precedence. Fresh creates and discovery return `503` rather than substitute an alias when a node catalog has not been observed. Pinned restores and failover do not use this map. |
| `managementBodyTimeoutSeconds` | `10` when omitted or zero | Whole-second management JSON [input allowance](#management-json-input-allowance). |
| `defaultTimeoutSeconds` | Required, positive | Default lifetime for requests that start a new sandbox and omit `timeout`. Must not exceed `maxTimeoutSeconds`. |
| `maxTimeoutSeconds` | Required, at most `86400` | Maximum **per-request** timeout in seconds, not a command deadline or a total age limit. Repeated lease extensions can keep a sandbox running longer than this interval from creation. Must be positive and at least `defaultTimeoutSeconds`. |
| `maxInstances` | Required, positive | Instance ceiling. RAM, CPU, slots, and optional disk quotas remain separate admission limits. |
| `maxSnapshots` | `32` when zero | Positive snapshot limit used by the local execution authority and administrative snapshot policy. |
| `maxForkConcurrency` | `8` when omitted or zero | Maximum concurrent creates for one E2B fork request (`1..16`). |
| `maxAsyncQueued` | Local mode: `max(64, 4 * min(1024, maxInstances))` when omitted or zero | `0..4096`. Bounds queued async creates on the embedded execution node. For remote workers, configure the node field instead. |
| `maxConcurrentGuestRequests` | Local mode: `256` when omitted or zero | Shared live node-to-guest HTTP request limit passed to the embedded Agent. Negative values are invalid; any positive integer is accepted. Remote mode rejects any nonzero value: configure the actual node instead. |
| `autoPauseRetentionSeconds` | Local mode: `2592000` (30 days) when zero | Retention window in seconds for `autoPause` sandboxes after automatic hibernation/pause at lease expiry (`>= 0`). Remote mode rejects a nonzero value: configure on each execution node. |
| `portMin`, `portMax` | Required in local mode | Ordered legacy host-port range (`1024..65535`). Direct peers can change it on restart if all retained host allocations fit. It does not limit Firecracker capacity. Unused in remote mode. |
| `httpPorts` | Empty: envd-only | Embedded execution only: operator-declared guest HTTP ports, excluding envd `49983`, duplicates and values outside `1..65535`. Remote mode rejects a nonempty top-level list; configure the actual node. See [application HTTP](../guides/application-http.md). |
| `sandboxDomain` | Empty (disabled) | Optional DNS suffix (never a URL or IP, max 253 chars) returned as `domain` in sandbox descriptors to enable `getHost` routing (`<port>-<sandboxID>.<sandboxDomain>`). |
| `allowScopedPortCookie`, `scopedPortCookieSameSite` | `false`, `lax` | Enable [browser preview bootstrap](../guides/application-http.md#browser-previews) on sandbox app hosts. `none` requires TLS and a Secure cookie. |
| `spawnCapabilityKeyFile`, `previousSpawnCapabilityKeyFile` | Disabled without the current key | Canonical absolute paths to regular `0600` files owned by the controller's effective UID, each containing exactly 32 raw bytes. Symlinks and hardlinks are rejected. Use the same keys on all controllers. Rotate by making the old key verification-only until its tokens expire. |
| `egress` | Deny | Additional network ceiling for [scoped orchestrators](api.md#scoped-orchestrators), using the helper ceiling format. Grant named credentials explicitly. PostgreSQL-backed controllers share quota counts; single-process memory quotas reset on restart. |
| `tcpTlsListen`, `tcpDomain`, `tcpTls` | Local listener disabled without `tcpTlsListen` | Separate `host:port` listener for [native TLS endpoints](api.md#native-tls-endpoints). `tcpDomain` defaults to `sandboxDomain`. Provide wildcard DNS and a matching certificate for that suffix. Use `tcpTls: {"certFile":"/path/to/cert.pem","keyFile":"/path/to/key.pem"}` for a dedicated reloadable identity. |
| `tcpPublicPort` | Local `tcpTlsListen` port if configured | Controller-advertised TCP TLS port (`1..65535`); does not start a listener. Without `tcpTlsListen` on the controller, **you must set `tcpDomain` explicitly** to match the standalone data gateway. `sandboxDomain` is not a fallback in this mode. |
| `publicAppPorts` | Empty (authentication required) | Optional operator opt-in list of distinct application ports (`1..65535`, excluding `49983`) accessible anonymously. In local mode, every port must be declared in `httpPorts`. |
| `worker` | Required | Worker profile described below. CPU/RAM/disk and operation-timeout metadata are checked in both modes; local mode also opens the native files and runtime home. |
| `nodeResources` | Required for local execution | Local resource pool. Remote execution nodes manage their own pools. |
| `apiKeySha256` | Required | SHA-256 hex digest that decodes to 32 bytes. Clients send the original key in a single `X-API-KEY` header, never the digest. |
| `previousApiKeySha256` | Omitted | Optional SHA-256 hex digest of the previous management key during rotation. Both keys are accepted while this field is set. Remove the digest and restart each controller after clients switch keys. |
| `storageBindings` | May be empty | Catalog of unique logical IDs and trusted storage definitions. |
| `defaultStorageBindingID` | Empty allowed | Default binding for ordinary SDK create. Mutually exclusive with `defaultStorageMode: "none"`. If nonempty, it must identify a configured binding. |
| `defaultStorageMode` | Omitted (`""`) or `"none"` | Used when create omits both storage selectors. Mutually exclusive with `defaultStorageBindingID`. `cellglen init` and `cellglen cluster init` emit `"none"`. If neither default is configured, requests must select a binding or explicitly set `storageMode: "none"`. |
| `checkpointStore` | Omitted | Optional host-side S3 artifact backend. Enables controller-side `GET /v1/checkpoints` and `DELETE /v1/checkpoints/{id}` in both single-host and multi-node modes (and local-mode publish/restore). Basic command and file use needs no checkpoint-store credential. |
| `checkpointGC` | Disabled | With `checkpointStore`, set `{"enabled":true,"interval":"1h","gracePeriod":"24h","leaseDuration":"5m","concurrency":16}` to run [scheduled GC](../guides/checkpoints.md#retention-and-cleanup). Minimum interval `5m`, grace at least `2h`, lease at least `15s` and at most one fifth of grace, concurrency `1..64`. |
| `templateBuild` | Omitted (disabled) | [Online image and Dockerfile builds](../guides/templates.md#online-template-builds-live-cluster-sync): `{enabled, backend: "firecracker"\|"remote", workDir?, store: {localDir\|s3, prefix?}, oci?, firecracker?: {helper, envd, source?, containerRuntime?, slotMin?, slotMax?, group?}, remote?: {endpoints, tls}, maxConcurrentBuilds?, buildTimeoutSeconds?, maxDockerfileBytes? (default 64 KiB, max 256 KiB), defaultCPUCount/MemoryMB/DiskSizeMB?, maxCPUCount/MemoryMB/DiskSizeMB?, autoSyncNodes?}`. Only remote controllers can omit `workDir`. Only `containerRuntime: "oci"` can omit `source` on a Firecracker builder. |
| `egressBroker` | Omitted; local execution only | Optional [broker configuration](#egress-credential-broker). In remote mode, configure the execution nodes, not the controller. The controller still hosts the encrypted vault. |
| `clusterId` | Required for remote mode | Stable cluster identity. Local mode reuses the stored ID or creates and persists one when omitted. Do not change it to bypass ownership checks. |
| `controllerIdentity` | Required with TLS / remote nodes | Controller identity matching its certificate common name, distinct from node identities. |
| `tls` | Required for remote mode and HTTPS serving | `certFile`, `keyFile`, `caFile`; see the shared role TLS rules below. |
| `nodes` | Empty selects local mode unless the registry is enabled | Configured remote workers. Each worker owns its template catalog and advertises ready templates in heartbeats; placement selects eligible workers holding the requested template (`404` if none holds it, `503` if unobserved or full). Replacing an existing node requires proof from the old owner. |
| `nodeRegistry` | Disabled | Set `{"enabled":true,"pollIntervalSeconds":2}` to add [registered endpoints](api.md#dynamic-node-registry) alongside static workers. Requires TLS, `controllerIdentity` and `clusterId`. Without PostgreSQL, a registry-only controller uses an in-memory directory that other processes cannot share. |
| `writeGuard` | Disabled | `{"mode":"aimd"}` adapts separate limits for sandbox creation (including forks and restores) and metadata writes. Default latency targets are `1500ms` and `25ms` respectively. A positive `targetRTT` overrides both. Batch creates leave capacity for interactive requests. |
| `volumes.objectSweep` | `false` | For `volumes.enabled: true` with `backend: "object"`, enable periodic cleanup of old unreferenced objects only after upgrading every writer and confirming the catalog exclusively owns the object prefix. For a shared catalog configure this on the controller, not each worker. An embedded worker with its own SQLite catalog can run the sweep locally. |
| `nodeLeaseSeconds` | `15` when zero | `3..300`. Freshness window for placement observations (separate from sandbox expiry and execution ownership). |
| `placementProfile` | Omitted or empty | Optional `capacity-v1` filters execution nodes for fit before ranking up to four candidates. Supports up to `64` storage bindings and `16` declared `httpPorts` per node (fails closed on stale/unsupported evidence; upgrade controllers before enabling across nodes). |

### Secret vault key

The controller uses an AES-256-GCM key for values written to [`/secrets`](api.md#secrets). The local vault database is `dataDir/secrets.sqlite`; PostgreSQL deployments store the vault in the configured database schema. The key is stored separately from both databases.

| Setting | Behavior |
| --- | --- |
| `secretsKeyFile` | Canonical absolute path to a private vault key or keyring. A nonempty `CELLGLEN_SECRETS_KEY_FILE` overrides this path. |
| `dataDir/secrets.key` | Default key file when the environment override is unset. A controller can initialize the key for an empty vault; it refuses to start with a populated vault and a missing key. |

- **Key file rules**: private `0600` file, either 32 raw bytes, 64 hexadecimal digits, or a JSON object with `activeKeyId` and a `keys` object mapping key IDs to 64 hexadecimal digits. The same formats apply to each worker's `dynamicRulesKeyFile`; use different keys for the two purposes.
- **Rotation**: distribute a ring containing the previous and new keys to every replica before switching `activeKeyId`. Atomically replace each `0600` file at its original path. Controllers and workers pick up keyrings every minute or on `SIGHUP`; a failed reload leaves the working ring in service. Run `cellglen secret rewrap -o json` (empty `POST /internal/admin/secrets/rewrap`, management API key) to reread the vault ring and migrate stored values without changing their logical versions. `.data.rewrapped` counts changed rows; zero is a successful no-op. One unreadable row aborts the migration. Retain old keys for backups, any not-yet-rewrapped rows, and pending worker envelopes. `cluster controller-bundle` packages `dataDir/secrets.key`, not overrides. Back up privately.

### Remote `nodes[]`

| Field | Requirement |
| --- | --- |
| `id` | Stable, distinct node identity that agrees with the agent and certificate role. Must differ from the controller identity. |
| `address` | Fixed HTTPS origin pinned by the operator, without userinfo, query, fragment or API path. This is not the SDK's public data URL. |
| `templateId` | Optional default template ID matching the node agent's `templateId`. When both controller and node set `templateId`, they must agree; leave empty on catalog-only nodes that advertise all templates through `worker.templates`. |
| `cpuCount`, `memoryMB`, `diskSizeMB` | Baseline geometry matching the node agent's `worker` fields (and the controller's `worker` geometry when `templateId` matches the controller's default `templateId`). Individual entries in `worker.templates` may declare distinct per-template geometries. |
| `maxInstances` | Positive directory ceiling. Admission also depends on node policy and available resources, not the width of the legacy host-port range. |
| `portMin`, `portMax` | Ordered inclusive range within `1024..65535`, matching the node's execution authority. |

The controller learns and pins the incarnation of an initialized node; you do not supply an incarnation in this object. A new node must be reachable to establish its identity. During an outage, the controller can retain an existing node's trusted stored identity, but cannot use that alone to place new work there.

<a id="node-agent-nodeagent-config"></a>

## Node agent: `nodeagent.Config`

**Kubernetes:** On dedicated KVM nodes, set the Helm value `nodeAgent.priorityClassName` to `system-node-critical` if cluster policy permits critical workloads. Priority affects scheduling and eviction, not QoS. For `Guaranteed` QoS, set equal, nonzero CPU and memory requests and limits for every container in the pod, including init containers.

| JSON field | Required / default | Purpose and constraints |
| --- | --- | --- |
| `id` | Required | Node identifier matching `[A-Za-z0-9][A-Za-z0-9_-]{0,100}` (up to `64` chars when provisioned via `cellglen cluster`). Must match controller `nodes[].id` and role cert CN. |
| `stateDir` | Required | Canonical absolute `0700` journal directory owned by the effective UID. Preserve its incarnation, profile and accepted-operation records across restarts. |
| `listen` | Required in remote mode | Private node-agent listener. Do not expose it as the SDK `sandboxUrl`. |
| `controlPlaneUrls` | Required in remote mode unless using `controlPlaneUrl` | Ordered HTTPS origins without userinfo, query, fragment or a non-root path. A legacy `controlPlaneUrl` must agree with the first entry. Heartbeats fail over on transport errors and 502/503/504, not on authorization failures. |
| `controllerIdentity`, `controllerIdentities` | Required in remote mode | Pin one controller CN, or declare a rotation set of `commonName` or `spiffeSan` roles with optional Unix `notAfter`. Keep these disjoint from gateway, metrics and worker identities. |
| `streamVerifyKeys`, `lkgDir` | Optional | Ed25519 public keys (base64 by signer ID). The private `0700` last-known-good directory defaults to `stateDir/lkg`. See [control streams](#control-streams). |
| `dataGatewayIdentities` | Empty | Additional distinct roles allowed to use **data** handlers only. Entries cannot be empty, duplicated or equal to the controller or node role. |
| `clusterId` | Required | Cluster identity matching the controller and gateway. |
| `templateId` | Required with `worker.templateDir`; optional default with `worker.templates` | Logical default template ID on this node. When `worker.templates` is nonempty and `templateId` is set, it must appear in `worker.templates` with geometry matching `worker.cpuCount` / `worker.memoryMB` / `worker.diskSizeMB`. Leave empty for a catalog-only node whose templates are all declared in `worker.templates`. |
| `tls` | Required in remote mode | Role certificate, key and CA fields described below. |
| `worker` | Required | Engine configuration and profile, exactly matching the configuration of the engine being opened. |
| `nodeResources` | Required | Persistent resource pool shared by every template on this node. |
| `storageBindings` | May be empty | Catalog of unique trusted bindings. Every entry is validated, even if the first request selects no binding. |
| `httpPorts` | Empty: envd only | Default guest application ports in `1..65535`, excluding `49983` and duplicates. On direct-peer nodes the [live node policy](api.md#internal-operator-and-transport-routes) can override this list. |
| `publicAppPorts` | Empty (authentication required) | Optional subset of `httpPorts` (excluding `49983`) allowing unauthenticated application traffic on this node. |
| `checkpointStore` | Omitted | Optional private host-side artifact backend. |
| `volumes` | Omitted | Use `{"backend":"object","catalogMode":"controller"}` with the controller's object prefix and `checkpointStore`. The node uses role mTLS to manage its leases, not the controller's database credentials. This mode is the default for remote object storage without a DSN. Only the controller runs shared cleanup. Remote object storage cannot use `local-sqlite`. `maxTotalBytes` is a local-backend quota; omit it or use `0` for object storage. |
| `templateStore`, `templateCacheDir` | Omitted | `templateStore` selects the shared bundle store (`{localDir\|s3, prefix?}`) for live mTLS sync. New bundles are installed under `worker.home/snapshots/template-<identity>`. `templateCacheDir` is used only for legacy recovery and migration. |
| `egressBroker` | Omitted | Optional [broker configuration](#egress-credential-broker). |
| `heartbeatIntervalSeconds` | `5` when zero | `1..300`. Allow for ±10% jitter when sizing the controller's freshness window. |
| `managementBodyTimeoutSeconds` | `10` when omitted or zero | Pre-dispatch management JSON body read timeout (independent of operation timeouts and sandbox lifetime). |
| `tieredDemotion` | Disabled when omitted without an override | Example: `{"sweepInterval":"5s","tier1MaxIdleDuration":"15m"}`. `cellglen node list` shows `config_file` or `persisted_policy`. A differing persisted policy takes precedence and logs a startup warning. [Clear it with `null`](api.md#internal-operator-and-transport-routes) before relying on the file. |
| `portMin`, `portMax` | Required | Ordered inclusive range within `1024..65535`. Coordinate it with port ownership and the controller's node directory. |
| `maxInstances` | `floor((portMax-portMin+1)/(1+len(httpPorts)))` when zero | The automatic limit must allow at least one sandbox. An explicit positive limit overrides this legacy default and can exceed the port range. Size it for the available VM slots and physical resources. |
| `maxSnapshots` | Effective `maxInstances` when zero | Positive snapshot count limit; budget disk space separately. |
| `maxAsyncQueued` | `max(64, 4 * min(1024, maxInstances))` when omitted or zero | `0..4096`. Caps queued async creates per node, including those waiting for admission commit or a physical startup slot. Startup overflow and resource admission limits still apply. |
| `autoPauseRetentionSeconds` | `2592000` (30 days) when zero | Retention window in seconds for `autoPause` sandboxes after automatic hibernation/pause at lease expiry (`>= 0`). |
| `maxConcurrentGuestRequests` | `256` when omitted or zero | Shared by all gateways and HTTP/2 streams. Each sandbox can use up to `min(limit, 64)` requests. Guest health and short unary calls can borrow up to `max(8, floor(limit/16))` additional slots across the node. Negative values are invalid. |

- **Guest ports**: Firecracker nodes reach `envd` and declared application ports through each sandbox's private network peer. New sandboxes need no host port reservations. Pre-upgrade reservations remain assigned until cleanup. Restore uses the captured guest port set (legacy captures remain `envd`-only; see [application HTTP](../guides/application-http.md) and [checkpoints](../guides/checkpoints.md)).
- **Forwarding cap**: excess calls receive `503` before guest contact (no queueing or implicit replay); note that the guest application itself can return `503` after handling a request. Slots stay held until the upstream response body closes (including duplex streams); restarting the node resets the transient count without altering VM lifetimes ([forwarding budget](../guides/application-http.md#error-codes-forwarding-budget-and-stream-revocation)).
- **Stream lifetime**: established streams follow committed `endAt` (`CLOCK_REALTIME` `timerfd`) and close on expiry, delete, capture, refresh, suspend, ambiguous lease commits, or shutdown. Confirmed extensions re-arm active stream timers; revoked streams stay closed, and closing a stream does not release sandbox resources or terminate the guest process ([lease extension rules](../concepts/lifecycle.md#lease-extension-rules)).

### Local warm standby pool

`nodeagent.Config.standbyPool` is optional and disabled by default. In Helm, set `nodeAgent.config.standbyPool` using the fields below. Restart the node agent for any change, including enabling or disabling the pool; live reload does not apply it.

| Field | Meaning |
| --- | --- |
| `enabled` | Defaults to `false`. Set to `true` to start filling the pool. |
| `maxTotalStandbys` | Required when enabled. Caps local standby count (`1..32767`). |
| `maxMemoryBytes` | Required when enabled. Positive cap on total configured guest memory for standbys, in bytes. |
| `idleTTLSeconds` | Required when enabled. Positive maximum standby idle time in seconds, representable as a duration. |
| `templates[].templateId` | Unique valid template ID. An enabled pool needs at least one entry. A configured template must be resident and eligible before it can fill. |
| `templates[].targetCount` | Positive refill target for the template. The sum must not exceed `maxTotalStandbys`. |

Only fresh creates can use a standby. The pristine template must be resident on the node and use the `file` or `hybrid` memory backend. The request must match its pinned generation, vCPU count, memory, and disk size.

- **Air-gapped (`base-vsock`)**: the request must qualify for vsock-only operation. A network connection limit makes it ineligible.
- **Networked**: `bare` workloads can request `allow` egress. Static `hardened` workloads can use `deny` or numeric and domain allowlists. The host ceiling still applies, including routed IPv6. The node must use direct-peer networking, with no host port assignments. Published TCP ports and ranges, drive and network rate limits, and `networkConnLimit` are supported. Each VM starts paused with default-deny networking. Before resuming it, the node installs the tenant policy, starts auditing, and attaches a DNS proxy if needed.

Deterministic creates, non-`none` storage, volumes, shared directories, and requests requiring existing mounts use the cold path. So do workloads that need credential brokering or TLS interception, including credential routes and dynamic broker hosts. The pool does not accelerate resume, rewind, or checkpoint restore.

Pool targets are not reservations. Foreground admission can preempt background fills, and the node can retire idle standbys to release memory, disk, inodes, or slots. Balloon reclaim and tiered demotion coordinate with standby eviction before reclaiming active workloads. A request without an eligible, reservable standby uses the cold path. Once a standby is reserved, only a proven claim rejection followed by retirement allows a cold retry.

**Upgrade and rollback:** Upgrade `vmm-helper` and the `cellglen` node agent together. Restart the resident helper daemon before enabling networked standbys. Before downgrading, disable the pool, drain idle standbys and all active sandboxes claimed from networked standbys, then run `cellglen upgrade preflight` against the rollback candidate. Resolve any retained ownership with the current binaries before downgrading. See [Upgrades](../operations/upgrades.md).

### Shared role TLS object

- **Files & key hygiene**: `tls` sets `certFile`, `keyFile` (private `0600` file), and `caFile`.
- **TLS 1.3 role verification**: leaf CN must match the configured role identity, and server SANs must cover the dialed hostname/IP independently of the role CN. Controllers/nodes need server + client usages; gateways use client usage upstream and a separate `publicTls` server cert for clients.
- **Role isolation**: sharing a CA never makes controller, node, and data-gateway roles interchangeable; keep role certificates away from SDK clients (which need only the public CA chain).

## Control streams

`cluster init` configures a signed identity stream. For manual deployments, set controller `controlPlaneUrls`, `streamSigningKeyFile` (absolute path to an owned, single-link `0600` Ed25519 seed, 32 raw bytes or standard base64), `streamSigningKeyId` (default `default`), `controllerIdentity` or `controllerIdentities`, `dataGatewayIdentities` and optional `metricsIdentity`. Roles are objects such as `{"commonName":"gateway"}`. `revokedSerials` uses decimal certificate serial strings. Keep the **same signing key and membership configuration on every replica**.

Nodes and controller-backed gateways trust only locally provisioned `streamVerifyKeys`: a map from signer ID to a standard-base64 Ed25519 public key (32 decoded bytes). When rotating the signer during [cluster maintenance](cli.md#cluster-provisioning-and-maintenance), keep the old public key in `previousStreamVerifyKeys` so the controller can verify a persisted head. Use the same format as `streamVerifyKeys` and do not list the active signer there. Neither stream can distribute trust roots. Offline `config check` checks the active ID, not the contents of the referenced seed file.

- Gateways and known execution nodes read `/internal/streams/identity` or long-poll `/internal/streams/identity/watch?since=REV` over mTLS. Fenced workers and recently retired workers can still receive signed revocations, but cannot fetch policy or resolve credentials. Gateway-only `/internal/streams/node-directory` returns the signed directory without role lists.
- Identity snapshots expire after five minutes and normally renew near half-life. Keep clocks within 30 seconds. An unchanged HTTP response does not extend validity. Without a fresh snapshot a controller-backed gateway keeps reconnect information, returns `503` on readiness and new routes, and closes existing TCP tunnels. A fresh snapshot restores service. Static and direct PostgreSQL routing do not use this timer.
- Publish operator policy with an API key or controller certificate to `POST /internal/admin/policy`. For example: `{"schemaVersion":1,"clusterId":"production","scope":{"kind":"canary","selector":{"zone":"west"}},"governance":{"maxAsyncQueued":32}}`. Supply a complete declaration per scope. `cluster` defaults are overlaid by matching `canary` selectors and finally `{"kind":"node","nodeId":"worker-1"}`. Use `[]` to remove an inherited list.
- Active nodes receive a push or, like gateways, fetch their own `/internal/streams/policy?nodeId=ID&since=REV`. Invalid updates keep the last working runtime and private on-disk copy. `GET /internal/admin/policy/revisions` shows immutable history and acknowledgements. `POST /internal/admin/policy/rollback` with `{"targetRevision":1}` restores the complete state of all scopes at that revision under a new publication number.
- Stream policy contains metadata and limits, **never host paths, private keys or cleartext secrets**. Local `SIGHUP` reloads supported runtime fields and node-local `worker.sharedFS`, not hardware, listeners or native execution authority. Registry clients can select observed `hw.cellglen.io/` labels (`arch`, `cpu-model`, `ram-gib`, `kernel`, `state-fs`, `kvm`, `vhost-vsock`) but cannot set them.

### Workload QoS

Set optional `networkRateLimit`, `driveRateLimit` and `networkConnLimit` ceilings at the top level of `/etc/cellglen/vmm-helper.json`. Stream 2 can set the same fields per canonical template ID without rebuilding the template. For example, publish:

```json
{
  "schemaVersion": 1,
  "clusterId": "production",
  "scope": {"kind": "cluster"},
  "governance": {
    "templateQoS": [
      {
        "templateId": "bar.v1",
        "qos": {
          "networkRateLimit": {"tx": {"bytesPerSec": 10485760}},
          "driveRateLimit": {"opsPerSec": 100, "opsBurst": 10},
          "networkConnLimit": {"maxConcurrentConns": 128, "newConnsPerSecond": 20}
        }
      }
    ]
  }
}
```

Use up to `4096` distinct static template IDs (not aliases). Each `qos` must declare at least one limit. At a narrower scope the list replaces the entire inherited list; omit it to inherit, or use `[]` to clear. The effective policy, including its delivery envelope, must fit in `2 MiB`. A local `SIGHUP` does not clear template limits. [Upgrade every node](../operations/upgrades.md#upgrading-from-v0-9-1-to-v0-9-2) before using these fields.

| Field | Units and positive bounds |
| --- | --- |
| `driveRateLimit` | One bucket configuration **per drive**, including root, volume slots and read-only disks. |
| `networkRateLimit.rx`, `networkRateLimit.tx` | Separate buckets for guest ingress and guest egress. Specify one or both directions. |
| Bucket `bytesPerSec`, `opsPerSec` | `1 MiB/s` to `100 GiB/s` in bytes/s; `10` to `10000000` operations/s. Specify at least one rate per configured bucket. |
| Bucket `burstBytes`, `opsBurst` | Optional one-time allowances up to `1 GiB` in bytes or `1000000` operations. Each requires the corresponding rate. |
| `networkConnLimit` | `maxConcurrentConns`: `16..65535`; `newConnsPerSecond`: `1..10000`. Specify at least one. Optional `newConnsBurst`: `1..20000`, requires the rate. |

A [create override](api.md#create-request) can add a bound on an uncapped dimension or tighten an existing one. A zero or omitted rate inherits that dimension, including its burst. When explicitly setting a device rate, omitted or zero burst means **no** extra tokens, and a parent with no burst forbids a positive burst. When setting a connection rate, an omitted or zero burst defaults to `min(20000, max(32, 2 × newConnsPerSecond))`, capped at the parent's burst. Explicit bursts cannot exceed the parent.

Firecracker refills every `100 ms` at or above `10 MiB/s` or `100 ops/s`, otherwise every `1000 ms`. A tighter rate keeps any faster parent refill interval, with one tenth of the rate rounded down (at least one token). The node agent resolves template and caller limits. Root clamps devices at boot, snapshot load and live volume switches, and enforces connection limits in the namespace firewall. Once the helper hands over the Firecracker socket, the node agent owns the running monitor; the helper does not continuously intercept API calls.

## Egress credential broker

The host broker injects approved upstream HTTPS headers on the execution node ([request flow](../guides/credentials.md), [network updates](api.md#update-a-running-sandbox)):

- **Named routes**: define local `routes[]` or publish `egressBrokerRoutes` over the policy stream. Apps still need an explicit `egress.credentialRoutes` or `--credential` grant. A streamed route uses `secretless: true` or `secretRef` plus a header. Streamed references use the controller vault over the management channel. A host-local provider is used for a streamed reference only when no stream provider is configured, never as a retry after a vault failure. The controller checks the worker, live sandbox grant, upstream host and method before releasing a short-lived header. Streamed routes cannot shadow local grants.
- **Dynamic vault rules**: apps reference `/secrets` entries via `network.rules` or live `PUT /sandboxes/{id}/network` (no `egressBroker` object required for standard public HTTPS upstreams; node ceiling still applies).
- **RAM-only dynamic sessions**: updating `/secrets` does not alter running sandboxes — reapply the full network policy. After a restart or hibernation loss that clears worker RAM, brokered destinations fail closed until reapplied ([security boundaries](../operations/security.md#brokered-api-credentials)).
- **Guest trust**: the broker renews the sandbox's ephemeral CA before expiry and retries delivery of the public certificate to the running guest. The private key stays in host memory. This is independent of rotation of the cluster's role CA.

| `egressBroker` field | Requirement or default |
| --- | --- |
| `routes` | Each requires `name` and exact HTTPS `origin`. Use `headerName` and a private `0600` `secretFile` or a provider. `secretless: true` forbids injection and placeholder fields. Optional: `headerPrefix`, `envVar`, `requirePlaceholder`, `allowedMethods`, `allowedPathPrefixes`, and either local `caFile` or inline `caPem` (up to 1 MiB). Private upstreams need both `allowPrivateUpstream: true` and explicit `allowedPrivateCIDRs`. Host, metadata, control and slot protections cannot be overridden. |
| `enableDynamicHTTP2` | Off by default. Negotiate HTTP/2 on slot and dynamic upstream TLS connections; each stream consumes one slot request. |
| `allowDynamicWebSockets`, `routes[].allowWebSockets` | Off by default. Enable WebSocket upgrades for sandbox dynamic rules or individual named routes. Only handshake headers are redacted; subsequent frames are opaque. |
| `allowCompressedUpstream` | Off by default for credential redaction. Decode one layer of gzip, x-gzip, deflate or zstd before redacting. Stacked or unsupported encodings are rejected. |
| `maxDecompressedBodyBytes`, `maxDecompressionRatio` | Default `33554432` bytes (maximum `134217728`) and `64` times compressed size, with a `64` KiB allowance for small bodies. Corrupt or oversized responses abort the stream. |
| `maxInFlightPerSlot` | `16` by default; `1..64`. |
| `maxRequestBodyBytes` | `10` MiB by default; `1` byte to `64` MiB. |
| `upstreamTimeoutSeconds` | `30` by default; `1..300`. |
| `credentialProvider.timeout`, `credentialProvider.refreshMargin` | Per-RPC timeout (default `5s`, maximum `30s`) and early refresh margin (default `30s`). Do not also specify the corresponding nonzero `timeoutSeconds` or `refreshMarginSeconds`. |
| `protectedPrefixes` | Additional upstream destination prefixes to block. |
| `dynamicCAFile` | Optional canonical absolute path to a PEM CA bundle added to system roots for dynamic upstream TLS. It does not set guest trust or replace the separate per-route static `caFile`. |
| `dynamicAllowedPrivateCIDRs` | Explicit private upstream ranges for dynamic rules, at most `16` prefixes. Cannot overlap metadata, slot, or invalid ranges. It does not override the node ceiling or hard destination blocks. |

If `egressBroker` is configured explicitly, supply static routes or at least one dynamic setting; omit the object to use defaults without static routes. See [credential brokering](../guides/credentials.md) for the request flow and [the network API](api.md#update-a-running-sandbox) for updates.

<a id="worker-profile-worker-config"></a>

## Worker profile: `worker.Config`

Schema: [`internal/worker/config.go`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/config.go). Firecracker is the only engine; every path must be canonical and absolute.

| JSON field | Required / default | Purpose and constraints |
| --- | --- | --- |
| `firecracker` | Required | Pinned Firecracker binary. Its SHA-256 must equal `firecrackerSHA256` in the template's `template.json`. |
| `kernel` | Required | Guest kernel image. Its SHA-256 must equal the template's `kernelSHA256`. |
| `helper` | Required | Root-owned `vmm-helper`. Connects to the resident `vmm-helper daemon` at `/run/cellglen/vmm-helper.sock` by default (`0` hot-path `sudo`, `0` per-VM helpers) with automatic legacy `sudo -n` fallback when absent. Owns network namespaces, TAPs, nft rules, and the VMM jail. |
| `helperSocket`, `uffdHotset` | Optional | Configure the helper socket (absolute path or `off`) and UFFD hotset (boolean, default `true`). Nonempty `CELLGLEN_VMM_HELPER_SOCKET` and `CELLGLEN_UFFD_HOTSET` override JSON. |
| `templateDir` | Required when `templates` is omitted; must be empty when `templates` is set | Single-template mode: operator-built pristine template directory from `cellglen template build` (`template.json`, `rootfs.ext4`, `snapshot.mem`, `snapshot.state`, and optional `manifest.json`). Mutually exclusive with `templates`. |
| `templates` | Optional (`1..4096` entries); mutually exclusive with `templateDir` | Multi-template catalog (`{id, dir, cpuCount, memoryMB, diskSizeMB}`; local mode or each worker, rejected on remote controllers). Static and dynamically registered templates share the 4,096-entry runtime limit per node. The Helm values schema separately limits `nodeAgent.worker.templates` to 32 static entries. Startup validates hashes, geometry, and disk/inode ceilings before materializing each template into `home/snapshots/template-<identity>`. |
| `home` | Required | Private runtime home (`0700`) for VM directories, captures, network records, and suspension records. Must not be `/` or alias any template directory. |
| `sharedFS` | Omitted or disabled | On an execution node, `{"enabled":true,"exports":[{"name":"corpus","hostPath":"/srv/corpus","readOnly":true}]}` makes a named directory available to explicit `sharedDirs` grants over vsock. Exports default to read-only. Only export dedicated directories; never include credentials or runtime state. Guests need FUSE support. |
| `cpuCount` | Required | `1..32`. In single-template mode, equals the template's `vcpus`; in multi-template mode, baseline profile matching the default `templateId` entry when set. |
| `memoryMB` | Required | `128..1048576`. In single-template mode, equals the template's `memMiB`; in multi-template mode, baseline profile matching the default `templateId` entry when set. Size for real host capacity, not this validation ceiling. |
| `diskSizeMB` | Required | Positive raw root-device capacity in MiB matching `rootfsBytes / 1048576` of the template (or default entry). Usable filesystem space is lower; requires `nodeResources.disk` to enforce physical host disk and ext4 inode quotas. |
| `workloadPidsMax` | `0` (automatic) | Optional cap of `32..1048576` processes and threads per freshly initialized guest. `envd` splits the available budget between user and PTY cgroups, verifies both `pids.max` values and acknowledges enforcement. Upgrade guest images before enabling it. RAM resume, fork and rewind inherit the captured limits. |
| `operationTimeoutSeconds` | Required | `1..3600`. Bounds one engine operation (not sandbox lifetime); must match between controller and worker in coordinated `config check`. A timeout leaves the operation outcome uncertain rather than rolling it back. |

Keep runtime paths in operator configuration, not create requests. In a multi-template catalog, a corrupt template is marked unavailable without disabling healthy peers. A corrupt single-template installation still fails startup. Catalog edits must respect live and retained snapshot pins; see [how to provision a replacement](../guides/templates.md#multiple-templates-on-one-node).

### Firecracker runtime environment

Set these variables on the execution process (`node-agent`, or the controller in embedded mode):

| Variable | Default | Behavior |
| --- | --- | --- |
| `CELLGLEN_UFFD_HOTSET` | Enabled when unset | Set to `off` to disable template startup hot sets. Sealed sets hold up to `24 MiB` per template under a `256 MiB` node-wide LRU budget; cold faults still use the file-backed UFFD path. |

### Firecracker memory backend selection

Set `worker.memBackend` in the execution configuration. A nonblank `CELLGLEN_FC_MEM_BACKEND` on the service overrides it; an unset, empty, or whitespace-only variable leaves the JSON choice in effect.

| Backend | When to choose it |
| --- | --- |
| `file` (default) | Prefer for idle density on Rocky Linux 9 / Linux `< 6.4`. It shares clean template pages; the [500-VM baseline](../operations/benchmarks.md#memory-backend-selection) measured **10.02 MiB/VM** idle Firecracker PSS. |
| `uffd` | Prefer for create bursts, lazy diff-hibernation restore, or S3 range restore. The same baseline measured **30.59 MiB/VM** idle Firecracker PSS. Requires kernel-mode `userfaultfd` for the jailed VMM and a live pager. |
| `auto` | Selects UFFD when available; falls back to `file` before dispatch if `userfaultfd` is unavailable or denied. Choose an explicit backend when planning around the idle-memory trade-off. |
| `hybrid` | Uses `file` for local uncompressed raw snapshot restores and forks (sharing clean pages via `MAP_PRIVATE`), template creates and local compact full restores. Uses UFFD for eligible chunked `FCSDC1` hibernation diffs (`fork_from_step` and `rewind`) and remote `CGUFFD2` range restores, falling back to `file` if UFFD is unavailable or denied. |

Linux `>= 6.4` exposes KSM `PR_SET_MEMORY_MERGE`. Set `CELLGLEN_VMM_JAILER_MEMORY_MERGE=1` on `vmm-helper` (the helper service in daemon mode) to opt in when the host has KSM; Linux `>= 6.7` preserves the jailer's setting across `execve`. This does not guarantee lower PSS.

## Node resource pools: `nodeResources`

Even without disk quotas, new starts stop below 64 MiB free or 1,024 free inodes on the state filesystem (where inode totals are reported). Free space and let the ledger verify a successful write before retrying. A corrupt ledger still requires operator recovery. Balloon pressure uses observed physical and cgroup headroom above the system reserve, not the unallocated share of guaranteed reservations.

See the source for [pool rules](https://github.com/cwj2001/cellglen/blob/main/internal/worker/resources.go), [running CPU limits](https://github.com/cwj2001/cellglen/blob/main/internal/worker/runtime_cpu_resources.go), and [disk and inode quotas](https://github.com/cwj2001/cellglen/blob/main/internal/worker/disk_quota.go).

| Field | Default / constraint | Purpose |
| --- | --- | --- |
| `stateDir` | Required, canonical absolute | Persistent private pool directory owned by the deployment user, separate from template and runtime directories. Only one process can hold the pool lock. All templates on the same node for that UID share the pool. |
| `memoryPolicy` | `guaranteed` | Either `guaranteed` or `measured-headroom`. Drain tracked residents before changing policy; creating a new ledger does not release existing commitments. |
| `memoryPoolBytes` | `0`: initialize from effective headroom or retain the recorded pool | A new or expanded pool must fit both the host/shared limit minus 4 GiB and any dedicated workload limit. Shrinking requires a drained node. If limits fall below the recorded pool, existing reservations survive but new admissions stop. |
| `startupCPUMilliPerVCPU` | `0` means `1000`; explicit range `1`–`1000` | MilliCPU reserved per declared vCPU during startup, shared by execution admission and placement. A lower value admits more concurrent starts, relying on observed CPU headroom and running cgroup ceilings; starts may slow each other down under contention. Does not change RAM accounting, runtime CPU policy or running `cpu.max` ceilings. |
| `startupMemoryPercent` | `0` means `100`; explicit range `1`–`100` | Startup RAM reservation percentage (rounded up to 1 MiB). Values below `100` require `memoryPolicy: "measured-headroom"` and enable oversubscription (free RAM minus the 4 GiB reserve still gates starts; overcommitted guests risk host OOM kills). |
| `runtimeCPU` | Omitted / `null` | Explicit opt-in running-CPU ceiling and relative weight. Does not enable RAM reclaim, automatic suspension or oversubscription ratios. |
| `disk` | Omitted / `null` | Explicit opt-in hard per-sandbox and node-wide physical disk byte, host/guest inode, and bounded host cache protection. When omitted, diagnostics report `disk` in `capacity.unsupported`. |
| `startupOverflow` | Omitted: queue policy below | Node-owned startup CPU overflow policy; no controller-side configuration. |

Admission reserves 4 GiB on the host and on management, shared and enclosing cgroups. Only the dedicated `runtimeCPU.root` gets its full `memory.max` without a second reserve. Free workload memory is `memory.max - memory.current`, including file cache in usage. The tighter headroom applies, less pending startup forecasts. This bounds accounted workload use, not memory used by unrelated host processes.

In `node.json` and local `sandboxd.json`, omitting top-level `conditions` enables physical pressure checks. Memory uses allocatable physical headroom, not the percentage of the guaranteed pool already reserved. With disk quotas, disk pressure uses backing filesystem utilization or exhausted available disk bytes. Utilization triggers at 90% and clears below 85%. An explicit `conditions` object selects pool-based `memoryPressurePercent` and `diskPressurePercent` thresholds instead (`0` or omitted disables that threshold). This does not disable limit-shrink or PSI checks.

### Startup overflow: `nodeResources.startupOverflow`

```json
{ "mode": "queue", "maxQueued": 128, "maxWaitSeconds": 30 }
```

| Field | Default / range | Behavior |
| --- | --- | --- |
| `mode` | `queue` (default) or `reject` | `queue` holds bounded FIFO starts when startup CPU headroom is temporarily full; `reject` closes advertised admission immediately with fast `503`. |
| `maxQueued` | Auto `max(1, min(10000, 8 * floor(capacityCPUMilli / startupCPUMilliPerVCPU)))` when object omitted; explicit `0..10000` (`> 0` for `queue`) | Computed once when the pool opens; excess requests return clean pre-native `503` (`NotAccepted`) so controllers can try another node. |
| `maxWaitSeconds` | Auto `6 s` max wait (`2 s` sojourn shedding target) when object omitted; explicit `1..300` (defaults to `30` when `mode: "queue"` is explicitly set) | Maximum queue wait before clean `503` refusal (caller/operation deadlines may end earlier). |

<details>
<summary>Queue admission, reject mode, and capacity-v1 placement ranking</summary>

- **Queue safety**: queueing never bypasses memory, slot, freshness, or other safety gates, and never admits a demand above total node CPU capacity.
- **Reject mode**: closes advertised admission when CPU headroom is below one start's demand; acquire still uses FIFO waiting for concurrent admission races bounded by the operation deadline.
- **`capacity-v1` ranking**: after cooldown and label preferences, controllers prefer nodes with projected room for an instance and any required queue entry, then enough projected memory, disk space, and inodes, then enough projected CPU to start immediately. The preferred tier (no active starts or waiters and at most 80% resource pressure) breaks remaining ties before pressure scoring.
- **Queue projection**: in `queue` mode, an asynchronous create needs a free `maxQueued` entry even when CPU is idle. Synchronous creates can also use immediate startup slots. Controllers account for local requests not yet reflected in node observations; the node makes the final admission decision.

</details>

### Optional `nodeResources.runtimeCPU`

Enforces per-sandbox running CPU limits inside an operator-delegated cgroup-v2 workload subtree (management processes must stay outside this subtree; canonical `/sys/fs/cgroup` root `/` only).

| Field | Requirement |
| --- | --- |
| `root` | Canonical absolute delegated workload subtree (must match `vmm-helper.json` `cgroupRoot`); CPU controller enabled for children, finite parent `cpu.max`, no management processes. |
| `quotaUS` | CPU quota in microseconds (`>= 1000`, `<= int64 max`); `quotaUS / periodUS` cannot exceed the parent ratio. |
| `scaleByVcpu` | Optional, defaults to `false` (one flat `quotaUS` per sandbox). When `true`, each new run gets `quotaUS` times its vCPU count, capped at the delegated parent's capacity. Existing runs keep their original limits. |
| `periodUS` | Period in microseconds (`1000..1000000`, no default). |
| `weight` | Relative CPU share (`1..10000`); sets share only, not an absolute floor. |
| `startupWeight` | Optional relative share during startup. Omit or set `0` to disable; otherwise use `weight` through `10000`. For example, `1000` with `weight: 100` gives a new VM more share until ready without raising `cpu.max`. Changes apply to new runs after the node reopens its pool. |

- **Generated defaults**: `cellglen init` and `cellglen cluster node-bundle` set `scaleByVcpu: true` and `quotaUS` equal to `--cpu-period-us` (default `100000`). For example, a four-vCPU sandbox gets `400000 100000` if the parent allows it. Passing `--cpu-quota-us` sets a flat limit for every sandbox; explicit `0` uses the default template's vCPU count times the period as that flat limit.
- **Sync `201` bursts**: For high-concurrency synchronous creates, start with `startupCPUMilliPerVCPU: 1000` and `startupWeight: 1000` at the default `weight: 100`. Both CLI commands set `startupWeight` to 10 times `--cpu-weight`, bounded to `1000`–`10000` (`1` or `100` → `1000`, `500` → `5000`, `1000` or more → `10000`).
- **Enrollment & recovery**: enroll only on a fresh or drained pool. After changing the delegated `cpu.max` (for example via `host setup`), restart with zero residents and zero CPU runs. The new ceiling must still cover the sandbox quota. Crash-reboot recovery requires the same delegated path, limits, and policy. Never wipe state directories to bypass these checks.
- **Release & helper delegation**: uncertain launches hold resources until the VMM exits and its cgroup is removed. `vmm-helper` places Firecracker VMMs into per-sandbox workload cgroups while keeping network helpers in the management cgroup.

### Optional `nodeResources.disk`

Enrolls hard per-sandbox private disk byte and guest ext4 inode ceilings alongside atomic node-wide physical disk, host inode, and cache-budget admission. Every field below is required when `disk` is present (no RAM-derived defaults; when omitted, `diagnostics` lists `"disk"` under `capacity.unsupported`):

| Field | Requirement |
| --- | --- |
| `root` | Canonical absolute backing directory (not `/`) on local `xfs`, `ext4`, or `tmpfs` (network/FUSE/dynamic-inode FS refused). Worker `home` (and `nodeagent.stateDir` with `checkpointStore`) must share this filesystem. |
| `poolBytes`, `headroomBytes`, `recoveryReserveBytes` | Positive CoW sandbox byte ceiling, free-space headroom `H`, and separate recovery reserve `E` (ordinary admission cannot borrow `E`). |
| `inodePool`, `headroomInodes`, `recoveryReserveInodes` | Positive host inode pool, free-inode headroom `H`, and separate recovery reserve `E`. |
| `maxSandboxDiskBytes`, `maxSandboxInodes` | Positive MiB-aligned raw `rootfs.ext4` byte cap (`<= poolBytes`) and ext4 superblock `s_inodes_count` cap (`1..4294967295`). |
| `perSandboxHostInodes` | Explicit worst-case host inodes reserved per sandbox (`16..inodePool`). |
| `cacheBudgetBytes`, `cacheBudgetInodes` | Positive aggregate byte and host-inode caps for template caches, local snapshots, and checkpoint staging (no auto-eviction). |

- **Immutable enrollment**: enroll on a fresh/drained pool; reopening without `disk`, shrinking recorded pools/caches, or swapping the backing mount is refused. Backing FS shrinkage reports `disk_limit_shrank` and fences admission.
- **Atomic & worst-case accounting**: every template load/start/restore verifies raw `rootfs.ext4` size and ext4 superblock inodes before admission, commits CPU/RAM/disk/inodes in one SQLite transaction, and retains worst-case commitments across `resident`/`unknown`/`deleting` phases until `ConfirmAbsent`.

<details>
<summary>Descriptor pinning, shared-filesystem budget, and diagnostics metrics</summary>

- `NodeResources` pins `O_NOFOLLOW` directory descriptors for `disk.root` and `stateDir`, checking `(dev, ino, fsid, fs_type)` on every sample.
- Shared backing filesystems enforce `poolBytes + cacheBudgetBytes <= totalBytes - headroomBytes - recoveryReserveBytes`; a separate `stateDir` filesystem must stay at or above `recoveryReserveBytes` and `recoveryReserveInodes`.
- When enrolled, `diagnostics.Capacity` populates `capacity.disk`, emits `sandbox_node_bound_supported{bound="disk"} 1` and `sandbox_node_disk_*` gauges, and publishes `placement.capacity.values.disk` for `capacity-v1`. Unsettled cache operations retain worst-case reservations across restarts until proven absent.

</details>

<a id="firecracker-vmm-jail-etccellglenvmm-helperjson"></a>

### Firecracker VMM jail: `/etc/cellglen/vmm-helper.json`

Every Firecracker VMM runs jailed by `vmm-helper` (there is no unjailed mode). This root-owned `0644`/`0600` (not group/other-writable) file is the sole privilege authority:

```json
{
  "uidBase": 2000000, "slots": 256, "nodeUID": 1004,
  "home": "/srv/cellglen/fc", "firecracker": "/opt/cellglen/firecracker",
  "kernel": "/opt/cellglen/vmlinux",
  "cgroupRoot": "/sys/fs/cgroup/cellglen-workload",
  "stateDir": "/var/lib/cellglen-vmm",
  "maxCaptureMiB": 1024,
  "controlAddresses": ["192.0.2.10", "192.0.2.11", "192.0.2.12"],
  "egress": {"version": 1, "mode": "deny"}
}
```

- **Resident daemon, fallback `sudo` & atomic updates**: `cellglen-vmm-helper.service` runs `vmm-helper daemon --socket /run/cellglen/vmm-helper.sock` as root (`KillMode=process`, `LimitNOFILE=1048576`; refuses launch via `sudo`). With an explicit `CELLGLEN_VMM_HELPER_SOCKET` path, node-agent `/readyz` requires a reachable helper daemon in addition to correct binary permissions. Never grant the service user sudo to `cellglen` (the legacy fallback sudoers rule permits **only** `vmm-helper`). Administrators bootstrap with `sudo cellglen host setup` and [preflight policy changes](../operations/upgrades.md#updating-etc-cellglen-vmm-helper-json-safely) before applying them. The daemon detects updates automatically or on `SIGHUP`.
- **Mandatory host-alias mount**: `stateDir` must be root-owned `0711` (behind a root-owned `0700` backing parent) on a `nosuid,noexec` bind mount with `fs.protected_hardlinks=1` ([host jail invariants](../getting-started/installation.md#host-jail-invariants)):
  ```fstab
  /var/lib/cellglen-vmm-private/state /var/lib/cellglen-vmm none bind,nosuid,noexec 0 0
  ```
- **Limits & live updates**: helper JSON is capped at `512 KiB` (`egress` at `256 KiB`) with strict key validation. Ceiling edits never affect running sandboxes — use [the network API](api.md#update-a-running-sandbox) within the configured ceiling.

| Field | Requirement |
| --- | --- |
| `uidBase`, `slots` | `uidBase >= 100000`; `slots` `1..32767`. Slot `N` runs as unallocated UID `uidBase + N` (one live VMM per slot). |
| `nodeUID` | Non-root invoking UID verified via `SO_PEERCRED` (daemon socket) or `SUDO_UID` (legacy `sudo` fallback); never a slot UID. Other callers are refused. |
| `vmmOOMScoreAdj` | OOM score adjustment for newly launched VMMs (`0..1000`, default `500`). Higher scores make a process a more likely OOM victim. A live policy change does not alter existing VMMs. Even `0` resets inherited daemon protection and requires the matching jailer. |
| `home`, `firecracker`, `kernel` | Canonical absolute paths matching `worker` (`home` node-owned; `firecracker` and `kernel` root-owned regular files, not group/other-writable). |
| `cgroupRoot` | Canonical absolute delegated cgroup-v2 subtree matching `nodeResources.runtimeCPU.root` when enrolled. |
| `stateDir` | Canonical absolute root-owned `0711` dir on a `nosuid,noexec` mount, distinct from `home` and other state dirs, with no unprotected host alias. |
| `maxCaptureMiB` | Required positive MiB cap for `snapshot.mem + snapshot.state` logical size (no default; size above guest RAM + state overhead). |
| `networkRateLimit`, `driveRateLimit`, `networkConnLimit` | Optional root-owned [workload QoS ceilings](#workload-qos). Omitted dimensions are uncapped by the host. |
| `controlAddresses`, `controlCIDRs` | Up to 256 numeric IPs and 64 canonical networks (IPv4 `/8` or narrower; IPv6 `/16` or narrower). Their union must be nonempty and cover every controller, worker management, and data-gateway endpoint. No DNS fallback. |
| `egress` | Omitted = version-1 deny-all. Explicit: `version: 1`, `mode` (`deny\|allow\|allowlist`), optional `rules`, `domains` (requires `dnsServers`; private-network resolvers also require explicit `protectedAllow` for both TCP and UDP port `53`), `credentialRoutes`, `protectedAllow`, `protected`, and `infrastructure` storage ceiling ([egress](../guides/egress.md), [credentials](../guides/credentials.md)). |
| `networkIPv6` | Disabled unless `egress.ipv6.enabled: true`. Requires separate masked `guestPrefix` (`/16–/48`) and `uplinkPrefix` (`/64–/112`); assigns `/64` guest + `/127` uplink per slot (no NAT66). |
| `egressAudit` | Optional NFLOG settings (`group` `1..65535`, default `42`; `deniedEventsPerSecond` `1..10000`, default `100`). Explicit object must provide both. |
| `maxDomainSetElements` | Addresses per domain timeout set (`1..1024`, default `256`). Applies when a policy is installed or replaced. |

- **Storage infrastructure grants**: numeric external S3 pins require explicit `infrastructure` grants for their address/transport/port; special `host` storage requires both `172.30.0.1/32` and `127.0.0.1/32` on the target TCP port. Use an unused slot for `cellglen template build`.

#### Runtime & `vmm-helper daemon` environment variables

`vmm-helper.json` accepts `netBackend`, `nftBackend`, `warmPool`, `jailerPath` and `jailerMemoryMerge`. Nonempty service environment variables override these values. `allowCredentialBroker` defaults to `true` without changing the legacy ceiling digest; explicit `false` retains the legacy route-name ceiling. Optional `credentialBrokerPorts` limits broker DNAT ports. Port 53 and storage ports are reserved. Narrowing a live ceiling requires a drain. The root helper never downloads streams or stores policy history.

| Variable | Default | Purpose |
| --- | --- | --- |
| `CELLGLEN_VMM_HELPER_SOCKET` | Unset (auto-discover `/run/cellglen/vmm-helper.sock`) | Set on `cellglen` (`local`/`node-agent`). When unset, installed helpers dial `/run/cellglen/vmm-helper.sock` and fall back automatically to `sudo -n vmm-helper` if absent (`ENOENT`/`ECONNREFUSED`). Setting a canonical absolute path requires that socket and **fails closed** if unreachable; setting `off`, `disabled`, `none`, or empty forces legacy `sudo -n`. |
| `CELLGLEN_VMM_HELPER_WARM_POOL` | `min(256, slots/2)` | Set on `cellglen-vmm-helper.service`. The target number of fresh, never-reused network namespaces is capped at `slots/2`; `0` disables the pool. Below the low watermark of `max(1, target/2)` ready namespaces, refill starts immediately if fewer than 12 foreground `net-up` operations are active and pauses at 12 or more. At or above the low watermark, refill waits for 250 ms of quiet. Policy reload and shutdown drain the pool. Teardown uses 4 workers, a 256-entry queue and per-slot `WaitSlot` fencing. |
| `CELLGLEN_VMM_HELPER_NFT_BACKEND` | `netlink` | Set on `cellglen-vmm-helper.service`. Selects native Netlink `nf_tables` (`netlink`, default when unset) or legacy `nft` CLI subprocesses (`cli`). Invalid values fail closed. |
| `CELLGLEN_FC_MEM_BACKEND` | `file` | Set on `cellglen` (`local`/`node-agent`). See [Firecracker memory backend selection](#firecracker-memory-backend-selection). |
| `CELLGLEN_VMM_JAILER_MEMORY_MERGE` | Off when unset | Set to `1` on `vmm-helper` to opt in to KSM anonymous-memory merging on supported kernels. See [memory backend selection](#firecracker-memory-backend-selection). |

<details>
<summary>Internal jail isolation, capture adoption, and vmm-helper CLI</summary>

- **Pinning & namespaces**: `vmm-helper` opens all inputs beneath pinned FDs with `openat2` (no symlinks/magic links, single-link regular files). Each VMM runs as PID 1 in isolated PID/mount/network namespaces with no supplementary groups, `no_new_privs`, `RLIMIT_NOFILE=256`, core dumps disabled, and only `root/run/api.sock` reachable by the node.
- **Daemon protocol, reaper & slot locks**: the resident daemon serves non-streaming lifecycle RPCs over `/run/cellglen/vmm-helper.sock` (`0660 root:<nodeGID>`, mutual `SO_PEERCRED`, `SCM_RIGHTS` FD passing for `net-audit-open`), tracks children via an `epoll+pidfd` reaper, indexes `stateDir/slots/*.json` via `inotify`, and coalesces `nft -j list ruleset`. Root-only `stateDir/slots/<slot>.json` + `flock` bind IDs to VMM identities (`kill` uses `pidfd` + start ticks; `clean`/`net-down` refuse live VMMs). Capture `adopt` seals outputs in root staging, checks `maxCaptureMiB`, and copies bounded reflink or `SEEK_DATA`/`SEEK_HOLE` extents via an unprivileged `nodeUID` helper child before `RENAME_NOREPLACE` publication.
- **Internal helper CLI** (`<id>` matches `^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`; `<snapshot>` uses the same grammar or canonical `template-<64 hex>`; `jail`, `proxy`, `capture-copy` are internal authenticated root-peer children; `daemon` refuses launch via `sudo`; use the API/CLI rather than calling `vmm-helper` directly):
  ```text
  daemon [--socket /run/cellglen/vmm-helper.sock]
  net-plan|net-up|net-update|net-dns|net-inspect|net-audit-open|net-audit-rules|net-audit|audit-counters --id <id> --slot <N>
  spawn --id <id> --slot <N> [--snapshot <snapshot>] [--uffd] [--group <relative-cgroup-name>]
  boot --id <id> --slot <N> --mode cold|load
  status|kill|clean|net-down --id <id> [--slot <N>]
  adopt --id <id> --slot <N> --snapshot <snapshot>
  list
  ```

</details>

## Guest dataset bindings: `storageBindings[]`

Each entry has the form `{ "id": "logical-resource-id", "storage": { ... } }` (`capacity-v1` supports up to `64` bindings). Coordinated `config check` requires every worker's full binding catalog (including `addresses` ordering) to match the controller, while host-local `credentialsFile` and `caFile` paths may vary per host.

| `storage` field | Requirement |
| --- | --- |
| `endpoint` | HTTPS origin with a hostname or specific IPv4 address and optional valid port. No credentials, query, fragment or non-root path. |
| `bucket` | Valid bounded S3 bucket name. Must not look like an IP address or contain `..`, `.-` or `-.`. |
| `region` | Explicit fixed region using the bounded alphanumeric/underscore/hyphen form. |
| `addresses` | `1..16` pinned specific IPv4 destinations. A numeric endpoint must appear in this set. The special singleton `"host"` is allowed only for `host.cellglen.internal`, not as a general DNS bypass. |
| `credentialsFile` | Absolute path to private `0600` JSON containing exactly `accessKey` and `secretKey`. Values must be nonempty and bounded, without colon, newline or NUL. Use a read-only guest dataset principal. |
| `caFile` | Optional absolute path to trusted CA PEM for guest storage access. If set, it must be a regular file that other users cannot write. |
| `readinessSha256` | Required 64-hex SHA-256 digest of operator-installed `/dataset/.cellglen-readiness`. The object must fit the 4096-byte readiness bound. |

The guest dataset mount is read-only with restrictive mount flags. Private-disk file I/O is local to the sandbox and independent of S3 dataset readiness. API `storageMode: "none"` selects no dataset binding or dataset credential; ordinary SDK create uses the controller's default binding. See [storage selection](../guides/storage.md).

## Host artifacts: `checkpointStore`

Use the exact capitalized field names below for `checkpointStore`; they follow the Go exported names, unlike the lower-camel dataset schema.

| Field | Requirement / default |
| --- | --- |
| `Endpoint` | Required origin without userinfo, query, fragment, opaque URL, or non-root path. Strictly requires `https://` (TLS 1.2+, negotiating TLS 1.3 when supported) by default; `http://` is permitted only with explicit `allowInsecureHttp: true`. |
| `Bucket`, `Region` | Required private artifact bucket and explicit region. Provision the bucket and ACLs separately; `Open` does not create or change them. |
| `Prefix` | Optional. Each slash-separated component must be a nonempty checkpoint ID matching `[A-Za-z0-9][A-Za-z0-9_-]{0,127}`. No leading, trailing or doubled slash. |
| `CredentialsFile` | Static mode: private `0600` JSON `{ "accessKey": "...", "secretKey": "..." }` (<= 16 KiB). Use a host-side artifact principal, never the guest dataset principal. |
| `authMode`, `roleArn`, `webIdentityTokenFile` | `static` is inferred only when a credentials file is supplied. Use `iam` for instance credentials or provide an IRSA role/token pair via JSON or `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE`. Checkpoint and template artifact clients refresh temporary credentials. These settings do not grant credentials to guests. |
| `CAFile` | Optional CA PEM file, at most 1 MiB, added to system roots. Accepts `0644` regular single-link files owned by caller or root (including `/etc/ssl/certs/`) while rejecting symlinks, hardlinks, and group/world-writable paths. Forbidden when `Endpoint` uses `http://`. |
| `allowInsecureHttp` | Optional boolean (`false` by default). Note lower-camel JSON key. When explicitly `true`, allows `http://` endpoints (forbidding `CAFile`, retaining strict scheme+host pinning and anti-redirect protection, and logging a startup `slog.Warn`). |
| `Addresses` | Optional numeric IP pins; an empty set uses DNS. TLS still verifies the `Endpoint` hostname, and redirects cannot send credentials to another host. |
| `MaxArchiveBytes` | Required positive archive limit, at most 5 TiB. Bounds transport length, not total expanded capture or host disk allocation. |
| `PreallocateMaterializedArchive` | `false`. Preallocates verified archive length plus an overflow byte before download and refuses unsupported filesystems. It does not protect aggregate disk allocation or runtime writers. |

Checkpoint archives and specifications may contain credentials and captured RAM. Keep them private and separate from pristine template releases. See [checkpoints](../guides/checkpoints.md) and [backup and recovery](../operations/backup-and-recovery.md).

Firecracker checkpoints store either self-contained `manifest v1` (`FCSPRS2`) sparse zstd archives or incremental `manifest v2` (`FCSDF2`) diff archives referencing a shared `template-<sha256>` base (`v1/manifests/`, `v1/specs/`, `v1/archives/`, `v1/pins/`, `v1/tombstones/`, `v1/gc/lease.json` under optional `Prefix`). Restore checks archive digests and requires matching Firecracker, kernel, `envd`, and VM geometry on the receiver. Size `MaxArchiveBytes` for the compressed archive; it does not cap the expanded disk or RAM. Upload time counts against the operation deadline.

<a id="standalone-data-gateway-datagateway-config"></a>

## Standalone data gateway: `datagateway.Config`

| JSON field | Requirement |
| --- | --- |
| `listen` | Required public HTTPS listener in `host:port` form. |
| `sandboxDomain` | Optional DNS suffix enabling `getHost` subdomain routing (`<port>-<sandboxID>.<sandboxDomain>`). |
| `allowScopedPortCookie`, `scopedPortCookieSameSite` | Enable [browser previews](../guides/application-http.md#browser-previews) on this gateway. Disabled by default; `lax` is the default, `none` requires public TLS. |
| `publicAppPorts` | Optional operator opt-in list of distinct application ports (`1..65535`, excluding `49983`) forwarded without authentication (must also be permitted on the target execution node). |
| `publicTls.certFile`, `publicTls.keyFile` | Public server certificate and private `0600` key. Uses TLS 1.3 without requiring public client certificates. |
| `clusterId` | Required bounded cluster identifier matching the nodes and controller. |
| `gatewayIdentity` | Required distinct bounded data-role identity. Must match the private client certificate and appear in node `dataGatewayIdentities`. |
| `tls.certFile`, `tls.keyFile`, `tls.caFile` | Private upstream role mTLS, configured separately from `publicTls`. A public listener certificate does not grant a control role. |
| `nodes` | Static owner pins. Required only for static mode. Node IDs, role identities, normalized origins and route tags must be unique. |
| `directoryMode` | `static`, `postgres`, or `controller`. For a zero-PostgreSQL edge, choose `controller`, supply `controlPlaneUrls`, `controllerIdentities` and `streamVerifyKeys`, and omit all PostgreSQL settings. Use a durable private `lkgDir` to retain state across restarts. |
| `nodeRegistry` | Disabled by default. Set `{"enabled":true,"pollIntervalSeconds":2}` to watch the controller's PostgreSQL registry. Omitted or zero interval means `2` seconds. |
| `postgresDsnFile` | Required only in PostgreSQL registry mode. Absolute path to a private DSN file for the same database as the controller. |
| `postgresSchema`, `postgresTlsPolicy` | Schema (default `cellglen`) and TLS policy (default `strict`), as for the controller. Set only with `postgresDsnFile`. |
| `nodes[].id` | Stable node ID. |
| `nodes[].incarnation` | Actual persisted node incarnation. Do not copy an example value or infer it from sandbox metadata. |
| `nodes[].identity` | Expected common name of the node's role certificate, distinct from the gateway role. |
| `nodes[].url` | Pinned HTTPS node origin without credentials, query, fragment or non-root path. SDK requests cannot supply this address. |

The gateway has no management API key, worker or dataset fields. Startup validates TLS and the directory without probing upstream nodes. Registry mode requires a successful initial read. Later refreshes preserve static pins and replace the dynamic set atomically; a conflict or failed read leaves the last valid directory in service. The coordinated `config check --gateway` still checks the static worker inventory. Public `GET /healthz` returns `204` when the listener answers; it does not check guest access, authorization or capacity.

## Request options vs. server configuration

Runtime request options (`templateID`, storage selectors, `metadata`, `envVars`, `timeout`, egress selectors, and connect/resume flags) are documented in the [HTTP API reference](api.md#create-request) and [lease extension rules](api.md#lease-extension-and-operation-identity).
