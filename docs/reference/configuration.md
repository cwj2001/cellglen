# Configuration reference

Use this reference to look up exact server fields after deciding which component you are configuring. Configuration is **trusted operator input**: it defines endpoints, native paths, credentials and capacity. Applications select logical template and storage IDs instead of supplying those details.

The [configuration walkthrough](../getting-started/configuration.md) maps the SDK's `apiUrl` and `sandboxUrl` to service listeners and shows how to assemble a deployment.

Prepare deployment inputs in [installation](../getting-started/installation.md), then start services per [deployment](../operations/deployment.md).

- **Coordinated examples**: [controller](https://github.com/cwj2001/cellglen/blob/main/docs/examples/controller.example.json), [node](https://github.com/cwj2001/cellglen/blob/main/docs/examples/node.example.json), and optional [gateway](https://github.com/cwj2001/cellglen/blob/main/docs/examples/gateway.example.json) form one remote static-template, explicit-no-binding profile ([walkthrough checklist](../getting-started/configuration.md#assemble-the-coordinated-first-run-profile)). Keep their addresses separate from the standalone [node-agent](https://github.com/cwj2001/cellglen/blob/main/operations/node-agent.example.json) and [data-gateway](https://github.com/cwj2001/cellglen/blob/main/operations/data-gateway.example.json) examples.
- **Defaults & ceilings**: field names match Go structs (including capitalized keys in `checkpointStore`). Omitted numeric fields default to zero and fail validation unless a default is noted; validation ceilings are not host sizing recommendations.
- **Helper policy (`egress`)**: configured only in root-owned `/etc/cellglen/vmm-helper.json`, never in service JSON ([Egress policy](../guides/egress.md)).
- **Required `managementBodyTimeoutSeconds`**: public examples set `0` intentionally — replace it with a positive whole-second value on both controller and HTTP-serving nodes.

## Files, loading and startup

| Component | Command | Configuration file requirements |
| --- | --- | --- |
| Controller | `cellglen serve controller -config /absolute/private/controller.json` | One JSON object with no unknown fields; regular file, exactly `0600`, at most 1 MiB |
| Remote node | `cellglen serve node-agent -config /absolute/private/node.json` | One JSON object with no unknown fields; nonsymlink regular `0600` file owned by the effective UID, with a single link; reader limited to 2 MiB |
| Optional data gateway | `cellglen serve gateway -config /absolute/private/gateway.json` | One JSON object with no unknown fields; nonsymlink regular `0600` file owned by the effective UID, with a single link; at most 2 MiB |

- **Permissions**: keep config files, parent dirs, and startup logs private (`0700` state dirs, nonsymlink single-link `0600` key/credential files).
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
- **Cross-file consistency**: Compares cluster/role IDs, gateway allowlists, canonical fixed HTTPS origins, template catalogs & geometry (rejecting template dirs aliasing state/runtime dirs; at least one node must declare the controller's default `templateId`), node ports/limits, and dataset bindings (by ID, endpoint, bucket, region, pinned IPs, and readiness digest).
- **Remote controller rules**: Local-only top-level `portMin`, `portMax`, `nodeResources`, `httpPorts`, and `maxConcurrentGuestRequests` must be omitted in remote mode (nonempty `httpPorts` or nonzero `maxConcurrentGuestRequests` is rejected).
- **Not checked offline**: Never opens referenced cert/key/credential/template files or journals, never contacts endpoints, and does not prove capacity or registration ([starting services](../operations/deployment.md#start-the-services)). With `-o json`, emits the [CLI envelope](cli.md#output-modes-and-exit-codes) with `data.{ok,mode,checked,notChecked,problems}`.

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
> `--allow-example-placeholders` reports `mode: "example"` (never deployable) and transiently substitutes only the exact `REPLACE_WITH_SHA256_HEX_OF_EXACT_ISSUED_RAW_KEY_BYTES` digest, `REPLACE_WITH_REGISTERED_NODE_INCARNATION`, and explicit `managementBodyTimeoutSeconds: 0` (tested as `2` s; files are never rewritten; omitted/negative values still fail). Replace all example values before deployment.

## Management JSON input allowance

`managementBodyTimeoutSeconds` is required independently on the controller and every HTTP-serving node (`1..9223372036` whole seconds; no default or fallback). `cellglen init` and `cellglen cluster` populate a valid positive value automatically.

- **Scope**: bounds pre-dispatch reading of management JSON bodies (`64 KiB` max at controller, `2 MiB` at private node commands). It is **not** a command-execution or response deadline and does not apply to guest data forwarding.
- **Offline/in-process exception**: an in-process `NewLocal` adapter or offline node config without `listen` may omit it, but HTTP startup always requires a positive value.

<details>
<summary>HTTP framing, deadline reset, and middleware rules</summary>

- **Pre-dispatch enforcement**: the timer covers decoding the first JSON value, the single-value check, and final HTTP EOF. Incomplete/slow inputs fail before dispatch (`400` on public routes; `invalid_request` on private commands with no native start) without returning or logging raw decoder errors or bodies.
- **Deadline reset**: successful ingestion clears the HTTP read deadline before operation acceptance so keep-alive requests never inherit stale deadlines. Failed HTTP/1 reads close that connection; HTTP/2 deadlines scope only to the input stream.
- **Middleware & uncertainty**: wrapping middleware must expose native response controls (directly or via `Unwrap`); failed deadline controls never fall through to dispatch. Post-acceptance cancellation, lost replies, and `UNKNOWN` semantics remain unchanged.

</details>


<a id="controller-server-config"></a>

## Controller: `server.Config`

| JSON field | Required / default | Purpose and constraints |
| --- | --- | --- |
| `listen` | Required | Listener in `host:port` form. Without `tls`, only an explicit loopback IP is allowed. Use HTTPS for normal deployments and SDK clients. |
| `dataDir` | Required | Absolute private `0700` directory owned by the caller. Preserve its ownership and migration state. Local mode stores the execution journal under `dataDir/execution`. |
| `postgresDsnFile` | Optional in local mode (`nodes` empty); required in remote mode | Absolute path to a private `0600` DSN file inside an owned `0700` directory. When omitted in single-host local mode (`nodes` empty), `cellglen serve controller` automatically opens an embedded private SQLite policy store at `dataDir/policy.sqlite` (`postgresSchema` must be empty when `postgresDsnFile` is omitted). Multi-node clusters require PostgreSQL. |
| `postgresTlsPolicy` | `strict` when omitted | Optional tiered TLS verification policy for external PostgreSQL DSNs: `strict` (default — remote DBs require `sslmode=verify-full`; `sslmode=disable` allowed only on loopback/private Unix socket), `verify-ca` (remote DBs accept `sslmode=verify-ca` or `verify-full` — ideal for private LAN IPs with an internal CA), or `insecure` (explicit opt-in for temporary LAN tests/benchmarks accepting `disable`/`require`/`verify-ca`/`verify-full`, emitting a startup warning and a non-fatal `cellglen doctor` warning). All `0700`/`0600`/symlink/`hostaddr`/secret-redaction guards always remain enforced. |
| `postgresSchema` | `cellglen` (when `postgresDsnFile` is set) | PostgreSQL schema matching `[a-z_][a-z0-9_]{0,62}`. Must be omitted when using local SQLite policy mode. |
| `templateId` | Required for local single-template mode; optional default in remote or multi-template mode | Logical default template ID in the controller's bounded identifier form. Requests to `POST /v2/sandboxes` that omit `templateID` use this default when configured, and are refused with `400` when omitted and no default is set. In local multi-template mode, a nonempty `templateId` must appear in `worker.templates` with matching baseline `worker` geometry. |
| `managementBodyTimeoutSeconds` | Required, no default | Positive representable whole-second management JSON input allowance; zero/missing/negative is invalid. See [input allowance](#management-json-input-allowance). |
| `defaultTimeoutSeconds` | Required, positive | Default lifetime for requests that start a new sandbox and omit `timeout`. Must not exceed `maxTimeoutSeconds`. |
| `maxTimeoutSeconds` | Required, at most `86400` | Maximum **per-request** timeout in seconds, not a command deadline or a total age limit. Repeated lease extensions can keep a sandbox running longer than this interval from creation. Must be positive and at least `defaultTimeoutSeconds`. |
| `maxInstances` | Required, positive | Instance ceiling. Local mode needs one complete envd/application port set per instance; RAM and disk remain separate admission limits. |
| `maxSnapshots` | `32` when zero | Positive snapshot limit used by the local execution authority and administrative snapshot policy. |
| `maxConcurrentGuestRequests` | Local mode: `64` when omitted or zero | Shared live node-to-guest HTTP request limit passed to the embedded Agent. Negative values are invalid; any positive integer is accepted. Remote mode rejects any nonzero value: configure the actual node instead. |
| `portMin`, `portMax` | Required in local mode | Inclusive native host-port range: `1024 <= portMin <= portMax <= 65535`, with at least `maxInstances * (1 + len(httpPorts))` slots. Remote nodes own their ranges and declarations. Keep the range out of the kernel's ephemeral range (`net.ipv4.ip_local_port_range`) or list it in `net.ipv4.ip_local_reserved_ports`; otherwise an outbound connection can occupy an assigned port and that sandbox's create fails at the network step with `address already in use`. |
| `httpPorts` | Empty: envd-only | Embedded execution only: operator-declared guest HTTP ports, excluding envd `49983`, duplicates and values outside `1..65535`. Remote mode rejects a nonempty top-level list; configure the actual node. See [application HTTP](../guides/application-http.md). |
| `worker` | Required | Worker profile described below. CPU/RAM/disk and operation-timeout metadata are checked in both modes; local mode also opens the native files and runtime home. |
| `nodeResources` | Required for local execution | Local resource pool. Remote execution nodes manage their own pools. |
| `apiKeySha256` | Required | SHA-256 hex digest that decodes to 32 bytes. Clients send the original key in a single `X-API-KEY` header, never the digest. |
| `previousApiKeySha256` | Omitted | Optional SHA-256 hex digest of the previous management key during rotation. Both keys are accepted while this field is set. Remove the digest and reload every controller after clients switch keys. |
| `storageBindings` | May be empty | Catalog of unique logical IDs and trusted storage definitions. |
| `defaultStorageBindingID` | Empty allowed | Default binding for ordinary SDK create. Mutually exclusive with `defaultStorageMode: "none"`. If nonempty, it must identify a configured binding. |
| `defaultStorageMode` | Omitted (`""`) or `"none"` | Used when create omits both storage selectors. Mutually exclusive with `defaultStorageBindingID`. `cellglen init` and `cellglen cluster init` emit `"none"`. If neither default is configured, requests must select a binding or explicitly set `storageMode: "none"`. |
| `checkpointStore` | Omitted | Optional host-side artifact backend. Basic command and file use needs no checkpoint-store credential. |
| `egressBroker` | Omitted; local execution only | Optional [broker configuration](#egress-credential-broker). In remote mode, configure the execution nodes, not the controller. The controller still hosts the encrypted vault. |
| `clusterId` | Required for remote mode | Stable cluster identity. Local mode reuses the stored ID or creates and persists one when omitted. Do not change it to bypass ownership checks. |
| `controllerIdentity` | Required with TLS / remote nodes | Controller identity matching its certificate common name, distinct from node identities. |
| `tls` | Required for remote mode and HTTPS serving | `certFile`, `keyFile`, `caFile`; see the shared role TLS rules below. |
| `nodes` | Empty selects local mode | Configured remote nodes. Each node owns its validated template catalog (`worker.templateDir` or `worker.templates[]`) and advertises ready templates in authenticated node `Info` and heartbeats. Placement selects only eligible nodes holding the requested template (returning `404` when all nodes have been observed and none holds it, or `503` when availability is unobserved or no matching node can accept work). `GET /v1/templates` reports the aggregated observed catalog. Changing an existing owner or profile requires proof from the old owner, not just a JSON edit. |
| `nodeLeaseSeconds` | `15` when zero | `3..300`. Sets the freshness window for placement observations; it neither sets sandbox expiry nor transfers execution ownership on failure. |
| `placementProfile` | Omitted or empty | Preserves the existing selected-work policy by default. Only nonempty value: `capacity-v1`, opt-in CPU/RAM-aware automatic default/template placement for at most `64` execution nodes (local counts as one). Unsupported, unknown or expired placement evidence fails closed; no fallback to coarse `Accepting`. Upgrade controllers before enabling `capacity-v1` across nodes. |

### Secret vault key

The controller uses an AES-256-GCM key for values written to [`/secrets`](api.md#secrets). The local vault database is `dataDir/secrets.sqlite`; PostgreSQL deployments store the vault in the configured database schema. The key is stored separately from both databases.

| Setting | Behavior |
| --- | --- |
| `CELLGLEN_SECRETS_KEY_FILE` | Optional controller environment variable with a canonical absolute path to an existing private key file. Set it in the controller service environment. There is no `secretsKeyFile` JSON field. |
| `dataDir/secrets.key` | Default key file when the environment override is unset. A controller can initialize the key for an empty vault; it refuses to start with a populated vault and a missing key. |

- **Key file rules**: must be a nonsymlink, single-link regular `0600` file owned by the service user (32 raw bytes or 64 hex digits, max 256 bytes).
- **Replicas & backups**: every controller sharing one database must use the same original key (replacing a file never re-encrypts existing records). `cluster controller-bundle` packages `dataDir/secrets.key`, not `CELLGLEN_SECRETS_KEY_FILE`. Back up privately.

### Remote `nodes[]`

| Field | Requirement |
| --- | --- |
| `id` | Stable, distinct node identity that agrees with the agent and certificate role. Must differ from the controller identity. |
| `address` | Fixed HTTPS origin pinned by the operator, without userinfo, query, fragment or API path. This is not the SDK's public data URL. |
| `templateId` | Optional default template ID matching the node agent's `templateId`. When both controller and node set `templateId`, they must agree; leave empty on catalog-only nodes that advertise all templates through `worker.templates`. |
| `cpuCount`, `memoryMB`, `diskSizeMB` | Baseline geometry matching the node agent's `worker` fields (and the controller's `worker` geometry when `templateId` matches the controller's default `templateId`). Individual entries in `worker.templates` may declare distinct per-template geometries. |
| `maxInstances` | Positive, no larger than the inclusive host-port range. This is a directory ceiling; admission also depends on node policy, the required port set, and available resources. |
| `portMin`, `portMax` | Ordered inclusive range within `1024..65535`, matching the node's execution authority. |

The controller learns and pins the incarnation of an initialized node; you do not supply an incarnation in this object. A new node must be reachable to establish its identity. During an outage, the controller can retain an existing node's trusted stored identity, but cannot use that alone to place new work there.

<a id="node-agent-nodeagent-config"></a>

## Node agent: `nodeagent.Config`

| JSON field | Required / default | Purpose and constraints |
| --- | --- | --- |
| `id` | Required | Node identifier matching `[A-Za-z0-9][A-Za-z0-9_-]{0,100}`. Must agree with the controller's node entry and the role certificate. |
| `stateDir` | Required | Canonical absolute `0700` journal directory owned by the effective UID. Preserve its incarnation, profile and accepted-operation records across restarts. |
| `listen` | Required in remote mode | Private node-agent listener. Do not expose it as the SDK `sandboxUrl`. |
| `controlPlaneUrl` | Required in remote mode | Fixed HTTPS controller origin without userinfo, query, fragment or a non-root path. |
| `controllerIdentity` | Required in remote mode | Allowed controller role, distinct from the node `id`. |
| `dataGatewayIdentities` | Empty | Additional distinct roles allowed to use **data** handlers only. Entries cannot be empty, duplicated or equal to the controller or node role. |
| `clusterId` | Required | Cluster identity matching the controller and gateway. |
| `templateId` | Required with `worker.templateDir`; optional default with `worker.templates` | Logical default template ID on this node. When `worker.templates` is nonempty and `templateId` is set, it must appear in `worker.templates` with geometry matching `worker.cpuCount` / `worker.memoryMB` / `worker.diskSizeMB`. Leave empty for a catalog-only node whose templates are all declared in `worker.templates`. |
| `tls` | Required in remote mode | Role certificate, key and CA fields described below. |
| `worker` | Required | Engine configuration and profile, exactly matching the configuration of the engine being opened. |
| `nodeResources` | Required | Persistent resource pool shared by every template on this node. |
| `storageBindings` | May be empty | Catalog of unique trusted bindings. Every entry is validated, even if the first request selects no binding. |
| `httpPorts` | Empty: envd only | Operator-declared guest application HTTP ports in `1..65535`, excluding `49983` and duplicates. The node records the port set for each sandbox. Do not edit the journal to change it. |
| `checkpointStore` | Omitted | Optional private host-side artifact backend. |
| `egressBroker` | Omitted | Optional [broker configuration](#egress-credential-broker). |
| `heartbeatIntervalSeconds` | `5` when zero | `1..300`. Choose an interval that fits the controller's freshness window and actual service conditions. |
| `managementBodyTimeoutSeconds` | Required for HTTP serving, no default | Same finite pre-dispatch input contract as the controller; independently selected node policy, not a native operation timeout or durable execution identity. |
| `portMin`, `portMax` | Required | Ordered inclusive range within `1024..65535`. Coordinate it with port ownership and the controller's node directory. |
| `maxInstances` | `floor((portMax-portMin+1)/(1+len(httpPorts)))` when zero | An explicit positive node-agent ceiling is retained, not clamped to this automatic formula. Ordinary create needs the complete current set; restore reserves its captured set, which can be smaller. A ceiling does not reserve ports or physical capacity. |
| `maxSnapshots` | Effective `maxInstances` when zero | Positive snapshot count limit; budget disk space separately. |
| `maxConcurrentGuestRequests` | `64` when omitted or zero | One live Agent's shared authenticated node-to-guest HTTP request allowance across all sandboxes, local/remote forwarding, gateways and HTTP/2 requests. Negative values are invalid; any positive integer is accepted. Choose for actual node capacity, not business quotas. |

- **Port reservations**: every ordinary sandbox reserves **one host mapping for `envd` plus every declared application port** (allocated/released as a set; pending/`UNKNOWN` work holds the reservation). Captures save the declared guest port set and allocate fresh mappings on restore (legacy captures remain `envd`-only; see [application HTTP](../guides/application-http.md) and [checkpoints](../guides/checkpoints.md)).
- **Forwarding cap**: excess calls receive `503` before guest contact (no queueing or implicit replay); a guest-generated `503` can follow application effects, so status alone is not non-execution proof. Slots stay held until the upstream response body closes (including duplex streams); restarting the node resets the transient count without altering VM lifetimes ([forwarding budget](../guides/application-http.md#error-codes-forwarding-budget-and-stream-revocation)).
- **Stream lifetime**: established streams follow committed `endAt` (`CLOCK_REALTIME` `timerfd`) and close on expiry, delete, capture, refresh, suspend, ambiguous lease commits, or shutdown. Confirmed extensions re-arm active stream timers; revoked streams never revive, and stream/slot closure neither releases sandbox resources nor proves guest-process termination ([lease extension rules](../concepts/lifecycle.md#lease-extension-rules)).

### Shared role TLS object

- **Files & key hygiene**: `tls` sets `certFile`, `keyFile` (nonsymlink, single-link `0600` regular file owned by the effective UID), and `caFile`.
- **TLS 1.3 role verification**: leaf CN must match the configured role identity, and server SANs must cover the dialed hostname/IP independently of the role CN. Controllers/nodes need server + client usages; gateways use client usage upstream and a separate `publicTls` server cert for clients.
- **Role isolation**: sharing a CA never makes controller, node, and data-gateway roles interchangeable; keep role certificates away from SDK clients (which need only the public CA chain).

## Egress credential broker

The host broker injects approved upstream HTTPS headers on the execution node ([request flow](../guides/credentials.md), [network updates](api.md#update-a-running-sandbox)):

- **Static routes**: operator defines `routes[]` here and allows route names in `/etc/cellglen/vmm-helper.json` (`egress.credentialRoutes`); apps grant them via native `egress.credentialRoutes` or `--credential`.
- **Dynamic vault rules**: apps reference `/secrets` entries via `network.rules` or live `PUT /sandboxes/{id}/network` (no `egressBroker` object required for standard public HTTPS upstreams; node ceiling still applies).
- **RAM-only dynamic sessions**: updating `/secrets` does not alter running sandboxes — reapply the full network policy. After a restart or hibernation loss that clears worker RAM, brokered destinations fail closed until reapplied ([security boundaries](../operations/security.md#brokered-api-credentials)).

| `egressBroker` field | Requirement or default |
| --- | --- |
| `routes` | Static route entries. Each requires `name`, `origin` (HTTPS), `headerName`, and `secretFile` (absolute private `0600` file). Optional: `headerPrefix`, `envVar`, `requirePlaceholder`, `allowedMethods`, `allowedPathPrefixes`, `caFile`, `allowPrivateUpstream`, and `allowedPrivateCIDRs`. Private upstreams require both `allowPrivateUpstream: true` and explicit CIDRs. |
| `maxInFlightPerSlot` | `16` by default; `1..64`. |
| `maxRequestBodyBytes` | `10` MiB by default; `1` byte to `64` MiB. |
| `upstreamTimeoutSeconds` | `30` by default; `1..300`. |
| `protectedPrefixes` | Additional upstream destination prefixes to block. |
| `dynamicCAFile` | Optional canonical absolute path to a PEM CA bundle added to system roots for dynamic upstream TLS. It does not set guest trust or replace the separate per-route static `caFile`. |
| `dynamicAllowedPrivateCIDRs` | Explicit private upstream ranges for dynamic rules, at most `16` prefixes. Cannot overlap metadata, slot, or invalid ranges. It does not override the node ceiling or hard destination blocks. |

If `egressBroker` is configured explicitly, supply static routes or at least one dynamic setting; omit the object to use defaults without static routes. See [credential brokering](../guides/credentials.md) for the request flow and [the network API](api.md#update-a-running-sandbox) for updates.

<a id="worker-profile-worker-config"></a>

## Worker profile: `worker.Config`

Schema: [`internal/worker/config.go`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/config.go). Validation: [`fc_engine.go` `validateFCConfig`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/fc_engine.go) and template checks in [`fc_driver.go` `NewFirecracker`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/fc_driver.go).

Firecracker is the only engine. Every path is a canonical absolute path.

| JSON field | Required / default | Purpose and constraints |
| --- | --- | --- |
| `firecracker` | Required | Pinned Firecracker binary. Its SHA-256 must equal `firecrackerSHA256` in the template's `template.json`. |
| `kernel` | Required | Guest kernel image. Its SHA-256 must equal the template's `kernelSHA256`. |
| `helper` | Required | Root-owned `vmm-helper`, run by the node through `sudo -n`. It owns network namespaces, TAPs, nft rules and the VMM jail. |
| `templateDir` | Required when `templates` is omitted; must be empty when `templates` is set | Single-template mode: operator-built pristine template directory from `cellglen template build` (`template.json`, `rootfs.ext4`, `snapshot.mem`, `snapshot.state`, and optional `manifest.json`). Mutually exclusive with `templates`. |
| `templates` | Optional (`1..32` entries); mutually exclusive with `templateDir` | Multi-template catalog mode (local mode or each remote node; rejected on remote controllers): list of `{ "id", "dir", "cpuCount", "memoryMB", "diskSizeMB" }` entries. IDs and canonical absolute non-`/` directories must be unique. Every entry is validated against `template.json`, restore artifact digests/sizes, pinned Firecracker/kernel binaries, optional `manifest.json`, and (when `nodeResources.disk` is enrolled) ext4 rootfs byte/inode ceilings before runtime directories or caches are created, then materialized into content-addressed `home/snapshots/template-<canonical-identity>` within `cacheBudgetBytes`/`cacheBudgetInodes`. Online template installation is not available yet. |
| `home` | Required | Private runtime home (`0700`) for VM directories, captures, network records, and suspension records. Must not be `/` or alias any template directory. |
| `cpuCount` | Required | `1..32`. In single-template mode, equals the template's `vcpus`; in multi-template mode, baseline profile matching the default `templateId` entry when set. |
| `memoryMB` | Required | `128..1048576`. In single-template mode, equals the template's `memMiB`; in multi-template mode, baseline profile matching the default `templateId` entry when set. Size for real host capacity, not this validation ceiling. |
| `diskSizeMB` | Required | Positive raw root-device capacity in MiB, equal to `diskSizeMB` and `rootfsBytes / 1048576` of the single template (or default template entry when set). Filesystem usable/free space is lower; without `nodeResources.disk` this is not a host disk quota or reservation. When `nodeResources.disk` is enrolled, every template's `rootfs.ext4` raw bytes and ext4 superblock inode count are validated against `maxSandboxDiskBytes` and `maxSandboxInodes`, and worst-case CoW private disk bytes are reserved atomically in `NodeResources`. |
| `operationTimeoutSeconds` | Required | `1..3600`. Bounds one engine operation, not sandbox lifetime. A timeout does not prove an uncertain change was rolled back. |

Keep runtime paths in operator configuration, not create requests. Configure the complete `worker.templates` catalog before the node's first start. The execution journal refuses to reopen with a changed catalog; see [how to provision a replacement](../guides/templates.md#multiple-templates-on-one-node).

## Node resource pools: `nodeResources`

See the source for [pool rules](https://github.com/cwj2001/cellglen/blob/main/internal/worker/resources.go), [running CPU limits](https://github.com/cwj2001/cellglen/blob/main/internal/worker/runtime_cpu_resources.go), and [disk and inode quotas](https://github.com/cwj2001/cellglen/blob/main/internal/worker/disk_quota.go).

| Field | Default / constraint | Purpose |
| --- | --- | --- |
| `stateDir` | Required, canonical absolute | Persistent private pool directory owned by the deployment user, separate from template and runtime directories. Only one process can hold the pool lock. All templates on the same node for that UID share the pool. |
| `memoryPolicy` | `guaranteed` | Either `guaranteed` or `measured-headroom`. Drain tracked residents before changing policy; creating a new ledger does not release existing commitments. |
| `memoryPoolBytes` | `0`: initialize from observed headroom minus 4 GiB, or retain the recorded pool | Must be nonnegative. A new or expanded pool must fit the observed memory limit minus the reserve; it cannot shrink below the recorded pool. An unresolved operation can keep memory reserved above the pool. You can reopen the pool for cleanup, but new admissions remain blocked until those reservations are released. |
| `startupCPUMilliPerVCPU` | `0` means `1000`; explicit range `1`–`1000` | MilliCPU reserved per declared vCPU during startup, shared by execution admission and placement. A lower value admits more concurrent starts, relying on observed CPU headroom and running cgroup ceilings; starts may slow each other down under contention. Does not change RAM accounting, runtime CPU policy or running `cpu.max` ceilings. |
| `startupMemoryPercent` | `0` means `100`; explicit range `1`–`100` | Startup RAM estimate: declared bytes multiplied by this percentage, rounded up to 1 MiB. Values below `100` require `memoryPolicy: "measured-headroom"` and allow oversubscription. If guests use more RAM than the host can supply, the kernel may kill VMMs. Free memory minus the 4 GiB reserve still limits new starts. An unresolved runtime CPU launch retains its full declared RAM charge. |
| `runtimeCPU` | Omitted / `null` | Explicit opt-in running-CPU ceiling and relative weight. Does not enable RAM reclaim, automatic suspension or oversubscription ratios. |
| `disk` | Omitted / `null` | Explicit opt-in hard per-sandbox and node-wide physical disk byte, host/guest inode, and bounded host cache protection. When omitted, diagnostics report `disk` in `capacity.unsupported`. |
| `startupOverflow` | Omitted: queue policy below | Node-owned startup CPU overflow policy; no controller-side configuration. |

### Startup overflow: `nodeResources.startupOverflow`

```json
{ "mode": "queue", "maxQueued": 128, "maxWaitSeconds": 30 }
```

| Field | Default / range | Behavior |
| --- | --- | --- |
| `mode` | `queue` (default) or `reject` | `queue` holds bounded FIFO starts when startup CPU headroom is temporarily full; `reject` closes advertised admission immediately with fast `503`. |
| `maxQueued` | Auto `max(1, min(10000, 8 * floor(capacityCPUMilli / startupCPUMilliPerVCPU)))` when object omitted; explicit `0..10000` (`> 0` for `queue`) | Computed once when the pool opens; excess requests return clean pre-native `503` (`NotAccepted`) so controllers can try another node. |
| `maxWaitSeconds` | `30` (`1..300`) | Maximum queue wait before clean `503` refusal (caller/operation deadlines may end earlier). |

<details>
<summary>Queue admission, reject mode, and capacity-v1 placement ranking</summary>

- **Queue safety**: queueing never bypasses memory, slot, freshness, or other safety gates, and never admits a demand above total node CPU capacity.
- **Reject mode**: closes advertised admission when CPU headroom is below one start's demand; acquire still uses FIFO waiting for concurrent admission races bounded by the operation deadline.
- **`capacity-v1` ranking**: nodes advertise `startupOverflowMode`, `startupOverflowMaxQueued`, and `waiting`. Controllers rank immediate CPU fit ahead of queue-only fit before considering tier, pressure, or outstanding work.

</details>

### Optional `nodeResources.runtimeCPU`

Enforces per-sandbox running CPU limits inside an operator-delegated cgroup-v2 workload subtree (management processes must stay outside this subtree; canonical `/sys/fs/cgroup` root `/` only).

| Field | Requirement |
| --- | --- |
| `root` | Canonical absolute delegated workload subtree (must match `vmm-helper.json` `cgroupRoot`); CPU controller enabled for children, finite parent `cpu.max`, no management processes. |
| `quotaUS` | Per-run CPU ceiling in microseconds (`>= 1000`, `<= int64 max`); `quotaUS / periodUS` cannot exceed parent ratio. |
| `periodUS` | Period in microseconds (`1000..1000000`, no default). |
| `weight` | Relative CPU share (`1..10000`); neither weight nor quota establishes an absolute floor. |

- **Immutable enrollment & same-boot recovery**: enroll only on a fresh or drained pool; policy and root identity are immutable once written. Automatic reopening works **only** across same-boot daemon restarts while the delegated root persists — host reboots or root recreation refuse startup (recover workloads on a fresh node from committed checkpoints; never delete/rename state dirs to bypass refusal).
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

- **Exact-path sudo & atomic updates**: never grant the service user sudo to `cellglen` (sudoers permits **only** `vmm-helper`). Administrators bootstrap with `sudo cellglen host setup` and update drained nodes with `sudo cellglen host policy-apply --file <FILE>` (verifies empty slots, saves `.previous`; `--initial` required for absent/legacy policy).
- **Mandatory host-alias mount**: `stateDir` must be root-owned `0711` (behind a root-owned `0700` backing parent) on a `nosuid,noexec` bind mount with `fs.protected_hardlinks=1` ([host jail invariants](../getting-started/installation.md#host-jail-invariants)):
  ```fstab
  /var/lib/cellglen-vmm-private/state /var/lib/cellglen-vmm none bind,nosuid,noexec 0 0
  ```
- **Limits & live updates**: helper JSON is capped at `512 KiB` (`egress` at `256 KiB`) with strict key validation. Ceiling edits never affect running sandboxes — use [the network API](api.md#update-a-running-sandbox) within the configured ceiling.

| Field | Requirement |
| --- | --- |
| `uidBase`, `slots` | `uidBase >= 100000`; `slots` `1..32767`. Slot `N` runs as unallocated UID `uidBase + N` (one live VMM per slot). |
| `nodeUID` | Non-root invoking `SUDO_UID`; never a slot UID. Other callers are refused. |
| `home`, `firecracker`, `kernel` | Canonical absolute paths matching `worker` (`home` node-owned; `firecracker` and `kernel` root-owned regular files, not group/other-writable). |
| `cgroupRoot` | Canonical absolute delegated cgroup-v2 subtree matching `nodeResources.runtimeCPU.root` when enrolled. |
| `stateDir` | Canonical absolute root-owned `0711` dir on a `nosuid,noexec` mount, distinct from `home` and other state dirs, with no unprotected host alias. |
| `maxCaptureMiB` | Required positive MiB cap for `snapshot.mem + snapshot.state` logical size (no default; size above guest RAM + state overhead). |
| `controlAddresses` | Required `1..64` numeric IPs covering every controller, worker management, and data-gateway endpoint (no DNS fallback). |
| `egress` | Omitted = version-1 deny-all. Explicit: `version: 1`, `mode` (`deny\|allow\|allowlist`), optional `rules`, `domains` (requires `dnsServers`), `credentialRoutes`, `protectedAllow`, `protected`, and `infrastructure` storage ceiling ([egress](../guides/egress.md), [credentials](../guides/credentials.md)). |
| `networkIPv6` | Disabled unless `egress.ipv6.enabled: true`. Requires separate masked `guestPrefix` (`/16–/48`) and `uplinkPrefix` (`/64–/112`); assigns `/64` guest + `/127` uplink per slot (no NAT66). |
| `egressAudit` | Optional NFLOG settings (`group` `1..65535`, default `42`; `deniedEventsPerSecond` `1..10000`, default `100`). Explicit object must provide both. |

- **Storage infrastructure grants**: numeric external S3 pins require explicit `infrastructure` grants for their address/transport/port; special `host` storage requires both `172.30.0.1/32` and `127.0.0.1/32` on the target TCP port. Use an unused slot for `cellglen template build`.

<details>
<summary>Internal jail isolation, capture adoption, and vmm-helper CLI</summary>

- **Pinning & namespaces**: `vmm-helper` opens all inputs beneath pinned FDs with `openat2` (no symlinks/magic links, single-link regular files). Each VMM runs as PID 1 in isolated PID/mount/network namespaces with no supplementary groups, `no_new_privs`, `RLIMIT_NOFILE=256`, core dumps disabled, and only `root/run/api.sock` reachable by the node.
- **Slot locks & quota-safe capture adoption**: root-only `stateDir/slots/<slot>.json` + `flock` bind IDs to VMM/proxy identities (`kill` uses `pidfd` + start ticks; `clean`/`net-down` refuse live VMMs). Capture `adopt` seals outputs in root staging, checks `maxCaptureMiB`, and copies bounded reflink or `SEEK_DATA`/`SEEK_HOLE` extents via an unprivileged `nodeUID` helper child before `RENAME_NOREPLACE` publication (preventing root quota bypass and preserving idempotent redelivery).
- **Internal helper CLI** (`<id>` / `<snapshot>` match `^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`; `jail`, `proxy`, `capture-copy` are internal authenticated root-peer children; use the API/CLI rather than calling `vmm-helper` directly):
  ```text
  net-plan|net-up|net-update|net-dns|net-inspect|net-audit|audit-counters --id <id> --slot <N>
  spawn --id <id> --slot <N> [--snapshot <snapshot>] [--group <relative-cgroup-name>]
  boot --id <id> --slot <N> --mode cold|load
  status|kill|clean|net-down|adopt --id <id> [--slot <N>] [--snapshot <snapshot>]
  list
  ```

</details>

## Guest dataset bindings: `storageBindings[]`

Each entry has the form `{ "id": "logical-resource-id", "storage": { ... } }`. The ID selects a resource, not an authorization scope or quota domain. For remote execution, controller and node catalogs must agree on the bindings in use.

| `storage` field | Requirement |
| --- | --- |
| `endpoint` | HTTPS origin with a hostname or specific IPv4 address and optional valid port. No credentials, query, fragment or non-root path. |
| `bucket` | Valid bounded S3 bucket name. Must not look like an IP address or contain `..`, `.-` or `-.`. |
| `region` | Explicit fixed region using the bounded alphanumeric/underscore/hyphen form. |
| `addresses` | `1..16` pinned specific IPv4 destinations. A numeric endpoint must appear in this set. The special singleton `"host"` is allowed only for `host.cellglen.internal`, not as a general DNS bypass. |
| `credentialsFile` | Absolute path to private `0600` JSON containing exactly `accessKey` and `secretKey`. Values must be nonempty and bounded, without colon, newline or NUL. Use a read-only guest dataset principal. |
| `caFile` | Optional absolute path to trusted CA PEM for guest storage access. If set, it must be a regular file that other users cannot write. |
| `readinessSha256` | Required 64-hex SHA-256 digest of operator-installed `/dataset/.cellglen-readiness`. The object must fit the 4096-byte readiness bound. |

The guest dataset mount is read-only and uses restrictive mount flags. Private-disk file I/O does not test S3 readiness or establish remote durability or POSIX database semantics. API `storageMode: "none"` selects no dataset binding or dataset credential; ordinary SDK create uses the controller's default binding. See [storage selection](../guides/storage.md).

## Host artifacts: `checkpointStore`

Use the exact capitalized field names below for `checkpointStore`; they follow the Go exported names, unlike the lower-camel dataset schema.

| Field | Requirement / default |
| --- | --- |
| `Endpoint` | Required origin without userinfo, query, fragment, opaque URL, or non-root path. Strictly requires `https://` (TLS 1.2+, negotiating TLS 1.3 when supported) by default; `http://` is permitted only with explicit `allowInsecureHttp: true`. |
| `Bucket`, `Region` | Required private artifact bucket and explicit region. Provision the bucket and ACLs separately; `Open` does not create or change them. |
| `Prefix` | Optional. Each slash-separated component must be a nonempty checkpoint ID matching `[A-Za-z0-9][A-Za-z0-9_-]{0,127}`. No leading, trailing or doubled slash. |
| `CredentialsFile` | Required private JSON `{ "accessKey": "...", "secretKey": "..." }`, at most 16 KiB, in an owned single-link regular `0600` file inside a `0700` directory. Use a host-side artifact principal, never the guest dataset principal. |
| `CAFile` | Optional CA PEM file, at most 1 MiB, added to system roots. Accepts `0644` regular single-link files owned by caller or root (including `/etc/ssl/certs/`) while rejecting symlinks, hardlinks, and group/world-writable paths. Forbidden when `Endpoint` uses `http://`. |
| `allowInsecureHttp` | Optional boolean (`false` by default). Note lower-camel JSON key. When explicitly `true`, allows `http://` endpoints (forbidding `CAFile`, retaining strict scheme+host pinning and anti-redirect protection, and logging a startup `slog.Warn`). |
| `Addresses` | Optional numeric IP pins; an empty set uses DNS. TLS still verifies the `Endpoint` hostname, and redirects cannot send credentials to another host. |
| `MaxArchiveBytes` | Required positive archive limit, at most 5 TiB. Bounds transport length, not total expanded capture or host disk allocation. |
| `PreallocateMaterializedArchive` | `false`. Preallocates verified archive length plus an overflow byte before download and refuses unsupported filesystems. It does not protect aggregate disk allocation or runtime writers. |

Checkpoint archives and specifications may contain credentials and captured RAM. Keep them private and separate from pristine template releases. See [checkpoints](../guides/checkpoints.md) and [backup and recovery](../operations/backup-and-recovery.md).

Firecracker checkpoints are self-contained sparse zstd archives of the private disk, guest RAM, and VM state. Restore checks the archive digest and requires matching Firecracker, kernel, `envd`, and VM geometry on the receiver. Size `MaxArchiveBytes` for the compressed archive; it does not cap the expanded disk or RAM. Upload time counts against the operation deadline.

<a id="standalone-data-gateway-datagateway-config"></a>

## Standalone data gateway: `datagateway.Config`

| JSON field | Requirement |
| --- | --- |
| `listen` | Required public HTTPS listener in `host:port` form. |
| `publicTls.certFile`, `publicTls.keyFile` | Public server certificate and key. The key must pass owned regular `0600`, single-link and bounded-size checks. Uses TLS 1.3 without requiring public client certificates. |
| `clusterId` | Required bounded cluster identifier matching the nodes and controller. |
| `gatewayIdentity` | Required distinct bounded data-role identity. Must match the private client certificate and appear in node `dataGatewayIdentities`. |
| `tls.certFile`, `tls.keyFile`, `tls.caFile` | Private upstream role mTLS, configured separately from `publicTls`. A public listener certificate does not grant a control role. |
| `nodes` | Required nonempty fixed owner directory. Node IDs, node role identities and normalized origins must not be duplicated. |
| `nodes[].id` | Stable node ID. |
| `nodes[].incarnation` | Actual persisted node incarnation. Do not copy an example value or infer it from sandbox metadata. |
| `nodes[].identity` | Expected common name of the node's role certificate, distinct from the gateway role. |
| `nodes[].url` | Pinned HTTPS node origin without credentials, query, fragment or non-root path. SDK requests cannot supply this address. |

The gateway configuration has no management API key, PostgreSQL, worker or dataset fields. Startup validates local inputs, TLS and directory consistency without probing upstream nodes. Public `GET /healthz` returns `204` when the listener answers; it does not check guest access, authorization or capacity.

## Request options are not operator configuration

- **`client.json` vs. server schemas**: tutorial `client.json` holds the raw `apiKey` (not `apiKeySha256`) and request `templateID` (not operator `templateId`; see [selection mapping](../getting-started/configuration.md#map-the-template-and-storage-selections)).
- **Create payload**: accepts `templateID`, `storageBindingID`/`storageMode`, `metadata`/`envVars` (up to `64` entries each, keys `<= 128` B, values `<= 4096` B without NUL), integer `timeout`, and either E2B egress selectors (`allow_internet_access`, `network`) or native `egress` (bounded by root ceiling; create intents reject dynamic `network.rules` — see [egress semantics](api.md#node-bounded-egress)).
- **Connect & resume**: management connect resumes paused/hibernated sandboxes (omitting `timeout` keeps the lease; explicit `timeout` extends it; `memory: false` is rejected). Neither connect nor `setTimeout` revives expired sandboxes, and data-plane traffic never wakes suspended ones ([lease operation identity](api.md#lease-extension-and-operation-identity)).
