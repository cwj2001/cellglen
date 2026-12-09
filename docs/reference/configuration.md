# Configuration reference

Use this reference to look up exact server fields after deciding which component you are configuring. Configuration is **trusted operator input**: it defines endpoints, native paths, credentials and capacity. Applications select logical template and storage IDs instead of supplying those details.

For a worked example, read [Follow a sandbox's configuration](../getting-started/configuration.md): it traces `apiUrl`/`sandboxUrl` into real listeners, separates raw keys from server digests, and distinguishes journal, resource-ledger and native-home paths. This page remains the field/default/validation authority rather than a second tutorial.

Prepare the deployment inputs in [installation](../getting-started/installation.md), then follow [deployment](../operations/deployment.md) to start the services. The coordinated [controller](https://github.com/cwj2001/cellglen/blob/main/docs/examples/controller.example.json), [node](https://github.com/cwj2001/cellglen/blob/main/docs/examples/node.example.json) and optional [gateway](https://github.com/cwj2001/cellglen/blob/main/docs/examples/gateway.example.json) examples have the complete required shape for one remote static-template, explicit-no-binding profile. Replace their operator inputs using the [substitution inventory](../getting-started/configuration.md#assemble-the-coordinated-first-run-profile). They are not an installer or universally qualified host configuration. The broader canonical [node](https://github.com/cwj2001/cellglen/blob/main/operations/node-agent.example.json) and [gateway](https://github.com/cwj2001/cellglen/blob/main/operations/data-gateway.example.json) examples use a different illustrative allocation; do not mix their addresses or profiles into this set.

**Reading the tables:** field names match the current Go configuration types, including the exported names in `checkpointStore`. “Required” means you must supply a valid value for the selected mode. Most omitted numeric fields become zero and fail validation unless a default is listed. Validation ceilings are not host capacity recommendations. Omitted optional subsystems stay inactive unless they are needed to handle work already recorded in persistent state.

`egress` is accepted only inside the root-owned helper configuration below (`/etc/cellglen/vmm-helper.json`), not as a service configuration field. See [Egress policy and DNS proxy](../guides/egress.md) for create-time numeric/domain selectors, the per-slot DNS proxy, and `cellglen egress audit`.

**Required operator choice:** the controller and network-node examples deliberately
set `managementBodyTimeoutSeconds` to **`0`, an invalid placeholder**. Replace it
with an explicitly selected positive whole-second allowance before loading or
starting either service. Zero does not disable the deadline and is not a default.

## Files, loading and startup

| Component | Command | Configuration file requirements |
| --- | --- | --- |
| Controller | `cellglen serve controller -config /absolute/private/controller.json` | One JSON object with no unknown fields; regular file, exactly `0600`, at most 1 MiB |
| Remote node | `cellglen serve node-agent -config /absolute/private/node.json` | One JSON object with no unknown fields; nonsymlink regular `0600` file owned by the effective UID, with a single link; reader limited to 2 MiB |
| Optional data gateway | `cellglen serve gateway -config /absolute/private/gateway.json` | One JSON object with no unknown fields; nonsymlink regular `0600` file owned by the effective UID, with a single link; at most 2 MiB |

Keep configuration files and their parent directories private, even where a loader performs fewer ownership checks. Use owned `0700` state directories and regular `0600` key and credential files, without symlinks or hardlinks. Keep controller startup errors private too: entry points do not all sanitize configuration and native errors in the same way.

**Starting a service changes state.** Construction can claim persistent ownership, recover accepted work and start expiry. Service entrypoints provide exclusive offline `--version`/`-version`; unknown VCS facts remain unknown. There is no `--check-config` or `--ready` mode. Use [upgrade checks](../operations/upgrades.md) and [troubleshooting](../operations/troubleshooting.md), not startup as a parser probe.

### Offline JSON and consistency checks

Validate single-host or multi-node configuration files offline with `cellglen config check` before starting any service:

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

Omit `--gateway` when using the controller data proxy directly. The checker uses the real `server.Config`, `nodeagent.Config` and `datagateway.Config` types and field-only validators. It rejects duplicate keys (including escaped duplicates), incorrect field spelling, unknown fields, non-object/null input, null nonnullable fields, wrong types, trailing content and invalid UTF-8. Input files must be regular nonsymlink files; controller input is bounded to 1 MiB, node/gateway input to 2 MiB each, and JSON nesting to 64. This does not replace the service loaders' ownership, link-count and permission requirements.

Static consistency checks compare cluster/role IDs and gateway allowlists, canonical fixed HTTPS origins, default/catalog template declarations and CPU/RAM/disk/operation-timeout metadata, node-directory ports/limits and configured dataset bindings. Bind-host names need not equal public DNS names. Execution-host paths are checked on each supplied node (including rejecting template directories that alias journal, resource or runtime-home directories), not treated as cross-host identity; the remote controller's execution-only worker fields are not runtime evidence. When the controller sets a default `templateId`, at least one configured node must declare it. Dataset identity compares binding IDs, endpoint, bucket, region, address pins and readiness digest independently of catalog order. Credential/CA locations may differ by host; matching paths would not prove matching credentials or trust. Native bytes, template contents and credential files are never opened. Explicit node ceilings retain their documented meaning; static checks do not turn port arithmetic or declared memory into admission.

Public examples require `--allow-example-placeholders`:

```sh
cellglen config check \
  --controller docs/examples/controller.example.json \
  --node docs/examples/node.example.json \
  --gateway docs/examples/gateway.example.json \
  --allow-example-placeholders
```

This reports `mode: "example"`, not a deployable configuration. Only the exact `REPLACE_WITH_SHA256_HEX_OF_EXACT_ISSUED_RAW_KEY_BYTES` digest, `REPLACE_WITH_REGISTERED_NODE_INCARNATION` incarnation and explicitly present controller/node `managementBodyTimeoutSeconds: 0` instructional value receive example-only substitutions. The management zero is transiently replaced with the explicit test allowance **`2` seconds**, only with `--allow-example-placeholders`; supplied configuration files are never rewritten. An omitted allowance, a negative value or duration overflow is still invalid in example mode. A positive operator value is retained unchanged. This is not a network/deployment numeric default: operators must independently select a positive controller and HTTP-serving-node policy before loading or starting either service.

Replace example paths, template selections, readiness digests and gateway incarnation with actual deployment inputs. Arbitrary substrings such as `replace-` inside a real path are not placeholders. The gateway incarnation can be compared with trusted saved node evidence only after initialization/registration; this command never discovers, invents or verifies it.

The bounded JSON result has `schemaVersion`, `ok`, `mode`, `checked`, `notChecked` and `problems`. Problems contain only a fixed `role`, zero-based input `index` and `code`, not raw errors, configuration values or private paths. Configuration rejection exits nonzero; malformed command arguments also exit nonzero with a sanitized usage error. An exit zero establishes only the reported static checks.

Default checking reads only explicitly supplied files. It does not follow configured material/state paths, contact endpoints, invoke runtime constructors, open journals or create directories. `notChecked` includes TLS material, runtime/artifact admission, permissions, PG, registration, saved ownership/incarnation, persistent obligations, path aliases, backend access, capacity/readiness and checkpoint compatibility. Static field checks are not material inspection, repair or runtime qualification. Keep this separate from [effectful startup](../operations/deployment.md#start-the-services).

For the coordinated **remote** controller, local-only top-level `portMin`, `portMax`, `nodeResources`, `httpPorts` and `maxConcurrentGuestRequests` are omitted: `nodes[]` carries remote inventory while each node owns its resource ledger, application declarations and forwarding allowance. Nonempty controller `httpPorts` or nonzero `maxConcurrentGuestRequests` is rejected in remote mode. Matching `worker` metadata describes the node runtime; the controller does not open those paths remotely. Optional `checkpointStore` is separately configured. Example geometry, pool, limits and ports are operator inputs, not admission evidence.

## Management JSON input allowance

`managementBodyTimeoutSeconds` is required independently on the controller and
each HTTP-serving node. Valid values are whole seconds in `1..9223372036` (the
representable Go duration range); this ceiling is not an operational
recommendation. There is no numeric default and no fallback to header, idle,
sandbox-lifetime, diagnostic or native-operation timeouts. Select the allowance
for the deployment's management request size and network conditions.

The clock starts when the management decoder begins reading, and includes the
first JSON value, the single-value check and final HTTP framing/EOF. Existing
unknown-field and byte checks remain: 64 KiB at the controller, 2 MiB for private
node commands. Incomplete input, slow fragments and withheld EOF are refused
before dispatch. Existing authentication ordering is unchanged. Public routes
retain their endpoint-specific `400` rejection; private commands retain
`invalid_request` with cleanup confirmed and no native start/pending claim.
Raw decoder errors and request contents are not returned or logged.

Successful ingestion clears the actual HTTP read deadline **before** operation
acceptance. Failure cannot fall through to dispatch, including unsupported or
failed deadline arm/reset controls. Failed HTTP/1 input closes that connection and
keeps unread-body finalization bounded; successful keepalive requests do not
inherit a stale deadline. HTTP/2 deadlines affect the input stream, not sibling
requests. Middleware embedding these handlers must expose native response
controls, directly or through `Unwrap`.

This policy is not a command-execution or response deadline and adds no shared
server write timeout. Guest command, file and application data forwarding is
excluded. An accepted operation's cancellation, lost reply and UNKNOWN
responsibility remain unchanged; a missing reply is not evidence of nonexecution.

An in-process non-HTTP `NewLocal` node adapter needs no allowance. A node config
with no `listen` may omit it for offline observation; that exception cannot start
an HTTP server. Network construction/startup requires a valid positive setting
(`cellglen init` and `cellglen cluster` populate a valid positive value automatically).

Retained real-transport regressions are in
[`internal/managementjson/decode_test.go`](https://github.com/cwj2001/cellglen/blob/main/internal/managementjson/decode_test.go),
[`internal/server/management_ingestion_test.go`](https://github.com/cwj2001/cellglen/blob/main/internal/server/management_ingestion_test.go)
and [`internal/nodeagent/management_ingestion_test.go`](https://github.com/cwj2001/cellglen/blob/main/internal/nodeagent/management_ingestion_test.go).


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
| `defaultTimeoutSeconds` | Required, positive | Default lifetime when a REST request omits `timeout`. Must not exceed `maxTimeoutSeconds`. |
| `maxTimeoutSeconds` | Required, at most `86400` | Maximum sandbox lifetime in **seconds**, not a command deadline. Must be positive and at least `defaultTimeoutSeconds`. |
| `maxInstances` | Required, positive | Instance ceiling. Local mode needs one complete envd/application port set per instance; RAM and disk remain separate admission limits. |
| `maxSnapshots` | `32` when zero | Positive snapshot limit used by the local execution authority and administrative snapshot policy. |
| `maxConcurrentGuestRequests` | Local mode: `64` when omitted or zero | Shared live node-to-guest HTTP request limit passed to the embedded Agent. Negative values are invalid; any positive integer is accepted. Remote mode rejects any nonzero value: configure the actual node instead. |
| `portMin`, `portMax` | Required in local mode | Inclusive native host-port range: `1024 <= portMin <= portMax <= 65535`, with at least `maxInstances * (1 + len(httpPorts))` slots. Remote nodes own their ranges and declarations. Keep the range out of the kernel's ephemeral range (`net.ipv4.ip_local_port_range`) or list it in `net.ipv4.ip_local_reserved_ports`; otherwise an outbound connection can occupy an assigned port and that sandbox's create fails at the network step with `address already in use`. |
| `httpPorts` | Empty: envd-only | Embedded execution only: operator-declared guest HTTP ports, excluding envd `49983`, duplicates and values outside `1..65535`. Remote mode rejects a nonempty top-level list; configure the actual node. See [application HTTP](../guides/application-http.md). |
| `worker` | Required | Worker profile described below. CPU/RAM/disk and operation-timeout metadata are checked in both modes; local mode also opens the native files and runtime home. |
| `nodeResources` | Required for local execution | Local physical resource authority, described below. Remote node agents manage their own physical pools. |
| `apiKeySha256` | Required | SHA-256 hex digest that decodes to 32 bytes. Clients send the original key in a single `X-API-KEY` header, never the digest. |
| `storageBindings` | May be empty | Catalog of unique logical IDs and trusted storage definitions. |
| `defaultStorageBindingID` | Empty allowed | Default binding for ordinary SDK create. Mutually exclusive with `defaultStorageMode: "none"`. If nonempty, it must identify a configured binding. |
| `defaultStorageMode` | Omitted (`""`) or `"none"` | Optional default storage mode when a create request omits both `storageMode` and `storageBindingID`. Mutually exclusive with `defaultStorageBindingID`. Both `cellglen init` and `cellglen cluster init` emit `"defaultStorageMode": "none"` so unmodified official E2B SDK `Sandbox.create()` succeeds out of the box with zero S3/MinIO. When both `defaultStorageBindingID` and `defaultStorageMode` are omitted, requests must select a binding or `storageMode: "none"` explicitly. |
| `checkpointStore` | Omitted | Optional host-side artifact backend. Basic command and file use needs no checkpoint-store credential. |
| `egressBroker` | Omitted (local mode only; rejected on remote controllers) | Optional transparent selective-SNI credential broker route catalog (`routes[]`, `maxInFlightPerSlot`, `maxRequestBodyBytes`, `upstreamTimeoutSeconds`, `protectedPrefixes`). Remote clusters configure `egressBroker` on each execution node. See [Secretless credential brokering](../guides/credentials.md). |
| `clusterId` | Required for remote mode | Stable cluster identity. Local mode reuses the stored ID or creates and persists one when omitted. Do not change it to bypass ownership checks. |
| `controllerIdentity` | Required with TLS / remote nodes | Controller identity matching its certificate common name, distinct from node identities. |
| `tls` | Required for remote mode and HTTPS serving | `certFile`, `keyFile`, `caFile`; see the shared role TLS rules below. |
| `nodes` | Empty selects local mode | Configured remote nodes. Each node owns its validated template catalog (`worker.templateDir` or `worker.templates[]`) and advertises ready templates in authenticated node `Info` and heartbeats. Placement selects only eligible nodes holding the requested template (returning `404` when all nodes have been observed and none holds it, or `503` when availability is unobserved or no matching node can accept work). `GET /v1/templates` reports the aggregated observed catalog. Changing an existing owner or profile requires proof from the old owner, not just a JSON edit. |
| `nodeLeaseSeconds` | `15` when zero | `3..300`. Sets the freshness window for placement observations; it neither sets sandbox expiry nor transfers execution ownership on failure. |
| `placementProfile` | Omitted or empty | Preserves the existing selected-work policy by default. Only nonempty value: `capacity-v1`, opt-in CPU/RAM-aware automatic default/template placement for at most `64` execution nodes (local counts as one). Unsupported, unknown or expired placement evidence fails closed; no fallback to coarse `Accepting`. Upgrade controllers before enabling `capacity-v1` across nodes. |

### Remote `nodes[]`

| Field | Requirement |
| --- | --- |
| `id` | Stable, distinct node identity that agrees with the agent and certificate role. Must differ from the controller identity. |
| `address` | Fixed HTTPS origin pinned by the operator, without userinfo, query, fragment or API path. This is not the SDK's public data URL. |
| `templateId` | Optional default template ID matching the node agent's `templateId`. When both controller and node set `templateId`, they must agree; leave empty on catalog-only nodes that advertise all templates through `worker.templates`. |
| `cpuCount`, `memoryMB`, `diskSizeMB` | Baseline geometry matching the node agent's `worker` fields (and the controller's `worker` geometry when `templateId` matches the controller's default `templateId`). Individual entries in `worker.templates` may declare distinct per-template geometries. |
| `maxInstances` | Positive, no larger than the inclusive host-port range | Controller directory ceiling, not proof that this many ordinary sandboxes fit the node's declared full sets. Actual admission also depends on the node policy, captured/requested set and physical resources. |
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
| `nodeResources` | Required | Persistent physical resource authority shared by every template on this node/UID. |
| `storageBindings` | May be empty | Catalog of unique trusted bindings. Every entry is validated, even if the first request selects no binding. |
| `httpPorts` | Empty: envd-only | Operator-declared guest application HTTP ports in `1..65535`, excluding `49983` and duplicates. They are guest ports, not caller-selected host destinations. The set is immutable journal custody; do not edit an existing journal or allocate another authority to change it. |
| `checkpointStore` | Omitted | Optional private host-side artifact backend. |
| `egressBroker` | Omitted | Optional transparent selective-SNI credential broker route catalog (`routes[]`, `maxInFlightPerSlot`, `maxRequestBodyBytes`, `upstreamTimeoutSeconds`, `protectedPrefixes`). Route names must also be permitted in `/etc/cellglen/vmm-helper.json` `egress.credentialRoutes`. See [Secretless credential brokering](../guides/credentials.md). |
| `heartbeatIntervalSeconds` | `5` when zero | `1..300`. Choose an interval that fits the controller's freshness window and actual service conditions. |
| `managementBodyTimeoutSeconds` | Required for HTTP serving, no default | Same finite pre-dispatch input contract as the controller; independently selected node policy, not a native operation timeout or durable execution identity. |
| `portMin`, `portMax` | Required | Ordered inclusive range within `1024..65535`. Coordinate it with port ownership and the controller's node directory. |
| `maxInstances` | `floor((portMax-portMin+1)/(1+len(httpPorts)))` when zero | An explicit positive node-agent ceiling is retained, not clamped to this automatic formula. Ordinary create needs the complete current set; restore reserves its captured set, which can be smaller. A ceiling does not reserve ports or physical capacity. |
| `maxSnapshots` | Effective `maxInstances` when zero | Positive snapshot count limit; budget disk space separately. |
| `maxConcurrentGuestRequests` | `64` when omitted or zero | One live Agent's shared authenticated node-to-guest HTTP request allowance across all sandboxes, local/remote forwarding, gateways and HTTP/2 requests. Negative values are invalid; any positive integer is accepted. Choose for actual node capacity, not business quotas. |

Every ordinary sandbox reserves **one host mapping for envd plus every declared application port**. Allocation, listener readiness and release apply to the complete set; pending/UNKNOWN work retains that whole reservation. Listener readiness alone does not prove the guest application is serving. Capture stores the guest declaration set, and restore allocates a fresh complete host set on a compatible receiver. A legacy capture is envd-only, not permission to add current defaults. Follow [application HTTP](../guides/application-http.md) and [checkpoint recovery](../guides/checkpoints.md); the basic first-run examples deliberately keep `httpPorts` empty.

At the configured limit, excess requests receive `503` before guest contact,
without queueing or implicit replay; a guest-generated `503` can follow effects,
so status alone is not non-execution proof. Allowances remain held through
upstream body termination/actual close, including cancellation and upgraded
duplex streams (read-half EOF alone does not release them). This transient count
does not alter journal identity, sandbox expiry or guest-process ownership.
Restarting the Agent resets the allowance, not the VM lifetime. It is not a
TCP/FD/heap/PID/bandwidth/VM-memory bound. See [declared application HTTP](../guides/application-http.md#error-codes-forwarding-budget-and-stream-revocation) for refusal-body and forwarding-budget behavior.

There is no separate global stream-duration setting. Established HTTP streams follow the node's committed journal lease (`endAt`, enforced via Linux `CLOCK_REALTIME` `timerfd`) and end at expiry, deletion, capture, refresh, suspension, ambiguous lease-commit outcomes or shutdown. Confirmed extend-only lease extensions re-arm active stream timers without automatic application replay; revoked streams never revive. Stream/slot settlement does not release sandbox resources or establish guest-process termination. See [lease extension rules](../concepts/lifecycle.md#lease-extension-rules).

### Shared role TLS object

The `tls` object contains `certFile`, `keyFile` and `caFile`. The private key must be a nonsymlink regular `0600` file owned by the effective UID, with a single link. Each leaf certificate's common name must match its configured role identity, and peers verify that they are talking to the expected role. Role connections use TLS 1.3, trusted chains and normal hostname verification: server SANs must cover the actual origin hostname/IP, independently of the role CN. Controller and node identities need appropriate server and client usages; the gateway's upstream role needs client usage, and its separate public certificate needs server usage. The controller's public listener can accept clients without certificates; its internal handlers still require the appropriate verified role. Sharing a CA does not make controller, node and data-only gateway roles interchangeable. Public SDK clients must trust the controller's serving chain as well as any gateway public chain. Keep private role certificates away from SDK users.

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
| `home` | Required | Private runtime home (0700) for per-VM directories, captures, network records and suspension witnesses. Must not be `/` or alias any template directory. |
| `cpuCount` | Required | `1..32`. In single-template mode, equals the template's `vcpus`; in multi-template mode, baseline profile matching the default `templateId` entry when set. |
| `memoryMB` | Required | `128..1048576`. In single-template mode, equals the template's `memMiB`; in multi-template mode, baseline profile matching the default `templateId` entry when set. Size for real host capacity, not this validation ceiling. |
| `diskSizeMB` | Required | Positive raw root-device capacity in MiB, equal to `diskSizeMB` and `rootfsBytes / 1048576` of the single template (or default template entry when set). Filesystem usable/free space is lower; without `nodeResources.disk` this is not a host disk quota or reservation. When `nodeResources.disk` is enrolled, every template's `rootfs.ext4` raw bytes and ext4 superblock inode count are validated against `maxSandboxDiskBytes` and `maxSandboxInodes`, and worst-case CoW private disk bytes are reserved atomically in `NodeResources`. |
| `operationTimeoutSeconds` | Required | `1..3600`. Bounds one engine operation, not sandbox lifetime. A timeout does not prove an uncertain change was rolled back. |

Keep runtime paths in operator configuration, not create requests.

## Physical authority: `nodeResources`

Schema and persistent pool rules: [`resources.go`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/resources.go). Optional running-CPU policy and custody: [`runtime_cpu_resources.go`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/runtime_cpu_resources.go). Optional physical disk & inode quota policy and custody: [`disk_quota.go`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/disk_quota.go).

| Field | Default / constraint | Purpose |
| --- | --- | --- |
| `stateDir` | Required, canonical absolute | Persistent private pool directory owned by the deployment user, separate from template and native homes. One exclusive authority holds its lock; all templates on the same physical node/UID share it. |
| `memoryPolicy` | `guaranteed` | Either `guaranteed` or `measured-headroom`. Drain tracked residents before changing policy; creating a new ledger does not release existing commitments. |
| `memoryPoolBytes` | `0`: initialize from observed headroom minus 4 GiB reserve, or retain persisted pool | Must be nonnegative. A new or expanded pool must fit the observed total-memory limit minus the reserve. Explicit shrink below the persisted pool is rejected. UNKNOWN runtime custody can retain charges above the pool: reopening with the same or persisted pool remains supported for settlement/deletion, while new admission is refused until the debt is cleared. A small host may have no useful pool with the zero setting. |
| `startupCPUMilliPerVCPU` | `0` means `1000`; explicit range `1`–`1000` | MilliCPU reserved per declared vCPU during startup, shared by execution admission and placement. A lower value admits more concurrent starts, relying on observed CPU headroom and running cgroup ceilings; starts may slow each other down under contention. Does not change RAM accounting, runtime CPU policy or running `cpu.max` ceilings. |
| `startupMemoryPercent` | `0` means `100`; explicit range `1`–`100` | Startup RAM forecast: declared bytes multiplied by this percentage, rounded up to 1 MiB. Values below `100` require `memoryPolicy=measured-headroom`. This is deliberate RAM oversubscription: if guests later touch their declared memory beyond host headroom, the kernel OOM killer may kill VMMs. Observed free memory minus the 4 GiB reserve still gates new starts. Resident geometry remains declared RAM; startup charges use the forecast, and ready measured-headroom residents have zero charge. RuntimeCPU UNKNOWN custody retains its conservative full declared charge. |
| `runtimeCPU` | Omitted / `null` | Explicit opt-in running-CPU ceiling and relative weight. Does not enable RAM reclaim, automatic suspension or oversubscription ratios. |
| `disk` | Omitted / `null` | Explicit opt-in hard per-sandbox and node-wide physical disk byte, host/guest inode, and bounded host cache protection. When omitted, diagnostics report `disk` in `capacity.unsupported`. |
| `startupOverflow` | Omitted: queue policy below | Node-owned startup CPU overflow policy; no controller-side configuration. |

### Startup overflow: `nodeResources.startupOverflow`

```json
{ "mode": "queue", "maxQueued": 128, "maxWaitSeconds": 30 }
```

`mode` is `queue` (default) or `reject`. Omitting the entire object selects
`maxQueued = max(1, min(10000, 8 * (capacityCPUMilli / startupCPUMilliPerVCPU)))`,
with integer division, computed and fixed when the authority opens. This is eight
waves of the node's one-vCPU startup demand, because the physical authority is
shared by templates with different vCPU geometries; actual admission always uses
each start's declared vCPU demand. Capacity changes after opening do not resize
this bound. An explicit object requires `maxQueued` in `0..10000`; queue mode
requires a positive value. `maxWaitSeconds` defaults to `30` and must be `1..300`.

Queue mode keeps the node accepting while CPU headroom is temporarily exhausted,
provided fewer than `maxQueued` startup requests are waiting and the memory,
slot, freshness and other admission gates allow it. The FIFO queue is bounded;
an already-full queue or a wait longer than `maxWaitSeconds` is a clean pre-native
refusal (HTTP **503**, NotAccepted), with no resource claim or native creation.
The controller can try another node. Queued work starts when resources permit.
This reduces transient 503s at the cost of additional queue latency up to
`maxWaitSeconds` (in addition to startup itself); caller/operation deadlines may
end a request earlier.

Reject mode closes advertised admission when CPU headroom is below one start's
demand, giving fast HTTP **503** when no accepting node exists; clients retry.
Acquire retains FIFO waiting for admission races in this mode, subject to the
existing operation deadline rather than the queue-mode bounds.

Capacity-v1 advertises required `startupOverflowMode`,
`startupOverflowMaxQueued` and `waiting` values. The controller prefers immediate
headroom but can select a queue-accepting node without CPU headroom. An
immediate CPU fit ranks ahead of any queue-only fit, before the
preferred/nonpreferred tier, aggregate CPU/RAM pressure and outstanding work. Queueing
never bypasses memory, slot or other safety gates, nor admits a CPU demand above
the node's total capacity.

### Optional `nodeResources.runtimeCPU`

This policy requires a preexisting, exclusively operator-delegated cgroup-v2
workload domain. The application does not enable controllers, move management
processes, change ancestor limits or provision host services. Management must
remain outside the workload domain. The supported layout uses the canonical
`/sys/fs/cgroup` mount with physical mount root `/`; nested mounts on either
accounting chain and hidden/ambiguous hierarchies are refused.

| Field | Requirement |
| --- | --- |
| `root` | Canonical absolute workload-domain path; CPU controller enabled for children, no resident management processes, finite parent `cpu.max`. |
| `quotaUS` | Explicit per-run CPU-time ceiling in microseconds, at least `1000` and at most signed 64-bit maximum. Its quota/period ratio cannot exceed the parent ratio. |
| `periodUS` | Explicit period in microseconds, `1000..1000000`. No default. |
| `weight` | Explicit relative CPU share, `1..10000`. Neither weight nor quota establishes an absolute baseline entitlement. |

Enrollment requires a fresh or drained pool and writes a CPU-aware version-2
policy into the **existing** resource database. Its schema is checkpointed before
group creation; legacy readers and reopening without `runtimeCPU` refuse that
state. Root boot/device/inode, original database/lock identities and CPU policy
are immutable. Do not clear configuration, copy receipts, delete ledger rows or
rename state directories to bypass a refusal. A new authority is not a release
of old resources.

Automatic reopening is limited to a process restart within the same boot while
the original delegated root still exists. Host reboot, root recreation or changed
policy refuses startup; those cases are not automatically re-enrolled or settled.
Keep the original state and arrange original-authority recovery rather than
creating a replacement pool over outstanding commitments.

Each startup retains its original operation and resource responsibility. An uncertain child launch or changed policy must not be treated as permission to create another group or discard custody. Resource release requires the original VMM to have ended and the original CPU group to be empty and retired.

The Firecracker engine cannot hand the authority an `exec.Cmd`: its VMM is
started by the privileged `vmm-helper` through `sudo -n`, and the sudo PAM
session (`pam_systemd`) moves a caller-placed child into a new login scope.
Instead the authority hands the single start attempt to the helper as the
original child name relative to the helper's configured `cgroupRoot`. The roots
must agree. The helper opens beneath its pinned root with no symlinks, verifies
cgroup-v2 filesystem magic, and clone3s the helper jail into it before the first
instruction. Registration then proves the same exact membership as the native path.
Network helper commands remain in management scope. Delegation must also let the node UID write `cgroup.procs`
of the management/workload common ancestor, otherwise the kernel refuses the
cross-domain clone3 with `EACCES`.

### Optional `nodeResources.disk`

Enrolls hard per-sandbox private disk byte and guest ext4 inode ceilings alongside atomic node-wide physical disk byte, host inode and host cache-budget admission in `NodeResources`. There are no inferred defaults or RAM-derived disk percentages: every field below must be explicitly configured when `disk` is present.

| Field | Requirement |
| --- | --- |
| `root` | Canonical absolute backing storage directory (not `/`) on a supported local Linux filesystem with finite `statfs` blocks and inodes (`xfs`, `ext4`, or `tmpfs`). Unsupported/network/FUSE/stacked/dynamic-inode filesystems are refused. Worker `home` (and `nodeagent.stateDir` when `checkpointStore` is configured) must reside on the same backing filesystem as `root`. |
| `poolBytes` | Positive aggregate private CoW disk byte ceiling for admitted sandboxes. |
| `headroomBytes` | Positive physical free-space headroom `H` held outside ordinary admission. |
| `recoveryReserveBytes` | Separate positive physical recovery reserve `E` for journals, settlement and cleanup; ordinary work cannot borrow it. |
| `inodePool` | Positive aggregate host inode ceiling for admitted sandboxes. |
| `headroomInodes` | Positive host free-inode headroom `H` held outside ordinary admission. |
| `recoveryReserveInodes` | Separate positive host recovery inode reserve `E`. |
| `maxSandboxDiskBytes` | Positive MiB-aligned per-sandbox raw `rootfs.ext4` byte ceiling, at most `poolBytes`. |
| `maxSandboxInodes` | Positive per-sandbox guest ext4 inode ceiling (`1..4294967295`), verified directly against `rootfs.ext4`'s ext4 superblock `s_inodes_count`. |
| `perSandboxHostInodes` | Explicit worst-case host inode envelope reserved per sandbox, at least `16` and at most `inodePool`. |
| `cacheBudgetBytes` | Positive aggregate byte ceiling for host-side template caches, local snapshots/captures/imports, and checkpoint staging copies. |
| `cacheBudgetInodes` | Positive aggregate host inode ceiling for host-side caches, snapshots and staging copies. |

**Admission, custody and observations:**

- Enrollment requires a fresh or explicitly drained resource pool and checkpoints durable `disk_policy`, `disk_resident` and `disk_cache` tables in `resources.sqlite`. Reopening an enrolled pool without `disk`, shrinking persisted `poolBytes`/`inodePool`/`cacheBudgetBytes`/`cacheBudgetInodes`, or replacing the pinned backing directory/mount fails closed while retaining existing custody.
- `NodeResources` pins `O_NOFOLLOW` directory descriptors for both `disk.root` and `stateDir` and verifies `(dev, ino, fsid, fs_type)` on every sample. Paths sharing a backing filesystem share one physical budget (`poolBytes + cacheBudgetBytes <= totalBytes - headroomBytes - recoveryReserveBytes`); when `stateDir` is on a separate filesystem, its free bytes and inodes must remain at or above `recoveryReserveBytes` and `recoveryReserveInodes`.
- Every Firecracker template load, fresh start, restore and checkpoint import inspects the actual regular `rootfs.ext4` image (`O_NOFOLLOW`) to verify raw length (`diskSizeMB * 1 MiB <= maxSandboxDiskBytes`), valid ext4 superblock geometry fitting the raw device, and `s_inodes_count <= maxSandboxInodes` before acquiring resources or starting a VMM.
- Sandbox admission atomically checks CPU, RAM, disk bytes (`available - H - E - sum(U) >= demand` and `poolBytes - committed >= demand`) and host inodes in one SQLite transaction, refusing immediately before overcommit. CoW sandbox commitments retain full worst-case private bytes and host inodes through `resident`, `unknown` and `deleting` phases (including across restarts and under `measured-headroom` RAM) until `ConfirmAbsent` proves VM and disk-directory absence.
- Host-side template caches, local captures/imports and checkpoint export/download staging are bounded by `cacheBudgetBytes` and `cacheBudgetInodes` with no automatic eviction; unsettled/UNKNOWN cache operations retain full worst-case promises across restarts until proven absent.
- When `nodeResources.disk` is enrolled, `diagnostics.Capacity` removes `"disk"` from `unsupported`, populates `capacity.disk`, emits `sandbox_node_bound_supported{bound="disk"} 1` and `sandbox_node_disk_*` gauges (omitted when partial/stale), and projects `placement.capacity.values.disk` for `capacity-v1` placement filtering and pressure ranking. Backing filesystem shrinkage below persisted pools reports `disk_limit_shrank` and fences new admission.

<a id="firecracker-vmm-jail-etccellglenvmm-helperjson"></a>

### Firecracker VMM jail: `/etc/cellglen/vmm-helper.json`

Every Firecracker VMM runs jailed by `vmm-helper`; there is no unjailed mode.
This root-owned configuration is the only privilege authority:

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

Never grant the node sudo access to `cellglen`: its exact-path sudoers rule
covers **only** `vmm-helper`, which refuses administrative verbs.
An authorized root administrator publishes or updates policy using
`sudo cellglen host setup` (initial bootstrap) or `sudo cellglen host policy-apply --file <FILE>`
(which validates with `firecracker.DecodeJailConfig` and publishes atomically
in-process as root). Replacement checks that both old and proposed
slot inventories are empty and publishes atomically under the fixed policy lock,
preserving `.previous`. `--initial` is required for an absent or legacy policy;
a retained slot record refuses bootstrap even when its PID is zero. See
[host jail invariants](../getting-started/installation.md#host-jail-invariants).

| Field | Requirement |
| --- | --- |
| `uidBase` | At least 100000; `uidBase+1` … `uidBase+slots` must belong to no account. |
| `slots` | 1–32767; slot `N` runs as UID `uidBase+N`, one live VMM per slot. |
| `nodeUID` | Non-root invoking `SUDO_UID`; never a slot UID. Other callers are refused. |
| `home` | Canonical absolute node-owned home, matching `worker.home`. Disk inputs are `vms/<id>/rootfs.ext4`; restores are `snapshots/<snapshot>/snapshot.{mem,state}`. |
| `firecracker`, `kernel` | Canonical absolute root-owned regular files, not writable by group/other. Worker copies of these paths are used for template SHA checks and must agree. |
| `cgroupRoot` | Canonical absolute delegated cgroup-v2 subtree; must equal `nodeResources.runtimeCPU.root` when enrolled. Without RuntimeCPU, launches still clone into this subtree's root. |
| `stateDir` | Canonical absolute root-owned directory, mode 0711 or stricter, on a `nosuid,noexec` mount; distinct from node home and other state authorities. Its backing storage must not have an unprotected alias accessible to node/slot UIDs. |
| `maxCaptureMiB` | Required positive integer MiB ceiling for `snapshot.mem` plus `snapshot.state` combined, counting logical size including holes. Must fit signed 64-bit bytes; no default. Set it above configured RAM plus snapshot-state overhead, according to the node's capture policy. |
| `controlAddresses` | Required complete inventory of 1–64 numeric addresses covering every controller, node-management and data-gateway endpoint, including globally routed addresses. Replace the example addresses with actual pins; no DNS lookup or empty-inventory fallback is performed. Missing inventory refuses network admission. |
| `egress` | Omitted means version-1 deny-workload with no infrastructure grants. Explicit declarations require `version: 1`, `mode: deny\|allow\|allowlist`, optional numeric typed `rules`, optional canonical `domains` (`allowlist` mode only; requires `dnsServers`), optional `credentialRoutes` (canonical broker route slugs), `protectedAllow`, optional fixed `dnsServers`, `protected` deployment prefixes and `infrastructure` storage ceiling. Public create selectors can only narrow this ceiling; see [egress](../guides/egress.md) and [secretless credential brokering](../guides/credentials.md). |
| `networkIPv6` | Omitted/disabled unless `egress.ipv6.enabled` is true. When enabled, required `guestPrefix` is a masked IPv6 prefix of length 16–48 and `uplinkPrefix` a separate masked prefix of length 64–112. One `/64` guest network and `/127` uplink are assigned per slot. Operator return routing and compatible guest bootstrap are required; no NAT66. |
| `egressAudit` | Optional helper NFLOG settings: `group` defaults to 42; explicit value is `1..65535`. `deniedEventsPerSecond` defaults to 100; explicit value is `1..10000`, with an equal packet burst. An explicit object must provide both. This bounds denied packet observation, not traffic permission or bandwidth. |

Helper JSON is bounded to 512 KiB and rejects unknown/incorrectly cased fields,
duplicate keys, null declarations and trailing values. The nested egress
declaration has its own 256 KiB and expansion limits. Change ceilings/topology
only during stopped/drained maintenance with matched binaries; config-file edits
are not running-VM revocation.

Selected storage now requires explicit root-owned `infrastructure` grants. For a
numeric external storage pin, grant only its address/transport/port. The special
`host` storage selection requires both original `172.30.0.1/32` and final host
loopback `127.0.0.1/32` at the selected TCP port. Intermediate slot-uplink addresses
are topology, not captured portable grants. An omitted storage selection grants
nothing. The old raw `--egress` grant option has been removed.

The config itself must be a root-owned regular file not writable by group/other.
The node resource ledger reads the same file to recognize slot UIDs.
The helper requires the pinned stateDir fd's `fstatfs` flags to include both
`ST_NOSUID` and `ST_NOEXEC`, and requires `/proc/sys/fs/protected_hardlinks` to
equal `1`. These are mandatory host-alias protections: slot-owned `run/` and
`out/` remain writable by the VMM, but their host aliases cannot execute or
grant setuid/setgid privilege to the node. For example, a persistent bind mount
can be declared in `/etc/fstab` as:

```fstab
/var/lib/cellglen-vmm-private/state /var/lib/cellglen-vmm none bind,nosuid,noexec 0 0
```

The backing parent `/var/lib/cellglen-vmm-private` must be root-owned 0700;
the state directory/mountpoint are root-owned 0711. See the complete
[host jail invariants](../getting-started/installation.md#host-jail-invariants).
Never add `exec` or `suid` to fix a jail launch: its approved binary and kernel
come from separately pinned mounts, while the jail root keeps the state mount's
restrictions.

The helper pins all trusted directories and executable/kernel descriptors.
Inputs are opened beneath the pinned home with `openat2` and no symlinks/magic
links, then checked for node ownership, regular type and a single link. Restore
inputs must not be group/other-writable. All changes and binds use pinned FDs.
Pristine template inputs are materialized by the node beneath home before use.

The helper creates `stateDir/vms/<id>` fresh; an existing entry is refused.
Root-owned traverse-only parents contain the jail `root/`, VMM-owned `out/`
(0700), and node-owned `serial.log` (0600). The node reaches `root/run/api.sock`
but cannot modify jail parents. Each VMM is PID 1 of a new PID namespace, with
its own mount/network namespace, no supplementary groups and no new privileges.
The jail exposes only fixed devices, pinned read-only binary/kernel/restore
inputs, its own disk/output and control socket. No host descriptors survive exec.
`RLIMIT_NOFILE` is 256 and core dumps are disabled.

Root-only atomic `stateDir/slots/<slot>.json` records bind unique ids to VMM and proxy
identities. Every slot operation holds its flock. Kill uses only the recorded
PID/start ticks through a pidfd; clean/net-down refuse a live VMM. Capture adopt
first seals both output files into root-only staging and fstats the pair before
allocating any destination data. Their checked sizes together must fit
`maxCaptureMiB`. Original sources remain slot-owned until unlink; root never
transfers arbitrary VMM preallocation into the node's quota by chowning a source.
Delivery always creates a fresh node-owned temporary file beneath Home and
copies only the checked size: a fixed-length reflink range when supported,
otherwise only `SEEK_DATA`/`SEEK_HOLE` extents with bounded reads, followed by
ftruncate to the checked length. Unsupported extent discovery fails closed,
without densifying holes. Size or mtime changes before/after the copy are refused.
Data allocation runs in an authenticated internal helper child that drops to
nodeUID with no capabilities before copying. Both inode ownership and copying
credentials are therefore subject to the node's quota, not root's quota override.
Root records the completed inode/size before `RENAME_NOREPLACE` publication;
lost-reply redelivery proves that same bounded output, not a replacement.

Helper CLI (`<id>` and `<snapshot>` match `^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`):

```text
net-plan --id <id> --slot <N>                 # typed NetworkRequest JSON on stdin
net-up --id <id> --slot <N> [--host-port H:G] # exact NetworkPlan JSON on stdin
net-dns --id <id> --slot <N>                  # authenticated domain DNS lease installation
net-inspect --id <id> [--slot <N>]
net-audit --id <id> --slot <N>                # bounded sanitized JSONL observations
audit-counters --id <id> --slot <N>           # exact NetworkReceipt JSON on stdin; bounded named counters
spawn --id <id> --slot <N> [--snapshot <snapshot>] [--group <relative-cgroup-name>]
boot --id <id> --slot <N> --mode cold|load    # helper-first start/load under policy lock
status|kill|clean|net-down --id <id> [--slot <N>]
adopt --id <id> --snapshot <snapshot> [--slot <N>]
list
```

`list` returns slot records with id, namespace, run identity and liveness;
`status` returns `{run, alive, slot}`. No PID, executable, kernel, directory,
absolute cgroup, or arbitrary VMM argument flags exist. `jail`, `proxy` and
`capture-copy` are internal authenticated root-peer children, not caller-controlled
entry points. The audit reader instead verifies custody in the authorized helper,
closes root authority descriptors and drops UID/capabilities before streaming.
Namespace/boot/birth, captured policy, compiler/plan and observed native digests
are retained in root-owned slot receipts. Spawn and resident resume inspect the
owned projection before guest execution; a cached receipt or audit absence cannot
substitute for that proof.
The on-disk `run.json`, PID and VM-local slot files no longer exist.
`cellglen template build` uses an explicit `--slot` unused by live VMs. Templates record
jail-relative drive paths and are independent of the host home.

Management and workload ancestor limits participate in the same physical
sampler. Guest CPU is not subtracted from management-only domains. Existing
memory commitments, the 4 GiB reserve and fixed guest geometry remain unchanged;
guest free acknowledgements do not grant host-memory credit. VM
fairness/pressure qualification and safe oversubscription are not
established by module tests or successful configuration alone.

The retained host-process gate
[`TestRuntimeCPUActualOriginalClaimRecovery`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/runtime_cpu_kernel_qualification_linux_test.go)
requires the explicit `runtime_cpu_cgroup_e2e` build tag and operator-owned
`CELLGLEN_RUNTIME_CPU_QUALIFICATION_ROOT` and
`CELLGLEN_RUNTIME_CPU_QUALIFICATION_STATE` inputs. It refuses missing inputs and
existing pool state; it does not silently skip or recreate an interrupted run.
The gate exercises actual placement, original-authority reopening, disabled-reader
refusal and populated-to-empty retirement using a finite helper, not a native VM.
Its state must remain available after failure for original-operation inspection.
[`TestRuntimeCPUActualExternalPlacement`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/runtime_cpu_kernel_qualification_linux_test.go)
uses the same gate for the external-launcher placement hook: exact child
identity, single attempt, membership proof of a clone3-placed process and
retirement after exit.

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

With the Firecracker engine, one archive is a self-contained sparse zstd checkpoint archive containing `rootfs.ext4`, `snapshot.mem` and `snapshot.state` in that
order; there are no parent layers. Its envelope is the eight bytes `FCSPRS2\n`,
a little-endian uint64 descriptor length (1–65536), and that many verbatim JSON
descriptor bytes. The descriptor (source sandbox, random capture ID and member
sizes) is written once when the capture is published; its digest is the checkpoint
head identity. The envelope is outside compression so prepare and inspect read
only the descriptor, without decoding or reading member bytes.

Exactly one zstd frame follows the envelope. Its decoded layout uses little-endian
uint64 integers: member count (3), then for each member a name byte length, name,
logical size matching the descriptor, and `(offset, length, bytes)` extent records.
The explicit member terminator is `(UINT64_MAX, 0)`; other zero-length records are
invalid. Positive extents must have strictly increasing, nonoverlapping offsets
and stay within the declared size without integer overflow. Offsets are multiples
of 4096; lengths are multiples of 4096 unless the extent ends at the member's
logical size. This bounds record count and positional writes. These bounds also
bound total extent length. An archive-end uint64 `0x32444e4543465350` follows the
last member terminator. Neither decoded trailing data nor bytes or frames after
the zstd frame are accepted. Decoder memory and window are capped at 64 MiB.

Export skips filesystem holes and all-zero 4 KiB pages before compression, then
atomically publishes its synced output; interrupted output stays at `.partial`.
Import alone validates the member structure during one decode pass, creates
exclusive restore inputs, writes extents positionally, truncates to logical size
and fsyncs. It verifies the head before publishing `complete` and atomically
renaming staging; failed imports retain staging for settlement. Transfer integrity
comes from the store's whole-archive SHA-256, so local proofs never rehash guest
memory. Earlier archive formats are refused, not migrated.

Runtime identity binds the template's pinned Firecracker, kernel and envd digests
plus CPU/memory/disk geometry, so only an identical receiver accepts it. Size
`MaxArchiveBytes` for the compressed nonzero data, not guest RAM size. Upload time
counts against the operation deadline; a redelivered request with the same
`operationID` continues it.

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

The quickstart's `client.json` is tutorial input, not one of these server schemas. Its `apiKey` is the raw client credential, not `apiKeySha256`; its `templateID` corresponds to a request, not the operator field `templateId`. See the [worked selection example](../getting-started/configuration.md#map-the-template-and-storage-selections) before translating between files.

Keep deployment fields out of SDK options and create JSON. Create accepts `templateID`, `storageBindingID`, optional `storageMode`, `metadata`, `envVars` and optional integer `timeout` in seconds. Select a binding or no-mount mode explicitly, or configure a default for requests that omit both selectors. Metadata and environment maps allow at most 64 entries, with keys up to 128 bytes and values up to 4096 bytes. Environment keys must match the server's identifier pattern, and values cannot contain NUL.

Create-time `allow_internet_access` and numeric IP/CIDR or canonical exact/wildcard
domain `network.allowOut` / `denyOut` selectors are valid, immutable requests bounded
by the root node ceiling; the mutually exclusive native `egress` selector adds
transport/port precision for both `rules` and `domains`. Malformed domain patterns
(`*`, `*.com`, URLs, ports in E2B entries), invalid destinations, unrelated network
fields, and runtime policy mutation (`PUT /sandboxes/{id}/network`) return `400`.
IAM/MCP and automatic pause/resume overrides, including `autoPause: true`, remain
rejected. See [egress request semantics](api.md#immutable-node-bounded-egress).

Connect without timeout is read-only; explicit timeout and `setTimeout` only extend
the same unexpired sandbox through a node-journal commit. Neither shortens or
revives a lease. Memory changes remain rejected. See [lease operation identity](api.md#lease-extension-and-operation-identity),
[limits](limits.md) and the [SDK quickstart](../getting-started/quickstart.md).
