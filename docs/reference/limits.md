# Project status and limits

CellGlen targets Linux `x86_64` execution nodes with `/dev/kvm`. See [SDK compatibility](compatibility.md) for E2B method coverage, [benchmarks and sizing](../operations/benchmarks.md) for measured workloads, and the [roadmap](https://github.com/cwj2001/cellglen/blob/main/ROADMAP.md) for planned features.

## Current capabilities

The v0.9.0 workload changes build on the [v0.7.1 qualification results](../operations/benchmarks.md#v071-live-kvm). See the [HTTP API](api.md) for the new preview-token, checkpoint planning and workspace copy limits.

| Area | Capability |
| --- | --- |
| Deployment | `cellglen serve controller\|node-agent\|gateway`, resident `vmm-helper daemon` (`cellglen-vmm-helper.service`, `0` per-VM helpers, `0` hot-path `sudo`, native Netlink `nf_tables`, fresh warm `netns` pool & async teardown), ultra-light C `vmm-jailer`, and `cellglen-envd`. Single-host installs run on embedded SQLite; multi-node clusters use PostgreSQL. |
| Placement & admission | Zero-restart PostgreSQL dynamic node registry for controllers and standalone `data-gateway`, label selectors and taints/tolerations, filter-before-score `capacity-v1`, opt-in cluster-wide randomized `d=2` P2C, and in-band node capacity hints. Create concurrency and the opt-in AIMD database write guard are independent. |
| Networking, `vsock` & credentials | Pure-deny air-gapped `virtio-vsock` zero-`netns` fast path; default-deny kernel `nftables` egress for networked sandboxes with CIDR/domain allowlists, DNS proxy, live `PUT /sandboxes/{id}/network`, NFLOG auditing, static/dynamic credential routes, AES-256-GCM `/secrets` vault, and `egressbroker` v2 (streaming response/header redaction, envelope-sealed dynamic rules surviving `autoPause`, and 1-RPC `RemoteCredentialProvider`). |
| Sandbox lifecycle & memory | Opt-in durable [async `202` creates](api.md#asynchronous-create-and-readiness) with wait-on-connect/exec and cross-controller `Idempotency-Key`. `POST /sandboxes/{id}/pause`, `autoPause` with singleflight wake-up and speculative `/prewarm`, shared UFFD template hot sets, `FCSDC1` chunk-indexed paging, concurrent `virtio-balloon` reclaim, PSI-driven `TieredDemoter`, and `/dev/shm` tmpfs. |
| Snapshots, checkpoints & RL rollouts | Full local snapshots, `POST /sandboxes/{id}/fork`, single-RPC restore bootstrap with legacy fallback, same-slot `rewind` retaining `netns`, in-guest `/workspace/checkpoints`, `POST /v2/sandboxes/{id}/checkpoints/step/fork` (`1..64` branches sharing `S3FIFOCache`), `POST /v2/sandboxes/batch`, deterministic rollouts, `parZstd` incremental S3 checkpoints (`manifest v2` + auto-`CGUFFD1` Range GET restore + 3-tier `PlanRestoreFidelity`), and leased S3 GC (`cellglen checkpoint list\|delete\|gc`). |
| Templates and storage | Ahead-of-time (`base\|python\|node\|code-interpreter\|browser`) and online OCI/Dockerfile template builds (`POST /v3/templates`) with live mTLS sync. The `browser` preset supports `shmMiB` and allowlisted `chromiumFlags`; unsafe flags are rejected. Templates support bounded `beforeSnapshot`/`afterRestore` hooks. Storage includes shared read-only drives, writable workspace volumes and read-only S3 datasets. |
| Resource limits & isolation | CPU/memory admission, reboot-safe empty-custody cgroup v2 `runtimeCPU` quotas, disk byte/inode/cache quotas, cgroup v2 `io.max` disk I/O caps, proportional per-sandbox `forwarding_budget`, and streaming Page Cache isolation. |
| Guest data & forwarding | E2B `2.55.0` SDK commands, files (`v1_`/`v2_` signed URLs), PTY, and directory watch, plus reconnectable HTTP PTY sessions, bounded command output, and safe tar uploads. `getHost` subdomain routing supports per-sandbox `httpPorts`, `v2_` scoped port tokens, opt-in `publicAppPorts`, browser WebSocket origin checks via `allowedWebSocketOrigins`, and authenticated `tcpPorts` tunnels (`cellglen tcp forward`). |
| Fleet operations | SIGHUP and periodic TLS 1.3 credential reload on controller, node-agent, and standalone data gateway, plus controller API-key rotation. Active `cellglen node drain` enforces a disruption budget; registry-aware readiness uncordons dynamic nodes without restarting. |
| Observability | `/livez` and `/readyz?verbose` on all three daemons, plus controller `/readyz?exclude=pg` for static-stability checks. W3C `traceparent` propagation, bounded `cellglen cluster events`, read-only hardware fingerprints (`GET /internal/nodes`), redacted `cellglen debug bundle`, Prometheus RED metrics, JSONL events, and opt-in phase tracing. |

<a id="current-scope-limits--planned-work"></a>

## Current limits

- **Platforms:** Linux `x86_64` with `/dev/kvm` only. macOS, Windows, and ARM64 execution nodes are not supported.
- **Host reboots (`runtimeCPU`):** Default provisioning enables `runtimeCPU`. Crash-reboot recovery can reclaim dead residents with unchanged CPU policy, delegated path and parent limit. It cannot restore volatile guests. Drain and publish checkpoints before planned reboots (see [restore limits](../operations/backup-and-recovery.md#restore-node-metadata)).
- **Filesystems:** Disk quota enrollment (`nodeResources.disk`) supports XFS, ext4, and tmpfs, not btrfs. Reflink support speeds up template copies independently of disk quotas.
- **Workspace checkpoints:** Default ext4 guests use `full_copy`. A single `128 MiB` payload needs the entire `256 MiB` budget to restore: half for the saved files and half for staging. Retained copies on other roots count too. The `<10 ms` `FICLONE` measurement applies only to reflink-capable mounts. Check `copyMode` and `approxBytesUsed` before planning a restore.
- **Storage:** [Live volume attachment](api.md#live-workspace-volumes) requires a free template drive slot and native `envd` volume support. Step capture and rewind are refused (`409`) while writable volumes are attached. Read-only volumes must match the [captured step](api.md#step-checkpoints-and-rewind). Shared directories require a named export on the execution node.
- **Shared directories:** A same-sandbox wake can move to a different host slot and reconnect using its retained grants. A new sandbox must request its own grants; it does not inherit access from a capture. Reopen shared-file handles after suspension or rewind.
- **Burst admission:** With no explicit `startupOverflow` policy, the startup buffer holds up to eight waves (`min(10,000, 8 * MaxConcurrentStarts)`) with a `2 s` target sojourn and `6 s` maximum wait before native startup. Explicit queue policies keep their configured behavior. Cross-node spillover allows at most two total attempts and only after a confirmed transient `NotAccepted` node refusal; it does not replay requests on transport errors or timeouts. Capacity `503`s include `Retry-After: 1`.
- **Application ports and guest operations:** Requested `httpPorts` must fit the operator-defined node ceiling; they cannot be supplied through reserved `cellglen.httpPorts` metadata. The reconnectable PTY retains up to `256 KiB` per shell; bounded exec captures up to `4 MiB` per output stream. Tar extraction accepts regular files, directories and relative symlinks whose entire chain stays inside the destination. Absolute links, escapes, hard links and special files are rejected. Default limits are `4096` entries, `256 MiB` total payload, `64 MiB` per file and `32` path levels. Each snapshot/restore hook runs direct argv (no implicit shell), with a default `10 s` and maximum `60 s` timeout.
- **Failover and fleet operations:** Dead-node relocation is opt-in (`NodeFailoverController`), requires published checkpoints, and is guarded by the `>= 55%` partition circuit breaker. Active drain must leave at least one healthy node; without S3, draining locally paused or hibernated sandboxes terminates them. Mixed-version rolling upgrades remain unsupported (see [rolling upgrades](#rolling-upgrades-and-strict-json)).
- **Workspace volume failover:** A fenced node's pinned memory checkpoint can relocate S3 object volumes only with a shared PostgreSQL catalog, uninterrupted suspended leases, and the exact image generations saved at hibernation. Hibernate directly from running so the guest can flush the volumes while workloads are frozen. Local volumes, already-paused guests, and cold-boot restores do not qualify. The receiver must support the original drive slots and verify the existing guest mounts. Upgrade checkpoint readers and the guest `envd` before using this feature. If a restore outcome is unknown, keep both checkpoint pins and the leases intact for recovery on the same receiver.
- **Shared guest memory:** The opt-in `SharedMemfd` restore path requires Firecracker `v1.19.0` or later and safe host THP settings. The live `v0.7.0` run verified fallback on `v1.17.0`; live `v1.19.x` upgrade qualification is still planned. See [Firecracker runtime settings](configuration.md#firecracker-runtime-environment).
- **Protocol limits:** Raw TCP requires an authenticated tunnel or a [signed TLS endpoint](api.md#native-tls-endpoints) on ports opted in with `tcpPorts` at create time (never `49983`). HTTP `CONNECT` tunneling is not supported.
- **Application layer:** Multi-tenant accounts, scoped tenant API keys, quotas, billing, tenant IAM, and workflow orchestration are outside CellGlen's scope; calling platforms build them on CellGlen's metering and audit events.

## Operational caveats

### Live-process entropy after fork and rewind

Forks, snapshot restores, and resumes reseed the guest kernel entropy pool and resync the clock (`PUT /entropy`), but they cannot reach state that already lives inside running processes. Userspace PRNGs and OpenSSL DRBG instances seeded before capture are cloned into every fork and replayed by every `rewind` of the same step, so two branches can emit identical "random" values, nonces, or keys. Generate secrets after the fork or rewind, reseed in-process generators (for example re-read `/dev/urandom` or call `RAND_poll()`), or restart long-lived processes that hold cryptographic state.

### Rolling upgrades and strict JSON

**Named steps and rollback:** Opening a v0.7.x journal in v0.8.0 does not by itself install the step catalog. Persisting the first named step or migrating a pending rewind adds `step_catalogs` and `step_checkpoints` to the node-agent database (`agent.sqlite` in `stateDir`). This is a one-way schema upgrade for v0.7.x: older binaries reject those tables, even after the steps are deleted. Plan rollback before using named steps; do not drop the tables or discard the journal.

Management requests, execution commands, security envelopes, guest `envd` and local configuration remain strict. Private observation responses, including volume lists and attachments, tolerate additive fields while retaining required-field, duplicate and version checks. Before using a field introduced by a release, upgrade every component that receives it: controllers for management requests, execution nodes for controller RPCs, and templates for guest `envd` calls. Until `v1.0.0`, keep each cluster on a single release outside the upgrade window.

### Heterogeneous nested-KVM TSC frequencies

Firecracker snapshot restore across hosts with different base TSC frequencies needs hardware TSC scaling (`KVM_CAP_TSC_CONTROL`). Nested KVM hosts often lack it, so restore fails with `Could not set TSC scaling within the snapshot`. Label nodes by CPU SKU and TSC frequency (`nodeLabels`). At create time, use hard `nodeSelector` constraints: automatic failover enforces them when recorded in the pinned checkpoint. Preferred labels are ranking hints only. For manual restore, select a compatible `nodeID`. Bare-metal hosts with `KVM_CAP_TSC_CONTROL` scale TSC in hardware ([measurement](../operations/benchmarks.md#v0-4-0-real-kvm-single-host-stress-and-2-node-cluster-verification)).

## Benchmarks and sizing

See [benchmarks and sizing](../operations/benchmarks.md) for measured bare-metal, nested-KVM, and multi-node workloads along with host sizing guidance.

## Handling timeouts and uncertain outcomes

If a request times out or drops its connection, the server may already have started or committed the work:

- **Create intents:** Poll the saved descriptor with `cellglen sandbox intent-get --descriptor ...`.
- **Ordinary create:** Inspect the owning node with `cellglen diagnostics operations --node <id>` or `cellglen diagnostics backlog --node <id>` (`local` on single-host) before retrying. Without an `Idempotency-Key`, ordinary create is not idempotent. With one, an identical retry within the replay window returns the original `201` or `202` response, not a fresh readiness result (see [create request](api.md#create-request)).
- **Interrupted cleanup:** Keep the node journal (`stateDir`) and resource ledger (`nodeResources.stateDir`) intact and follow [owned-resource release](../operations/troubleshooting.md#owned-resource-release-after-an-uncertain-operation).
