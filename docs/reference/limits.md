# Project status and limits

CellGlen targets Linux `x86_64` execution nodes with `/dev/kvm`. See [SDK compatibility](compatibility.md) for E2B method coverage, [benchmarks and sizing](../operations/benchmarks.md) for measured workloads, and the [roadmap](https://github.com/cwj2001/cellglen/blob/main/ROADMAP.md) for planned features.

## What's in v0.5

| Area | Capability |
| --- | --- |
| Deployment | `cellglen serve controller\|node-agent\|gateway`, resident `vmm-helper daemon` (`cellglen-vmm-helper.service`, `0` per-VM helpers, `0` hot-path `sudo`, native Netlink `nf_tables`, fresh warm `netns` pool & async teardown), ultra-light C `vmm-jailer`, and `cellglen-envd`. Single-host installs run on embedded SQLite; multi-node clusters use PostgreSQL. |
| Placement, registry & readiness | Zero-restart PostgreSQL dynamic node registry (`cellglen node registry\|register\|label\|fence\|remove`, hot-refreshing both controllers and standalone `data-gateway`), `nodeSelector` labels, `Taints`/`Tolerations`, multi-dimensional `NodeConditions`, filter-before-score `capacity-v1` + P2C tie-breaking, opt-in `AIMDWriteGuard`, and separate `/healthz` vs. `/readyz`. |
| Networking, `vsock` & credentials | Pure-deny air-gapped `virtio-vsock` zero-`netns` fast path; default-deny kernel `nftables` egress for networked sandboxes with CIDR/domain allowlists, DNS proxy, live `PUT /sandboxes/{id}/network`, NFLOG auditing, static/dynamic credential routes, AES-256-GCM `/secrets` vault, and `egressbroker` v2 (streaming response/header redaction, envelope-sealed dynamic rules surviving `autoPause`, and 1-RPC `RemoteCredentialProvider`). |
| Sandbox lifecycle & memory | `POST /sandboxes/{id}/pause`, `autoPause` with singleflight traffic wake-up and speculative `/prewarm`, `FCSDC1` zero-disk-write chunk-indexed UFFD paging, `virtio-balloon` concurrent pressure-aware reclaim, Linux PSI closed-loop `TieredDemoter`, `PUT /entropy` + `runtime-sync-v1` clock/entropy/identity sync, `/dev/shm` tmpfs, and cross-controller `Idempotency-Key`. |
| Snapshots, checkpoints & RL rollouts | Full local snapshots, `POST /sandboxes/{id}/fork`, same-ID in-place `rewind`, in-guest `<10 ms` `FICLONE` `/workspace/checkpoints`, `POST /v2/sandboxes/{id}/checkpoints/step/fork` (`1..64` branches sharing `S3FIFOCache`), `POST /v2/sandboxes/batch`, deterministic rollouts, `parZstd` incremental S3 checkpoints (`manifest v2` + auto-`CGUFFD1` Range GET restore + 3-tier `PlanRestoreFidelity`), and leased S3 GC (`cellglen checkpoint list\|delete\|gc`). |
| Templates and storage | Ahead-of-time (`base\|python\|node\|code-interpreter`) and online OCI/Dockerfile template builds (`POST /v3/templates`) with live mTLS sync, dual `virtio-blk` shared read-only base drives (`ro0`/`ro1`) with `BaseStore` pins, custom `(vcpu, memMiB)` cold-boot fallback (`ResolveBootSpec`), writable `virtio-blk` workspace volumes (`/v2/volumes`, `discard: true`, multi-node PG + S3 `ObjectStoreDriver`), and optional read-only S3 datasets at `/dataset`. |
| Resource limits & isolation | CPU/memory admission, reboot-safe empty-custody cgroup v2 `runtimeCPU` quotas, disk byte/inode/cache quotas, cgroup v2 `io.max` disk I/O caps, proportional per-sandbox `forwarding_budget`, and streaming Page Cache isolation. |
| Guest data & forwarding | E2B `2.55.0` SDK commands, files (`v1_`/`v2_` signed URLs), PTY, directory watch, `getHost` subdomain routing (`sandboxDomain`), opt-in `publicAppPorts`, authenticated HTTP / RFC 6455 WebSocket forwarding on `httpPorts`, and authenticated `tcpPorts` raw TCP tunnels (`cellglen tcp forward`). |
| Operations & observability | Per-sandbox and batch `GET /sandboxes/metrics`, Prometheus RED metrics (`GET /v1/diagnostics/red/metrics`), JSONL `AsyncEventSink`, opt-in microsecond phase tracing, opt-in fenced dead-node failover with `>= 55%` partition circuit breaker, and official Helm chart (`deploy/helm/cellglen/`). |

<a id="current-scope-limits--planned-work"></a>

## Not in v0.5

- **Platforms:** Linux `x86_64` with `/dev/kvm` only. macOS, Windows, and ARM64 execution nodes are not supported.
- **Host reboots (`runtimeCPU`):** Default provisioning (`cellglen init` and `cellglen cluster node-bundle`) enables `runtimeCPU`. Only fully drained nodes (`0` active reservations/runs) can reopen their CPU ledger across boots. Publish checkpoints before planned reboots (see [restore limits](../operations/backup-and-recovery.md#restore-node-metadata)).
- **Filesystems:** Disk quota enrollment (`nodeResources.disk`) supports XFS, ext4, and tmpfs, not btrfs. Reflink support speeds up template copies independently of disk quotas.
- **Storage:** Live volume attach/detach is planned; volumes attach at create time, and step capture and rewind are refused (`409`) while writable volumes are attached.
- **Failover, hot reload & fleet operations:** Dead-node relocation is opt-in (`NodeFailoverController`) and requires published checkpoints. Staged `CertReloader` / `APIKeySet` daemon hot reload, active `node drain --hibernate-remote`, and Firecracker `v1.19+` `SharedMemfd` activation are planned for `v0.6.0`. Mixed-version rolling upgrades are not supported until `v1.0.0` (see [rolling upgrades](#rolling-upgrades-and-strict-json)).
- **Protocol limits:** Raw TCP is limited to authenticated tunnels on ports opted in with `tcpPorts` at create time (never `49983`). HTTP `CONNECT` tunneling is not supported.
- **Application layer:** Multi-tenant accounts, scoped tenant API keys, quotas, billing, tenant IAM, and workflow orchestration are outside CellGlen's scope; calling platforms build them on CellGlen's metering and audit events.

## Operational caveats

### Live-process entropy after fork and rewind

Forks, snapshot restores, and resumes reseed the guest kernel entropy pool and resync the clock (`PUT /entropy`), but they cannot reach state that already lives inside running processes. Userspace PRNGs and OpenSSL DRBG instances seeded before capture are cloned into every fork and replayed by every `rewind` of the same step, so two branches can emit identical "random" values, nonces, or keys. Generate secrets after the fork or rewind, reseed in-process generators (for example re-read `/dev/urandom` or call `RAND_poll()`), or restart long-lived processes that hold cryptographic state.

### Rolling upgrades and strict JSON

Management, node RPC, guest `envd`, and configuration decoders reject unknown fields (`DisallowUnknownFields()`), so a newer sender that adds a field fails with `400` against an older receiver. Before using a field introduced by a release, upgrade every component that receives it: controllers for management requests, execution nodes for controller RPCs, and templates for guest `envd` calls. Until `v1.0.0`, keep each cluster on a single release outside the upgrade window.

### Heterogeneous nested-KVM TSC frequencies

Firecracker snapshot restore across hosts with different base TSC frequencies needs hardware TSC scaling (`KVM_CAP_TSC_CONTROL`). Nested KVM hosts often lack it, so restore fails with `Could not set TSC scaling within the snapshot`. On such fleets, label nodes by CPU SKU and TSC frequency (`nodeLabels`) and pin checkpoint restore and failover pools with `nodeSelector`; bare-metal hosts with `KVM_CAP_TSC_CONTROL` scale TSC in hardware ([measurement](../operations/benchmarks.md#v0-4-0-real-kvm-single-host-stress-and-2-node-cluster-verification)).

## Benchmarks and sizing

See [benchmarks and sizing](../operations/benchmarks.md) for measured bare-metal, nested-KVM, and multi-node workloads along with host sizing guidance.

## Handling timeouts and uncertain outcomes

If a request times out or drops its connection, the server may already have started or committed the work:

- **Create intents:** Poll the saved descriptor with `cellglen sandbox intent-get --descriptor ...`.
- **Ordinary create:** Inspect the owning node with `cellglen diagnostics operations --node <id>` or `cellglen diagnostics backlog --node <id>` (`local` on single-host) before retrying. Without an `Idempotency-Key` header, `POST /v2/sandboxes` is not idempotent; with one, an identical retry within the controller's `10m` in-memory window returns the original sandbox ([create request](api.md#create-request)). (Metadata filtering belongs to `GET /v2/sandboxes`, not diagnostics.)
- **Interrupted cleanup:** Keep the node journal (`stateDir`) and resource ledger (`nodeResources.stateDir`) intact and follow [owned-resource release](../operations/troubleshooting.md#owned-resource-release-after-an-uncertain-operation).
