# Project status and limits

CellGlen targets Linux `x86_64` execution nodes with `/dev/kvm`. See [SDK compatibility](compatibility.md) for E2B method coverage, [benchmarks and sizing](../operations/benchmarks.md) for measured workloads, and the [roadmap](https://github.com/cwj2001/cellglen/blob/main/ROADMAP.md) for planned features.

## What's in v0.4

| Area | Capability |
| --- | --- |
| Deployment | `cellglen serve controller\|node-agent\|gateway`, resident `vmm-helper daemon` (`cellglen-vmm-helper.service`, `0` per-VM helpers, `0` hot-path `sudo`, native Netlink `nf_tables`, fresh warm `netns` pool & async teardown), and `cellglen-envd` (slim readiness handshake + inline native guest network init). Single-host installs run on embedded SQLite; multi-node clusters use PostgreSQL. |
| Placement and readiness | Template-filtered scheduling across fresh nodes, optional `capacity-v1` CPU/RAM-aware placement, and separate liveness (`/healthz`) vs. admission-aware readiness (`/readyz`). |
| Networking and credentials | Default-deny egress, CIDR and domain allowlists, per-node DNS proxy, live `PUT /sandboxes/{id}/network` policy replacement, direct slot-peer dialing, in-process NFLOG audit multiplexing, static credential routes, and an AES-256-GCM `/secrets` vault with host-side header injection. |
| Sandbox lifecycle | Explicit `POST /sandboxes/{id}/pause` (SDK `betaPause`), automatic pause on lease expiry (`autoPause` + configurable `autoPauseRetentionSeconds` + `singleflight` traffic wake-up), local sparse compressed diff hibernation (`FCSDF1`, `FS_IOC_FIEMAP` rootfs diff, immediate R1 cache quota shrink), optional Firecracker UFFD lazy page-in restore (`CELLGLEN_FC_MEM_BACKEND`), remote hibernation with active S3 pins (`409 Conflict` on delete), and same-identity `connect`/`resume` preserving sandbox ID and access token. |
| Snapshots and checkpoints | Full local snapshots, `POST /sandboxes/{id}/fork`, full (`manifest v1`) and incremental (`manifest v2` / `FCSDF2`) S3 checkpoints with zero-base-GET local template coalescing, `GET/DELETE /v1/checkpoints`, and leased S3 mark-and-sweep GC (`cellglen checkpoint list\|delete\|gc`). |
| Templates and storage | Ahead-of-time template builds (`cellglen template build --preset base\|python\|node\|code-interpreter` or custom OCI images), online OCI/Dockerfile template builds (`POST /v3/templates`) with live mTLS cluster sync (`templateStore` + `templateCacheDir`), single-template or multi-template node catalogs, private CoW disks, and optional read-only S3 datasets at `/dataset`. |
| Resource limits | CPU and memory admission, optional cgroup v2 running CPU quotas, and optional per-sandbox and node-wide disk byte, inode, and cache quotas. |
| Guest data & forwarding | E2B SDK commands, files (including `v1_`/`v2_` signed `downloadUrl`/`uploadUrl`), PTY, directory watch, `getHost` subdomain routing (`sandboxDomain`), operator opt-in `publicAppPorts`, and authenticated HTTP / RFC 6455 WebSocket forwarding to declared guest `httpPorts`. |
| Operations | Per-sandbox `GET /sandboxes/{id}/metrics`, Prometheus node diagnostics, recoverable create intents, and revision-checked node drain and ready actions. |
| Volumes and rollback (`v0.4.0`) | Writable `virtio-blk` workspace volumes (`/v2/volumes`, `cellglen volumes`) and same-ID named step checkpoints with in-place rewind (`cellglen sandbox step\|steps\|rewind`). |
| Fleet, memory, and raw TCP (`v0.4.0`) | `nodeSelector` label placement, opt-in fenced dead-node failover, `virtio-balloon` reclaim, tiered demotion, cgroup v2 `io.max` caps, Helm packaging, and authenticated `tcpPorts` raw TCP tunnels (`cellglen tcp forward`). |

<a id="current-scope-limits--planned-work"></a>

## Not in v0.4

- **Platforms:** Linux `x86_64` with `/dev/kvm` only. macOS, Windows, and ARM64 execution nodes are not supported.
- **Host reboots (`runtimeCPU`):** Default provisioning (`cellglen init` and `cellglen cluster node-bundle`) enables `runtimeCPU`. Its persisted boot identity supports automatic state recovery across same-boot daemon restarts, not across host reboots — publish checkpoints before planned reboots (see [restore limits](../operations/backup-and-recovery.md#restore-node-metadata)).
- **Filesystems:** Disk quota enrollment (`nodeResources.disk`) supports XFS, ext4, and tmpfs, not btrfs. Reflink support speeds up template copies independently of disk quotas.
- **Storage:** Live volume attach/detach is planned; volumes attach at create time, and step capture and rewind are refused (`409`) while writable volumes are attached.
- **Failover and fleet operations:** Dead-node relocation is opt-in (`NodeFailoverController`) and requires published checkpoints. Mixed-version rolling upgrades are not supported (see [rolling upgrades](#rolling-upgrades-and-strict-json)).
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
