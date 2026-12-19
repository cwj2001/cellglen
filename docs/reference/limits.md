# Project status and limits

CellGlen targets Linux `x86_64` execution nodes with `/dev/kvm`. See [SDK compatibility](compatibility.md) for E2B method coverage, [benchmarks and sizing](../operations/benchmarks.md) for measured workloads, and the [roadmap](https://github.com/cwj2001/cellglen/blob/main/ROADMAP.md) for planned features.

## What's in v0.2.0

| Area | Capability |
| --- | --- |
| Deployment | `cellglen serve controller\|node-agent\|gateway`, resident `vmm-helper daemon` (`cellglen-vmm-helper.service`, `0` per-VM helpers, `0` hot-path `sudo`, fresh warm `netns` pool & async teardown), and `cellglen-envd`. Single-host installs run on embedded SQLite; multi-node clusters use PostgreSQL. |
| Placement and readiness | Template-filtered scheduling across fresh nodes, optional `capacity-v1` CPU/RAM-aware placement, and separate liveness (`/healthz`) vs. admission-aware readiness (`/readyz`). |
| Networking and credentials | Default-deny egress, CIDR and domain allowlists, per-node DNS proxy, live `PUT /sandboxes/{id}/network` policy replacement, direct slot-peer dialing, in-process NFLOG audit multiplexing, static credential routes, and an AES-256-GCM `/secrets` vault with host-side header injection. |
| Sandbox lifecycle | Explicit `POST /sandboxes/{id}/pause` (SDK `betaPause`), local sparse compressed diff hibernation (`FCSDF1`, `FS_IOC_FIEMAP` rootfs diff, immediate R1 cache quota shrink), remote hibernation with active S3 pins (`409 Conflict` on delete), and same-identity `connect`/`resume` preserving sandbox ID and access token. |
| Snapshots and checkpoints | Full local snapshots, `POST /sandboxes/{id}/fork`, full (`manifest v1`) and incremental (`manifest v2` / `FCSDF2`) S3 checkpoints with zero-base-GET local template coalescing, `GET/DELETE /v1/checkpoints`, and leased S3 mark-and-sweep GC (`cellglen checkpoint list\|delete\|gc`). |
| Templates and storage | Ahead-of-time template builds (`cellglen template build --preset base\|python\|node` or custom OCI images), single-template or multi-template node catalogs, private CoW disks, and optional read-only S3 datasets at `/dataset`. |
| Resource limits | CPU and memory admission, optional cgroup v2 running CPU quotas, and optional per-sandbox and node-wide disk byte, inode, and cache quotas. |
| Guest data | E2B SDK commands, files, PTY, directory watch, and authenticated HTTP forwarding to operator-declared guest ports, with active streams tied to the sandbox lease. |
| Operations | Per-sandbox `GET /sandboxes/{id}/metrics`, Prometheus node diagnostics, recoverable create intents, and revision-checked node drain and ready actions. |

<a id="current-scope-limits--planned-work"></a>

## Not in v0.2.0

- **Platforms:** Linux `x86_64` with `/dev/kvm` only. macOS, Windows, and ARM64 execution nodes are not supported.
- **Host reboots (`runtimeCPU`):** Default provisioning (`cellglen init` and `cellglen cluster node-bundle`) enables `runtimeCPU`. Its persisted boot identity supports automatic state recovery across same-boot daemon restarts, not across host reboots — publish checkpoints before planned reboots (see [restore limits](../operations/backup-and-recovery.md#restore-node-metadata)).
- **Filesystems:** Disk quota enrollment (`nodeResources.disk`) supports XFS, ext4, and tmpfs, not btrfs. Reflink support speeds up template copies independently of disk quotas.
- **Storage:** Writable remote workspace volumes are planned.
- **Failover and fleet operations:** Controller replicas do not automate failover or relocate sandboxes when a worker fails. Mixed-version rolling upgrades and Kubernetes packaging are not included.
- **E2B extensions:** Automatic pause on timeout (`autoPause`) and traffic-triggered wake-up are not implemented (omitting `timeout` on `connect` keeps the existing lease, and data-plane traffic does not wake suspended sandboxes). `getHost` URLs, raw TCP/WebSocket forwarding, signed file URLs, and Code Interpreter are not supported.
- **I/O and write-capacity caps:** Per-sandbox disk I/O bandwidth limits and controller-host write-capacity guards are not included.
- **Application layer:** Multi-tenant accounts, billing, tenant IAM, and workflow orchestration are outside CellGlen's scope.

## Benchmarks and sizing

See [benchmarks and sizing](../operations/benchmarks.md) for measured bare-metal, nested-KVM, and multi-node workloads along with host sizing guidance.

## Handling timeouts and uncertain outcomes

If a request times out or drops its connection, the server may already have started or committed the work:

- **Create intents:** Poll the saved descriptor with `cellglen sandbox intent-get --descriptor ...`.
- **Ordinary create:** Inspect the owning node with `cellglen diagnostics operations --node <id>` or `cellglen diagnostics backlog --node <id>` (`local` on single-host) before retrying; `POST /v2/sandboxes` is not idempotent. (Metadata filtering belongs to `GET /v2/sandboxes`, not diagnostics.)
- **Interrupted cleanup:** Keep the node journal (`stateDir`) and resource ledger (`nodeResources.stateDir`) intact and follow [owned-resource release](../operations/troubleshooting.md#owned-resource-release-after-an-uncertain-operation).
