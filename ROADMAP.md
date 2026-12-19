# CellGlen roadmap

<a id="v020-current-release"></a>
<a id="v010-current-release"></a>
<a id="v020-next"></a>

## v0.2.0 (current release)

Building on the `v0.1.0` Firecracker single-host/PostgreSQL HA baseline, `v0.2.0` ships:

- **Resident `vmm-helper daemon`**: Root Unix socket (`/run/cellglen/vmm-helper.sock`, `SO_PEERCRED` auth, `SCM_RIGHTS` FD passing, live policy/artifact reload, `epoll+pidfd` reaper) eliminating hot-path `sudo` calls.
- **Zero per-VM helper processes**: Direct slot-peer dialing and in-process NFLOG multiplexing over Go's runtime netpoller.
- **Warm netns pool & async teardown**: Fresh, never-reused blank netns pool (`CELLGLEN_VMM_HELPER_WARM_POOL`) and 4-worker `asyncTeardown` with per-slot fencing.
- **Local sparse compressed diff hibernation**: Firecracker dirty-page tracking, `FS_IOC_FIEMAP` rootfs diffing, zstd `FCSDF1` bundles, and exact R1 disk cache quota reclaim.
- **Incremental S3 checkpoints & leased GC**: Auto-published shared `template-<sha256>` base, `manifest v2` (`FCSDF2`) diff archives, zero-base-GET local coalescing, active remote-hibernation pins (`409 Conflict`), `GET/DELETE /v1/checkpoints`, and `cellglen checkpoint list|delete|gc`.
- **Data-plane hot-path optimization**: SQLite `UpdateHook`-invalidated binding cache, off-mutex `timerfd` handling, and `RWMutex` peer slot lookup.

See [project status and limits](docs/reference/limits.md) and the [CLI reference](docs/reference/cli.md) for the complete shipped scope.

## v0.2.1 (current maintenance & high-density polish)

Shipped on top of `v0.2.0`:

- Fixed high-load guest `envd` `500 ms` post-exit pipe-drain cutoff under heavy vCPU contention.
- Coalesced burst egress-audit persistence health probes to eliminate SQLite writer contention during large create bursts.
- Added an `UpdateHook`-invalidated lightweight catalog index with page-only loading for fast paginated `Sandbox.list` on dense fleets.
- Reduced `data-gateway` and `node-agent` per-request allocations and eliminated duplicate inspect / header cloning work.
- Parallelized and pooled local dirty-page `FCSDF1` diff hibernation and restore (`SpeedFastest` multi-core zstd + pipelined SHA-256).

## v0.3.0 (AI agent UX & template loop)

- Automatic pause at lease expiry (`autoPause`) and traffic-triggered wake-up.
- Online OCI/Dockerfile template builds (`POST /v3/templates`) and cluster template distribution.
- `getHost` forwarding (including WebSocket and raw TCP), signed `downloadUrl` / `uploadUrl`, and a Code Interpreter API/preset.
- Universal cold-start and recovery speedups: native netlink replacing `nft` CLI forks in `vmm-helper`, slimmer `envd` startup handshake, and Firecracker UFFD lazy page-in restore.

## v0.4.0 (enterprise storage, fleet autonomy & cloud-native)

- Writable remote workspace volumes with resume and restore reattachment.
- Label-based placement constraints, automated controller/PostgreSQL failover integration, and S3-backed execution-node failover/relocation.
- Optional Kubernetes packaging for controllers, data gateways, and execution nodes.
- Broader Prometheus coverage and alerting, controller-host write-capacity guards, and per-sandbox disk I/O bandwidth caps.
- 100-core bare-metal scaling: sharded node locks, node-wide timer wheel, and SQLite WAL write-transaction reduction.

<a id="v10-production-scale"></a>

## v1.0.0 (production scale & compatibility freeze)

- Mixed-version rolling upgrades and a formal version support policy.
- Live workspace volume attach/detach.
- Large-fleet (>10-node) capacity and endurance qualification.
- Optional ecosystem expansions (`virtio-vsock` data plane and ARM64 execution nodes as needed).
