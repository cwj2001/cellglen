# CellGlen roadmap

<a id="v031-current-release"></a>
<a id="v030-current-release"></a>
<a id="v020-current-release"></a>
<a id="v010-current-release"></a>
<a id="v020-next"></a>

## v0.3.1 (current release)

Building on `v0.3.0`, `v0.3.1` eliminates the remaining hot-path subprocess forks, SQLite commit bottlenecks, and full-overlay decompression writes for high-concurrency creates and stateful agent wakes:

- **Zero-fork Netlink & ultra-light C `vmm-jailer`**: Pure-Go Netlink `netns`/`veth`/`tap0`, zero-commit static host NAT, RTNETLINK host IP cache, zero-fork `FICLONE`, and a ~20 KiB C `vmm-jailer` (`CELLGLEN_VMM_JAILER_MEMORY_MERGE` opt-in for Linux 6.4+ KSM).
- **WAL group-commit & bounded UFFD multiplexing**: `SQLiteBatcher` (`_synchronous=FULL` with `SAVEPOINT` isolation and non-starving leader handoff), lock-free sampling, pre-admission startup gating, shared `<= 8`-shard UFFD epoll multiplexer, and 0-wakeup idle NFLOG netpoller.
- **Chunk-indexed zero-disk-write UFFD (`FCSDC1`) & speculative `/prewarm`**: 64 KiB chunk-indexed compressed diffs (`0 B` expanded RAM disk write), `HotChunkHint` hot-front layout & preemptive prefetch, multi-layer `LayeredChunkUFFDBacking` + 64-shard SHA-256 `SharedChunkCache`, atomic `UFFDStats`, and async `POST /v2/sandboxes/{id}/prewarm`.

## Previous releases (`v0.1.0` – `v0.3.0`)

- **`v0.3.0`**: Shipped `autoPause` & `singleflight` traffic wake-up, opt-in `POST /v3/templates` online OCI/Dockerfile builds & mTLS cluster sync, `getHost` subdomain routing with RFC 6455 WebSockets & `v1_`/`v2_` signed file URLs, `code-interpreter` preset, native Netlink `nf_tables`, slim `envd` readiness/inline network init, and jailed Firecracker UFFD lazy page-in restore.
- **`v0.2.1`**: Fixed high-load guest `envd` pipe-drain cutoff under vCPU preemption, coalesced burst egress-audit probes, added an `UpdateHook`-invalidated paginated catalog index, cut `data-gateway`/`node-agent` hot-path allocations, and parallelized pooled local `FCSDF1` diff hibernation/restore.
- **`v0.2.0`**: Shipped resident `vmm-helper daemon` (`/run/cellglen/vmm-helper.sock`, `0` per-VM helpers, `0` hot-path `sudo`), warm `netns` pool & async teardown, local sparse compressed diff hibernation (`FCSDF1`), incremental S3 checkpoints (`manifest v2`, active pins, `cellglen checkpoint list|delete|gc`), and data-plane hot-path optimizations.
- **`v0.1.0`**: Initial self-hosted Firecracker microVM runtime, single-host SQLite / multi-node PostgreSQL HA clusters, default-deny `nftables` egress, DNS proxy, host-side HTTPS credential broker, and E2B `2.55.0` SDK compatibility. See [CHANGELOG.md](CHANGELOG.md) for full details.

See [project status and limits](docs/reference/limits.md) and the [CLI reference](docs/reference/cli.md) for the complete shipped scope.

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
