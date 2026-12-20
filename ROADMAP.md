# CellGlen roadmap

<a id="v040-current-release"></a>
<a id="v031-current-release"></a>
<a id="v030-current-release"></a>
<a id="v020-current-release"></a>
<a id="v010-current-release"></a>
<a id="v020-next"></a>

## v0.4.0 (current release)

Building on `v0.3.1`, `v0.4.0` ships enterprise persistent storage, dynamic memory management, fleet autonomy, cloud-native packaging, and 100-core scaling primitives:

- **Writable persistent workspace volumes**: Host-side staged `LocalDriver` / chunked S3 `ObjectStoreDriver` with `If-Match` ETag CAS, strict single-writer `FenceToken` leases, multi-volume `virtio-blk` attachment (up to 8 volumes/sandbox), `/v2/volumes` API, and `cellglen volumes` CLI.
- **Same-ID in-place step rollback**: Bounded named step checkpoints (`POST /v2/sandboxes/{id}/checkpoints/step`, `GET .../steps`, `POST .../rewind`) preserving sandbox identity, access token, and lease across rewind.
- **Dynamic memory management**: Firecracker `virtio-balloon` (`deflate_on_oom: true`) reclaim controller and dual-watermark adaptive tiered demotion (`ready -> paused -> hibernated -> remote-hibernated`).
- **Fleet scheduling, failover & raw TCP**: Label placement (`nodeSelector`), burst create pressure scoring, write-capacity guard, batch `GET /sandboxes/metrics`, fenced dead-node failover with S3 Range GET chunked UFFD remote restore, and authenticated `tcpPorts` raw TCP tunneling.
- **Storage isolation, observability, scale & Kubernetes packaging**: Cgroup v2 `io.max` disk throttling, 128-shard padded sandbox locks & hierarchical timer wheel, one-shot `sync_file_range + FADV_DONTNEED` streaming Page Cache isolation, opt-in microsecond phase tracing, and the official Helm chart (`deploy/helm/cellglen/`).

## Previous releases (`v0.1.0` – `v0.3.1`)

- **`v0.3.1`**: Zero-fork Netlink `netns`/`veth`/`tap0`, zero-commit static host NAT, ultra-light ~20 KiB C `vmm-jailer` (with opt-in `PR_SET_MEMORY_MERGE`), `SQLiteBatcher` WAL group-commit, bounded UFFD epoll multiplexer, `FCSDC1` 64 KiB chunk-indexed zero-disk-write UFFD diffs with `HotChunkHint` prefetch and 64-shard `SharedChunkCache`, and async `POST /v2/sandboxes/{id}/prewarm`.
- **`v0.3.0`**: Shipped `autoPause` & `singleflight` traffic wake-up, opt-in `POST /v3/templates` online OCI/Dockerfile builds & mTLS cluster sync, `getHost` subdomain routing with RFC 6455 WebSockets & `v1_`/`v2_` signed file URLs, `code-interpreter` preset, native Netlink `nf_tables`, slim `envd` readiness/inline network init, and jailed Firecracker UFFD lazy page-in restore.
- **`v0.2.1`**: Fixed high-load guest `envd` pipe-drain cutoff under vCPU preemption, coalesced burst egress-audit probes, added an `UpdateHook`-invalidated paginated catalog index, cut `data-gateway`/`node-agent` hot-path allocations, and parallelized pooled local `FCSDF1` diff hibernation/restore.
- **`v0.2.0`**: Shipped resident `vmm-helper daemon` (`/run/cellglen/vmm-helper.sock`, `0` per-VM helpers, `0` hot-path `sudo`), warm `netns` pool & async teardown, local sparse compressed diff hibernation (`FCSDF1`), incremental S3 checkpoints (`manifest v2`, active pins, `cellglen checkpoint list|delete|gc`), and data-plane hot-path optimizations.
- **`v0.1.0`**: Initial self-hosted Firecracker microVM runtime, single-host SQLite / multi-node PostgreSQL HA clusters, default-deny `nftables` egress, DNS proxy, host-side HTTPS credential broker, and E2B `2.55.0` SDK compatibility. See [CHANGELOG.md](CHANGELOG.md) for full details.

See [project status and limits](docs/reference/limits.md) and the [CLI reference](docs/reference/cli.md) for the complete shipped scope.

## v0.4.1 (production hardening & zero-upgrade wins)

Stop-bleed hardening on top of `v0.4.0`, with no Firecracker or guest kernel upgrade:

- **Volumes**: Quiet guest unmount (`syncfs`/`umount`/`fstrim`), idempotent mount on restore, step/rewind refusal (`409`) while writable volumes are attached, and multi-node PostgreSQL + S3 `ObjectStoreDriver` volume metadata.
- **Clone and resume identity**: Snapshot clone entropy reseed (`PUT /entropy`), clock + entropy + identity sync on resume/wake, and `egressbroker` CA/leaf renewal past 48 hours.
- **Guest and memory**: `/dev/shm` tmpfs, Firecracker `v1.17.0` `virtio-blk` `discard: true`, and concurrent pressure-aware `virtio-balloon` reclaim.
- **Cluster and data plane**: PostgreSQL HA failover leases, pooled mTLS connections in `rewind_proxy`, `Idempotency-Key` on `POST /sandboxes` (in-memory single-host and PostgreSQL cross-controller HA), stateless `POST /v1/create-intents` (`storageMode: "none"`), raw TCP auto-wake for `autoPause` sandboxes, and streaming `CGUFFD1` companion generation with S3 GC.
- **CLI**: `cellglen tcp forward` (local listener or `--stdio`, e.g. SSH `ProxyCommand`) and `cellglen sandbox step|steps|rewind`.

## v0.5.0 (storage, air-gapped vsock, dynamic fleet ops, RL tree-search & broker v2)

- Dual `virtio-block` content-addressed shared read-only OS base + template delta disk (zero-`ublk` multi-template storage deduplication and cross-template host page-cache sharing on Linux 5.14+) plus runtime multi-spec selection (shared-base snapshot variants + cold-boot fallback).
- Air-gapped (`egress: deny`) `virtio-vsock` no-netns fast path bypassing kernel `rtnl_lock` for offline workloads.
- Dynamic zero-restart cluster node management: PostgreSQL-backed operator-authenticated node registry (zero node self-registration), live `nodeLabels` / `Taints` (`NoSchedule`) updates, dynamic fencing API (`POST /internal/nodes/{id}/fence`), multi-dimensional `NodeConditions` (`MemoryPressure`/`DiskPressure`/`KVMUnavailable`), and automatic Controller/Gateway directory refresh.
- Firecracker `v1.19+` upgrade (resolving paused-restore `#6562`/`#6563` and vsock fixes), zero-disk-write diff/step capture via `SharedMemfd` (note: cross-VM read-only page sharing remains `File` `MAP_PRIVATE` or Linux 6.4+ `PR_SET_MEMORY_MERGE`), and 3-tier snapshot fidelity fallback (`MEMORY`/`ROOTFS`/`VOLUMES`).
- Linux PSI (`memory.pressure`/`io.pressure`) closed-loop reclaim & demotion, AIMD write-capacity control, template-affinity P2C scheduling, parallel-frame `parZstd`, and scan-resistant `S3-FIFO` chunk caching.
- Agentic RL post-training primitives: `fork-from-step` (sharing `SharedChunkCache`), batch sandbox operations, deterministic rollouts, optional in-guest `reflink` workspace file checkpoints, plus out-of-repo Python adapters (`OpenEnv` / `verifiers`).
- `egressbroker` v2 (`CredentialProvider` 1-RPC plugin hook, streaming secret redaction, envelope-encrypted dynamic `network.rules`), async metering/audit event sinks, and Prometheus RED latency histograms & subsystem metrics.

## v0.6.0 (zero-downtime ops & developer UX)

- Zero-restart TLS/mTLS certificate and API-key hot reload, active `node drain --hibernate-remote` with cluster `maxUnavailable` guardrails, W3C `traceparent` / opt-in OTLP tracing, and `cluster events` / `node describe` views.
- Per-sandbox dynamic `httpPorts`, official `browser` preset, scoped port capability tokens, CSWSH `Origin` checks, reconnectable PTY sessions, `ExecuteWithLimits` / `?extract=tar`, bounded `beforeSnapshot`/`afterRestore` hooks, and per-sandbox scoped S3 access grants.

CellGlen stays a MicroVM infrastructure layer: tenant accounts, scoped tenant API keys, quotas, and billing remain in calling platforms, which consume CellGlen's factual metering/audit events and thin plugin hooks.

<a id="v10-production-scale"></a>

## v1.0.0 (production scale & compatibility freeze)

- Mixed-version rolling upgrades and a formal version support policy.
- Live workspace volume attach/detach and optional `virtio-vsock` multi-sandbox shared directory proxy.
- Large-fleet (>50-node) capacity, hot-template pre-distribution, peer chunk caching, and endurance qualification.
- Optional ARM64 execution node support as needed.
