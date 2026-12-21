# CellGlen roadmap

<a id="v041-current-release"></a>
<a id="v040-current-release"></a>
<a id="v031-current-release"></a>
<a id="v030-current-release"></a>
<a id="v020-current-release"></a>
<a id="v010-current-release"></a>
<a id="v020-next"></a>

<a id="v060-current-release"></a>

## v0.6.0 (current release)

- **High-concurrency burst and backpressure (L1 + L2 + L5-Core):** Sojourn-bounded startup micro-buffer, in-band capacity feedback, cluster-wide randomized P2C, and budgeted spillover only after a confirmed pre-admission refusal. Create concurrency is independent of database write admission. C jailer coverage, private launcher mounts, fresh namespace prewarming, and batched teardown reduce startup contention.
- **Zero-downtime fleet operations and observability:** SIGHUP and periodic TLS/API-key reload, disruption-budgeted active drain and registry-aware uncordon, cluster events, separate liveness and readiness probes, W3C trace propagation, node hardware fingerprints, and redacted debug bundles.
- **Developer UX and guest isolation:** Per-sandbox `httpPorts`, scoped port tokens and browser WebSocket origin checks, reconnectable PTY, bounded command output, safe atomic tar uploads, official `browser` preset, guest snapshot/restore hooks, and prefix-locked S3 presigned grants.

See the [release notes](CHANGELOG.md#060---2026-12-21), [project status and limits](docs/reference/limits.md), and [live KVM benchmark results](docs/operations/benchmarks.md#v060-live-kvm).

<a id="v050-current-release"></a>

## Previous releases (`v0.1.0` – `v0.5.0`)

- **`v0.5.0`**: Air-gapped `virtio-vsock` fast path, dual shared read-only base drives, `<10 ms` in-guest `FICLONE` checkpoints, stepped RL forks with `S3-FIFO`, batch operations and deterministic rollouts, a zero-restart PostgreSQL node registry, `egressbroker` v2, parallel zstd checkpoints, and PSI-driven reclaim and demotion.

- **`v0.4.1`**: Production hardening without Firecracker/kernel upgrades — quiet guest volume unmount (`syncfs`/`umount`/`fstrim`), idempotent restore mounts, `409` step/rewind guard with writable volumes, multi-node PostgreSQL + S3 `ObjectStoreDriver`, Firecracker `virtio-blk` `"discard": true` (`98.8%` reclaimed), `PUT /entropy` + `runtime-sync-v1` clock/entropy/identity resync, `/dev/shm` tmpfs, 30d/48h auto-renewing `egressbroker` CA/leaves, 16-worker pressure-aware balloon reclaim, PostgreSQL HA failover leases, cross-controller `Idempotency-Key`, stateless `create-intents`, TCP `autoPause` auto-wake, automatic `CGUFFD1` companion + S3 GC, and CLI `tcp forward` / `sandbox step|steps|rewind`.
- **`v0.4.0`**: Shipped writable persistent `virtio-blk` workspace volumes (`/v2/volumes`), same-ID in-place `rewind`, Firecracker `virtio-balloon` & dual-watermark `TieredDemoter`, label placement (`nodeSelector`), burst pressure scoring, write-capacity guard, batch `GET /sandboxes/metrics`, fenced dead-node failover + S3 Range GET chunked UFFD restore, authenticated `tcpPorts` raw TCP tunneling, cgroup v2 `io.max` caps, 128-shard locks & timer wheel, streaming Page Cache isolation, phase tracing, and the official Helm chart (`deploy/helm/cellglen/`).
- **`v0.3.1`**: Zero-fork Netlink `netns`/`veth`/`tap0`, zero-commit static host NAT, ultra-light ~20 KiB C `vmm-jailer` (with opt-in `PR_SET_MEMORY_MERGE`), `SQLiteBatcher` WAL group-commit, bounded UFFD epoll multiplexer, `FCSDC1` 64 KiB chunk-indexed zero-disk-write UFFD diffs with `HotChunkHint` prefetch and 64-shard `SharedChunkCache`, and async `POST /v2/sandboxes/{id}/prewarm`.
- **`v0.3.0`**: Shipped `autoPause` & `singleflight` traffic wake-up, opt-in `POST /v3/templates` online OCI/Dockerfile builds & mTLS cluster sync, `getHost` subdomain routing with RFC 6455 WebSockets & `v1_`/`v2_` signed file URLs, `code-interpreter` preset, native Netlink `nf_tables`, slim `envd` readiness/inline network init, and jailed Firecracker UFFD lazy page-in restore.
- **`v0.2.1`**: Fixed high-load guest `envd` pipe-drain cutoff under vCPU preemption, coalesced burst egress-audit probes, added an `UpdateHook`-invalidated paginated catalog index, cut `data-gateway`/`node-agent` hot-path allocations, and parallelized pooled local `FCSDF1` diff hibernation/restore.
- **`v0.2.0`**: Shipped resident `vmm-helper daemon` (`/run/cellglen/vmm-helper.sock`, `0` per-VM helpers, `0` hot-path `sudo`), warm `netns` pool & async teardown, local sparse compressed diff hibernation (`FCSDF1`), incremental S3 checkpoints (`manifest v2`, active pins, `cellglen checkpoint list|delete|gc`), and data-plane hot-path optimizations.
- **`v0.1.0`**: Initial self-hosted Firecracker microVM runtime, single-host SQLite / multi-node PostgreSQL HA clusters, default-deny `nftables` egress, DNS proxy, host-side HTTPS credential broker, and E2B `2.55.0` SDK compatibility. See [CHANGELOG.md](CHANGELOG.md) for full details.

See [project status and limits](docs/reference/limits.md) and the [CLI reference](docs/reference/cli.md) for the complete shipped scope.

<a id="v061-next"></a>

## v0.6.1 (planned: P1 concurrency and runtime)

- **L3-Core — UFFD hot path:** Pin the template hot set, expand the UFFD poller to 32 shards, and wire `HotChunkHint` into the template restore path.
- **L5-Async — declarative creates:** Add durable `202 Accepted` create requests for bulk and RL clients, with wait-on-connect/exec semantics while a sandbox starts.
- **L2-Diet — jail and rewind:** Thin jail mounts and implement same-slot `rewind` that retains the sandbox's `netns`.
- **Snapshot and restore:** Activate Firecracker `v1.19+` `SharedMemfd` diff capture and merge Fork/Restore guest bootstrap into a single RPC.

CellGlen stays a MicroVM infrastructure layer: tenant accounts, scoped tenant API keys, quotas, and billing remain in calling platforms, which consume CellGlen's factual metering/audit events and thin plugin hooks.

<a id="v10-production-scale"></a>

## v1.0.0 (production scale & compatibility freeze)

- Mixed-version rolling upgrades and a formal version support policy.
- Live workspace volume attach/detach and optional `virtio-vsock` multi-sandbox shared directory proxy.
- Large-fleet (>50-node) capacity, hot-template pre-distribution, peer chunk caching, and endurance qualification.
- Optional ARM64 execution node support as needed.
