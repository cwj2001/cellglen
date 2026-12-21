# CellGlen roadmap

<a id="v050-current-release"></a>
<a id="v041-current-release"></a>
<a id="v040-current-release"></a>
<a id="v031-current-release"></a>
<a id="v030-current-release"></a>
<a id="v020-current-release"></a>
<a id="v010-current-release"></a>
<a id="v020-next"></a>

## v0.5.0 (current release)

Building on `v0.4.1`, `v0.5.0` ships air-gapped `virtio-vsock` networking, dual shared read-only drives, in-guest `FICLONE` checkpoints, RL rollout primitives, zero-restart PostgreSQL dynamic cluster node management, `egressbroker` v2, and cluster-ops hardening:

- **Air-gapped `virtio-vsock` fast path**: Pure-deny sandboxes bypass Linux `netns`/`veth`/`tap`/`nf_tables` (`0` netns delta, eliminating `rtnl_lock` contention; `+50.9%` burst create throughput at `c=32`), using Firecracker's per-VM jailed userspace UDS `virtio-vsock` (`guest_cid: 3`) with keep-alive-safe `*net.OpError` wrapping in `envd`.
- **Dual `virtio-blk` shared read-only base drives & custom boot spec**: Shared read-only base slots (`ro0`/`ro1`, `is_read_only: true`, no `discard`) backed by reference-counted `BaseStore` pins plus `ResolveBootSpec` cold-boot fallback for custom `(vcpu, memMiB)` overrides.
- **In-guest `<10 ms` `FICLONE` workspace checkpoints**: Authenticated `/workspace/checkpoints` create/restore/delete over both `envd` and `guestproxy` (P50 `1.87 ms` create / `2.02 ms` restore over public HTTPS).
- **RL & tree-search primitives**: `POST /v2/sandboxes/{id}/checkpoints/step/fork` (`1..64` branches sharing an `S3-FIFO` chunk cache wired directly into Firecracker UFFD paging; partial rollback returns HTTP `500` with surviving branches), `POST /v2/sandboxes/batch`, and end-to-end `deterministic` rollout settings.
- **Zero-restart dynamic node registry & fleet scheduling**: PostgreSQL CAS `RegisteredNode` catalog + `NodeDirectoryWatcher` hot-refreshing both Controllers and standalone `cellglen serve gateway` (including empty bootstrap `nodes: []`), `NodeConditions`, `Taints`/`Tolerations`, opt-in `AIMDWriteGuard`, P2C placement, and CLI `cellglen node {registry,register,label,fence,remove}`.
- **Egress broker v2, `parZstd`, PSI & observability**: Streaming `RedactingReader` (stripping `Accept-Encoding`, scrubbing response headers and split chunks), envelope-sealed dynamic `network.rules` surviving `autoPause`, 1-RPC `RemoteCredentialProvider` with JSON mTLS config & SSRF dialing, configurable `parZstd` workers, 3-tier `PlanRestoreFidelity`, Linux PSI closed-loop reclaim/demotion, Prometheus RED metrics (`GET /v1/diagnostics/red/metrics`), and JSONL `AsyncEventSink`.
- **Cluster-ops hardening**: Reboot-safe empty-custody `runtimeCPU` receipt rebinding, independent per-node jittered observers, background-refreshed managed-template cache + split `WriteGuard`, proportional per-sandbox `forwarding_budget` (`limit/4`, default `16/64`), filter-before-score dynamic directory scheduling, `>= 55%` partition failover circuit breaker, graceful 5 s `node-agent` HTTP shutdown, and offline PG volume lease staging cleanup.

## Previous releases (`v0.1.0` – `v0.4.1`)

- **`v0.4.1`**: Production hardening without Firecracker/kernel upgrades — quiet guest volume unmount (`syncfs`/`umount`/`fstrim`), idempotent restore mounts, `409` step/rewind guard with writable volumes, multi-node PostgreSQL + S3 `ObjectStoreDriver`, Firecracker `virtio-blk` `"discard": true` (`98.8%` reclaimed), `PUT /entropy` + `runtime-sync-v1` clock/entropy/identity resync, `/dev/shm` tmpfs, 30d/48h auto-renewing `egressbroker` CA/leaves, 16-worker pressure-aware balloon reclaim, PostgreSQL HA failover leases, cross-controller `Idempotency-Key`, stateless `create-intents`, TCP `autoPause` auto-wake, automatic `CGUFFD1` companion + S3 GC, and CLI `tcp forward` / `sandbox step|steps|rewind`.
- **`v0.4.0`**: Shipped writable persistent `virtio-blk` workspace volumes (`/v2/volumes`), same-ID in-place `rewind`, Firecracker `virtio-balloon` & dual-watermark `TieredDemoter`, label placement (`nodeSelector`), burst pressure scoring, write-capacity guard, batch `GET /sandboxes/metrics`, fenced dead-node failover + S3 Range GET chunked UFFD restore, authenticated `tcpPorts` raw TCP tunneling, cgroup v2 `io.max` caps, 128-shard locks & timer wheel, streaming Page Cache isolation, phase tracing, and the official Helm chart (`deploy/helm/cellglen/`).
- **`v0.3.1`**: Zero-fork Netlink `netns`/`veth`/`tap0`, zero-commit static host NAT, ultra-light ~20 KiB C `vmm-jailer` (with opt-in `PR_SET_MEMORY_MERGE`), `SQLiteBatcher` WAL group-commit, bounded UFFD epoll multiplexer, `FCSDC1` 64 KiB chunk-indexed zero-disk-write UFFD diffs with `HotChunkHint` prefetch and 64-shard `SharedChunkCache`, and async `POST /v2/sandboxes/{id}/prewarm`.
- **`v0.3.0`**: Shipped `autoPause` & `singleflight` traffic wake-up, opt-in `POST /v3/templates` online OCI/Dockerfile builds & mTLS cluster sync, `getHost` subdomain routing with RFC 6455 WebSockets & `v1_`/`v2_` signed file URLs, `code-interpreter` preset, native Netlink `nf_tables`, slim `envd` readiness/inline network init, and jailed Firecracker UFFD lazy page-in restore.
- **`v0.2.1`**: Fixed high-load guest `envd` pipe-drain cutoff under vCPU preemption, coalesced burst egress-audit probes, added an `UpdateHook`-invalidated paginated catalog index, cut `data-gateway`/`node-agent` hot-path allocations, and parallelized pooled local `FCSDF1` diff hibernation/restore.
- **`v0.2.0`**: Shipped resident `vmm-helper daemon` (`/run/cellglen/vmm-helper.sock`, `0` per-VM helpers, `0` hot-path `sudo`), warm `netns` pool & async teardown, local sparse compressed diff hibernation (`FCSDF1`), incremental S3 checkpoints (`manifest v2`, active pins, `cellglen checkpoint list|delete|gc`), and data-plane hot-path optimizations.
- **`v0.1.0`**: Initial self-hosted Firecracker microVM runtime, single-host SQLite / multi-node PostgreSQL HA clusters, default-deny `nftables` egress, DNS proxy, host-side HTTPS credential broker, and E2B `2.55.0` SDK compatibility. See [CHANGELOG.md](CHANGELOG.md) for full details.

See [project status and limits](docs/reference/limits.md) and the [CLI reference](docs/reference/cli.md) for the complete shipped scope.

## v0.6.0 (zero-downtime ops, burst scale & developer UX)

- **Zero-downtime fleet ops**: Wire staged `CertReloader` / `APIKeySet` into controller, `node-agent`, and `data-gateway` TLS/API-key hot reload; active `node drain --hibernate-remote` with cluster `maxUnavailable` guardrails; W3C `traceparent` / opt-in OTLP tracing; `cluster events` / `node describe`; `/livez` vs `/readyz?verbose`, `cellglen debug bundle`, and read-only node hardware fingerprinting.
- **High-concurrency burst & runtime efficiency**: Controller cross-node backpressure spillover rerouting (with retry-amplification guardrails), optional asynchronous `202 Accepted` declarative create for bulk/RL workloads, Firecracker `v1.19+` upgrade & active `SharedMemfd` zero-disk diff capture, merged single-RTT guest bootstrap RPC, and `perf`-guided jail mount/hot-set `UFFDIO_COPY` optimization.
- **Developer UX & sandbox capabilities**: Per-sandbox dynamic `httpPorts`, official `browser` preset, scoped port capability tokens, CSWSH `Origin` checks, reconnectable PTY sessions, `ExecuteWithLimits` / `?extract=tar`, bounded `beforeSnapshot`/`afterRestore` hooks, per-sandbox scoped S3 access grants, plus out-of-repo RL Python adapters (`OpenEnv` / `verifiers`).

CellGlen stays a MicroVM infrastructure layer: tenant accounts, scoped tenant API keys, quotas, and billing remain in calling platforms, which consume CellGlen's factual metering/audit events and thin plugin hooks.

<a id="v10-production-scale"></a>

## v1.0.0 (production scale & compatibility freeze)

- Mixed-version rolling upgrades and a formal version support policy.
- Live workspace volume attach/detach and optional `virtio-vsock` multi-sandbox shared directory proxy.
- Large-fleet (>50-node) capacity, hot-template pre-distribution, peer chunk caching, and endurance qualification.
- Optional ARM64 execution node support as needed.
