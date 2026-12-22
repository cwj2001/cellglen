# CellGlen roadmap

<a id="v041-current-release"></a>
<a id="v040-current-release"></a>
<a id="v031-current-release"></a>
<a id="v030-current-release"></a>
<a id="v020-current-release"></a>
<a id="v010-current-release"></a>
<a id="v020-next"></a>

<a id="v070-current-release"></a>

## v0.7.0 — Shipped (2026-12-22)

- Live read-write and read-only workspace volume attach/detach without restarting the VM.
- Opt-in multi-sandbox shared directories over `virtio-vsock`, including for air-gapped guests.
- Dynamic direct-peer `HTTPPortPolicy` and native TLS SNI TCP endpoints.
- Firecracker `v1.19+` `SharedMemfd` restore and diff capture are test-verified; live KVM verified fallback on `v1.17.0`. Live `v1.19.x` qualification is planned for `v0.8.0`.

See the [release notes](CHANGELOG.md#070---2026-12-22), [project status and limits](docs/reference/limits.md), and [live KVM results](docs/operations/benchmarks.md#v070-live-kvm).

## v0.7.1 — Hard Feature Freeze: Stabilization, 24h Soak/Chaos & Day-2 Config Lightening

- **P0/P1 correctness and regression coverage:** Qualify PostgreSQL and in-memory keyed-create owner binding (`D3+M2`), async queue resource reservation and P2C visibility (`M3`), async `202` metering and `AsyncEventSink.DroppedCount` (`M1`), and off-lock batch commits in `claimQueuedLocked` (`D2`). Cover `/pty` pre-reservation and the three-state replay lifecycle with the `D4` cancellation regression test. Use one `recovery-head` to eliminate quadratic (`O(N²)`) S3 failover scans.
- **Day-2 custody and config:** Remove mutable `operationTimeoutSeconds`, `balloon`, and direct-peer `portMin`/`portMax` from `journalCustody`. Add `controlCIDRs` and tiered, non-draining updates for safe `vmm-helper.json` fields. Keep `uidBase`, `stateDir`, `networkIPv6`, and ceiling narrowing drain-gated; keep `controlAddresses` numeric-only, with no DNS fallback. Allow pool shrink and `runtimeCPU` quota updates with zero residents. Unify runtime JSON switches, support human-readable `Duration` and `checkpointStore` camelCase aliases, and default `managementBodyTimeoutSeconds`. Keep `file` vs. `uffd` explicit for Linux `< 6.4` safety.
- **Rolling-upgrade wire foundation:** Tolerate unknown fields in internal Wire RPC responses across controller, node-agent, and `envd`, with explicit capability negotiation. Keep local configuration parsing strict with `DisallowUnknownFields()`.
- **Release gate:** Run a five-way controlled `netns` `c=128` ablation and pass a full **24-hour mixed soak and multi-node chaos** qualification before opening `v0.8.0` feature work.

## v0.8.0 — Immutable Repo Layers & Enterprise Fleet Operations

- **Immutable repo and dependency layers:** Reuse the existing `ro1` drive slot for an immutable ext4 layer and use `overlayfs` for sandbox writes. The target is to bypass per-sandbox clone and install, including workflows with a 30–90 s setup budget; this is a planning target, not a benchmark.
- **Kubernetes and fleet operations:** Bring the Helm chart to `v0.5`–`v0.7` parity. Continuously and atomically sync Kubernetes Secrets while preserving `O_NOFOLLOW` and `0600`. Make `nodeRegistry` first-class in `cellglen cluster` and `deploymentcheck`; automatically catch up `/v3/templates` on node joins. Add `PUT /internal/nodes/{id}/taints`, multiple `controlPlaneUrls`, and automatic read-only scheduling labels from hardware fingerprints.
- **Trust, credentials, and runtime:** Add dual-CA trust rotation, dynamic S3 and PostgreSQL credentials (IAM/IRSA/STS), live reload of governance thresholds, a thin Python SDK, and Firecracker `v1.19.x` upgrade qualification.

CellGlen remains a microVM infrastructure layer. Calling platforms own tenant accounts, scoped tenant API keys, quotas, and billing, using CellGlen's metering and audit events.

<a id="v10-production-scale"></a>

## v1.0.0 — Rolling-Upgrade & Production Freeze

- Qualify mixed-version rolling upgrades and publish a formal version support policy.
- Qualify large fleets (>50 nodes), hot-template pre-distribution, peer chunk caching, and endurance.
- Consider optional ARM64 execution nodes as needed.

<a id="v061-next"></a>
<a id="v061-current-release"></a>
<a id="v060-current-release"></a>
<a id="v050-current-release"></a>

## Previous releases (v0.1.0 – v0.6.1)

- **`v0.6.1`**: Durable opt-in async `202 Accepted` creates with wait-on-connect/exec and keyed replay, UFFD template hot sets, thin jail mounts, same-slot rewind, and single-RPC guest restore bootstrap. See the [release notes](CHANGELOG.md#061---2026-12-22) and [live KVM results](docs/operations/benchmarks.md#v061-live-kvm).

- **`v0.6.0`**: Sojourn-bounded startup buffering, in-band capacity feedback, randomized P2C placement and budgeted spillover, thinner startup and teardown paths, TLS/API-key hot reload, budgeted active drain and uncordon, tracing and diagnostics, reconnectable guest PTY, safe tar uploads, per-sandbox HTTP port and S3 grants, snapshot/restore hooks, and the official `browser` preset. See the [release notes](CHANGELOG.md#060---2026-12-21) and [live KVM results](docs/operations/benchmarks.md#v060-live-kvm).

- **`v0.5.0`**: Air-gapped `virtio-vsock` fast path, dual shared read-only base drives, `<10 ms` in-guest `FICLONE` checkpoints, stepped RL forks with `S3-FIFO`, batch operations and deterministic rollouts, a zero-restart PostgreSQL node registry, `egressbroker` v2, parallel zstd checkpoints, and PSI-driven reclaim and demotion.

- **`v0.4.1`**: Production hardening without Firecracker/kernel upgrades — quiet guest volume unmount (`syncfs`/`umount`/`fstrim`), idempotent restore mounts, `409` step/rewind guard with writable volumes, multi-node PostgreSQL + S3 `ObjectStoreDriver`, Firecracker `virtio-blk` `"discard": true` (`98.8%` reclaimed), `PUT /entropy` + `runtime-sync-v1` clock/entropy/identity resync, `/dev/shm` tmpfs, 30d/48h auto-renewing `egressbroker` CA/leaves, 16-worker pressure-aware balloon reclaim, PostgreSQL HA failover leases, cross-controller `Idempotency-Key`, stateless `create-intents`, TCP `autoPause` auto-wake, automatic `CGUFFD1` companion + S3 GC, and CLI `tcp forward` / `sandbox step|steps|rewind`.
- **`v0.4.0`**: Shipped writable persistent `virtio-blk` workspace volumes (`/v2/volumes`), same-ID in-place `rewind`, Firecracker `virtio-balloon` & dual-watermark `TieredDemoter`, label placement (`nodeSelector`), burst pressure scoring, write-capacity guard, batch `GET /sandboxes/metrics`, fenced dead-node failover + S3 Range GET chunked UFFD restore, authenticated `tcpPorts` raw TCP tunneling, cgroup v2 `io.max` caps, 128-shard locks & timer wheel, streaming Page Cache isolation, phase tracing, and the official Helm chart (`deploy/helm/cellglen/`).
- **`v0.3.1`**: Zero-fork Netlink `netns`/`veth`/`tap0`, zero-commit static host NAT, ultra-light ~20 KiB C `vmm-jailer` (with opt-in `PR_SET_MEMORY_MERGE`), `SQLiteBatcher` WAL group-commit, bounded UFFD epoll multiplexer, `FCSDC1` 64 KiB chunk-indexed zero-disk-write UFFD diffs with `HotChunkHint` prefetch and 64-shard `SharedChunkCache`, and async `POST /v2/sandboxes/{id}/prewarm`.
- **`v0.3.0`**: Shipped `autoPause` & `singleflight` traffic wake-up, opt-in `POST /v3/templates` online OCI/Dockerfile builds & mTLS cluster sync, `getHost` subdomain routing with RFC 6455 WebSockets & `v1_`/`v2_` signed file URLs, `code-interpreter` preset, native Netlink `nf_tables`, slim `envd` readiness/inline network init, and jailed Firecracker UFFD lazy page-in restore.
- **`v0.2.1`**: Fixed high-load guest `envd` pipe-drain cutoff under vCPU preemption, coalesced burst egress-audit probes, added an `UpdateHook`-invalidated paginated catalog index, cut `data-gateway`/`node-agent` hot-path allocations, and parallelized pooled local `FCSDF1` diff hibernation/restore.
- **`v0.2.0`**: Shipped resident `vmm-helper daemon` (`/run/cellglen/vmm-helper.sock`, `0` per-VM helpers, `0` hot-path `sudo`), warm `netns` pool & async teardown, local sparse compressed diff hibernation (`FCSDF1`), incremental S3 checkpoints (`manifest v2`, active pins, `cellglen checkpoint list|delete|gc`), and data-plane hot-path optimizations.
- **`v0.1.0`**: Initial self-hosted Firecracker microVM runtime, single-host SQLite / multi-node PostgreSQL HA clusters, default-deny `nftables` egress, DNS proxy, host-side HTTPS credential broker, and E2B `2.55.0` SDK compatibility. See [CHANGELOG.md](CHANGELOG.md) for full details.

See [project status and limits](docs/reference/limits.md) and the [CLI reference](docs/reference/cli.md) for the complete shipped scope.
