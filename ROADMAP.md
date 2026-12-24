# CellGlen roadmap

<a id="v041-current-release"></a>
<a id="v040-current-release"></a>
<a id="v031-current-release"></a>
<a id="v030-current-release"></a>
<a id="v020-current-release"></a>
<a id="v010-current-release"></a>
<a id="v020-next"></a>

<a id="v071-current-release"></a>
<a id="v070-current-release"></a>

## v0.7.1 — Shipped (2026-12-24): Stabilization, 24h Soak/Chaos & Day-2 Config Lightening

- **P0/P1 correctness and regression coverage:** Fixed the live-caught `runtimeCPU` transient cgroup retire-busy P0 (`7ffb8d14`, preventing permanent `ledger_unavailable` fencing under heavy concurrent teardown). Qualified PostgreSQL and in-memory keyed-create owner binding (`D3+M2`), async queue resource reservation and P2C visibility (`M3`), async `202` metering and `AsyncEventSink.DroppedCount` (`M1`), and off-lock batch commits in `claimQueuedLocked` (`D2`). Covered `/pty` pre-reservation and the three-state replay lifecycle with the `D4` cancellation regression test, and used one `recovery-head` to eliminate quadratic (`O(N²)`) S3 failover scans.
- **Day-2 custody and config:** Removed mutable `operationTimeoutSeconds`, `balloon`, and direct-peer `portMin`/`portMax` from `journalCustody`. Added `controlCIDRs` and tiered, non-draining updates for safe `vmm-helper.json` fields (`SIGHUP` `sharedFS` export reload). Kept `uidBase`, `stateDir`, `networkIPv6`, and ceiling narrowing drain-gated; kept `controlAddresses` numeric-only, with no DNS fallback. Allowed pool shrink and `runtimeCPU` quota updates with zero residents. Added `worker.memBackend` JSON configuration (preserving explicit env overrides), human-readable `Duration` strings on `writeGuard` and `burstPressure`, and `checkpointStore` camelCase aliases (CLI and Helm generators continue to populate `managementBodyTimeoutSeconds`). Kept `file` vs. `uffd` explicit for Linux `< 6.4` safety.
- **Template and mixed-spec startup:** Preserved sparse extents during template capture (`spec-8c16g` `17 GiB → 393 MiB`), validated multiple templates in parallel at startup (`245 s → 130 s`), and added `runtimeCPU.scaleByVcpu`.
- **Operations documentation:** Published the standalone [observability guide](docs/operations/observability.md) and refreshed `day-two.md`, `upgrades.md`, and `security.md` to current hot-reload and `v0.7.1` persisted-format compatibility rules.
- **Rolling-upgrade wire foundation:** Added unknown-field tolerance on internal Wire RPC observation responses across controller, node-agent, and `envd`, while keeping local configuration parsing strict with `DisallowUnknownFields()`.
- **Release gate passed:** Completed the five-way controlled single-node ablation (`base-vsock c=128` **`65.78 creates/s`**, `0%` volume-slot overhead), passed the full **24-hour multi-node chaos & mixed-spec soak** (~49,000+ microVMs, `41/41` chaos, `46/46` oversub storms, `0` OOM/leaks/errors, `0%` H0→H24 drift), and passed the **1,000-VM mixed-spec RAM cliff (`84.6%`/`86.9%`) + 450-VM simultaneous TTL storm** (`120/120` live demotions, `450/450` reaped, `100%` canary SLA). Performance Gate verdict: proceed directly to `v0.8.0` without a separate concurrency architecture detour.

See the [release notes](CHANGELOG.md#071---2026-12-24), [project status and limits](docs/reference/limits.md), and [live KVM results](docs/operations/benchmarks.md#v071-live-kvm).

## v0.7.0 — Shipped (2026-12-22)

- Live read-write and read-only workspace volume attach/detach without restarting the VM.
- Opt-in multi-sandbox shared directories over `virtio-vsock`, including for air-gapped guests.
- Dynamic direct-peer `HTTPPortPolicy` and native TLS SNI TCP endpoints.
- Firecracker `v1.19+` `SharedMemfd` restore and diff capture are test-verified; live KVM verified fallback on `v1.17.0`. Live `v1.19.x` qualification is planned for `v0.8.0`.

See the [release notes](CHANGELOG.md#070---2026-12-22), [project status and limits](docs/reference/limits.md), and [live KVM results](docs/operations/benchmarks.md#v070-live-kvm).

## v0.8.0 — Immutable Repo Layers & Enterprise Fleet Operations

- **Immutable repo and dependency layers:** Reuse the existing `ro1` drive slot for an immutable ext4 layer and use `overlayfs` for sandbox writes. The target is to bypass per-sandbox clone and install, including workflows with a 30–90 s setup budget; this is a planning target, not a benchmark.
- **Kubernetes and fleet operations:** Fix the Helm chart's real-cluster blockers (4 GiB memory limit vs. 4 GiB reserve deadlock, missing `/etc/cellglen/vmm-helper.json` mount in `host-systemd` mode, writable lock path for `sidecar` mode, persistent controller `dataDir` for template build ownership, and `ServiceMonitor` `X-API-KEY` headers) and bring chart values to `v0.5`–`v0.7` parity with continuous atomic Kubernetes Secret sync preserving `O_NOFOLLOW` and `0600`. Make `nodeRegistry` first-class in `cellglen cluster` and `deploymentcheck`; automatically catch up `/v3/templates` on node joins. Add `PUT /internal/nodes/{id}/taints`, multiple `controlPlaneUrls` with dynamic controller discovery, signed control-plane membership snapshots so root `vmm-helper` updates `nftables` control-plane protection without per-node static edits, optional controller-signed mTLS node directory sync so edge `data-gateway` instances need zero PostgreSQL access, cluster-synced data-plane policies (`dataGatewayIdentities`, `publicAppPorts`, `allowedWebSocketOrigins`, `storageBindings`, and `egressBroker` routes), and automatic read-only scheduling labels from hardware fingerprints.
- **Unified config lifecycle, compatibility, and Day-2 tooling:** Establish a single cross-component configuration change matrix (`LIVE` / `RESTART` / `DRAIN` / `MIGRATE`) and preflight: align direct-peer port updates across `node-agent`, controller, and `cluster join --update`; decouple `runtimeCPU` parent cgroup capacity from per-sandbox quota and allow drained `ParentLimit` rebinding; eliminate `NodePolicy` shadowing of `node-agent.json` `tieredDemotion`; standardize `managementBodyTimeoutSeconds`, human-readable `Duration` parsing, and JSON/env precedence (preventing empty `CELLGLEN_FC_MEM_BACKEND` from overriding JSON and folding remaining env toggles into JSON); expose effective config and admission/custody blockers in diagnostics and `debug bundle`; extend unknown-field tolerance across remaining internal RPCs (including volume RPCs) alongside an explicit persisted-state compatibility/rollback matrix; unify `operations/systemd/render.py` with `cellglen host setup` (reboot-safe mounts/delegation and `cellglen service reload`); and split `cellglen node drain` into explicit `cordon` / `evacuate` / `quiesce` actions.
- **Trust, credentials, and runtime:** Add explicit dual-CA trust rotation (preserving `joinCASubset` protection on ordinary bundle updates), multi-version keyring rotation for Vault and `dynamicRulesKeyFile`, dynamic S3 and PostgreSQL credentials (IAM/IRSA/STS), automatic background renewal and guest push (`POST /broker/ca`) for 30-day sandbox `EphemeralCA` roots (documenting the in-process CA cache boundary for >30-day resident guest processes), volume lease renewal failure alerting/backoff retry and scheduled `SweepOrphanedObjects()` GC, live reload of governance thresholds (while keeping topology fields in `RESTART`/`DRAIN`), multi-version Firecracker/kernel coexistence for rolling template upgrades, a thin Python SDK, and Firecracker `v1.19.x` upgrade qualification.
- **Full observability suite:** Add native OTLP/HTTP trace export, `data-gateway` and `vmm-helper` Prometheus metrics, Grafana dashboards and Prometheus alerts in `deploy/observability/`, `vmm-helper` socket readiness probes, `eventSink` HTTP delivery-failure counters, and dedicated metrics scrape capacity isolated from interactive diagnostic slots. Add in-repo two-tier host cgroup v2 per-sandbox telemetry with four hard bounds: off by default; stateless kernel counters; a bounded, non-blocking queue with a drop counter; and a capped local JSONL ring with rotation.
- **Large-spec template acceleration:** Add an extent-aware, parallel chunked integrity digest in `firecracker.template/3` and a parallel, sparse snapshot capture path. Target roughly **40× faster multi-template cold starts** on large, sparse templates; this is a planning target, not a measured result.
- **No-Standby-Pool Cold-Create & Throughput Wave 1:** Reduce cold-create latency and raise sustained create/delete throughput without keeping idle microVMs. Measure cold and burst workloads separately, including tail latency, memory pressure and cleanup.
- **Workload Lifecycle Correctness & Cross-Feature Contracts:** Recover named steps across agent restarts, plan checkpoint fidelity before restore, and preserve placement, metering and credentials across forks and failover. Align async volume sharing, atomic guest writes, workspace copy budgets, egress isolation and scoped preview access.

CellGlen remains a microVM infrastructure layer. Calling platforms own tenant accounts, scoped tenant API keys, quotas, and billing, using CellGlen's metering and audit events.

## v0.9.0 — Throughput Wave 2 & Fleet Scale

- **Throughput Wave 2:** Prioritize demand faults over proactive UFFD reads, compile egress through a typed intermediate representation, and narrow cgroup cleanup proofs without weakening custody.
- **Template scale:** Decouple KVM template builders from execution nodes (`T01`) and remove the 32-template hard cap (`T03`).
- **SharedFS and broker:** Support safe relative symlinks confined to a single export (`V03`). Extend dynamic broker routes to keep-alive, compressed responses, HTTP/2 and WebSockets (`N03`). On both static and dynamic routes, let distinct inbound request placeholders select different host-managed credentials for the same sandbox, origin/URL and HTTP method. Keep raw keys out of the guest.
- **Metering:** Add a durable event outbox for replay after delivery failures or restarts (`O02`).

<a id="v10-production-scale"></a>

## v1.0.0 — Rolling-Upgrade & Production Freeze

- Qualify mixed-version rolling upgrades and publish a formal version support policy.
- Freeze production APIs, persisted formats and operational defaults after large-fleet endurance, failure recovery and rollback qualification.

<a id="v061-next"></a>
<a id="v061-current-release"></a>
<a id="v060-current-release"></a>
<a id="v050-current-release"></a>

## Previous releases (v0.1.0 – v0.6.1)

- **`v0.6.1`**: Durable opt-in async `202 Accepted` creates with wait-on-connect/exec and keyed replay, UFFD template hot sets, thin jail mounts, same-slot rewind, and single-RPC guest restore bootstrap. See the [release notes](CHANGELOG.md#061---2026-12-22) and [live KVM results](docs/operations/benchmarks.md#v061-live-kvm).

- **`v0.6.0`**: Sojourn-bounded startup buffering, in-band capacity feedback, randomized P2C placement and budgeted spillover, thinner startup and teardown paths, TLS/API-key hot reload, budgeted active drain and uncordon, tracing and diagnostics, reconnectable guest PTY, safe tar uploads, per-sandbox HTTP port and S3 grants, snapshot/restore hooks, and the official `browser` preset. See the [release notes](CHANGELOG.md#060---2026-12-21) and [live KVM results](docs/operations/benchmarks.md#v060-live-kvm).

- **`v0.5.0`**: Air-gapped `virtio-vsock` fast path, dual shared read-only base drives, `<10 ms` in-guest `FICLONE` checkpoints, stepped RL forks with `S3-FIFO`, batch operations and deterministic rollouts, a zero-restart PostgreSQL node registry, `egressbroker` v2, parallel zstd checkpoints, and PSI-driven reclaim and demotion.

- **`v0.4.1`**: Production hardening without Firecracker/kernel upgrades — quiet guest volume unmount (`syncfs`/`umount`/`fstrim`), idempotent restore mounts, `409` step/rewind guard with writable volumes, multi-node PostgreSQL + S3 `ObjectStoreDriver`, Firecracker `virtio-blk` `"discard": true` (`98.8%` reclaimed), `PUT /entropy` + `runtime-sync-v1` clock/entropy/identity resync, `/dev/shm` tmpfs, 30d/48h `egressbroker` CA (auto-renewing leaves + root renewal primitives), 16-worker pressure-aware balloon reclaim, PostgreSQL HA failover leases, cross-controller `Idempotency-Key`, stateless `create-intents`, TCP `autoPause` auto-wake, automatic `CGUFFD1` companion + S3 GC, and CLI `tcp forward` / `sandbox step|steps|rewind`.
- **`v0.4.0`**: Shipped writable persistent `virtio-blk` workspace volumes (`/v2/volumes`), same-ID in-place `rewind`, Firecracker `virtio-balloon` & dual-watermark `TieredDemoter`, label placement (`nodeSelector`), burst pressure scoring, write-capacity guard, batch `GET /sandboxes/metrics`, fenced dead-node failover + S3 Range GET chunked UFFD restore, authenticated `tcpPorts` raw TCP tunneling, cgroup v2 `io.max` caps, 128-shard locks & timer wheel, streaming Page Cache isolation, phase tracing, and the official Helm chart (`deploy/helm/cellglen/`).
- **`v0.3.1`**: Zero-fork Netlink `netns`/`veth`/`tap0`, zero-commit static host NAT, ultra-light ~20 KiB C `vmm-jailer` (with opt-in `PR_SET_MEMORY_MERGE`), `SQLiteBatcher` WAL group-commit, bounded UFFD epoll multiplexer, `FCSDC1` 64 KiB chunk-indexed zero-disk-write UFFD diffs with `HotChunkHint` prefetch and 64-shard `SharedChunkCache`, and async `POST /v2/sandboxes/{id}/prewarm`.
- **`v0.3.0`**: Shipped `autoPause` & `singleflight` traffic wake-up, opt-in `POST /v3/templates` online OCI/Dockerfile builds & mTLS cluster sync, `getHost` subdomain routing with RFC 6455 WebSockets & `v1_`/`v2_` signed file URLs, `code-interpreter` preset, native Netlink `nf_tables`, slim `envd` readiness/inline network init, and jailed Firecracker UFFD lazy page-in restore.
- **`v0.2.1`**: Fixed high-load guest `envd` pipe-drain cutoff under vCPU preemption, coalesced burst egress-audit probes, added an `UpdateHook`-invalidated paginated catalog index, cut `data-gateway`/`node-agent` hot-path allocations, and parallelized pooled local `FCSDF1` diff hibernation/restore.
- **`v0.2.0`**: Shipped resident `vmm-helper daemon` (`/run/cellglen/vmm-helper.sock`, `0` per-VM helpers, `0` hot-path `sudo`), warm `netns` pool & async teardown, local sparse compressed diff hibernation (`FCSDF1`), incremental S3 checkpoints (`manifest v2`, active pins, `cellglen checkpoint list|delete|gc`), and data-plane hot-path optimizations.
- **`v0.1.0`**: Initial self-hosted Firecracker microVM runtime, single-host SQLite / multi-node PostgreSQL HA clusters, default-deny `nftables` egress, DNS proxy, host-side HTTPS credential broker, and E2B `2.55.0` SDK compatibility. See [CHANGELOG.md](CHANGELOG.md) for full details.

See [project status and limits](docs/reference/limits.md) and the [CLI reference](docs/reference/cli.md) for the complete shipped scope.
