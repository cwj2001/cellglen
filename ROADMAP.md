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

> **Configuration architecture principle:** Per-node static config files hold **only** host-unique bootstrap, hardware/capacity layout, and root-trust/custody anchors (`id`, `listen`, `stateDir`, `uidBase`/`slots`, local paths/pools, per-host `networkIPv6` prefixes, local `sharedFS`/`secretFile` paths, root CA/signing anchor, initial `controlPlaneUrls` seed, and host egress ceiling). Every cluster-wide topology, peer identity, data-plane policy, and governance/telemetry setting flows dynamically from **signed control-plane snapshots** with zero per-node file edits and zero restarts.

- **Signed control-plane configuration & dynamic fleet operations (priority foundation):**
  - Build a monotonic, expiry-bounded, cryptographically signed control-plane snapshot channel so cluster changes never require per-node static edits or fleet restarts: push live controller membership IPs/CIDRs to root `vmm-helper` for atomic `nftables` protection updates (no DNS fallback); support multi-`controlPlaneUrls` with dynamic controller discovery; decouple `controllerIdentity` from `journalCustody` so controller identity changes never lock `agent.sqlite`; dynamically sync `dataGatewayIdentities` and `metricsIdentity` so scaling gateways or scrapers requires zero `node-agent` restarts; add optional controller-signed mTLS node directory sync so edge `data-gateway` instances need zero PostgreSQL access; and propagate cluster-wide data-plane policies (`sandboxDomain`, `tcpDomain`, `publicAppPorts`, `allowedWebSocketOrigins`, `storageBindings`, and non-secret `egressBroker` route/private-CIDR declarations) from the control plane.
  - Make `nodeRegistry` first-class in `cellglen cluster` and `deploymentcheck` (lifting the static 64-node CLI/checker cap and stopped-controller publish requirement). Automatically catch up `/v3/templates` on node joins/reconnects, prevent offline/fenced nodes from deadlocking template deletion, isolate corrupt static template load failures so one bad template cannot block `node-agent` startup, and project `InitHardware` fingerprints into automatic read-only scheduling labels.
  - Ship the production Helm chart overhaul (`deploy/helm/cellglen`): fix the 4 GiB memory-limit deadlock, `host-systemd` `/etc/cellglen/vmm-helper.json` mount, `sidecar` lock path, controller PVC persistence, and `ServiceMonitor` Bearer/`X-API-KEY` auth, with `v0.5`–`v0.8.0` parity and continuous atomic `cellglen secret-sync` (`O_NOFOLLOW`, `0600`). *(Helm overhaul & `PUT /internal/nodes/{id}/taints` merged.)*
- **Unified config lifecycle, live governance reload, compatibility, and Day-2 tooling:**
  - Establish a single cross-component configuration change matrix (`LIVE` / `RESTART` / `DRAIN` / `MIGRATE`) and preflight: support live reload (via control-plane push or `SIGHUP`) for governance, admission, and observability controls (`writeGuard`, `burstPressure`, `maxConcurrentCreates`, `maxInstances`, `maxAsyncQueued`, timeouts, `startupOverflow`/startup budgets, `balloonReclaim`/`psi`/`tieredDemotion`, `maxConcurrentGuestRequests`, `autoPauseRetentionSeconds`, `phaseTrace`, `otlp`, `eventSink`, and `sandboxMetrics`) while keeping host topology/custody fields in `RESTART`/`DRAIN`.
  - Align direct-peer port updates across `node-agent`, controller, and `cluster join --update`, decouple `runtimeCPU` parent cgroup capacity from per-sandbox quota with drained `ParentLimit` rebind, eliminate `NodePolicy` shadowing of `tieredDemotion`, standardize `managementBodyTimeoutSeconds` and human-readable `Duration` parsing, and fold the remaining runtime env toggles (`CELLGLEN_FC_SHARED_MEMFD`, `CELLGLEN_UFFD_HOTSET`, `CELLGLEN_VMM_HELPER_*`, `CELLGLEN_VMM_JAILER_*`, `CELLGLEN_SECRETS_KEY_FILE`) into JSON config (keeping explicit non-empty env overrides). Expose effective config and admission/custody blockers in diagnostics and `debug bundle`; extend unknown-field tolerance across remaining internal RPCs (including volume RPCs) with an explicit persisted-state compatibility/rollback matrix; unify `operations/systemd/render.py` with `cellglen host setup` (reboot-safe mounts/delegation and `cellglen service reload`); and split `cellglen node drain` into explicit `cordon` / `evacuate` / `quiesce` actions. *(Core custody/port/CPU/duration/dry-run/`service reload` foundations merged.)*
- **Trust, credentials, and runtime:** Add explicit dual-CA trust rotation (hot-reloading `RootCAs`/`ClientCAs` while preserving `joinCASubset` protection on ordinary bundle updates), multi-version keyring rotation for Vault (`secrets.key`) and `dynamicRulesKeyFile`, dynamic S3 credentials (IAM/IRSA/STS) and rotating PostgreSQL credentials with multi-host DSN failover (lifting the single-host `cfg.Fallbacks = nil` restriction), automatic background renewal and guest push (`POST /broker/ca`) for 30-day sandbox `EphemeralCA` roots *(merged)*, volume lease renewal failure alerting/backoff retry and scheduled `SweepOrphanedObjects()` GC *(merged)*, multi-version Firecracker/kernel coexistence (`firecrackerVersions`/`kernelVersions` allowlists) for rolling template upgrades without full-node drains, a thin Python SDK, and Firecracker `v1.19.x` live qualification.
- **Immutable repo and dependency layers:** Reuse the existing `ro1` drive slot for an immutable ext4 layer and use `overlayfs` for sandbox writes (upgrading single `BaseImageSHA256` identity to multi-layer read-only identity across snapshots, failover, and GC). The target is to bypass per-sandbox clone and install, including workflows with a 30–90 s setup budget; this is a planning target, not a benchmark.
- **Full observability suite *(merged)*:** Native OTLP/HTTP trace export, `data-gateway` and `vmm-helper` Prometheus metrics, Grafana dashboards and Prometheus alerts in `deploy/observability/`, `vmm-helper` socket readiness probes, `eventSink` HTTP delivery-failure counters, dedicated metrics scrape capacity isolated from interactive diagnostic slots, and bounded two-tier host cgroup v2 per-sandbox telemetry (off by default, stateless kernel counters, bounded non-blocking queue with drop counter, capped rotating JSONL ring).
- **Large-spec template acceleration *(merged)*:** Extent-aware, parallel chunked integrity digest in `firecracker.template/3` and a parallel, sparse snapshot capture path. Target roughly **40× faster multi-template cold starts** on large, sparse templates; this is a planning target, not a measured result.
- **No-Standby-Pool Cold-Create & Throughput Wave 1 *(merged)*:** Reduced high-concurrency cold-create tail latency and raised sustained throughput without idle microVMs (live KVM A/B verified on `Node-HighMem`: `base-vsock c=64` `+33.0%` throughput / `-43.7%` P99, `netns c=128` `+16.3%` / `-14.0%` P99, `uffd_setup` P95 `6.6×` faster).
- **Workload Lifecycle Correctness & Cross-Feature Contracts *(merged)*:** Lazy SQLite named-step persistence and restart recovery, `POST /v1/checkpoints/{id}/plan` and receiver-side restore fidelity authorization, persisted placement constraints and fork metering across forks/failover, shared read-only async volume reservations, atomic guest `envd` writes, `/workspace/checkpoints` mountpoint symmetry and copy budgets, IPv4/IPv6 slot isolation across both `nftables` and `egressbroker`, and `POST /v2/sandboxes/{id}/ports/{port}/token`.

CellGlen remains a microVM infrastructure layer. Calling platforms own tenant accounts, scoped tenant API keys, quotas, and billing, using CellGlen's metering and audit events.

## v0.9.0 — Throughput Wave 2 & Fleet Scale

- **Throughput Wave 2:** Prioritize demand faults over proactive UFFD reads (startup working-set fault profiling + bounded bulk `UFFDIO_COPY` prefill), compile egress through a typed intermediate representation, and narrow cgroup cleanup proofs without weakening custody.
- **Template scale:** Decouple KVM template builders from execution nodes (`T01`) and remove the 32-template hard cap (`T03`).
- **SharedFS and broker:** Support safe relative symlinks confined to a single export (`V03`). Extend dynamic broker routes to keep-alive, compressed responses, HTTP/2 and WebSockets (`N03`), and bound dynamic-route response redaction so short non-secret headers cannot cause false-positive body redaction. On both static and dynamic routes, let distinct inbound request placeholders select different host-managed credentials for the same sandbox, origin/URL and HTTP method, keeping raw keys out of the guest.
- **Metering & cluster events:** Add a durable `eventSink` outbox for replay after delivery failures or restarts (`O02`) and make `GET /v2/cluster/events` multi-replica consistent (eliminating single-controller in-memory ring pagination skew behind a load balancer).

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
