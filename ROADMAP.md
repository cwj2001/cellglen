# CellGlen roadmap

<a id="v041-current-release"></a>
<a id="v040-current-release"></a>
<a id="v031-current-release"></a>
<a id="v030-current-release"></a>
<a id="v020-current-release"></a>
<a id="v010-current-release"></a>
<a id="v020-next"></a>

<a id="v099-current-release"></a>
<a id="v098-current-release"></a>
<a id="v097-current-release"></a>
<a id="v096-current-release"></a>
<a id="v095-current-release"></a>
<a id="v094-current-release"></a>
<a id="v093-current-release"></a>
<a id="v092-current-release"></a>
<a id="v092-planned"></a>
<a id="v091-current-release"></a>
<a id="v091-hardening"></a>
<a id="v090-current-release"></a>
<a id="v080-current-release"></a>
<a id="v071-current-release"></a>
<a id="v070-current-release"></a>

## v0.9.9 — Shipped (2027-01-02): Dirty Fork Recovery, E2B Clients and Guest Limits

- **Stateful workloads:** Restored file-backed local raw forks and reduced time to finish the first tool after wake in the [50-turn Alpine benchmark](docs/operations/benchmarks.md#v099-live-kvm).
- **E2B and templates:** Added application-only tokens, single-hop aliases, an optional Code Interpreter, template inspection, build argument redaction and verified guest PID limits.
- **Deployment and SDK:** Brought standby and memory controls to single-host deployments, added Python spawn clients and automated container, Helm and gated PyPI releases.

See the [release notes](CHANGELOG.md#v099---2027-01-02) and [upgrade guide](docs/operations/upgrades.md#upgrading-from-v098-to-v099).

## v0.9.8 — Shipped (2027-01-02): Performance Hardening, Terminal Failure Visibility & Networked Warm Standby

- **Performance hardening:** Merge RAM parents during hibernation, use `hybrid` UFFD for wake and fork, and parallelize VM teardown. HighMem wake latency changed by `-0.04%` over 50 turns vs. `+32.7%` in `v0.9.6`.
- **Terminal failure visibility:** Inspect `failed` sandboxes and exit details through the native API. Clients receive `410 Gone` when an operation requires a live sandbox.
- **Networked warm standby:** Claim paused VMs for eligible direct-peer `bare` and static `hardened` creates. Hardened standby reduced Ready P50 by `52.1%` in two-node qualification.

See the [release notes](CHANGELOG.md#098---2027-01-02), [project status and limits](docs/reference/limits.md), and [live KVM results](docs/operations/benchmarks.md#v098-live-kvm).

## v0.9.7 — Shipped (2026-12-31): Paused File/Hybrid `base-vsock` Anonymous Warm Standby MVP

- **Opt-in warm starts:** Keep a bounded pool of paused, air-gapped template VMs without assigning sandbox identity or credentials before claim.
- **Foreground work first:** Reserve resources atomically on claim, evict standbys under pressure, and use cold starts for ineligible requests or when no standby is available.
- **Live KVM qualification:** Warm serial Ready P50 was `41.3%` lower than cold, with stateful pause/resume and in-place rewind parity.

See the [release notes](CHANGELOG.md#097---2026-12-31), [project status and limits](docs/reference/limits.md), and [live KVM results](docs/operations/benchmarks.md#v097-live-kvm).

## v0.9.6 — Shipped (2026-12-31): Lean Bare-Metal Wave A

- **Controller efficiency:** Shared PostgreSQL pool sizing and metrics, pool-aware adaptive metadata admission, and background idempotency cleanup.
- **Networked creates:** Refill virgin network namespaces under light load, isolate preparation checks from lifecycle traffic, and write fresh network metadata once without weakening retained-slot rewind pinning.
- **Live KVM evidence:** Created and verified absent `3,970/3,970` admitted sandboxes with `0` orphans. The networked rolling wave sustained `72.08 VMs/s`; five external preparation probes missed their `10 ms` deadline without sandbox failures.

See the [release notes](CHANGELOG.md#096---2026-12-31), [project status and limits](docs/reference/limits.md), and [live KVM results](docs/operations/benchmarks.md#v096-live-kvm).

## v0.9.5 — Shipped (2026-12-31): Cold-Restore Optimization, Guest Containment & Builder Operations

- **Cold-restore startup:** Prevented startup CPU double-charging, tightened monitor polling and checkpoint handoff, and raised the host inotify instance floor.
- **Guest workload containment:** Made `envd` PID 1 with signal-driven orphan reaping and separate fail-closed cgroup v2 budgets for command and PTY workloads.
- **Builder operations:** Added a standalone remote template builder `systemd` profile.
- **Live KVM qualification passed:** Admitted `3,920/3,920` VMs across two heterogeneous nodes. Sync `c=1000` reached `64.7 VMs/s` (`+15.1%` vs. `v0.9.4`), and the guest stayed responsive with its user workload group saturated.

See the [release notes](CHANGELOG.md#095---2026-12-31), [project status and limits](docs/reference/limits.md), and [live KVM results](docs/operations/benchmarks.md#v095-live-kvm).

## v0.9.4 — Shipped (2026-12-31): Cold-Restore Throughput & Tier-2 Credential Substitution

- **Sync `201` cold-restore throughput (Layer 1):** Scaled CPU-cgroup create parallelism, tightened the initial TCP `envd` retry schedule, and enabled a CLI default startup weight of `1000`.
- **Tier-2 credential substitution:** Shipped host-, method-, and path-scoped substitutions across headers, query strings, paths, and structured request bodies without exposing raw credentials to guests. Added wire-form response redaction, rolling-upgrade capability gating, and substitution persistence across pause or hibernate and resume.
- **Live KVM burst qualification passed:** Admitted `3,920/3,920` VMs across two heterogeneous nodes; Sync `c=512` throughput improved `2.41×`, and Async `c=1000` ready P99 fell from `10.04 s` to `4.04 s`.

See the [release notes](CHANGELOG.md#094---2026-12-31), [project status and limits](docs/reference/limits.md), and [live KVM results](docs/operations/benchmarks.md#v094-live-kvm).

## v0.9.3 — Shipped (2026-12-31): Runtime Custody Isolation, Hybrid Density, Helm/Ops Hardening & Zero-Regression Scale

- **Runtime custody & storage correctness:** Isolated single-sandbox `runtimeCPU` unknown-custody fences per sandbox ID with dead-only guarded cleanup (eliminating node-wide `ledger_unavailable` lockouts), extended S3 Checkpoint GC `companionLease` + `If-Match` protection to `archives/` and `specs/`, hardened local/S3 volume deletion, multi-volume rollback, atomic rewind descriptors, and `vmm-helper` `16 s` reconnect and `16`-slot parallel wave orphan sweeping (`3.15×–3.67×` faster).
- **Memory density, control-plane bounds & S3 batch teardown:** Shipped `CELLGLEN_FC_MEM_BACKEND=hybrid` (`-55.8%` host PSS across 64 concurrent `1c/512M` VMs), S3 multi-object batch deletes (`200×+` fewer RPCs on 256 MiB volume teardown), slimmed controller template caches with per-template generation fencing, and bounded off-heap template build log persistence.
- **Kubernetes/Helm & production observability:** Eliminated Helm `readOnlyRootFilesystem` `EROFS` crashes and read-only PostgreSQL `data-gateway` startup crashes, fixed the `egressaudit.Collector` `"allow"` cache leak, added dedicated controller read-only metrics tokens, Helm `node-agent` mTLS `ServiceMonitor`, event-sink webhook auth/CA support, TLS expiry and OOM/WAL/outbox alerts, and `--offline` `upgrade preflight`.
- **Live KVM qualification & heavy regression passed:** Passed `7/7` new-feature qualification tracks (`V1`–`V7`, including `134/134` live kernel `cgroup v2` tests) and `9/9` heavy bare-metal KVM regression & chaos tracks (`>5,000` real microVMs, `0` regressions vs. `v0.9.1`/`v0.9.2`).

See the [release notes](CHANGELOG.md#093---2026-12-31), [project status and limits](docs/reference/limits.md), and [live KVM results](docs/operations/benchmarks.md#v093-live-kvm).

## v0.9.2 — Shipped (2026-12-30): Differentiated Workload QoS, Blast-Radius Hardening & Verified Scale

- **Differentiated workload QoS & durable exit diagnostics:** Shipped dynamic cluster-wide per-template network and disk QoS ceilings with tightening-only per-sandbox create overrides strictly bounded by host security ceilings, host-internal DNS/gateway connection-limit exemption, durable compact post-mortem exit summaries for `/logs` surviving `node-agent` restarts, and unexpected-exit reconciliation covering resident `paused` VMs.
- **Shared-resource blast-radius & timeout hardening:** Bounded guest serial console log growth, isolated helper DNS lookup concurrency and egress authorization hot paths, bounded control-plane/PostgreSQL/S3/failover/reload/TCP-upgrade timeouts, moved egress broker auditing off hot request paths, added hot-reloading OCI registry credentials, artifact-scoped checkpoint staging cleanup, lock-free SharedFS reloads, sparse S3 volume scanning without pre-`HEAD` requests, and SQLite WAL growth telemetry.
- **Authenticated remote Range UFFD, high-concurrency burst placement & hygiene:** Shipped chunk-authenticated `CGUFFD2` remote Range UFFD with lightweight memory-free metadata restores (`0 MiB` full-archive downloads), fixed `capacity-v1` async burst spillover and Linux startup guest-credit accounting (`100%` across `c=64..1000`), and retired unused/demo runtime paths (`-7,266` net LOC).
- **Live KVM qualification passed:** Passed `7/7` release qualification tracks (`Q1`–`Q7`) and `10/10` end-to-end bare-metal KVM benchmark tracks (`T1`–`T10`, including `1,000`-VM observability, `3,920`-VM heterogeneous bursts, `6.01×` remote `CGUFFD2` restore speedup, `29.2×` `ro0` page-cache reduction, and multi-controller self-fencing/failover).

See the [release notes](CHANGELOG.md#092---2026-12-30), [project status and limits](docs/reference/limits.md), and [live KVM results](docs/operations/benchmarks.md#v092-live-kvm).

## v0.9.1 — Shipped (2026-12-29): Host Survival, Resource Isolation & Core-Service Auto-Recovery

- **Host survival & OOM containment:** Contained oversubscribed microVM memory exhaustion inside the delegated workload cgroup (`memory.max`, `memory.oom.group=0`, automatic `Swap=0` `memory.high=max` default), enforced an `oom_score_adj` hierarchy (`-900` core services vs. default `+500` jailed VMMs), enabled physical `MemoryPressure`/`DiskPressure` conditions by default, and shipped an unexpected-exit reconciler that automatically reclaims OOM-killed VMs while preserving `reason=oom_killed` post-mortem diagnostics in `/logs`.
- **Network, disk & saturated-CPU isolation:** Added configurable Firecracker `virtio-net` and `virtio-blk` rate limiters, per-VM `nftables` connection rate/count ceilings with Helm chart schema support, and optional `runtimeCPU.startupWeight` CPU startup boost under host CPU saturation.
- **Core-service automatic crash recovery:** Removed systemd restart burst lockouts (`StartLimitIntervalSec=0`, `RuntimeDirectoryPreserve=yes`, decoupled `Wants=`), added fail-closed `host boot-verify` limit checks, bounded pre-dial helper reconnect backoff, an isolated fast-lane helper liveness probe (`socket-check --ping` + Helm sidecar `livenessProbe`), zero-create `egressAdmissionFence` self-healing, resilient SQLite ledger contention handling, colocated TCP TLS listener supervision, and bounded PostgreSQL startup/migration lock deadlines.
- **Live KVM qualification passed:** Passed `6/6` adversarial limit-break probes (`P1`–`P6`, including `1:4` RAM oversubscription surging `2.41×` host RAM with `0` host daemons killed, `81/81` memcg OOM kills auto-reclaimed, and `100%` innocent sibling/canary survival) and `5/5` real-`systemd` core-service crash-recovery drills (`F1`–`F5`).

See the [release notes](CHANGELOG.md#091---2026-12-29), [project status and limits](docs/reference/limits.md), and [live KVM results](docs/operations/benchmarks.md#v091-live-kvm).

## v0.9.0 — Shipped (2026-12-27): OCI-First Templates, Fleet Scale, Relocatable Failover & Production Hardening

- **OCI-first templates & fleet scale:** Shipped end-to-end pure-Go OCI image pulls, unprivileged ext4 rootfs construction, and a static multi-call guest PID-1 init for distroless images alongside remote KVM builder pools, single-copy LRU template caching, and scaling well beyond the legacy 32-template limit.
- **Relocatable S3 object-volume failover:** Enabled automated dead-node failover for sandboxes with S3 object workspace volumes using coordinated PostgreSQL handoffs, monotonic fencing, freeze-cut volume commits, and verified mount adoption.
- **SharedFS, egress broker & scoped orchestration:** Added confined relative symlinks, per-sandbox subdirectories, same-export multi-mounts, and external quota delegation for SharedFS; extended dynamic egress broker routes to HTTP/2, WebSockets, compressed responses, and multi-placeholder credentials; shipped scoped `SpawnCapability` delegation and opt-in browser preview cookies.
- **Throughput Wave 2, durability & SDK/ops polish:** Shipped UFFD demand-fault prioritization with Range hydration fallback, typed Netlink egress lowering, durable SQLite metering outbox, multi-replica PostgreSQL cluster events, node-indexed checkpoint pins, dynamic policy/secret CLI and live Ed25519 stream key rotation, and native streaming tar downloads plus management primitives in the Python SDK (`0.9.0`).
- **End-to-end production hardening:** Closed all post-`v0.8.0` security, volume custody, runtime, SharedFS, GC, and Helm GA audit gaps across self-fencing, signed identity expiry, full policy rollback, broker redaction, native `envd` volume mounts, and KVM Helm scheduling.

See the [release notes](CHANGELOG.md#090---2026-12-27) and [project status and limits](docs/reference/limits.md).

## v0.8.0 — Shipped (2026-12-26): Production Hardening, Dynamic Fleet Ops & Developer DX

- **P0 production reliability & zero-PG edges:** Shipped end-to-end `409` node self-fencing and `GatewayNodes` route revocation, controller-brokered volume leases revoking direct PostgreSQL access from `node-agent`, signed mTLS node directories removing PostgreSQL from edge `data-gateway`, consolidated PostgreSQL pooling, concurrent S3 Checkpoint GC with lease renewal and HA scheduling, HA `managed_templates` heartbeats and CAS takeover, bounded `Idempotency-Key` retention, `statfs` disk-full guards, `BalloonReclaim` physical feedback, and fence-aware `bootID` reboot self-heal plus `cellglen upgrade preflight`.
- **Dynamic fleet operations & trust rotation:** Split control-plane distribution into monotonic Identity/Topology and Scoped Live Policy streams (canary, LKG validation, offline survival, revision rollback), enabled live L7 `egressBroker` internal HTTPS routes without `vmm-helper` restarts/drains, added dual-CA trust bridging, atomic Vault and dynamic-rules keyring rotation (`/internal/admin/secrets/rewrap`), rotating S3 IAM/STS and multi-host PostgreSQL credentials, first-class `nodeRegistry` CLI/checks, automatic `/v3/templates` catch-up, and read-only hardware scheduling labels.
- **Kubernetes/Helm GA & unified `systemd`:** Completed `deploy/helm/cellglen` `0.8.0` (`hostSocketType: Directory`, native sidecar `vmm-helper`, `preStop` drain waits, `cellglen secret-sync`, optional `cert-manager`, fleet metrics, strict `values.schema.json`) and unified `operations/systemd/render.py` with `cellglen host setup` plus persistent `/etc/sysctl.d/99-cellglen.conf`.
- **Developer DX, SDK & Wave 1 throughput:** Shipped the thin Python SDK (`sdk/python/`), interactive `cellglen sandbox shell`, `sandbox inspect` / bounded VM logs, streaming `file push|pull`, remote `template build --remote|delete`, `node explain`, explicit `cordon`/`evacuate`/`quiesce`, full-option batch creates, measured cgroup v2 `TieredDemoter` eviction, official E2B SDK compatibility fixes, full observability (OTLP, gateway/helper metrics, Grafana dashboards, opt-in cgroup v2 per-sandbox telemetry), Wave 1 cold-create acceleration, and Firecracker `v1.19.x` `SharedMemfd` qualification harness.

See the [release notes](CHANGELOG.md#080---2026-12-26) and [project status and limits](docs/reference/limits.md).

## v0.7.1 — Shipped (2026-12-24): Stabilization, 24h Soak/Chaos & Runtime Configuration

- **P0/P1 correctness and regression coverage:** Fixed the live-caught `runtimeCPU` transient cgroup retire-busy P0 (`7ffb8d14`, preventing permanent `ledger_unavailable` fencing under heavy concurrent teardown). Qualified PostgreSQL and in-memory keyed-create owner binding (`D3+M2`), async queue resource reservation and P2C visibility (`M3`), async `202` metering and `AsyncEventSink.DroppedCount` (`M1`), and off-lock batch commits in `claimQueuedLocked` (`D2`). Covered `/pty` pre-reservation and the three-state replay lifecycle with the `D4` cancellation regression test, and used one `recovery-head` to eliminate quadratic (`O(N²)`) S3 failover scans.
- **Runtime configuration updates:** Removed mutable `operationTimeoutSeconds`, `balloon`, and direct-peer `portMin`/`portMax` from `journalCustody`. Added `controlCIDRs` and tiered, non-draining updates for safe `vmm-helper.json` fields (`SIGHUP` `sharedFS` export reload). Kept `uidBase`, `stateDir`, `networkIPv6`, and ceiling narrowing drain-gated; kept `controlAddresses` numeric-only, with no DNS fallback. Allowed pool shrink and `runtimeCPU` quota updates with zero residents. Added `worker.memBackend` JSON configuration (preserving explicit env overrides), human-readable `Duration` strings on `writeGuard` and `burstPressure`, and `checkpointStore` camelCase aliases (CLI and Helm generators continue to populate `managementBodyTimeoutSeconds`). Kept `file` vs. `uffd` explicit for Linux `< 6.4` safety.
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

CellGlen remains a microVM infrastructure layer. Calling platforms own tenant accounts, scoped tenant API keys, quotas, and billing, using CellGlen's metering and audit events.

<a id="v10-production-scale"></a>

## v1.0.0 — Longer-Term Horizon: Rolling-Upgrade & Production Freeze

`v1.0.0` is not scheduled. Further `v0.9.x` releases will focus on stability, throughput, and sustained production testing before APIs and persisted formats are frozen.

- Qualify mixed-version rolling upgrades and publish a formal version support policy.
- Freeze production APIs, persisted formats and operational defaults only after sustained multi-release stability, large-fleet endurance, failure recovery and rollback qualification.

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
