# Changelog

All notable changes to CellGlen are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Further release plans are tracked in [ROADMAP.md](ROADMAP.md).

## [v0.9.9] - 2027-01-02

### Performance (Track A, [#86](https://github.com/cwj2001/cellglen/pull/86))

- Restored file-backed `MAP_PRIVATE` for local raw snapshot forks under `hybrid`, fixing the 2.37× dirty-fork regression. On the [same Alpine rootfs](docs/operations/benchmarks.md#v099-live-kvm), 16-way dirty fork branch P50 fell from `7,496 ms` to `3,385 ms` (about `-54.9%`).
- Snapshot capture probes three slices for zstd compressibility and verifies carried chunks in parallel. Page-cache retention is scoped to `256 MiB` with at least `2 GiB` available. `SharedChunkCache` excludes raw chunks and evicts streams.
- Added `FADV_WILLNEED`, `256 KiB` UFFD demand-copy batches and a non-blocking asynchronous UFFD prefill ring. Over 50 dirty hibernation turns on Alpine, Wake + Tool P50 fell `261 ms` (`-14.8%`), mostly in tool execution, not wake alone. The separate Debian run took `164.2 s` for 50 turns.

### E2B ecosystem and optional Code Interpreter (Track B, [#89](https://github.com/cwj2001/cellglen/pull/89))

- The node verifies HMAC-SHA256 `trafficAccessToken` credentials for declared application HTTP ports. `envd` (`49983`) rejects `E2b-Traffic-Access-Token` with `401` even alongside a valid master token. The proxy strips credentials from headers and trailers; the CLI and SDK redact tokens.
- User-facing `templateAliases` resolve in one hop, reload on `SIGHUP` and include a `code-interpreter-v1` → `code-interpreter` fallback. Added `POST /sandboxes/{id}/connect` and `POST /sandboxes/{id}/resume`. `PUT /sandboxes/{id}/network` accepts camelCase and snake_case.
- Configure clients with `cellglen env` and `cellglen ca`. The optional `code-interpreter` preset runs a hardened, standard-library-only server on `49999` in `ApplicationMode`, outside `envd`. It adds no trusted code to minimal `base`, `python`, `node`, `browser` or `vsock` templates.
- CI exercises three runnable [examples](examples/) with locked dependencies: `e2b-code-interpreter`, `smolagents` and `langgraph`.

### Template provenance and guest PID limits (Track C, [#87](https://github.com/cwj2001/cellglen/pull/87))

- Scrubbed `BuildArgs` from storage, diagnostics and build logs. For builds with arguments, legacy logs without `buildArgsRedacted` are withheld. Startup scrubs legacy records in one batched pass without changing schema versions (PostgreSQL v7, SQLite v4).
- Added `baseImage`, `preset`, `dockerfile` and `dockerfileSHA256` provenance without loading Dockerfile bodies into list results. Inspect details via `GET /v3/templates/{id}`, `cellglen template inspect` or the Python SDK's `inspect_template` and `TemplateInfo`.
- Set `worker.workloadPidsMax` to `0` (automatic) or `32..1048576`. Explicit limits fail closed unless `envd` verifies kernel budgets and returns `X-Envd-Workload-Pids-Max: applied-v1`. Failed `/init` rolls back the limits. Live KVM verified a `256` budget split into `170` user and `86` PTY tasks. Journal custody omits the setting for downgrade compatibility.

### Single-host parity, Python SDK and release packaging (Track D, [#85](https://github.com/cwj2001/cellglen/pull/85))

- Embedded `localNodeConfig()` now honors `standbyPool`, `enableRangeUffdRestore`, `tieredDemotion` and `balloonReclaim`, with matching Helm configuration, `SIGHUP` reload support and shutdown drain. Local builds support `cellglen template build --vsock`.
- The Python SDK adds `SpawnClient`, `AsyncSpawnClient`, `PartialForkError` and PyPI metadata.
- `deploy/docker/Dockerfile` supports UIDs `10001` and `10002` with `readOnlyRootFilesystem`. Release jobs publish the GHCR container image and Helm OCI chart, with a separate gated PyPI job. CI checks documentation, chart and SDK versions with `scripts/check-versions.py`.

See [upgrade and stopped rollback instructions](docs/operations/upgrades.md#upgrading-from-v098-to-v099).

## [0.9.8] - 2027-01-02

CellGlen `v0.9.8` extends warm standby to networked sandboxes, makes terminal failures visible to native clients, and reduces wake latency across repeated hibernations.

### Added

- **Terminal failure visibility ([PR #81](https://github.com/cwj2001/cellglen/pull/81)):** Native `GET /v2/sandboxes/{id}` reports `state: "failed"` with `errorCode` and structured `exit` details when available. Use `?state=failed` to list failures or `?includeTerminal=true` to include them alongside live sandboxes. Legacy `GET /sandboxes/{id}` returns `404` after abnormal runtime termination; asynchronous startup failures remain visible for readiness polling.
- **Failure handling:** New lifecycle mutations, connect, and exec requests against failed sandboxes return `410 Gone` (Python SDK: `GoneError`). `DELETE` dismisses the record without immediately removing the exit evidence from `/logs`.
- **Networked warm standby ([PR #82](https://github.com/cwj2001/cellglen/pull/82)):** Eligible direct-peer `bare` and static `hardened` creates can claim paused, default-deny VMs. Live `PUT /network` updates advance the policy generation without interrupting auditing. Bursts spill over to cold starts when the pool runs out, and foreground pressure evicts idle standbys. Helm values and schema expose `nodeAgent.config.standbyPool`, disabled by default.

### Changed

- **Hibernation and fork ([PR #80](https://github.com/cwj2001/cellglen/pull/80)):** `capture-copy` combines capture and copy in one execution; `adopt --ephemeral` applies only to temporary staging. Merging `FCSDC1` RAM parents in memory and routing hibernation restores and forks through `hybrid` UFFD eliminated the upward wake-latency drift in the 50-turn benchmark.
- **Host performance:** `teardownVM` runs independent cleanup steps in parallel after VM exit. The `jailNS` launcher scales with concurrency, and cgroup v2 `cpu.max.burst` caps CPU bursts.

### Fixed

- **Interrupted helper polls ([PR #83](https://github.com/cwj2001/cellglen/pull/83)):** `vmm-helper` bounds `EINTR` retries in `pollImmediateWith` and rechecks `ctx.Err()` so interrupted polls do not fail healthy connections or mask cancellation.
- **Cgroup retirement and qualification:** `runtimeCPUProcessCount` counts a canonical `"0"` in `cgroup.procs` as occupied so retirement retries rather than fencing node admission. `retirementPopulated` rejects `frozen > 1`. The OOM qualification helper verifies `PF_KTHREAD` before accepting a KVM worker.

### Live KVM qualification and benchmarks

The [two-node qualification and single-host benchmarks](docs/operations/benchmarks.md#v098-live-kvm) used separate release candidates. The two-node run verified `168/168` sandboxes absent (`passed_with_skips`); hardened standby reduced Ready P50 from `310.2 ms` to `148.5 ms` (`-52.1%`). All `7/7` Compute and `4/4` HighMem `agent-sandbox-bench` suites passed same-host validation with no residue. HighMem 50-turn Wake P50 fell `25.6%` vs. `v0.9.6`.

## [0.9.7] - 2026-12-31

CellGlen `v0.9.7` adds an opt-in local pool of paused Firecracker standbys so eligible fresh creates can skip cold startup. See the [configuration reference](docs/reference/configuration.md#local-warm-standby-pool).

### Added

- **Paused template preparation ([PR #76](https://github.com/cwj2001/cellglen/pull/76)):** `vmm-helper boot --mode standby` prepares a paused VM. The helper verifies the binary stamp and reports execution disposition via `executionStarted` and `standbyState` in `vmm-helper list`, failing closed when disposition is uncertain. `claim-resume` consumes the standby before resume; pre-resume rejection requires strict `ClaimRejectionProof`.
- **Local warm standby pool ([PR #78](https://github.com/cwj2001/cellglen/pull/78)):** `standbyPool` defaults to `enabled: false` and changes require a restart. It keeps a bounded set of resident, pristine, air-gapped `base-vsock` standbys on the `file` and `hybrid` memory backends. `TryReserveStandby` reserves capacity atomically when taking a standby; after that point, only a proven `ClaimRejected` permits cold fallback.
- **Capacity and pressure handling:** `NodeResources` computes advisory capacity using `evictableStandbys`; `drainLocked()` and `Status()` use raw capacity. Single-flight `EvictFor` protects the proactive reserve and foreground profile and responds to the FIFO head's eviction signal. Foreground work can preempt asynchronous refill; cancellation cooperates with the spawn acknowledgement. Ballooning and tiered demotion reclaim standby capacity first using monotonic observation freshness.
- **Recovery and visibility:** Bounded fence reconciliation settles only proven-dead runs. Shutdown and self-fencing drain with a fresh context. The node agent exports seven bounded `cellglen_standby_*` metric families and a `create/standby_claim` phase trace span.

### Changed

- **Native Firecracker run identity ([PR #77](https://github.com/cwj2001/cellglen/pull/77)):** Decouple native run IDs from sandbox IDs. `native_owner:*` and `native_binding:*` record a six-state lifecycle in `resources.sqlite` metadata without SQLite DDL changes. `ClaimStandby` transfers custody atomically without violating foreign keys and relocates the in-memory `runtimeCPU` placement.
- **Restore and live-volume ownership:** `RestoreStepInPlace` preserves aliases and `RetireOrphanAlias` retires orphaned aliases. Aliased physical runs stage live volumes under `staged-volumes/<nativeID>/`; retained `volume-stage-owner:*` rows block downgrade preflight. Retryable observation errors remain distinct from definitive custody failures.

### Live KVM qualification

In the [two-node live KVM results](docs/operations/benchmarks.md#v097-live-kvm), `235/235` sandboxes were created and verified absent with `0` errors. Warm serial Ready P50 fell from `135.63 ms` to `79.66 ms` (`-41.3%`), and the pool reached 16 standbys per node in `1.12–1.35 s`.

- **Burst-32:** `32/32` warm hits (`100%`); Ready P99 was `335.94 ms` vs. `465.31 ms` cold (`-27.8%`).
- **Mixed Burst-64:** `64/64` ready; `32` warm at `311.81 ms` P50 and `32` cold spillover at `484.38 ms` P50, with `0` transfer or request errors.
- **Lifecycle and isolation:** Stateful pause/resume and in-place rewind matched cold-create behavior. Networked `base-v050` stayed on the cold path.
- **Pressure and restart:** Under a `20`-slot cap, `18/18` foreground creates passed with `10` slot-driven evictions and `0` unrecovered victims. Graceful restart left `0` leaked processes, slots, or native ownership or binding rows.

## [0.9.6] - 2026-12-31

CellGlen `v0.9.6` reduces controller and host-side work on the create path and adds instrumentation for database, restore, and placement costs. These changes shipped together in [PR #74](https://github.com/cwj2001/cellglen/pull/74).

### Added

- **Shared controller PostgreSQL pool:** `postgresMaxOpenConns` and `postgresMaxIdleConns` size the shared pool (defaults: `16` and `4`). Strict JSON and Helm validation enforce the bounds. Helm omits default settings for rolling-upgrade compatibility; leave overrides unset until all controllers support them, and remove overrides before rolling back. `/v1/diagnostics/red/metrics` exports Prometheus pool metrics from scrape-time `DB.Stats()`.
- **Runtime observability:** `SQLiteBatcher` exposes `cellglen_sqlite_batch_{ops,commit_attempts,queue_wait_seconds,commit_duration_seconds}_total`; UFFD startup logs include `uffd_prefill_pages` and `uffd_prefill_ioctls`; sampled P2C placement diagnostics show the compared candidates and placement inputs.

### Changed

- **PostgreSQL metadata admission and cleanup:** Adaptive `metadataGuard` bounds reserve pool headroom using `floor(3*N/4)` for a pool of `N` open connections. Fixed windows, the AIMD algorithm, and rolling-upgrade compatibility are preserved. Expired PostgreSQL idempotency rows are no longer reaped on the `finishPostgres` path. A background reaper uses a partial index and `FOR UPDATE SKIP LOCKED`, drains a bounded number of batches per sweep, and stops on `Server.Close()`.
- **Network preparation under load:** A single `vmm-helper` producer refills `netnsPool` below half the watermark (integer division, with a minimum low watermark of one), pausing at `12` or more active `net-up` operations. The pool still holds only virgin namespaces. `net-prepared` uses a dedicated `preparedSem` permit while retaining locked policy authorization. Above `24` CPUs, the upper tier of `networkMutationCaps` scales as `min(max(cpus, 8), 64)`.
- **Create and rewind:** Coalesce network metadata writes only for fresh creates. Retained-slot rewinds keep separate, idempotent VM base pinning.

### Live KVM qualification

The two-node Wave A candidate (`e039f97f`) created and verified absent all `3,970/3,970` admitted sandboxes (`100%`, `0` orphans). This count excludes deliberate admission rejections in the PostgreSQL overload trials. See the [full results](docs/operations/benchmarks.md#v096-live-kvm).

- **`base-vsock`:** Sync `c=64/128/256/512/1000` reached `88.31/85.50/81.06/69.86/62.43 VMs/s`; Async `c=1000` reached `60.73 VMs/s`.
- **Networked `base-v050`:** A rolling 300-create wave (`c=64`, 16 warm slots per host) sustained **`72.08 VMs/s`** with an **`86.33%` warm-pool hit rate** (`259/300`). All `492/492` networked creates succeeded with `0` preparation and teardown errors. The diagnostic criterion failed: `5/589` external `net-prepared` probes timed out against a `10 ms` deadline (`10.18–10.81 ms`), with `0` sandbox failures.
- **PostgreSQL and placement:** In `T7B`, PostgreSQL 16 recorded `0` connection-pool waits with either `MaxOpen=16` or `32`. At `c=128`, admitted creates went from `21` to `27` (`+28.6%`). In `T7C`, the burst split across the larger and smaller nodes was `87:41` (`2.12:1`); the separate rolling trial split `175:125` at `84.22 VMs/s`.
- **Observability baseline:** `agent.sqlite` and `resources.sqlite` averaged `2.15` and `1.65` operations per commit attempt, respectively. UFFD averaged `1,835.6` prefill pages per VM (`7.17 MiB`) across `3,970` VMs.

## [0.9.5] - 2026-12-31

CellGlen `v0.9.5` improves cold-restore startup, keeps guest management responsive when workloads exhaust their PID budget, and adds a standalone `systemd` profile for remote template builders.

### Added

- **Guest PID 1 & cgroup v2 workload containment (P1, #71):** New templates run `envd` as PID 1. Separate `user/` and `pty/` subgroups split the workload `pids.max` budget and carry independent `cpu.weight` settings. On protected guests, `CLONE_INTO_CGROUP` starts commands in their assigned group or rejects them without falling back to the root cgroup. `_system` commands remain exempt for rolling-upgrade compatibility. Kernels with `CONFIG_FAIR_GROUP_SCHED=n` can omit `cpu.weight` without losing PID limits.
- **Standalone remote builder profile (P2, #71):** `operations/systemd/render.py --role builder` renders `cellglen-builder.service` with the VMM helper and network readiness dependencies. See the [manual systemd profiles](https://github.com/cwj2001/cellglen/blob/main/operations/systemd/README.md#render-complete-units-offline).

### Changed

- **Cold-restore CPU accounting & startup coordination (#71):** `W1` credits startup Firecracker `user+system` CPU only up to the claim reservation, eliminating double-charging. `W2a` starts `monitorClient` polling at `200 µs`; `W2b` makes `host_sysctl` and `doctor` enforce `fs.inotify.max_user_instances >= 2048`. `W3` replaces the PID 1 reaper's `250 ms` polling with `SIGCHLD`-driven reaping. `W4b` shortens the `a.mu` lock window across checkpoint import and handoff.
- **Helm chart, Python SDK & docs versions:** Updated `deploy/helm/cellglen` (`version` and `appVersion`), `sdk/python` package versions, and installation references to `0.9.5`.

### Verification

- **Live KVM `T7` burst qualification (two heterogeneous nodes, `3,920/3,920 = 100%`):** Sync `c=64` reached `75.1 VMs/s` (P50 `518.4 ms`, P99 `808.7 ms`); Sync `c=128` reached `82.8 VMs/s` (P50 `733.1 ms`); Sync `c=256` reached `71.0 VMs/s`; Sync `c=512` reached `62.4 VMs/s`. Sync `c=1000` reached **`64.7 VMs/s`** (`15.45 s` wall time, P50 `4.88 s`, P99 `13.72 s`), `2.30×` vs. `v0.9.3` and `+15.1%` vs. `v0.9.4`. Async `c=1000` reached `62.8 VMs/s` (accept P99 `347.5 ms`, ready P99 `4.27 s`).
- **Live guest containment:** With `USER_CUR=360` pinned, `/exec` failed closed with `HTTP 500`, `/health` returned `204` in `9.78 ms`, and `/pty` ran in `8.9 ms`. PID 1 reaped `50/50` orphaned grandchildren (`ZOMBIES=0`).
- **Four-way KVM ablation:** Forcing `halt_poll_ns=0` (`W2c`) regressed `c=64` P50 from `628 ms` to `779 ms`; bypassing UFFD demand deferral (`W4a`) regressed `c=512` throughput from `42.5 VMs/s` to `38.5 VMs/s` in the host-build comparison. Both changes were reverted before shipping.

See the [v0.9.5 live KVM qualification results](docs/operations/benchmarks.md#v095-live-kvm) and [project status and limits](docs/reference/limits.md).

## [0.9.4] - 2026-12-31

CellGlen `v0.9.4` improves synchronous cold-restore throughput under burst load and adds scoped multi-placeholder credential substitution without exposing raw credentials to the guest.

### Added

- **Tier-2 multi-placeholder credential substitution (#70):** Added OpenSandbox-style substitution of multiple placeholders per `(host, method, pathPrefix)` across `header`, `query`, `path`, and `body` (`application/json` string values and `application/x-www-form-urlencoded`). The broker returns `403` for unauthorized headers, foreign placeholders, placeholders in JSON object keys, unmatched methods, and duplicate `Content-Type` headers regardless of order. Tier-1 and Tier-2 response redaction now covers raw values, URL query- and path-escaped values, and JSON-escaped values with or without HTML escaping (`\u0026`/`\u003c`/`\u003e`).
- **Tier-2 compatibility & lifecycle (#70):** Gate substitutions on `dynamicPlaceholderSubstitutions` during upgrades (`503` when the owner is unobserved, replaced, or fenced; `501` when an observed owner does not support substitutions). Preserve the per-sandbox ephemeral CA across mixed named and dynamic `PUT /sandboxes/{id}/network` rotations, and persist sealed rules in `SealedDynamicRoutes` v2 across pause or hibernate and resume. See [Tier-2 placeholder substitutions](docs/reference/api.md#tier-2-placeholder-substitutions).

### Changed

- **Sync `201` cold-restore throughput (Layer 1, #69):** Scale `runtimeCPUCreateParallelism` with CPU count (`min(max(cpus/2, 4), 32)`), use a tighter TCP-only initial `envd` dial backoff (`[50ms, 100ms, 200ms, 350ms, 500ms, 1s]`) with the shared `vsockEnvdAddrSuffix` to distinguish vsock addresses, and set the CLI default `startupWeight = 1000`.
- **Helm chart, Python SDK & docs versions:** Updated `deploy/helm/cellglen` (`version` and `appVersion`), `sdk/python` package versions, and installation references to `0.9.4`.

### Upgrading from v0.9.3 to v0.9.4

This release is rolling-upgrade safe for existing workloads: there are zero database schema changes and zero `worker <-> envd` wire changes. Upgrade node agents before controllers and wait for positive capability reports before enabling Tier-2 substitutions. Existing fixed-header rules do not require the new capability.

### Verification

- **Live KVM `T7` Layer 1 burst qualification (two heterogeneous nodes, `3,920/3,920 = 100%`):** Sync `c=128` reached `90.1` vs. `54.1 VMs/s` (`1.67×`); Sync `c=256` reached `76.6` vs. `36.9 VMs/s` (`2.07×`); Sync `c=512` reached `69.2` vs. `28.7 VMs/s` (`2.41×`, P50 `2.69 s` vs. `7.38 s`, P99 `6.85 s` vs. `17.37 s`); Sync `c=1000` reached `56.2` vs. `28.1 VMs/s` (`2.00×`, P50 `5.30 s` vs. `10.27 s`). Async `c=1000` ready P99 fell to `4.04 s` from `10.04 s` (`2.49×` faster).
- **Fail-closed Tier-2 live acceptance:** `CELLGLEN_REQUIRE_SUBSTITUTION_ACCEPTANCE=1` makes `validation/sdk/e2b-compat.mjs` fail if the substitution scenario would otherwise be skipped.

See the [v0.9.4 live KVM burst results](docs/operations/benchmarks.md#v094-live-kvm) and [project status and limits](docs/reference/limits.md).

## [0.9.3] - 2026-12-31

CellGlen `v0.9.3` is a production reliability, memory-density, Kubernetes/Helm operations, and runtime-custody hardening release. It eliminates critical S3 Checkpoint GC, single-sandbox `runtimeCPU` unknown-custody node-lockout, `vmm-helper` crash orphan-netns, and Helm `readOnlyRootFilesystem` / read-only PostgreSQL gateway crashes, adds `MemBackendHybrid` (`-55.8%` host PSS at high density) and 16-slot parallel orphan network sweeping (`3.15×–3.67×` faster), bounds controller template caches and build logs, and closes gaps in observability and production operations.

### Added

- **Hybrid memory backend (`MemBackendHybrid`), parallel orphan sweeping & S3 batch volume delete (#64, #67):** Added `CELLGLEN_FC_MEM_BACKEND=hybrid` combining shared file-backed base pages with UFFD dirty-page tracking (`-55.8%` total host PSS across 64 concurrent `1c/512M` VMs); upgraded `vmm-helper` startup orphan slot sweeping to continuous-lock 16-slot waves (`3.15×–3.67×` faster recovery for 64–256 warm/teardown orphan slots) with concurrent warm-pool shutdown draining; and added S3 multi-object batch deletes cutting 256 MiB object-volume teardown from `1,000+` serial DELETE RPCs down to `5` requests (`441.7 ms`).
- **Controller read-only metrics token, Helm `node-agent` ServiceMonitor & webhook auth (#65):** Decoupled Controller `/v1/diagnostics/*/metrics` from the cluster admin `X-API-KEY` via dedicated read-only `metricsTokenFile` / `metricsApiKeySha256`; added `node-agent` mTLS `ServiceMonitor` + `NetworkPolicy` coverage and aligned `jobLabel` across built-in Prometheus alerts and Grafana dashboards; added `headersFile` and `caFile` to `EventSinkConfig`; wired TLS certificate expiry (`SetCertNotAfter`), PostgreSQL pool stats, `55%` failover breaker logging/metrics, and OOM / SQLite WAL / outbox eviction alerts; and added `--offline` support to `cellglen upgrade preflight`.

### Changed

- **Slim controller template cache, externalized build logs & fenced OCI ref cache (#63):** Removed full metadata payloads from hot controller template caches, moved template build logs out of process heap to bounded storage with non-blocking pagination, and replaced global template-cache invalidation with per-template generation fencing to prevent cross-template false `404`/`409` races.
- **Helm chart, Python SDK & docs versions:** Updated `deploy/helm/cellglen` (`version` and `appVersion`), `sdk/python` package versions, and installation references to `0.9.3`.
- **Upgrade notes (`v0.9.2` → `v0.9.3`):** Pause checkpoint GC before upgrading so older publishers and collectors do not bypass the new archive/spec GC leases, upgrade controllers before workers so larger object-volume manifests and batch operations are supported, and resume checkpoint GC once all writers and collectors run `v0.9.3`. See [Upgrades](docs/operations/upgrades.md#upgrading-from-v092-to-v093).

### Fixed

- **S3 Checkpoint GC reuse race, volume custody & recovery deadlocks (#64):** Extended `companionLease` + conditional `If-Match` deletion protection to primary `archives/` and `specs/` objects; fixed local volume interrupted-delete startup lockouts, SQLite volume fence-token persistence, multi-volume rollback error reporting, and `BeginAttach` 24 h lease lockouts; fixed checkpoint publish terminal `ErrConflict` draining stalls, orphan export staging retention, and failover S3 node-pin index retries; fixed cold `net-up` rollback self-lock, widened `vmm-helper` pre-dial reconnect backoff (`16 s`) to outlast the `15 s` graceful shutdown drain, and bounded helper write-RPC deadlines; made rewind descriptors crash-atomic (`temp+rename`), persisted async queue deadlines, aligned idempotency/GC retention windows, and paginated managed template removal catch-up.
- **Single-sandbox `runtimeCPU` unknown-custody isolation & guarded cleanup (#66):** Scoped `runtimeCPU` unknown-custody fences to the affected sandbox ID instead of permanently latching node-wide `ledger_unavailable`, preserving healthy sibling admission and adding a dead-only guarded proof/cleanup path (`ProveInstanceAbsent` + cgroup zero-process verification) that clears per-SID fences cleanly across restarts.
- **Helm `readOnlyRootFilesystem` EROFS crashes, read-only PG gateway & operational blind spots (#65):** Eliminated `EROFS` crashes on `node-agent` WAL inspection and >16 MiB checkpoint read-ahead by mounting/routing temp state cleanly, added missing `/run/netns` mount in Helm privileged `vmm-helper` sidecar mode, allowed standalone `data-gateway` to run against read-only PostgreSQL DSNs with clear startup error logging, fixed `egressaudit.Collector` unbounded `"allow"` cache leak (preventing CPU spikes and false `CellGlenEgressAuditLoss` alerts), fixed `controlstreams` Watch sticky failure/silent error swallowing and static-node Stream 1 refresh lag, surfaced SIGHUP/reload errors, respected Helm graceful shutdown timeouts on `node-agent`, and fixed outbox poison-pill head-of-line blocking.

### Verification

- **CI & merge gate:** Passed full CI (`Regression`, `Documentation`, `Secret scan`) and Go `-race` test suites across all packages, including `134/134` live bare-metal Linux kernel `cgroup v2` custody tests.
- **Live KVM release qualification (`V1`–`V7`, `7/7` PASS):** Verified `vmm-helper` orphan sweep, `50`-round hibernate/wake (`154.0 ms` P50, `validation=0 ms`), `8`-way hot fork (`266.35 ms`, `33.29 ms`/branch), controller read-only metrics token, standalone read-only PostgreSQL `data-gateway`, `256 MiB` S3 volume batch delete (`441.7 ms` / `5` RPCs), and `134/134` kernel `cgroup v2` custody/cleanup tests.
- **Live KVM 9-track heavy regression & chaos suite (`>5,000` real microVMs, `9/9` PASS, `0` regressions vs. `v0.9.1`/`v0.9.2`):** Verified `64` & `256`-slot `vmm-helper` `SIGKILL` wave sweep (`904 ms` / `3,106 ms`, **`3.15×–3.67×`** faster, `2/2` live VMs untouched), `64`-VM `hybrid` vs. `uffd` (`975.83` vs. `2,206.31 MiB` total PSS = **`-55.8%`**, P95 `522.5` vs. `838.7 ms`), `64`-way `fork-from-step` + `S3-FIFO` (`2,001.5 ms` `-7.8%`, `rchar -35.5%`, `99.16%` hit, anti-scan `97.25%`/`95.40%`), `CGUFFD2` `1.5 GiB` remote restore (publish `-27.5%`, ready `1,675.3 ms` = **`6.05×`**, S3 `87.19 MiB` `-82.4%`), `T7` 2-node heterogeneous `c=64..1000` (`Sync c=1000` P50 **`-26.7%`** / P99 **`-9.8%`**, `Async c=1000` accept P99 `509.3 ms` / ready P99 **`10.04 s`** **`-7.2%`**, `0` VM startup failures), real `systemd 252` `F1`–`F5` fault drills (`7/7` `SIGKILL` restarts, `0.93 s` egress self-heal, `16 s` helper reconnect window verified), and `1:4` RAM oversubscription (`2.4×–2.5×` physical RAM, `1,585` memcg OOM events, `+79` kills, `0` host daemons harmed, `663/663` canaries `100%`).

See the [v0.9.3 live KVM qualification and heavy regression results](docs/operations/benchmarks.md#v093-live-kvm) and [project status and limits](docs/reference/limits.md).

## [0.9.2] - 2026-12-30

CellGlen `v0.9.2` delivers differentiated per-template and per-sandbox workload QoS ceilings, durable compact post-mortem exit diagnostics across restarts, shared-resource blast-radius and timeout hardening, authenticated memory-free `CGUFFD2` remote Range UFFD restore, high-concurrency `capacity-v1` burst scheduling fixes, and net removal of dead/demo features (`-7,266` LOC in `#54`).

### Added

- **Differentiated per-template & per-sandbox workload QoS (#58):** Introduced platform-independent `internal/qos`, dynamic Stream 2 `governance.templateQoS` policy ceilings (with `omitzero` explicit empty-list clearing), tightening-only create-time QoS overrides rejected with `400 qos_exceeds_policy` on widening attempts, monotonic `FastRefillBytes` sub-5 MiB/s token buckets across create/restore/live-volume attach, full `NetworkConnLimit` state-machine enforcement, and `V91-P1-6` exemption preventing host-internal DNS/gateway traffic from consuming guest outbound connection budgets.
- **Durable compact terminal exit summaries & paused-VM OOM reconciliation (#57):** Persisted bounded compact terminal exit summaries (`authority['exitSummary:*']`, 512-entry FIFO cap, WAL-read `/logs`) so `reason=oom_killed`, signal, and serial tail survive full `node-agent` restarts; extended `exit_reconciler` to resident `paused` VMs; aborted dirty volume publishes on abnormal VM exit; and closed `ENOSPC` settlement deadlock and `custodyUnknown` recovery paths.
- **Authenticated `CGUFFD2` remote Range UFFD & memory-free metadata restore (#60):** Added chunk-authenticated `CGUFFD2` range objects paired with lightweight memory-free `v1/uffd-meta/` packages and GC reference tracking so cold remote UFFD restores skip downloading full checkpoint archives (`0.00 MiB` archive transfer on cold 1.5 GiB dirty-RAM restores) while verifying every fetched chunk.
- **Shared-resource blast-radius & timeout hardening (#55, #56):** Bounded guest `serial.log` growth via in-place `FALLOC_FL_COLLAPSE_RANGE` compaction; isolated `vmm-helper` DNS lookup concurrency (`dnsSem=64`) from VM lifecycle slots with two-phase authority validation and child reaper monitoring; moved egress broker auditing off hot request paths with fair per-sandbox DNS caching and writer-backed `egressSlots` caching; added 10 s setup deadlines on local and remote HTTP TCP upgrade tunnels without interrupting long-lived upgraded streams; enforced bounded control-plane, PostgreSQL, S3, failover, SIGHUP, and lease timeouts; added hot-reloading OCI `CredentialsFile`, artifact-scoped checkpoint staging cleanup, lock-free SharedFS `Reload`, independent template build workspace cleanup, SQLite WAL `Lstat` telemetry, and `SEEK_DATA`/`SEEK_HOLE` sparse volume scanning with zero pre-`HEAD` chunk uploads.

### Changed

- **Helm chart & Python SDK versions:** Updated `deploy/helm/cellglen` (`version` and `appVersion`) and `sdk/python` package versions to `0.9.2`.
- **Upgrade notes (`v0.9.1` → `v0.9.2`):** Drain any `SharedMemfd` workloads before replacing `vmm-helper`, upgrade `vmm-helper` and `vmm-jailer` before controllers and node agents, remove retired local config keys (`sharedMemfd`, `baseRootfsDir`, `balloonReclaim.enableFreePageReporting`), keep privileged Helm sidecar `livenessProbe.timeoutSeconds` within `1–30 s`, and upgrade all execution nodes before enabling template QoS or create-time overrides. See [Upgrades](docs/operations/upgrades.md#upgrading-from-v091-to-v092).

### Removed

- **Retired dead/demo features & unreferenced paths (#54):** Removed `/workspace/checkpoints`, `SharedMemfd` runtime paths (preserving read-only upgrade tolerance for v0.9.1 persisted custody/policies), `layered_rootfs`, `lifecycleHooks` execution paths (explicitly rejecting new hook metadata with `400`), `codeinterp-kernel`, and the production `fake` template builder backend, alongside Helm `--reuse-values` migration guards and SDK/rollout alignment.

### Fixed

- **High-concurrency `capacity-v1` async placement & Linux startup guest-credit accounting (#59):** Added in-flight `asyncOutstanding` / `asyncOutstandingDemand` and `waitingBaseline` projection in `capacity-v1` placement so high-concurrency `Prefer: respond-async` bursts saturate and spill across heterogeneous nodes cleanly; separated advisory `/proc/<pid>/stat` `cputime_adjust` skew (`guestCreditReason`) from admission-closing `frame.reason` while preserving fail-closed identity/cgroup integrity; and tracked O(1) `activeClaims` in lockstep with `n.cpu` so unsettled SQLite claims never transiently close admission.

### Verification

- **CI & merge gate:** Passed full `scripts/merge-gate.sh` across all 50 Go packages (`12,279+` `-race` tests including live PostgreSQL 16 integration), `sdk/python` `pytest` suite, Helm chart & systemd profile validation, documentation build/link checks, and `gitleaks` secret scanning (`0` leaks).
- **Live KVM release qualification (`Q1`–`Q7`, `7/7` PASS):** Verified Stream 2 template QoS (`16 → 4 MiB/s` across `rootfs`, live-attached `vol0`, and `eth0` TX with `400 qos_exceeds_policy` widening rejection and `5/5` internal DNS survival under SYN flood), `ready` + `paused` real kernel memcg OOM surviving full `node-agent` restarts, `serial.log` `1.70 MiB → 696 KiB` XFS `COLLAPSE_RANGE` compaction, `dnsSem=64` blackhole flood isolation with `6/6` concurrent creates and `3/3` live `policy-apply`, `12.64 s` remote + local HTTP TCP tunnels, S3 volume pre-`HEAD` elimination (`1,028 → 0`), and `200/200` pure in-guest air-gapped FUSE ping-pong (`15.70 ms` RTT P50).
- **Live KVM full 10-track benchmark suite (`T1`–`T10`, `10/10` PASS):** Verified `CGUFFD2` 2c/4G (`1.5 GiB` dirty RAM) cold restore (`1,702.1 ms` vs. `10,233.0 ms` = **`6.01×`** faster ready, **`4.18×`** faster TTFT `2,598.1 ms`, **`-82.2%`** S3 traffic `88.20` vs. `495.54 MiB`, `0.00 MiB` full archive), 32-VM `ro0` sharing (**`29.2×`** lower host `Cached`, **`74.7×`** lower `df` delta, **`3.32×`** faster wall), air-gapped `AF_VSOCK` FUSE (`141.1 / 106.1 MiB/s`, `100/100` & `200/200` zero-stale), S3 volume `93.54%` 16 MiB incremental dedup & fencing, `envd` 4× CPU `200/200` zero-truncation / `5.13 ms` PTY replay / 6 atomic security rejections, `SIGKILL node-agent` `8/8` `file` survival & `1.79 s` `uffd` zero-leak reclaim, 2-node heterogeneous Sync `201` + Async `202` `c=64..1000` (**`100.0%`**, `3,920/3,920` VMs, `Async c=1000` accept P99 `529.3 ms` = **`70.8×`** faster than Sync, exact `400:600` spillover, plus AIMD PG-delay protection), 2-Controller + Zero-PG Gateway + 3-Node self-fencing (`261.8 ms`) / failover (`2.77 s`, `0` split-brain) / `55%` breaker / Stream 1 expiry (`+43.3 ms`), OCI 4-path (`627×` reuse, `26.9×` local hit, `8 → 1` dedup, live LRU), and 1,000-VM (66-template) 6-stage observability (`6.73 ms` Prom scrape, `120/120` zero-degradation `/exec` during downstream 503 outage, `9.20 s` `80/80` zero-loss drain).

See the [v0.9.2 live KVM qualification and benchmark results](docs/operations/benchmarks.md#v092-live-kvm) and [project status and limits](docs/reference/limits.md).

## [0.9.1] - 2026-12-29

CellGlen `v0.9.1` is a host-survival, resource-isolation hardening, and core-service automatic crash-recovery release. It contains extreme microVM memory oversubscription and OOM storms inside the delegated workload cgroup while shielding control/helper daemons (`oom_score_adj`), automatically detects and reclaims OOM-killed or unexpectedly exited microVMs with preserved post-mortem diagnostics, enforces per-VM Firecracker network/disk rate limiters and `nftables` connection ceilings, boosts new-sandbox CPU share during saturated startup, and removes systemd crash-loop ceilings so core services recover automatically without operator intervention.

### Added

- **Workload cgroup memory isolation, OOM hierarchy & CPU startup boost (#49):** Dedicated workload cgroup memory limits (`memory.max` and `memory.oom.group=0`) with automatic `Swap=0` `memory.high=max` defaulting to prevent anonymous-page reclaim stalls while preserving explicit `--parent-memory-high-bytes` opt-in; strict `oom_score_adj` hierarchy (`OOMScoreAdjust=-900` on CellGlen core services and default `vmmOOMScoreAdj: 500` enforced unconditionally by `vmm-jailer` before dropping privileges); physical `MemoryPressure` and `DiskPressure` node conditions enabled by default (`90%` trigger / `85%` clear); and optional `runtimeCPU.startupWeight` CPU boost during sandbox startup with automatic settle-back to steady-state `cpu.weight` once ready.
- **Unexpected-exit reconciler, custody-safe teardown & OOM diagnostics (#50):** Background process-exit reconciler detecting kernel memcg OOM kills and unexpected Firecracker exits, verifying cgroup/process `oom_kill` attribution, automatically reclaiming slots and resource reservations without latching `ledger_unavailable`, preserving post-mortem exit details (`reason: "oom_killed"`, `signal`, `oomKilled`) on `GET /v2/sandboxes/{id}/logs`, and exposing Prometheus unexpected-exit and OOM counters.
- **Firecracker NIC/drive rate limiters & per-VM `nftables` conntrack ceilings (#51):** Configurable Firecracker `virtio-net` TX/RX and `virtio-blk` bandwidth/IOPS token-bucket rate limiters (`networkRateLimit` and `driveRateLimit`, applied across create, restore, and live volume attach) alongside per-VM netns `nftables` new-connection rate and concurrent connection ceilings (`networkConnLimit`), with full Helm `values.yaml` and `values.schema.json` support.
- **Core-service automatic crash recovery & deep liveness hardening (#52):** Unlimited systemd automatic crash recovery (`StartLimitIntervalSec=0`, `Restart=always`, `RestartSec=2s`/`5s`, `RuntimeDirectoryPreserve=yes` on `cellglen-vmm-helper.service`, Gen 1–4 systemd bundle upgrades, and `--start-limit 0` in `operations/systemd/render.py`); decoupled `Wants=` service wiring with fail-closed `host boot-verify` CPU/memory limit verification and bounded pre-dial helper reconnect backoff (never replaying dispatched RPCs); isolated root fast-lane `ping` RPC (`vmm-helper socket-check --ping`) with upgrade-safe Helm native sidecar `livenessProbe`; generation-safe off-lock `egressAdmissionFence` auto-recovery with zero incoming creates; unconditional `NodeResources` SQLite contention retries and isolated read-only observation errors; transient `Accept` backoff and fail-fast readiness withdrawal/shutdown on colocated TCP TLS listener failures; bounded PostgreSQL startup (`connect_timeout=10`, startup query timeouts, and `lock_timeout < tx deadline` across all startup advisory-lock migrations); and full context propagation in `ProveInstanceAbsent`.

### Changed

- **Helm chart & Python SDK versions:** Updated `deploy/helm/cellglen` (`version` and `appVersion`) and `sdk/python` package versions to `0.9.1`.
- **Upgrade notes (`v0.9.0` → `v0.9.1`):** Upgrade `cellglen`, `vmm-helper`, and `vmm-jailer` together, then reinstall systemd units and restart services across all systemd hosts (`sudo cellglen host setup --dir "$DEPLOYMENT_DIR" --install-systemd`, adding `--replace` on KVM hosts to also reset stale finite `memory.high` to `max` on `Swap=0` hosts). In Kubernetes privileged sidecar mode, upgrade host-mounted `/opt/cellglen/vmm-helper` before upgrading the chart with `livenessProbe` enabled (or temporarily set `nodeAgent.vmmHelper.sidecar.livenessProbe.enabled=false`). See [Upgrades](docs/operations/upgrades.md#upgrading-from-v090-to-v091).

### Verification

- **CI & merge gate:** Passed full `scripts/merge-gate.sh` across all 48 Go packages (`11,780+` `-race` tests including live PostgreSQL 16 integration and advisory-lock migration contention tests, `0` failures), `validation/test_systemd_profile.py` (`57/57`), `validation/test_helm_chart.py` (`46/46`, Helm 3.18.6), `sdk/python` `pytest` suite (`348/348`), documentation link & build checks, and `gitleaks` secret scanning (`0` leaks).
- **Live KVM adversarial limit-break qualification (`P1`–`P6`, `6/6` PASS):** Under `1:4` RAM oversubscription (`240× 512M` surging `74.8 GiB = 2.41×` host RAM on a 31 GiB `Swap=0` host), `node-agent` (`-900`) and `vmm-helper` (`-900`) stayed `100%` alive with `3.88 GiB` free and `0` host daemons killed; `81/81` kernel memcg OOM kills auto-reclaimed with `reason=oom_killed` preserved in `/logs` (`0` `ledger_unavailable`), `20/20` innocent siblings and `726/726` canaries stayed `100%` alive (P50 `7.5 ms`), and `MemoryPressure` auto-fired and auto-cleared. Network rate limiters held `1000.0–1005.8 Mbps`/VM (`4.01` vs. `12.56 Gbps`, within `0.2%`) and cut `conntrack_delta` `7.88×` (`+5,412` vs. `+42,621`, sibling P99 `2.91 ms`, `4.33×` faster); `startupWeight=1000` cut saturated CPU create P50 `-42.5%` (`246.2 → 141.5 ms`) and P95/Max `3.65×` (`846.7 → 232.1 ms`); `driveRateLimit` throttled `4K fdatasync` `12.9×` (`146.6/s`); `100%` full-disk (`ENOSPC`) and `64 MiB stdout`/SharedFS gates passed with zero regressions.
- **Live KVM core-service fault-injection drill (`F1`–`F5`, `5/5` PASS on real `systemd 252`):** `vmm-helper` `SIGKILL` and restart preserved the `/run/cellglen` inode with `0` `node-agent` restarts, bridged a mid-crash create via pre-dial backoff (`HTTP 201`), and served root `socket-check --ping` in `6.29 ms` under exclusive `LOCK_EX`; `node-agent` survived `7/7` consecutive `SIGKILL`s in `39.7 s` (`0` `start-limit-hit`, `2/2` file-backed VMs intact); broken-helper boot failed closed and auto-recovered in `4.02 s`; `egressAdmissionFence` auto-healed in `0.32 s` with `0` incoming creates; `Swap=0` `host setup` reset stale `memory.high` to `max` and `boot-verify` rejected tampered `memory.max`; PostgreSQL TCP SYN blackhole failed fast in `10.28 s` and auto-recovered in `3.55 s` once lifted.

See the [v0.9.1 live KVM limit-break and fault-drill results](docs/operations/benchmarks.md#v091-live-kvm) and [project status and limits](docs/reference/limits.md).

## [0.9.0] - 2026-12-27

CellGlen `v0.9.0` is an OCI-first templates, fleet-scale storage, Throughput Wave 2, scoped orchestration, relocatable object-volume failover, and production security hardening release. It introduces end-to-end pure-Go OCI image resolution and unprivileged ext4 rootfs builds with a static multi-call PID-1 init for distroless guests, lifts the 32-template limit with remote KVM builder pools and single-copy LRU caching, adds automated dead-node failover for sandboxes with S3 object workspace volumes, upgrades SharedFS with confined relative symlinks and same-export multi-mounts, extends the egress broker to HTTP/2, WebSockets, compressed responses, and multi-placeholder credentials, and closes all post-`v0.8.0` security, volume, runtime, and Helm audit findings.

### Added

- **End-to-end OCI-first template pipeline & fleet template scale:** Pure-Go OCI Registry HTTP v2 client with private registry authentication and custom CA verification; unprivileged ext4 rootfs builder with post-write metadata verification; static multi-call `cellglen-envd` PID-1 init (`guestinit`) supporting Alpine, Debian, RHEL/Rocky, slim, and distroless images without shell or guest package-manager dependencies; digest-keyed (`manifestDigest`, `arch`, `geometry`) OCI template pulls (`cellglen template pull`) and cache-hit-default `image`-based sandbox creates with singleflight auto-import; mutually authenticated remote KVM template builder pools decoupling builds from stateless controllers; single-copy verified template cache with disk-budget LRU eviction lifting the 32-template cap up to 4,096 templates and lazy restoration on failover/checkpoint wake.
- **Relocatable S3 object-volume failover:** Automated dead-node failover for sandboxes with S3 `ObjectStoreDriver` workspace volumes coordinated via additive PostgreSQL volume handoffs under strict lock ordering (`cellglen_failover_leases` → `cellglen_failover_volume_handoffs` → `volume_catalog` → `volume_attachments`), monotonic `FenceToken` advancement, freeze-cut guest volume flushing (`sync-volumes-intent` with bounded 5 s sync timeout), canonical checkpoint manifest v3 volume references, crash-atomic pinned staging, verify-only guest mount validation on adoption, and deferred checkpoint pin retention until `ready` commit.
- **SharedFS V03 & same-export multi-mount (`M01`–`M02a`):** Safe relative symlinks confined within each sandbox's authorized directory boundary, per-sandbox `subPath` scoping under shared storage roots, disjoint and nested read-only multi-mounts from a single export via decoupled `mountID` grants, external storage quota delegation, and off-lock concurrent positional/directory I/O.
- **Modern egress broker, scoped orchestrators & browser preview cookies:** Dynamic egress broker support for keep-alive, compressed responses, HTTP/2, WebSockets, and multi-placeholder host-managed credentials per sandbox/origin/method (with bounded response redaction and coalesced `dns_refused` audits); controller-signed HMAC `SpawnCapability` tokens for bounded sandbox-creating-sandbox orchestration without exposing cluster admin keys; and opt-in `v2_` port-token browser preview cookie bootstrap (`SameSite=Lax`, `Referrer-Policy: no-referrer`).
- **Throughput Wave 2 & resilient Range UFFD:** Demand-fault prioritization over proactive UFFD reads with startup working-set prefill, transient S3 Range fault retries with quota-backed sparse image hydration fallback, typed Netlink egress IR lowering, single-transaction `runtimeCPU` cgroup teardown, narrow PostgreSQL `Idempotency-Key` `WriteGuard` admission around `INSERT`, and ready-state `autoPause` lease renewal before suspension.
- **Durable metering, HA cluster events & ops/SDK ergonomics:** Bounded SQLite `eventSink` outbox surviving restarts and policy reloads, multi-replica consistent PostgreSQL `GET /v2/cluster/events`, node-indexed S3 checkpoint pins with orphan collection, CLI commands for policy publish/rollback/revisions and Vault secret rewrap, signed stream provisioning in `cellglen cluster` bundles, live Ed25519 stream signer/verifier key rotation, partial-inventory `unreachableNodes` visibility on `GET /v2/sandboxes`, and Python SDK `0.9.0` with native `envd` streaming tar downloads (`sandbox.pull()`) plus `update_network`, `fork_step`, Vault secrets CRUD, and `wait_ready`.

### Changed

- **Dynamic egress domain capacity & Helm/SDK versions:** Raised per-sandbox dynamic DNS allowlist capacity with capacity telemetry instead of hard fencing; updated `deploy/helm/cellglen` chart and `sdk/python` package versions to `0.9.0`.
- **Guest launch & mount contracts:** Upgraded `vmm-jailer` launch framing to `VMMJ v2` and moved guest volume mount operations to native `envd` `openat2`/`O_EXCL` verification without `/bin/sh` execution.

### Fixed

- **Security & self-fencing hardening (H2):** Closed the node self-fencing loop with transactional PG/memory incarnation tombstones, durable SQLite fence persistence with background teardown retry, two-pass native teardown closing all mutation admission (including late startup and fenced receiver handoff replay), signed `IdentitySnapshot` expiry with fail-closed `data-gateway` route closure, full-state Stream 2 policy rollback with canary refresh, broker response header-name redaction, and immutable HTTPS origin/credential route grants.
- **Volume custody & mount integrity (H1):** Fenced controller-brokered S3 `head.json` publication against stale-node overwrites, verified read-only volume fingerprints on step rewind, eliminated volume lock convoys via per-sandbox `lockVolumes`, bounded manifest publication retries, and reclaimed interrupted attaches cleanly on rollback.
- **Runtime, SharedFS, GC & Helm hardening (H3/H4):** Preserved egress `@dom_*` sets during live port updates with interrupted-update recovery, fixed `RuntimeCPU` transient `ENOSPC` ledger recovery, moved `recordRewind` off `Agent.mu`, enforced SharedFS owner floor and per-sandbox FD caps, reserved full refresh intervals before destructive S3 GC, fixed `hostPID`/`hostNetwork` namespace sharing on KVM Helm workloads (`host-systemd` and builders), tightened Helm `NetworkPolicy` and private OCI registry secret staging, and fixed `envd` empty-path atomic upload rejection.

### Verification

- **CI & merge gate:** Passed full `scripts/merge-gate.sh` across all 47 Go packages (`11,121` `-race` tests including live PostgreSQL 16 integration and `1,778` candidate PG qualification tests, `0` failures), `sdk/python` `pytest` suite (`348/348`), Helm chart and `deploymentcheck` validation suites, documentation link checker (`530` links, `0` errors), and `gitleaks` secret scanning (`0` leaks).

## [0.8.0] - 2026-12-26

CellGlen `v0.8.0` is a production-hardening, dynamic fleet operations, Kubernetes/Helm GA, and developer-DX release. It eliminates active split-brain and host-restart operational bottlenecks across multi-node clusters, removes direct PostgreSQL credentials from execution nodes and edge gateways, delivers zero-downtime CA/keyring/cloud credential rotation, overhauls initial setup and CLI/SDK workflows, and ships Wave 1 cold-create acceleration alongside the thin Python SDK.

### Added

- **End-to-end node self-fencing & route revocation:** Heartbeats from fenced incarnations return structured `409 node_incarnation_fenced`; `node-agent` immediately terminates local Firecracker microVMs on fence or volume `lease_authority_lost`, and controllers exclude fenced incarnations from `GatewayNodes`.
- **Controller-brokered volume leases & zero-PG execution/edge nodes:** `ObjectStoreDriver` volume attach/renew/detach now proxies through controller mTLS RPCs (`/internal/volumes/*` with explicit `CatalogMode`), revoking direct PostgreSQL DSN access from `node-agent`. Edge `data-gateway` syncs signed node directories over mTLS without direct PostgreSQL access.
- **Dual control-plane dynamic streams & live L7 enterprise routing:** Split dynamic distribution into independent monotonic **Stream 1 (Identity & Topology Membership)** and **Stream 2 (Scoped Live Policy)** with canary/node scoping, Last-Known-Good (LKG) validation, offline LKG survival, and revision rollback. Live-reload governance thresholds, observability sinks, `egressBroker` internal HTTPS routes (including `secretless` routes and inline `caPEM`), and runtime config without node drains or restarts.
- **Zero-downtime trust & cloud credential rotation:** Dual-CA cluster trust bridging with hot-reloading `RootCAs`/`ClientCAs`, atomic Vault (`secrets.key`) and `dynamicRulesKeyFile` keyring rotation (timer + `SIGHUP`) with `WriteGuard`-admitted `/internal/admin/secrets/rewrap`, rotating S3 IAM/IRSA/STS credentials, and multi-host PostgreSQL DSN failover/rotation.
- **Concurrent S3 Checkpoint GC & HA operational safeguards:** Background GC lease renewal, bounded concurrent manifest sweeps, skip-and-alert resilience on corrupt keys, optional HA-scheduled GC, HA `managed_templates` heartbeats with CAS staleness takeover, gated `DELETE /internal/nodes/{id}` + `force-detach` / `checkpoint unpin`, `statfs` reserve floor + `SQLITE_FULL` fallback + recoverable `ENOSPC` ledger, and fence-aware `bootID` reboot recovery + `cellglen upgrade preflight`.
- **Production Helm chart GA (`deploy/helm/cellglen` `0.8.0`):** Fixed cgroup 4 GiB memory-pool deadlock, `host-systemd` `vmm-helper.json` mount, K8s native sidecar `vmm-helper`, `hostSocketType: Directory`, controller/gateway `preStop` drain waits, atomic `cellglen secret-sync`, optional `cert-manager`, fleet metrics aggregation, and strict `values.schema.json`.
- **Onboarding, CLI/API DX & thin Python SDK:** Added `sdk/python/` (sync & async E2B-compatible client), `cellglen sandbox shell` (interactive PTY), `cellglen sandbox inspect`, bounded `GET /v2/sandboxes/{id}/logs`, `cellglen file push|pull` (streaming tar), remote `cellglen template build --remote|delete`, `cellglen node explain`, explicit `cordon`/`evacuate`/`quiesce` drain modes, full-option `POST /v2/sandboxes/batch`, Firecracker `v1.19.x` `SharedMemfd` live qualification harness (`validation/qualification/qualify_fc_v119_shared_memfd.sh`), and `POST /v2/sandboxes/{id}/ports/{port}/token`.
- **Full observability suite & Wave 1 throughput:** Native OTLP/HTTP tracing, `data-gateway` and `vmm-helper` Prometheus metrics, Grafana dashboards and alerts (`deploy/observability/`), opt-in host cgroup v2 per-sandbox telemetry, extent-aware parallel template digesting, lazy SQLite named-step persistence, and Wave 1 no-standby-pool cold-create optimization (`base-vsock c=64` `+33.0%` throughput / `-43.7%` P99, `uffd_setup` P95 `6.6×` faster).

### Changed

- **Consolidated PostgreSQL pooling & bounded idempotency retention:** Consolidated controller PostgreSQL pools into a single bounded shared pool with finite connection lifetimes; added `retain_until` partial-index cleanup and FIFO eviction for `Idempotency-Key` rows.
- **Measured eviction & JSON runtime switches:** `TieredDemoter` ranks candidates by measured cgroup v2 RSS/disk usage; `BalloonReclaim` consumes physical observed memory; runtime env toggles (`sharedMemfd`, `uffdHotset`, helper backends, Vault keyring) folded into JSON config while preserving explicit non-empty env overrides; built-in presets default to `--volume-slots 4`.
- **Unified `systemd` & `sysctl` persistence:** Unified `operations/systemd/render.py` with `cellglen host setup` (baking bind-mount, cgroup delegation, and `/dev/kvm` checks into `ExecStartPre`), switched `StartLimitIntervalSec` to `300s`, and persisted kernel tuning to `/etc/sysctl.d/99-cellglen.conf`.

### Fixed

- **Initial setup, data plane, `envd` & E2B compatibility:** Auto-capped default `--memory-pool-mb` on small hosts, verified jailed `/dev/kvm` ACLs and supported quota filesystems in `doctor`/`up`, reserved `envd`/health forwarding headroom against WebSocket saturation, preserved public `Host` pinning and `X-Forwarded-*` headers, fixed E2B `2.55.0` `autoResume` / `lifecycle` / state projection for official Python E2B SDKs, prevented single broken VMs from failing `GET /v2/sandboxes` with `409`, signaled `-pgrp` on `envd` `SIGTERM`, and added structured `error_code` + `hint` responses.

### Verification

- **CI & merge gate:** Passed full `scripts/merge-gate.sh` across all 43 Go packages (`9,700+` `-race` tests including live PostgreSQL 16 integration, zero failures), `sdk/python` `pytest` suite (`142/142`), `validation/test_helm_chart.py` (`23/23`), `systemd` validation (`56/56`), documentation link checker (`504` links, `0` errors), and `gitleaks` secret scanning (`0` leaks).

## [0.7.1] - 2026-12-24

CellGlen `v0.7.1` stabilizes the runtime, simplifies runtime configuration updates, and qualifies the system under sustained load. It fixes a live-caught `runtimeCPU` teardown fencing P0 bug, closes P0/P1 async/keyed-create/PTY/failover correctness gaps, accelerates multi-spec sparse template builds and startup validation, and qualifies the runtime across a full 24-hour multi-node chaos soak and a 1,000-VM mixed-spec RAM cliff.

### Added

- **Tiered live updates for `vmm-helper.json` & `controlCIDRs`:** Support up to 64 `controlCIDRs` alongside numeric `controlAddresses` (up to 256, no DNS fallback) and allow non-draining `cellglen host policy-apply` updates for expanding `slots`/`maxCaptureMiB`, updating `controlAddresses`/`controlCIDRs`, updating `egressAudit`, and monotonically widening egress ceilings while keeping `uidBase`, `stateDir`, `networkIPv6`, and ceiling narrowing drain-gated.
- **Live `sharedFS` export reload:** `SIGHUP` on `node-agent` reloads local `worker.sharedFS` exports without restarting existing sandboxes.
- **Mixed-spec `runtimeCPU.scaleByVcpu`:** Optionally scale each sandbox's cgroup v2 `cpu.max` quota linearly with its template vCPU count up to the delegated parent limit.
- **Config ergonomics & wire evolution foundation:** Added `worker.memBackend` JSON configuration (preserving explicit `CELLGLEN_FC_MEM_BACKEND` overrides), human-readable `Duration` strings on `writeGuard` and `burstPressure`, `checkpointStore` camelCase aliases, and forward-compatible unknown-field tolerance on internal Wire RPC observation responses alongside strict `DisallowUnknownFields()` for local config files.
- **Operations observability guide:** Added standalone [`docs/operations/observability.md`](docs/operations/observability.md) covering built-in Prometheus metrics, `/livez`/`/readyz`, W3C `traceparent` correlation, NFLOG/broker audit, and redacted `debug bundle` triage.

### Changed

- **Runtime configuration & resource changes on drained nodes:** Removed mutable `operationTimeoutSeconds`, `balloon`, and direct-peer `portMin`/`portMax` from `node-agent` `journalCustody`; allowed zero-resident pool shrink and `runtimeCPU` quota updates when drained.
- **Parallel sparse template capture & startup validation:** Preserve sparse extents (`SEEK_HOLE`/`SEEK_DATA`) with single-pass SHA-256 hashing during template capture and validate multiple templates concurrently at startup (`spec-8c16g` on-disk size reduced `17 GiB → 393 MiB`, `44.3×`; 2-node 9-template build `623 s → 274 s`; 5-template cold start `~245 s → 130 s`).
- **One-way persisted state format note:** `v0.7.1` writes `journalCustody.cgroupRoot`, `egressCustody.policyDigest`, and checkpoint `captureVersion`/`workspaceLeases`. Back up stopped state before upgrading; direct binary downgrade to `v0.7.0` is not supported (see [Upgrades](docs/operations/upgrades.md#upgrading-from-v070-to-v071)).

### Fixed

- **`runtimeCPU` transient cgroup retire-busy P0 (`7ffb8d14`, caught live at Hour 1.66 of 24h soak):** Raised `runtimeCPURetireTimeout` (`250 ms → 2 s`), wrapped verified `retry==true` kernel teardown lag (`populated=1`/`EBUSY`) in `errRuntimeCPURetireBusy` so transient cgroup retirement keeps fail-closed RAM debit without permanently latching `n.ledgerErr` (`ledger_unavailable`), fixed re-acquisition under-charge via `w.memoryDebit(charged)`, and added one-shot `slog.Warn` logging on real ledger errors.
- **Keyed create, async queue, metering & PTY correctness:** Qualified PostgreSQL and in-memory keyed-create owner binding (`D3+M2`), async queue resource reservation and P2C visibility (`M3`), async `202` metering and `AsyncEventSink.DroppedCount` (`M1`), off-lock batch commits in `claimQueuedLocked` (`D2`), `/pty` pre-reservation and three-state replay cancellation (`D4`), and single `recovery-head` S3 failover scans eliminating `O(N²)` scans.

### Performance and live verification

- **Controlled five-way single-node ablation (`Node-HighMem`, 32 vCPU):** Confirmed `0.0%` overhead from 4 pre-allocated workspace volume slots (`38.92` vs. `38.47 creates/s` at `netns c=128`); sizing `CELLGLEN_VMM_HELPER_WARM_POOL=128` lifted `netns c=128` to **`40.34 creates/s`** (`c=64`: **`42.57/s`**) and pushed `base-vsock c=128` to a new single-node high of **`65.78 creates/s`** (`128/128`, P50 `1,056.2 ms`, P99 `1,942.5 ms`, `236.2 core-ms/VM`). `5/5` single-node operational checks passed.
- **24-hour multi-node extreme chaos, mixed-spec & oversubscription soak (`24h 01m 58s`, exit `0`):** **~49,000+ real KVM microVMs** (`15,926` rolling mixed-spec `1c`–`8c/16G`, `93` burst waves with `0` unexpected errors), **`46/46`** dual-node oversubscription storms (`644/644` `corrupt=0`), **`41/41` (`100%`)** chaos & operational drills (`live_policy_apply`, `SIGHUP sharedFS`, `active_drain_uncordon`, `SIGKILL node-1`, `SIGHUP controller`, `PG 2s pause`), **`3,781/3,782` (`99.974%`)** feature regression cycles, canary SLA **`99.916%`** baseline (`P50 6.82 ms`, `P99 9.17 ms`) and **`100.0%`** during storms (`P99 39.63 ms`). Zero 24-hour throughput drift (`sync_vsock_c128`: H0 `89.71/s` → H24 **`89.74/s`**; `c=256`: `78.04` → **`78.04/s`**), zero RSS/FD leaks, `dmesg_oom = 0`, `event_sink_dropped = 0`, **`0` `ERROR` lines across all 7 daemon logs**, SQLite `PRAGMA integrity_check = ok`.
- **1,000-VM mixed-spec RAM cliff & 450-VM simultaneous TTL storm:** Packed **`1,000/1,000`** concurrent mixed-spec VMs (`23.9×` vCPU / `9.9×` RAM oversubscription), drove physical RAM to **`84.58%`** (`Node-HighMem`) and **`86.87%`** (`Node-Compute`) with **`44/44` attackers `corrupt=0`**, **`9/32` graceful `503` shedding**, **`120/120` live `TieredDemoter` hibernations** (`16/16` wakes verified intact), **`450/450` simultaneous natural TTL expirations reaped in ~`15.5 s`**, **`100.0%` (`1,366/1,366`) canary SLA**, **`0` `ledger_unavailable`**, and **`dmesg_oom = 0`**.

See the [v0.7.1 live KVM benchmark and soak results](docs/operations/benchmarks.md#v071-live-kvm) and [project status and limits](docs/reference/limits.md).

## [0.7.0] - 2026-12-22

CellGlen `v0.7.0` adds live workspace volume changes, opt-in shared directories, and dynamic application routing. The release also wires Firecracker `v1.19+` `SharedMemfd` into UFFD restore and diff capture. E2B creates remain synchronous by default, and this release does not require a Firecracker upgrade.

### Added

- **Live workspace volumes (W1):**
  - `POST /v2/sandboxes/{id}/volumes/attach`, `GET /v2/sandboxes/{id}/volumes`, and `POST /v2/sandboxes/{id}/volumes/detach` operate on prepared template drive slots without restarting Firecracker. Attach supports read-write and read-only modes; detach preserves data for re-attachment.
  - Guest block access is set with `BLKROSET` before mounting, including slot reuse and restore. Read-only attaches use `mount -o ro`; the disposable backing stage can still be opened read-write by the VMM. Sparse drive slot identities survive hibernation and resume.
- **Opt-in `virtio-vsock` shared directories (W2):**
  - Operators configure named `worker.sharedFS` exports; creates request `sharedDirs` by name and guest path. Pure-Go `/dev/fuse` 7.x mounts use `AF_VSOCK` (host CID `2`, port `49984`), including on guests with no NIC. The proxy confines path resolution to the export with `openat2` and enforces read-only grants and export quotas.
  - The guest reconnects shared mounts after snapshot capture and before thaw. Guest CID `3` is local to each jail, so a same-sandbox wake can use a different host slot. A new sandbox does not inherit shared-directory grants from a capture.
- **Dynamic gateway access (W3):**
  - Controller-role `POST /internal/nodes/{id}/policy` sets a direct-peer node's `HTTPPortPolicy` to an allowlist or `any_app`, or restores the configured list. The node reconciles `nftables` `PublishedTCPRanges` for running sandboxes without restarting them. Explicit sandbox port grants still constrain routing; policy alone never grants unauthenticated access.
  - `POST /v2/sandboxes/{id}/tcp-endpoint` and `cellglen tcp endpoint` mint short-lived TLS hostnames for opted-in `tcpPorts`. A TLS-first client connects directly using the returned SNI hostname; the listener terminates TLS and forwards plain TCP to the guest without a local forwarder. The stream remains bound to the live sandbox lease.
- **Firecracker `v1.19+` `SharedMemfd` restore (W4):**
  - `CELLGLEN_FC_SHARED_MEMFD=off|auto|on` gates the UFFD restore path. A supported VMM passes `[uffd, memfd]` via `SCM_RIGHTS`; CellGlen validates contiguous memory regions, requests `"huge_pages":"None"`, and checks host shmem THP policy before use on Linux `< 6.4`.
  - Diff capture streams from the live memfd into `FCSDC1` without a raw RAM dump. `auto` falls back to one-descriptor `Uffd` when the preconditions are not met; `on` requires them. The live `v1.19.x` upgrade is not yet qualified.

### Fixed

- **Volume custody and packaging:** Fence forks against live and captured volumes, verify ambiguous guest mounts before rollback, and retain retryable custody when the helper outcome is uncertain. Package and install the native `vmm-jailer` beside `vmm-helper`.
- **Shared-directory lifecycle:** Preserve guest inode and mount identity, translate Linux file-open flags, and reconnect after a lost capture acknowledgement before thawing the guest.
- **Gateway policy and revocation:** Refresh routing and placement from live node policy, revalidate explicit grants when queued creates start, and revoke colocated TLS tunnels when the owning sandbox is deleted.

### Performance and live verification

- **Unit and integration:** `go test -race -count=1 ./...` passed **38/38 Go packages** (~8,000+ tests, zero races). `cmd/vmm-jailer/main.c` compiled with `cc -O2 -Wall -Wextra -Werror`. Race tests covered the two-FD handoff, contiguous partition validation, explicit `"huge_pages":"None"`, and pre-6.4 host THP safety.
- **Single-node live KVM — `22/22` feature checks passed:** `Node-HighMem` (32 vCPU / 62.5 GiB), Firecracker `v1.17.0`, `vmlinux-6.18.56`, native `vmm-jailer`, and resident `vmm-helper daemon`.
  - **W1:** Read-write attach **`315.6 ms`**, detach **`337.4 ms`**; Firecracker PID unchanged. Read-only writes returned `Read-only file system`; data persisted across re-attach to a different sandbox and sparse-slot read-only hibernate (`204`) and resume (`200`).
  - **W2:** Air-gapped `base-vsock` (`NO_NIC`, no `eth0`) and networked `base-v050` shared `datasets` (read-only) and `collab` (read-write). The symlink escape was blocked (`Symbolic link loop`), `tar`/`cp`/`mv`/`rm` worked with `O_NOATIME` handling, and the `1 MiB` quota returned `ENOSPC`. Step capture reconnected vsock, and CID-3 wake into a different slot preserved access.
  - **W3:** Static `[8080]` refused a request for `8123` (`503`); reserved port `49983` was rejected (`400`). After the `any_app` update, authenticated host routing to `8123` went from `403` to `200 OK` on an existing sandbox; unauthenticated requests still returned `401`, and a range including `49983` still returned `400`. The SNI hostname `t<base36>.<tcpDomain>` used a single 62-character label before the suffix. It carried `PING` / `+PONG_V070` directly; tampered SNI was rejected and delete revoked the open tunnel in **`51.4 ms`**.
  - **W4:** On Firecracker `v1.17.0`, `auto` fell back to one-FD `Uffd`; diff pause and resume remained intact.
- **Single-node `c=64` burst sanity:** `base-vsock` completed **`64/64`** at **`52.63 creates/s`**, P50 `889.9 ms`, P99 `1,213.3 ms`, `delta_netns=0`. `base-v050` (`netns`) completed **`64/64`** at **`39.83 creates/s`**, P50 `1,164.4 ms`, P99 `1,603.5 ms`. Both recorded zero errors.

See the [live KVM benchmark results](docs/operations/benchmarks.md#v070-live-kvm), [runtime internals](docs/architecture/firecracker-runtime.md), and [project status and limits](docs/reference/limits.md).

## [0.6.1] - 2026-12-22

CellGlen `v0.6.1` adds durable opt-in asynchronous sandbox creation, optimizes Firecracker UFFD restores, and keeps the existing network namespace during step rewind. Synchronous E2B creation remains the default.

### Added

- **Declarative asynchronous creates (L5-Async):**
  - Send `Prefer: respond-async` or `?async=true` to `POST /v2/sandboxes`, `POST /sandboxes`, `POST /v2/sandboxes/batch`, or `POST /v1/create-intents` to opt in to `202 Accepted`. Ordinary E2B creates still return `201 Created` after startup by default.
  - The execution node commits `queued` to its SQLite journal before acknowledging admission. This phase is distinct from the operation's `pending` and the binding's `starting` phases. Recovery retires interrupted queued work instead of replaying VM starts; PostgreSQL holds no live sandbox or queue rows. The per-node `maxAsyncQueued` caps queued work, and the worker pool is sized from node startup concurrency.
  - `DELETE` cancels queued or starting work and waits for owned teardown before returning `204`; cancellation settles as `cancelled` internally and subsequent sandbox details return `404`, not `state: failed`. Pending volume reservations apply to synchronous and asynchronous admission, and new create-intent submissions use `MaxConcurrentCreates`.
  - Shared PostgreSQL `Idempotency-Key` records replay `202` as well as `201`, including after a caller disconnects during submission. Changing the request body or async mode under the same key returns `409`. Batch create replay preserves the state returned by the underlying create rather than assuming `queued`.
- **Wait-on-connect/exec:** Management connect waits on the owner for `queued` or `starting` sandboxes. Authenticated guest requests do the same through both the local `DataTarget` and the remote cluster relay. A per-node waiter limit and timeout bound the wait; fast guest `/health` probes bypass it. HTTP/1 supports full-duplex forwarding and releases waiter capacity on disconnect.
- **Single-RPC restore bootstrap:** `cellglen-envd` advertises `X-Envd-Restore-Bootstrap: restore-v1` on `GET /health`. Authenticated `POST /bootstrap/restore-v1` applies guest network setup, atomic token rotation, clock/entropy/identity `runtimeSync`, validated `/run/cellglen-rollout.sh` exports, broker CA installation or purge, and optional thaw in that order when applicable. Older guest images automatically use the legacy bootstrap; ambiguous RPC failures do not trigger a retry via the legacy path.
- **Firecracker `v1.19+` `SharedMemfd` capture plumbing:** `CELLGLEN_FC_SHARED_MEMFD=off|auto|on` gates use by driver support and Firecracker version. Per-VM sealed memfds are released on removal or rewind. `StreamDirtyRangesFromMemfd` streams dirty guest memory into `FCSDC1` with parent merge, discard masking, and hot-chunk ordering, without writing a raw RAM file to disk. `auto` falls back to legacy pause/resume on `v1.17.0`; `on` rejects unsupported drivers. The live Firecracker `v1.19+` driver handoff remains pending.

### Changed

- **UFFD fault handling (L3-Core):** The lazy `uffdPollerPool` scales from the previous eight-shard ceiling to `min(max(NumCPU, 2), 32)`. The `uffdSparseBoundaries` index is cached by settled immutable file stamp (`fcStampSettled`), eliminating per-VM `SEEK_DATA`/`SEEK_HOLE` calls after indexing. The shared read-only `TemplateHotSet` learns startup faults and seals on startup completion (`sealTemplateHotSet`): up to 384 × 64 KiB (`24 MiB`) per template within a `256 MiB` node-wide LRU budget. Hot faults read lock-free from host RAM with no `pread`; cold misses read inline from page cache in 64 KiB windows without over-copying. Set `CELLGLEN_UFFD_HOTSET=off` to disable the cache. `HotChunkHint` recording feeds `FCSDC1` hot-front ordering from template learners and single-layer and layered `ChunkIndexedUFFDBacking` overlays.
- **Thin jail mounts (L2-Diet):** Go `vmm-helper` and C `vmm-jailer` (`VMMJ` v1) omit `/kernel` on snapshot restore and require it on cold boot; cold boots omit `/restore`. `JAIL_FLAG_DEV_DIR` uses one prebuilt private read-only `/dev` mount for `kvm`, `null`, `urandom`, and (networked VMs only) `net/tun`, with automatic per-device fallback.
- **Same-slot rewind (L2-Diet):** `RestoreStepInPlace` retains the existing slot, `netns`, `veth`/`tap0`, `nf_tables` rules, guest IP, and `vsock` allocation without `net-down` or `net-up`. It validates the capture-time egress digest and network mode, keeps rollback available until the thaw boundary, and purges stale guest broker CA and environment variables when broker routes are absent.

### Performance and live verification

- **Single-node KVM: `13/13` feature checks passed.** Live `TemplateHotSet` sealed after a `121.7 ms` first create; warm P50/P95 were `115.9`/`125.8 ms`. Same-slot rewind retained the exact network namespace inode in all five rounds (P50 **`196.9 ms`**, P95 **`214.2 ms`**, `100%` rollback and rogue-file purge). Fork verified old/new token responses of `401`/`200`, and Firecracker `v1.17.0` verified `SharedMemfd=auto` fallback.
- **Single-node async:** `202` in `7.78 ms`, immediate exec converged in `126.78 ms`, identical keyed submissions replayed and mismatches returned `409`. Batch admitted `8/8` in `15.29 ms` and all eight converged. `DELETE` during startup returned `204`; subsequent `GET` returned `404`.
- **Single-node A/B on `Node-HighMem`:** At `c=1`, `base-vsock` host CPU fell from `165.0` to `148.0 core-ms/VM` (`-10.3%`). At `c=128`, it reached **`62.27 creates/s` (`+2.7%`)** with P95 `1,988.0 ms` (`-3.5%`). `base-v050` (`netns`) improved at `c=32` to **`37.13 creates/s` (`+35.5%`)** with P95 `1,000.5 ms` (`-34.7%`), but declined at `c=64` (`42.24` → `42.01 creates/s`) and at `c=128` (`43.89` → `39.73 creates/s`, P95 `2,840.6` → `3,057.8 ms`).
- **Two-node synchronous `201` bursts:** Both templates admitted `100%` at `c=64`, `c=128`, and `c=256`. At `c=64`, `base-vsock` reached **`93.08 creates/s` (`+14.3%`)**, P99 `631 ms`; `base-v050` reached **`62.61 creates/s` (`+15.5%`)**, P99 `966 ms`. At `c=1000`, `base-vsock` admitted `522/1000` at `69.46 creates/s`, P99 `6,736 ms`; `base-v050` admitted `476/1000` at `57.68 creates/s`, P99 `7,657 ms`.
- **Two-node asynchronous `202` bursts:** At `c=256`, both templates admitted and readied `256/256`, at `90.05 creates/s` for `base-vsock` and `67.14 creates/s` for `base-v050`. At `c=1000`, `base-vsock` admitted **`990/1000`** (submit P99 **`299 ms`**), all ready in `15.98 s` (end-to-end P99 `15,788 ms`). `base-v050` admitted **`992/1000`** (submit P99 **`235 ms`**), all ready in `22.77 s` (end-to-end P99 `22,449 ms`). Admission latency is not readiness latency.
- The two-node runs on Firecracker `v1.17.0` (48 vCPU across `Node-HighMem` and `Node-Compute`) recorded `0` transport/timeout errors, `0` orphan VMs, and `Retry-After: 1` on `100%` of capacity `503`s.

See the [v0.6.1 live KVM benchmark tables](docs/operations/benchmarks.md#v061-live-kvm) for the complete setups, latency, CPU, admission, and placement results, and [project status and limits](docs/reference/limits.md) for operational boundaries.

## [0.6.0] - 2026-12-21

CellGlen `v0.6.0` improves Firecracker startup throughput, puts a tight bound on burst queueing, and makes routine fleet maintenance possible without daemon restarts. It also adds reconnectable guest sessions, the official browser template, and narrower grants for sandbox ports and objects.

### Added

- **Zero-downtime credential rotation**: `core.CertReloader` reloads TLS 1.3 credentials for `controller`, `node-agent`, and `data-gateway`; the controller's `ServerHotReloader` also rotates API keys through `core.APIKeySet`. SIGHUP and periodic reloads retain the last-known-good credentials on invalid input and leave live streams open.
- **Active drain, uncordon, and cluster events**: `POST /v2/nodes/{id}/drain` and `cellglen node drain` actively evict sandboxes through `NodeDrainEvictor` under the `CheckMaxUnavailable` disruption budget. The report includes transitional `starting` executions; on nodes without S3, locally paused and hibernated sandboxes are terminated rather than left behind. Each eviction pins the exact draining `policyVersion`, so a peer uncordon aborts stale queued evictions. The CLI has no overall active-drain timeout. `POST /v2/nodes/{id}/ready` and registry-aware `POST /internal/nodes/{id}/ready` uncordon dynamic `NodeRegistry` entries; `GET /v2/cluster/events` and `cellglen cluster events` expose the bounded `ClusterEventLog`.
- **Health and diagnostics**: Kubernetes-style `/livez` and `/readyz?verbose` on controller, `data-gateway`, and `node-agent`, plus the controller's `/readyz?exclude=pg` static-stability probe. Strict W3C Trace Context Level 1 `traceparent` validation propagates trace context on outbound `nodeagent` requests. `GET /internal/nodes` exposes a read-only `NodeHardwareFingerprint` (architecture, CPU model, vCPUs, RAM, kernel, KVM, `vhost-vsock`, and state filesystem); `cellglen debug bundle` collects redacted diagnostics into a `.tar.gz`.
- **Sandbox application access**: Each sandbox can request `httpPorts` within the selected node's operator-defined port ceiling. Direct writes to `metadata["cellglen.httpPorts"]` are rejected. Domain-separated HMAC-SHA256 `ScopedPortToken` capabilities (`v2_`) authorize individual ports. Configurable `AllowedWebSocketOrigins` pins the browser `Origin` across proxy hops to block cross-site WebSocket hijacking without breaking non-browser E2B SDK clients.
- **Reconnectable PTY, bounded exec, and safe tar uploads**: `POST /pty` creates a shell independent of its HTTP attachment; `GET /pty/attach?replay=true` replays up to 256 KiB of scrollback per session. `POST /pty/input` uses cancellation-aware PTY writes; `POST /pty/resize` and `DELETE /pty` resize or close the shell. `ExecuteWithLimits` bounds captured command output. `POST /files?extract=tar` rejects sparse PAX entries, symlinks, traversal, and oversized archives, uses `O_NOFOLLOW`, and publishes files by atomic sibling rename so interrupted uploads preserve pre-existing files.
- **Browser templates, guest hooks, and scoped S3 grants**: Build the official `browser` preset using `--preset browser` or online `/v3/templates` with `preset`, `shmMiB`, and allowlisted `chromiumFlags` (unsafe flags are rejected). Bounded `beforeSnapshot` and `afterRestore` hooks run direct argv in the guest. `ScopedObjectAccess` locks S3 presigned grants to a per-sandbox object prefix.

### Changed

- **Cluster admission and spillover (L5-Core)**:
  - `PlacementCapacityValues` includes `startupQueue` pressure (the waiting count) and active startup CPU pressure. The default `StartupOverflow` is a CoDel-style, eight-wave startup buffer (`min(10,000, 8 * MaxConcurrentStarts)`) with a `2 s` target and `6 s` maximum sojourn. Explicit operator queue settings are unchanged.
  - `/v1/commands` responses piggyback lock-free ORCA-style `PlacementCapacityHint` feedback with a snapshot-version-coupled, monotonic `ResourceSequence`. Hints do not extend `diskDeadline`; disk freshness still requires a full observation.
  - `chooseCapacityP2C` now reservoir-samples two eligible candidates across the cluster (`d=2`). Cross-node spillover is limited to authenticated, transient `NotAccepted` refusals: at most two total attempts, a `250–500 ms` jittered per-node cooldown, and an O(1) atomic `RetryBudget` that earns retry credit at `15%` of primary attempts, advances four bootstrap retries against future credit, and caps credit at 32 retries. Ambiguous execution outcomes are not retried on another node.
  - `MaxConcurrentCreates` is DB-free and independent of the AIMD database `WriteGuard`; PostgreSQL-backed idempotency and static create rate/burst guards still apply independently. Capacity `503` responses carry RFC 9110 `Retry-After: 1`.
- **Jail and kernel contention (L1 + L2)**:
  - The ~20 KiB C `vmm-jailer` (`cmd/vmm-jailer/main.c`) handles `AirGapped`, `Vsock`, and `ReadOnlyDrives` without a Go `vmm-helper jail` fork/exec fallback for those configurations. A private launcher mount namespace keeps per-VM `CLONE_NEWNS` from cloning host `/run/netns/cgvm-*` mounts; Landlock ABI v6 gates shared empty `netns` reuse for air-gapped VMs.
  - The fresh warm pool defaults to `min(256, Slots/2)` with a `250 ms` quiet window (`defaultWarmQuietWindow`); dirty `netns` slots are never recycled into it. `net-up` fuses `setns` operations, async teardown batches up to 32 slots before straggler `veth` checks, and state/slot directories on verified `tmpfs` skip redundant `fsync`.
  - `fc_engine.reserveSlot` allocates `vsock` slots top-down without taking warm slots first, preserving full capacity and excluding the exact builder slot intervals. The resource sampler caches successful `runtimeCPUValidateMembership` checks with a non-sliding `2 s` TTL and automatic invalidation.
  - `cellglen host setup` installs `/etc/udev/rules.d/99-cellglen-net.rules` for `cgv*` interfaces to suppress `systemd-udevd` and `systemd-sysctl` work during interface churn.

### Performance and live verification

- **Single-node real KVM — `21/21` feature checks passed.** On `Node-HighMem` (32 vCPU, 62.5 GiB, Skylake-SP), both templates admitted **`128/128`** at `c=128` with `AIMDWriteGuard` enabled. `base-vsock` went from `17/111` admitted/shed to `128/0` and **`57.99 creates/s` (`+19.6%`)**; `base-v050` (`netns`) went from `35/93` to `128/0` and **`42.57 creates/s` (`+34.2%`)**, using **`33.7%` less CPU per VM**.
- **Single-node pure bursts at `c=128`**: `base-v050` reached **`43.89 creates/s` (`+29.7%`)**, P95 `2,841 ms` (down from `3,709 ms`), and `335.4 core-ms/VM` (`-33.5%`). `base-vsock` reached **`60.62 creates/s` (`+8.1%`)**, P95 `2,059 ms` (down from `2,225 ms`), and `249.8 core-ms/VM` (`-14.3%`).
- **Two-node dynamic-registry cluster — `8/8` cluster operations checks passed**, including eviction of all four live VMs resident on `Node-HighMem` with `remaining: 0`, spillover to `Node-Compute`, and creation on both nodes after uncordon. Both `base-vsock` and `base-v050` (`netns`) admitted **`100%` (`0.0%` shed)** across `c=64`, `c=128`, and `c=256`, peaking at **`92.67 creates/s`** (`base-vsock` `c=128`, P99 `1,251 ms`) and **`54.73 creates/s`** (`base-v050` `c=128`, P99 `2,187 ms`). At `c=1000`, `base-vsock` admitted **`501/1000`** (`499` fast-shed) at **`61.97 creates/s`** (P50 `2,674 ms`, P95 `6,378 ms`, P99 **`7,070 ms`**) and `base-v050` (`netns`) admitted **`465/1000`** (`535` fast-shed) at **`55.71 creates/s`** (P50 `3,454 ms`, P95 `6,906 ms`, P99 **`7,106 ms`**), with `0` transport/timeout errors or orphan VMs and `Retry-After: 1` on every capacity `503`.

See the [v0.6.0 live KVM benchmark tables](docs/operations/benchmarks.md#v060-live-kvm) for the complete setups, latency, CPU, admission, and placement results, and [project status and limits](docs/reference/limits.md) for operational boundaries.

## [0.5.0] - 2026-12-21

Air-gapped `virtio-vsock` zero-`netns` fast path, dual `virtio-blk` shared read-only base drives, in-guest `<10 ms` `FICLONE` workspace checkpoints, RL `fork-from-step` + `batch` + `S3-FIFO`, zero-restart PostgreSQL dynamic node registry, `egressbroker` v2 streaming redaction, and cluster-ops P0/P1 hardening release on top of `v0.4.1`.

### Added

- **Air-gapped `virtio-vsock` fast path (`PUT /vsock` + `envd AF_VSOCK`)**:
  - Pure-deny sandboxes (no internet, credential broker, host storage ports, or published ports) automatically bypass Linux `netns`/`veth`/`tap`/`nf_tables` (`0` netns delta, eliminating kernel `rtnl_lock` contention) and route `envd` over Firecracker's per-VM jailed userspace UDS `virtio-vsock` (`guest_cid: 3` isolated per jail).
  - Hardened `vsockConn` with `*net.OpError` error wrapping so `net/http` HTTP/1.1 keep-alive connection pooling operates cleanly under concurrent bursts.
- **Dual `virtio-blk` shared read-only base drives & custom boot spec**:
  - Supports read-only shared base drive slots (`ro0`/`ro1`, `is_read_only: true`, no `discard`, `MOUNT_ATTR_RDONLY|NOSUID|NODEV`) backed by `templatebuild.BaseStore` with reference-counted pin lifecycles across template builds, snapshots, and deletions.
  - Added `ResolveBootSpec` cold-boot fallback for custom `(vcpu, memMiB)` overrides that differ from a template's captured snapshot geometry.
- **In-guest `<10 ms` `FICLONE` workspace file checkpoints (`/workspace/checkpoints`)**:
  - Authenticated `GET`/`POST /workspace/checkpoints`, `POST /workspace/checkpoints/{name}/restore`, and `DELETE /workspace/checkpoints/{name}` exposed through both `envd` and `guestproxy` (controller and `data-gateway`), hardened against 2-symlink chain escapes, arbitrary `rootPath` (rejecting `"/"` and system paths, canonicalizing via `EvalSymlinks`), and cross-device partial-restore data loss.
- **RL & tree-search rollouts (`fork-from-step`, `batch`, `deterministic`, `S3-FIFO`)**:
  - `POST /v2/sandboxes/{id}/checkpoints/step/fork` (and `cellglen sandbox fork-step`) fans out `1..64` isolated branches from a named step checkpoint sharing a scan-resistant `S3FIFOCache` wired directly into Firecracker UFFD paging; partial rollback failures return HTTP `500` with surviving branch identities intact.
  - `POST /v2/sandboxes/batch` (and `cellglen sandbox batch`) runs up to `64` create, rewind, or delete operations in one request with `PriorityBatch` admission, plus end-to-end `deterministic` rollout settings (`seed`, `fixedClockUnix`).
- **Zero-restart PostgreSQL dynamic node registry & fleet scheduling**:
  - Operators can register, relabel, taint, fence a specific incarnation, and remove nodes over controller-role mTLS (`cellglen node registry|register|label|fence|remove`). Both controllers and standalone `cellglen serve gateway` (including empty bootstrap `nodes: []`) watch the PostgreSQL registry without restarting. Static JSON remains the default.
  - Added multi-dimensional `NodeConditions` (merged across pushed heartbeats and polled `Info`), `Taints`/`Tolerations`, opt-in `AIMDWriteGuard` (`writeGuard.mode: "aimd"`), and power-of-two-choices (P2C) placement tie-breaking.
- **Egress broker v2, `parZstd` & 3-tier restore fidelity**:
  - Streaming O(1)-memory `RedactingReader` strips `Accept-Encoding` on credentialed upstream requests, scrubs echoed secrets across response headers and arbitrary chunk boundaries, and aborts truncated upstream streams cleanly.
  - AES-256-GCM envelope-sealed dynamic `network.rules` survive `autoPause` hibernate/wake cycles with upfront serialized envelope-size admission checks; 1-RPC `RemoteCredentialProvider` supports JSON mTLS `certFile`/`keyFile`/`caFile` and SSRF-filtered dialing.
  - Added configurable `parZstd` multi-frame archive workers (`checkpointStore.parallelZstdWorkers`) and 3-tier `PlanRestoreFidelity` (`memory -> rootfs -> volumes_only`).
- **Observability & Linux PSI closed-loop**:
  - Zero-dependency Prometheus RED metrics endpoint (`GET /v1/diagnostics/red/metrics`), bounded JSONL `AsyncEventSink` (`eventSink`, including `sandbox.relocated`), and Linux PSI closed-loop (`memory.pressure` / `io.pressure`) feeding `BalloonReclaimController` and `TieredDemoter`.

### Fixed & Hardened

- **Reboot-safe `runtimeCPU` ledger**: Atomic `cpu_root_receipt` rebinding on routine host kernel reboots when both `resident` and `runtime_cpu_run` custody tables are empty (`0` rows), after validating immutable `RootPath` and `ParentLimit` policy fields against the persisted receipt.
- **Per-node jittered observers & static stability**: Replaced the shared 8-worker `sweep.Wait()` head-of-line barrier with independent per-node jittered observer loops cleaned up immediately on registry removal; added a background-refreshed in-memory managed-template cache and split `WriteGuard` into independent PG-metadata and sandbox-create guards.
- **Scheduler, failover & resource guards**: Switched `capacity-v1` to filter-before-score over dynamic node directories (lifting the `[64]` static array cap), added a `>= 55%` network-partition failover circuit breaker (counting freshly fenced nodes immediately), tuned proportional per-sandbox `forwarding_budget` (`limit/4`, min `4`, default `16/64`), added graceful 5 s `node-agent` HTTP shutdown, and reconciled orphaned staged volume images after offline PG lease eviction.

### Performance

- **Verified 2-node real-KVM smoke & `virtio-vsock` throughput (`7/7` tracks / `42/42` PASS, default HTTP/1.1 keep-alives ON)**:
  - **Air-gapped `virtio-vsock` vs `netns` (`64`-VM UFFD bursts)**: `c=32` **`54.41 creates/s` (`+50.9%` vs `36.06/s`)**, P50 **`521.57 ms` (`-33.6%`)**, P95 **`605.85 ms` (`-34.3%`)**; `c=64` **`46.84 creates/s` (`+37.0%` vs `34.19/s`)**, P95 **`1,248.30 ms` (`-32.1%`)**; `0` netns/veth/tap/nftables and `0` CID collisions.
  - **In-guest `FICLONE` `/workspace/checkpoints` (public HTTPS)**: create P50 **`1.87 ms`**, restore P50 **`2.02 ms`**, delete **`1.28 ms`**.
  - **RL `fork-from-step` (`1 -> 8`, `16 MiB` dirty)**: **`511.97 ms` (`64.0 ms/branch`)**, **`88%`** `S3FIFOCache` hit ratio.

### Staged helpers

- `CertReloader` and `APIKeySet` (`internal/core/hot_reload.go`) are not yet wired into daemon hot reload (planned for `v0.6.0`). Firecracker `v1.19+` `SharedMemfd` support (`internal/vmm/firecracker/shared_memfd_linux.go`) is a staged helper only, not an active restore backend or a new runtime requirement.

## [0.4.1] - 2026-12-21

Production hardening release on top of `v0.4.0`. No Firecracker or guest kernel upgrade is required.

### Added

- **CLI**: `cellglen tcp forward SID PORT [--listen ADDR | --stdio]` bridges a local TCP listener or stdin/stdout (for example SSH `ProxyCommand`) to the authenticated `tcpPorts` raw TCP tunnel, preserving half-close. `cellglen sandbox step|steps|rewind` wraps the same-ID step checkpoint API.
- **`Idempotency-Key` on `POST /sandboxes` and `POST /v2/sandboxes` & stateless `create-intents`**: Identical retries return the original sandbox across both bounded single-node in-memory and PostgreSQL cross-controller HA stores; body mismatches return `409`. `POST /v1/create-intents` supports `storageMode: "none"`.
- **Snapshot clone entropy (`PUT /entropy`) & `runtime-sync-v1`**: Clones, forks, and resumed sandboxes reseed guest kernel entropy and resync wall clock; forks rotate `boot_id` and `/etc/machine-id` while hibernate/resume preserves identity.
- **Automatic `CGUFFD1` companion generation** at checkpoint publish (with S3 GC cleanup), so `RangeChunkUFFDBacking` remote restore works without an external publisher.

### Fixed

- **Volumes**: Quiet guest unmount (`syncfs`/`umount`/`fstrim`), idempotent mount on restore, `409` on step capture and rewind while writable volumes are attached (local and remote mTLS), and multi-node PostgreSQL + S3 `ObjectStoreDriver` volume metadata.
- **Guest runtime**: `/dev/shm` is mounted as `tmpfs` (`mode=1777`); `egressbroker` uses a 30-day CA and auto-renews 48-hour leaf certificates past 48 hours.
- **Data plane and HA**: Raw TCP tunnels wake `autoPause` sandboxes, PostgreSQL HA failover uses leases (`PostgresFailoverLeaseStore`), and `rewind_proxy` pools HTTP/2 mTLS connections.

### Performance

- Firecracker `v1.17.0` `virtio-blk` `discard: true` returns freed guest blocks to the host (`98.8%` reclaimed on `32 MiB` sparse ext4 test: `33.50 -> 0.40 MiB`), and 16-worker pressure-aware `virtio-balloon` reclaim recovered `6,546.3 MiB` (`+6.51 GiB` host `MemAvailable`) across `100` dirty VMs inside a `500`-VM host (`0` OOMs).
- Published `v0.4.0` and `v0.4.1` real-KVM single-host stress (`H1–H3`, `2c4G` cold create P50 `184.8 ms`, `92.27%` dirty hibernate PSS release) and 2-node HA cluster verification (`H4`, `48.75 creates/s` `+89.0%` vs single-host, `128/128` cross-controller `Idempotency-Key` storm -> `32` exact VMs) in [benchmarks](docs/operations/benchmarks.md).

## [0.4.0] - 2026-12-20

Enterprise storage, fleet autonomy, dynamic memory management, in-place step rollback, and cloud-native packaging release on top of `v0.3.1`.

### Added

- **Writable persistent workspace volumes (`internal/volumes`, `POST/GET/DELETE /v2/volumes`, `cellglen volumes`)**:
  - Host-side isolated staging (`LocalDriver` and chunked zstd `ObjectStoreDriver` with `If-Match` ETag CAS) attached as native Firecracker `virtio-blk` drives (`/dev/vdb`..`/dev/vdi`, up to 8 volumes per sandbox) with SQLite single-writer `FenceToken` leases, non-overlapping mount path validation, restart custody recovery, and resume/restore reattachment.
- **Same-ID in-place step rollback (`POST /v2/sandboxes/{id}/checkpoints/step`, `GET .../steps`, `POST .../rewind`)**:
  - Bounded named step checkpoints (`MaxStepsPerSandbox`) backed by compact `FCSDC1` diffs with exclusive per-sandbox mutation fencing, identity/token/lease preservation across rewind, embedded local and mTLS remote dispatch, and crash-safe recovery.
- **Dynamic memory management (`virtio-balloon` + watermark-driven tiered demotion)**:
  - Pre-boot Firecracker `virtio-balloon` configuration (`deflate_on_oom: true`, optional `free_page_reporting`) with post-restore `PATCH /balloon` reclaim controller (`BalloonReclaimController`, wake deflation, headroom floors).
  - Dual-watermark (`RAM` / `ActiveVMSlots`) adaptive tiered demotion (`TieredDemoter`: `ready -> paused -> hibernated -> remote-hibernated`) with capture-safe traffic wake preemption.
- **Fleet scheduling, autonomy & raw TCP tunneling**:
  - Label-based node placement (`nodeSelector` / `nodeLabels`), burst create vs. steady-state pressure scoring (`BurstPressureTracker`), controller write-capacity guard (`503 + Retry-After`), and batch metrics (`GET /sandboxes/metrics`).
  - Opt-in fenced dead-node relocation (`NodeFailoverController` with replacement checkpoint pin custody) and S3 HTTP Range GET chunked UFFD remote restore (`RangeChunkUFFDBacking` with legacy fallback).
  - Authenticated lease-bound raw TCP tunneling (`tcpPorts`, strictly excluding `49983`, preserving half-close `CloseWrite`, and tearing down immediately on revocation/expiry).
- **Disk I/O caps, 100-core scale primitives, streaming Page Cache isolation, phase trace & Helm chart**:
  - Per-sandbox cgroup v2 `io.max` disk bps/IOPS caps (`DiskIO`), 128-shard padded sandbox locks (`ShardedSandboxLocks`), hierarchical `TimerWheel` expiry scheduler, one-shot `sync_file_range + FADV_DONTNEED` streaming Page Cache isolation (never evicting shared read-only `snapshot.mem`), opt-in zero-overhead microsecond phase tracing (`internal/phasetrace`), and an official Helm chart (`deploy/helm/cellglen/`) with schema validation (`validation/test_helm_chart.py`).

## [0.3.1] - 2026-12-20

Cold-create concurrency scaling, zero-fork datapath, ultra-light C jailer, chunk-indexed zero-disk-write UFFD hibernation, and speculative wake-ahead release on top of `v0.3.0`.

### Added

- **Ultra-light zero-dependency C `vmm-jailer` (`cmd/vmm-jailer/main.c`)**:
  - Replaces per-VM Go runtime re-exec (`vmm-helper jail`) with a stripped ~20 KiB static C binary preserving 1:1 mount/pivot/rlimit/uid/gid/FD security parity and automatic Go fallback when unavailable.
  - Adds opt-in `CELLGLEN_VMM_JAILER_MEMORY_MERGE=1` (`prctl(PR_SET_MEMORY_MERGE, 1)`, degrading safely with non-fatal `EINVAL`/`ENOSYS` on pre-6.4 kernels) for Linux 6.4+ KSM deduplication across UFFD VMs.
- **Chunk-indexed compressed diff (`FCSDC1`) & zero-disk-write UFFD paging**:
  - Encodes dirty memory diffs into independent 64 KiB zstd chunks with a trailing `guest_offset -> (file_off, comp_len)` index; restores serve demand faults directly via `pread` + decompress + `UFFDIO_COPY` with `0 B` expanded RAM disk write and full backwards compatibility with `FCSDF1` and `file` mode.
  - Adds `HotChunkHint` hot-front physical layout & preemptive idle-aware prefetch, multi-layer `LayeredChunkUFFDBacking` (1–4 read-only diff layers), 64-shard SHA-256-keyed `SharedChunkCache` for multi-branch tree-forks, and atomic `UFFDStats` telemetry.
- **Speculative wake-ahead (`POST /v2/sandboxes/{id}/prewarm`)**:
  - Adds an idempotent, bounded async prewarm endpoint (`200`/`202` in ~1 ms) sharing the existing `singleflight` wake path so agent frameworks can warm suspended sandboxes ahead of tool execution.

### Performance

- **Zero-fork `vmm-helper` Netlink datapath & WAL group-commit**:
  - Eliminated remaining hot-path `ip`, `nft`, `cp`, and Go `vmm-helper jail` subprocesses via pure-Go Netlink `netns`/`veth`/`tap0` management, zero-commit static `iifname "cgv*" masquerade` host NAT, RTNETLINK host IP caching, `NFT_MSG_GETGEN` digest caching, and zero-fork `FICLONE` rootfs cloning.
  - Added `SQLiteBatcher` WAL group-commit (`_synchronous=FULL`, `SAVEPOINT` per-op isolation, non-starving leader handoff), lock-free resource/catalog sampling, pre-admission startup slot gating, shared bounded UFFD epoll multiplexing (`<= 8` shards), 0-wakeup idle NFLOG netpoller, and HTTP/2 `MaxConcurrentStreams: 2048`.
- **Verified single-host 32 vCPU / 62.5 GiB nested-KVM gains vs. `v0.3.0`**:
  - **Sequential create P50**: `231.1 → 137.0 ms` (`file`, **`-40.7%`**) and `221.5 → 151.2 ms` (`uffd`, **`-31.7%`**); `0` `nft`/`ip`/`cp`/Go-jail forks; `vmm-helper` CPU cut `-54.7%` to `-64.4%`; parallel `c=128` delete `3.5×–4.5×` faster (`132–305.6/s`).
  - **Concurrent `uffd` create (`0` `503`s)**: `c=32` (`500` VMs) `14.90 → 17.39/s` (`-30.7%` P50), `c=64` `16.74 → 26.55/s` (**`+58.6%`**), `c=128` `20.01 → 26.37/s` (`+31.8%`), `c=256` `22.16 → 25.93/s` (`+17.0%`); `c=1000` burst `466 → 540` `201`s (`+15.9%` VMs, `-33.8%` P50).
  - **Dirty local wake & `/prewarm` (`FCSDC1`, `0 B` RAM disk write)**: `32M+8M` cold wake `771.1 → 512.7 ms` (`-33.5%`; pure 32M RAM `412–423 ms`); settled `/prewarm` client `FirstExec` **`28.8 ms`** (`26.8×` vs `v0.3.0`, `31.4 ms` on `128M`); `HotChunkHint` prefetch cuts pager fault service time `-41.1%` to `-43.2%`.
  - **64-branch Tree-Fork (`LayeredChunkUFFDBacking` + `SharedChunkCache`)**: `98.79%` cache hit ratio, compressed disk reads cut **`65.7×`** (`1,096.6 → 16.7 MiB`), fault service time **`6.99×`** faster, `verifyExec` P50 **`2.04×`** faster.
  - **25-round repeated hibernate-wake stability**: `25/25` PASS, flat wake latency (`377.6` vs `390.3 ms`), flat diff size (`11.7–13.7 MiB`), `0` FD leaks.

## [0.3.0] - 2026-12-19

Runtime capability, online template conversion, and universal cold-start/restore latency release. Ships automatic pause with traffic wake-up, opt-in online OCI/Dockerfile template builds with mTLS cluster distribution, `getHost` subdomain routing with RFC 6455 WebSockets and signed file URLs, a `code-interpreter` scientific-Python template preset, native Netlink `nf_tables`, slim `envd` cold-start readiness/network init, and Firecracker UFFD lazy page-in restore.

### Added

- **Automatic pause on lease expiry (`autoPause`) & singleflight traffic wake-up (F1)**:
  - `POST /v2/sandboxes` accepts `autoPause: true` (and `cellglen sandbox create --auto-pause`); sandbox details and listings expose `autoPause`.
  - When an `autoPause` sandbox's lease expires, the owning node automatically hibernates it (falling back to resident `paused` if `maxSnapshots` is full) with a bounded settlement deadline, promoting to `autoPauseRetentionSeconds` (default `2592000` s / 30 days; configured on `sandboxd.json` locally or each `node-agent.json` in cluster mode) once native suspension is confirmed.
  - Authenticated data-plane requests to an expired or suspended `autoPause` sandbox share one same-identity resume, with credentials checked for each request. Waking an automatically paused sandbox grants a fresh active lease using its original creation `timeout` (`defaultTimeoutSeconds` if omitted at creation). After manual suspension, resume keeps any later `endAt`. On legacy nodes without a recorded timeout, traffic wake falls back to `defaultTimeoutSeconds` if the resumed lease has expired or has at most one second left.
- **Online OCI/Dockerfile template builds (`POST /v3/templates`) & live mTLS cluster sync (F2)**:
  - Added opt-in `GET /v3/templates`, `POST /v3/templates`, `POST /v3/templates/{templateID}/builds/{buildID}`, `GET /v3/templates/{templateID}/builds/{buildID}/status` (with incremental `logsOffset` polling), and `DELETE /v3/templates/{templateID}` gated by controller `templateBuild` (`enabled`, `backend`, `workDir`, `store`, `firecracker`, resource/concurrency caps, and `autoSyncNodes`).
  - Execution nodes add `templateStore` (`localDir` or `s3`) and `templateCacheDir` to fetch verified template bundles over private controller-role mTLS (`SyncTemplate`/`RemoveTemplate`) and register them dynamically into `worker.DynamicTemplateEngine` without restarting nodes.
- **`getHost` subdomain routing, RFC 6455 WebSocket upgrades, and signed file URLs (F3)**:
  - Added `sandboxDomain` on controller (`server.Config`) and standalone data gateway (`datagateway.Config`) to return `domain` on create/connect/details and route `<port>-<sandboxID>.<sandboxDomain>` requests alongside `E2b-Sandbox-Id`/`E2b-Sandbox-Port` headers.
  - Added operator opt-in `publicAppPorts` (subset of declared `httpPorts`, excluding `49983`) on controller, `node-agent`, and `data-gateway` for unauthenticated browser/client access to declared application ports.
  - Enabled validated RFC 6455 WebSocket upgrades (`GET`, `Upgrade: websocket`, `Connection: upgrade`, `Sec-WebSocket-Version: 13`, 16-byte base64 `Sec-WebSocket-Key`, zero body) on declared application `httpPorts` with bidirectional teardown on sandbox deletion, suspension, or lease expiry (`CONNECT` and non-WebSocket upgrades remain `403`).
  - Added signed file URL verification on `envd` `/files` (`GET` read / `POST` write) supporting E2B `v1_` (unpadded standard-base64 SHA-256) and `v2_` (HMAC-SHA256 with required `signature_expiration`) signatures without exposing `envdAccessToken` in URLs.
- **`code-interpreter` template preset**:
  - Added built-in `code-interpreter` template preset (`python:3.12-slim` with `numpy`, `pandas`, `matplotlib`, `pillow`, recommended `1024 MiB` RAM / `2048 MiB` disk) in `cellglen up --preset code-interpreter` and `cellglen template build --preset code-interpreter`.
- **Firecracker UFFD lazy page-in snapshot restore & jailed `/run/uffd.sock` (A3)**:
  - Implemented Linux `userfaultfd` lazy page-in snapshot restore (`internal/vmm/firecracker/uffd_linux.go`, `internal/worker/fc_uffd_linux.go`) streaming pages on demand from `snapshot.mem` or local sparse diff bundles (`FCSDF1`) via quota-accounted file-backed overlays without expanding full RAM files, with `pidfd` exit monitoring and pager error supervision.
  - Extended `vmm-helper` (`spawn --snapshot ID --uffd`) to bind-mount only `snapshot.state` and the VM's node-owned `/run/uffd.sock` inside the jail.
  - Controlled via `CELLGLEN_FC_MEM_BACKEND` (`file` default, `uffd`, or `auto` with pre-dispatch fallback to `file` when kernel-mode `userfaultfd` is unavailable).

### Performance

- **Native Netlink `nf_tables` in `vmm-helper` (A1)**:
  - Replaced hot-path `nft` CLI forks in `vmm-helper` (namespace policy apply, host NAT, domain sets, observation, and counters) with native Netlink `nf_tables` (`github.com/google/nftables`, 4 MiB socket buffers, redundant `NEWRULE` echo suppression, cross-backend digest format compatibility).
  - Controlled via `CELLGLEN_VMM_HELPER_NFT_BACKEND` on `cellglen-vmm-helper.service` (`netlink` default; `cli` restores legacy `nft` subprocesses).
- **Slim `envd` cold-start readiness handshake & inline native guest network init (A2)**:
  - Extended `cellglen-envd` `POST /init` (and `POST /bootstrap/network-v1`) to apply `/etc/resolv.conf` and IPv6 guest network configuration inline and return `X-Envd-Guest-Network: applied-v1` and `X-Envd-Init-Ready: ready-v1` (`X-Envd-Guest-Network: native-v1` on `GET /health`), eliminating separate guest shell bootstrap round-trips during create and restore while retaining backwards-compatible fallback for older `envd` images.
- **Verified single-host 32 vCPU / 62.5 GiB nested-KVM gains vs. `v0.2.1`**:
  - **Sequential create P50**: `315.7 ms` (`v0.2.0`) → **`231.1 ms`** (`v0.3.0 file`, `-26.8%`) / **`221.5 ms`** (`v0.3.0 uffd`, `-29.8%` / `1.43×`), with `0` `nft` subprocess executions.
  - **Concurrent create throughput (`0` non-503 errors)**: `c=32` (`500` VMs) `7.35 → 9.23/s` (`file`) / **`14.90/s`** (`uffd`, **`2.03×`**); `c=256` (`256` VMs, `0` `503`s) `8.57 → 11.17/s` (`file`) / **`22.16/s`** (`uffd`, **`2.59×`**); `c=1000` single-wave burst `281 → 323` (`file`) / **`466`** (`uffd`, **`+65.8%`**) `201 Created` VMs.
  - **Local diff hibernation restore P50 (`uffd` overlay)**: idle `378.8 → 272.5 ms` (`1.39×`), dirty `32M+8M` `854.3 → 771.1 ms` without expanding `512 MiB` `snapshot.mem`.

## [0.2.1] - 2026-12-19

Maintenance, zero-error high-concurrency polish, and hot-path efficiency release on top of `v0.2.0`.

### Fixed

- **Guest `envd` post-exit pipe-drain cutoff under heavy vCPU contention**: Replaced the fixed `500 ms` post-exit wait in `internal/envd/process.go` with kernel-informed pipe draining (`TIOCINQ` / `POLLHUP` via `SyscallConn`), closing non-PTY stdin immediately after `cmd.Wait()` outside `stdinMu` while keeping a `500 ms` stall / `5 s` hard cap for leaked grandchildren. Eliminated transient truncated/empty `exec` stdout under `c=1000` CPU preemption (`36,480/36,480` requests with `0` errors on 32 vCPU / 62.5 GiB nested KVM, down from `10/36,480` on `v0.2.0`).

### Performance

- **Burst egress-audit probe coalescing & indexed `Sandbox.list` catalog cache**:
  - Coalesced concurrent egress-audit persistence probes via `singleflight` with a `500 ms` positive-only TTL, eliminating SQLite writer contention and `502` bursts during dense concurrent creates (`0/1,000` `502`s at `c=1000`).
  - Added an `UpdateHook`-invalidated lightweight catalog index with batched page-only loading, byte-bounded caches, deep-copied delivery boundaries, and cancellation-aware queries. On `500` live VMs, `GET /v2/sandboxes` dropped from `211.7 → 51.4 ms` (`limit=1000`) and `848.7 → 206.1 ms` (5-page `limit=100`, `4.12×` faster).
- **`data-gateway` & `node-agent` zero-redundancy data-plane forwarding**:
  - Reused the `datagateway.Handler` and shared reverse proxy across requests, introduced unforgeable `InspectValidated` / `OutboundBinding`, and removed duplicate inspect passes and redundant header cloning.
  - Reduced `BenchmarkDataGatewayProxy` latency by `-31.0%` (`-26 allocs/op`), cut `cellglen` CPU/request by `-12.4%` to `-20.0%` on `64 KiB` file traffic, and sustained `4,581.5 ops/s` (`0` errors) on `c=1000` `exec`.
- **Parallel pooled local `FCSDF1` diff hibernation & restore**:
  - Pooled multi-core `zstd` (`SpeedFastest`, wire-compatible RFC 8878), pipelined async SHA-256 verification, `errgroup`-parallel `mem`/`rootfs`/`state` processing, `SEEK_DATA` hole skipping, and per-chunk cancellation checks.
  - Cut 32 MiB memory + 8 MiB rootfs dirty local hibernation P50 from `1,471 → 738.6 ms` (`1.99×` faster) and restore P50 from `1,470 → 854.3 ms` (`1.72×` faster) at identical `25.10 MiB` archive size.

## [0.2.0] - 2026-12-19

Runtime density, latency, hibernation, incremental checkpoint, and data-plane throughput release. Eliminates per-sandbox helper processes and hot-path `sudo` calls while adding sparse compressed diff hibernation, incremental S3 checkpoints with active-pin protection and leased GC, and lock-free data-plane hot paths.

### Added

- **Resident privileged `vmm-helper daemon`**:
  - New `cellglen-vmm-helper.service` (`KillMode=process`, `LimitNOFILE=1048576`) listening on root-owned `/run/cellglen/vmm-helper.sock` (`0660 root:<nodeGID>`) with mutual `SO_PEERCRED` peer authentication, `SCM_RIGHTS` FD passing, live `/etc/cellglen/vmm-helper.json` and Firecracker/kernel artifact reload (including `SIGHUP`), an `epoll+pidfd` VMM reaper, an `inotify` O(1) slot index, and single `nft -j list ruleset` coalescing.
  - `cellglen host setup --install-systemd` installs `cellglen-vmm-helper.service` alongside `cellglen-local.service` and `cellglen-node-agent.service` (which declare `Wants=`/`After=cellglen-vmm-helper.service`).
  - `cellglen doctor` adds a `vmm_helper_daemon` socket check, and `cellglen service` supports the `--name vmm-helper` alias.
  - Controlled via `CELLGLEN_VMM_HELPER_SOCKET` (unset auto-discovers `/run/cellglen/vmm-helper.sock` with automatic legacy `sudo -n vmm-helper` fallback when absent; a canonical absolute path fails closed; `off`/`disabled`/`none` forces legacy `sudo`).
- **Fresh warm slot netns pool & async teardown**:
  - Daemon-managed fresh, never-reused blank network namespace pool (`CELLGLEN_VMM_HELPER_WARM_POOL`, default `min(32, slots/4)`, `0` disables; drained cleanly on policy reload and shutdown) paired with a 4-worker bounded `asyncTeardown` queue with per-slot `WaitSlot` fencing.
- **Local sparse compressed diff hibernation (`firecracker.hibernation/1`)**:
  - Uses Firecracker dirty-page tracking (`snapshot_type: "Diff"`), Linux `FS_IOC_FIEMAP` rootfs diffing (skipping shared reflink extents), and zstd-compressed `FCSDF1` sparse streams with a stat-keyed base SHA-256 cache.
  - Reclaims unused R1 disk cache quota immediately via `Shrink(actualBytes)` to the actual compressed diff size (backwards-compatible with `v0.1.0` uncompressed local hibernation snapshots).
- **Incremental S3 checkpoints (`manifest v2`), active pins, lifecycle API & leased GC**:
  - Remote hibernation auto-publishes the shared `template-<sha256>` `v1` base once per template identity and emits incremental `manifest v2` (`FCSDF2`) diff archives; receivers holding the verified local template base coalesce locally via `CoalesceFromBaseDir` with zero S3 base `GET`s.
  - Active remote-hibernated sandboxes record S3 pins at `v1/pins/<checkpointID>/<sandboxID>.json`, causing `DELETE /v1/checkpoints/{id}` to return `409 Conflict` until resumed or removed.
  - New controller HTTP routes `GET /v1/checkpoints` (`limit` 1..200, `cursor`) and `DELETE /v1/checkpoints/{id}` (tombstones checkpoint; requires `checkpointStore` configured on the controller), plus `manifestVersion` support on `GET /v1/checkpoints/{id}` and `POST /v1/checkpoints/{id}/restore`.
  - New CLI commands `cellglen checkpoint list`, `cellglen checkpoint delete`, and `cellglen checkpoint gc` (runs directly against S3 with conditional `v1/gc/lease.json` locking, `--dry-run`, and `--grace`, requiring zero PostgreSQL rows).

### Changed

- **Direct slot-peer dialing & in-process NFLOG audit multiplexing**:
  - Eliminates per-sandbox `vmm-helper proxy` and `vmm-helper net-audit` child processes (`0` per-VM helpers). `cellglen` dials guest slot peer IPs directly on port `49983` and declared `httpPorts`, and multiplexes `SCM_RIGHTS`-passed NFLOG netlink FDs on Go's shared runtime netpoller with flat OS thread counts.
  - Firecracker nodes no longer allocate host `portMin..portMax` loopback ports (fields remain accepted in configuration JSON for compatibility; `maxInstances` is no longer capped by the port range).

### Performance

- **Data-plane hot-path optimization**: Added an SQLite `UpdateHook`-invalidated in-memory instance binding cache, moved `timerfd` open/close off `Agent.mu`, and switched Firecracker peer slot lookup to `RWMutex`.
- **Verified single-host nested-KVM gains vs. `v0.1.0`** (see [`docs/operations/benchmarks.md`](docs/operations/benchmarks.md)):
  - **Sustained data plane (`c=1000` across `500` live VMs, 32 vCPU)**: **`4,493.1 ops/s`** direct `exec` (`3.84×`, P50 `858.2 → 89.8 ms`) and **`1,764.5 rt/s` / `220.6 MiB/s`** 64 KiB file write+read (`2.90×`, `0.00%` error, P50 `1,595 → 316.5 ms`).
  - **Density (16 vCPU / 31.1 GiB, exact same host)**: `1,000` idle VMs (`0` errors) with `29.5×` lower helper/daemon PSS (`7,122 → 241.6 MiB`), `+10.35 GiB` more free RAM, `1.95×` faster total ramp (`369.1 → 188.9 s`), and `15.5×` faster teardown (`335.1 → 21.57 s`); active `32 MiB` ceiling rose `+24.0%` (`429 → 532` live VMs, `0` OOM). Reached `950/950` active `32 MiB` VMs with `16.85 GiB` RAM still free on 32 vCPU / 62.5 GiB.
  - **Lifecycle & hibernation (32 vCPU / 62 GiB)**: Sequential create P50/P95 `491.3/1,211.7 → 315.7/320.4 ms` (`-36%/-74%`), delete P50 `208.9 → 54.7 ms` (`3.8×`), `0` hot-path `sudo` calls; idle local diff hibernation `577.34 → 0.52 MiB` (`1,110×` smaller, `4.7×` faster), warm-base S3 `manifest v2` remote hibernation `-58%` bandwidth on dirty VMs (`25.32 MiB`) and `0.51 MiB` on idle VMs.

### Fixed

- Added a bounded `250 ms` (`5 ms` step) cgroup v2 `populated`/`EBUSY` settlement poll in `RuntimeCPURun.Retire()` (re-verifying inode custody on each attempt) so fast async teardowns do not transiently trigger `ledger_unavailable`.

## [0.1.0] - 2026-12-16

Initial open-source release of CellGlen: self-hosted, E2B-compatible Firecracker microVM sandboxes on plain Linux `/dev/kvm`.

### Added

- **Core runtime & unified 3-binary Linux `x86_64` distribution**:
  - `cellglen` CLI and daemons (`up`, `init`, `serve controller|node-agent|gateway`, `template build`, `host setup|policy-apply`, `cluster`, `node`, `secret`, `egress`, `diagnostics`, `doctor`, `service`, and sandbox operations).
  - Static root-owned `vmm-helper` for Firecracker VM jail isolation, cgroup v2 placement, and per-slot `nftables` enforcement (sole `NOPASSWD` sudo target), paired with host-side authenticated HTTP forwarding to declared guest `httpPorts`.
  - Static pure-Go `cellglen-envd` guest daemon for commands, files, PTY, and directory watch (`inotify`).
- **Single-host bootstrap & multi-node HA clusters**:
  - Guided single-host provisioning (`sudo cellglen up --user "$SERVICE_USER" --preset python`) with embedded SQLite, host hardening (`/etc/sudo.conf` `Set probe_interfaces false`, sudoers defaults, `cellglen doctor` preflight checks), offline template builds (`base`, `python`, `node`), and systemd integration.
  - Leaderless active-active multi-controller clusters backed by PostgreSQL (7 cold metadata/vault tables; zero live sandbox rows), optional route-tagged standalone `data-gateway`, TLS 1.3 role-based mTLS, `node drain` / `node ready`, fenced `--force-offline` eviction, API key rotation, and leaf certificate renewal.
  - Parallelized `node-agent` startup recovery and automatic reaping of abandoned `starting` and expired `suspension-pending` records.
- **Zero-trust networking & host-side credential brokering**:
  - Default-deny per-slot `nftables` egress with atomic `PUT /sandboxes/{id}/network` policy updates and a shared O(1) host NAT chain.
  - Multiplexed host DNS proxy with CNAME validation, protected-IP refusal, and netlink-confirmed timed IP leases.
  - Host-side selective-SNI HTTPS credential broker with per-sandbox ephemeral CAs, write-only AES-256-GCM `/secrets` vault, static operator routes, SSRF-safe upstream dialing, and bounded SQLite egress/broker auditing.
- **Official E2B `2.55.0` SDK compatibility & CellGlen native lifecycle extensions**:
  - Official E2B `2.55.0` JavaScript and Python (sync/async) SDK workflows: sandbox lifecycle, commands, files, PTY, directory watch (`inotify`), `pause` / `connect` auto-resume, local/remote hibernation, full local snapshots, and parallel `fork`.
  - CellGlen native HTTP/CLI extensions: S3 checkpoints, read-only S3 `/dataset` bindings, and recoverable create intents.
- **Documentation & repeatable verification suites**:
  - Full operator and integration documentation under [`docs/`](docs/index.md), benchmark baselines in [`docs/operations/benchmarks.md`](docs/operations/benchmarks.md), repeatable harnesses in [`validation/benchmarks/`](validation/benchmarks/README.md), and the zero-trust demo in [`examples/zero-trust-demo/`](examples/zero-trust-demo/README.md).

[Unreleased]: https://github.com/cwj2001/cellglen/compare/v0.9.9...HEAD
[v0.9.9]: https://github.com/cwj2001/cellglen/releases/tag/v0.9.9
[0.9.8]: https://github.com/cwj2001/cellglen/releases/tag/v0.9.8
[0.9.7]: https://github.com/cwj2001/cellglen/releases/tag/v0.9.7
[0.9.6]: https://github.com/cwj2001/cellglen/releases/tag/v0.9.6
[0.9.2]: https://github.com/cwj2001/cellglen/releases/tag/v0.9.2
[0.9.1]: https://github.com/cwj2001/cellglen/releases/tag/v0.9.1
[0.9.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.9.0
[0.8.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.8.0
[0.7.1]: https://github.com/cwj2001/cellglen/releases/tag/v0.7.1
[0.7.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.7.0
[0.6.1]: https://github.com/cwj2001/cellglen/releases/tag/v0.6.1
[0.6.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.6.0
[0.5.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.5.0
[0.4.1]: https://github.com/cwj2001/cellglen/releases/tag/v0.4.1
[0.4.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.4.0
[0.3.1]: https://github.com/cwj2001/cellglen/releases/tag/v0.3.1
[0.3.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.3.0
[0.2.1]: https://github.com/cwj2001/cellglen/releases/tag/v0.2.1
[0.2.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.2.0
[0.1.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.1.0
