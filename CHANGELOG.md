# Changelog

All notable changes to CellGlen are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Planned `v0.3.0` work is tracked in [ROADMAP.md](ROADMAP.md).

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

[Unreleased]: https://github.com/cwj2001/cellglen/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/cwj2001/cellglen/releases/tag/v0.2.1
[0.2.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.2.0
[0.1.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.1.0
