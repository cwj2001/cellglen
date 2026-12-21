# Changelog

All notable changes to CellGlen are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Further release plans are tracked in [ROADMAP.md](ROADMAP.md).

## [0.5.0] - Unreleased

### Added

- **Dynamic node registry**: Operators can register, relabel, fence a specific incarnation, and remove nodes over controller-role mTLS. Controllers and standalone gateways can watch the same PostgreSQL registry without restarting. Static JSON remains the default.
- **Admission and placement**: Adaptive AIMD write limits (`writeGuard.mode: "aimd"`), an opt-in power-of-two-choices (P2C) placement tie-break, node taints and tolerations, and admission checks for node conditions such as memory pressure or unavailable KVM.
- **RL rollouts**: Pass deterministic settings to individual or batch creates. Batch up to 64 create, rewind, or delete operations with `POST /v2/sandboxes/batch`, or fork independent sandboxes from a named step. A partial rollback returns the surviving branches when reported by the node.
- **Observability**: An asynchronous event sink (`eventSink`) and Prometheus rate, error, and duration (RED) metrics at `GET /v1/diagnostics/red/metrics`.
- **CLI**: `cellglen node registry|register|label|fence|remove`, `cellglen sandbox batch`, and `cellglen sandbox fork-step`.

### Staged helpers

- `CertReloader` and `APIKeySet` are not wired into daemon hot reload. Firecracker `v1.19+` `SharedMemfd` support is a helper only, not an active restore backend or a new runtime requirement.

## [0.4.1] - Unreleased

Production hardening release on top of `v0.4.0`. No Firecracker or guest kernel upgrade is required.

### Added

- **CLI**: `cellglen tcp forward SID PORT [--listen ADDR | --stdio]` bridges a local TCP listener or stdin/stdout (for example SSH `ProxyCommand`) to the authenticated `tcpPorts` raw TCP tunnel, preserving half-close. `cellglen sandbox step|steps|rewind` wraps the same-ID step checkpoint API.
- **`Idempotency-Key` on `POST /sandboxes` and `POST /v2/sandboxes`**: An identical retry within a bounded `10m` in-memory window returns the original sandbox; reusing a key with a different body returns `409`.
- **Snapshot clone entropy (`PUT /entropy`)**: Clones, forks, and resumed sandboxes reseed guest kernel entropy and resync clock and identity.
- **Automatic `CGUFFD1` companion generation** at checkpoint publish, so `RangeChunkUFFDBacking` remote restore works without an external publisher.

### Fixed

- **Volumes**: Quiet guest unmount (`syncfs`/`umount`/`fstrim`), idempotent mount on restore, `409` on step capture and rewind while writable volumes are attached, and multi-node PostgreSQL + S3 `ObjectStoreDriver` volume metadata.
- **Guest runtime**: `/dev/shm` is mounted as tmpfs; `egressbroker` renews its CA and leaf certificates past 48 hours.
- **Data plane and HA**: Raw TCP tunnels wake `autoPause` sandboxes, PostgreSQL HA failover uses leases, and `rewind_proxy` pools mTLS connections.

### Performance

- Firecracker `v1.17.0` `virtio-blk` `discard: true` returns freed guest blocks to the host, and `virtio-balloon` reclaim runs concurrently and pressure-aware.
- Published `v0.4.0` real-KVM single-host stress and 2-node cluster verification in [benchmarks](docs/operations/benchmarks.md).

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

[Unreleased]: https://github.com/cwj2001/cellglen/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.3.0
[0.2.1]: https://github.com/cwj2001/cellglen/releases/tag/v0.2.1
[0.2.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.2.0
[0.1.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.1.0
