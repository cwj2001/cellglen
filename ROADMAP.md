# CellGlen roadmap

<a id="v041-current-release"></a>
<a id="v040-current-release"></a>
<a id="v031-current-release"></a>
<a id="v030-current-release"></a>
<a id="v020-current-release"></a>
<a id="v010-current-release"></a>
<a id="v020-next"></a>

<a id="v080-current-release"></a>
<a id="v071-current-release"></a>
<a id="v070-current-release"></a>

## v0.8.0 — Shipped (2026-12-26): Production Hardening, Dynamic Fleet Ops & Developer DX

- **P0 production reliability & zero-PG edges:** Shipped end-to-end `409` node self-fencing and `GatewayNodes` route revocation, controller-brokered volume leases revoking direct PostgreSQL access from `node-agent`, signed mTLS node directories removing PostgreSQL from edge `data-gateway`, consolidated PostgreSQL pooling, concurrent S3 Checkpoint GC with lease renewal and HA scheduling, HA `managed_templates` heartbeats and CAS takeover, bounded `Idempotency-Key` retention, `statfs` disk-full guards, `BalloonReclaim` physical feedback, and fence-aware `bootID` reboot self-heal plus `cellglen upgrade preflight`.
- **Dynamic fleet operations & trust rotation:** Split control-plane distribution into monotonic Identity/Topology and Scoped Live Policy streams (canary, LKG validation, offline survival, revision rollback), enabled live L7 `egressBroker` internal HTTPS routes without `vmm-helper` restarts/drains, added dual-CA trust bridging, atomic Vault and dynamic-rules keyring rotation (`/internal/admin/secrets/rewrap`), rotating S3 IAM/STS and multi-host PostgreSQL credentials, first-class `nodeRegistry` CLI/checks, automatic `/v3/templates` catch-up, and read-only hardware scheduling labels.
- **Kubernetes/Helm GA & unified `systemd`:** Completed `deploy/helm/cellglen` `0.8.0` (`hostSocketType: Directory`, native sidecar `vmm-helper`, `preStop` drain waits, `cellglen secret-sync`, optional `cert-manager`, fleet metrics, strict `values.schema.json`) and unified `operations/systemd/render.py` with `cellglen host setup` plus persistent `/etc/sysctl.d/99-cellglen.conf`.
- **Developer DX, SDK & Wave 1 throughput:** Shipped the thin Python SDK (`sdk/python/`), interactive `cellglen sandbox shell`, `sandbox inspect` / bounded VM logs, streaming `file push|pull`, remote `template build --remote|delete`, `node explain`, explicit `cordon`/`evacuate`/`quiesce`, full-option batch creates, measured cgroup v2 `TieredDemoter` eviction, official E2B SDK compatibility fixes, full observability (OTLP, gateway/helper metrics, Grafana dashboards, opt-in cgroup v2 per-sandbox telemetry), Wave 1 cold-create acceleration, and Firecracker `v1.19.x` `SharedMemfd` qualification harness.

See the [release notes](CHANGELOG.md#080---2026-12-26) and [project status and limits](docs/reference/limits.md).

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

CellGlen remains a microVM infrastructure layer. Calling platforms own tenant accounts, scoped tenant API keys, quotas, and billing, using CellGlen's metering and audit events.

## v0.9.0 — OCI-First Templates, Throughput Wave 2 & Fleet Scale

- **One-pass OCI-first template pipeline & fleet template scale (`T01`, `T03`):** Decouple KVM template builders from stateless controllers (`T01`), unify double-staged template cache copies into single-copy storage, and lift the fixed `MaxTemplates = 32` cap across all four controller/node-agent/worker call sites (`T03`) with a bounded disk-budget LRU cache that lazily pulls evicted templates on checkpoint restore or failover wake. Ship a complete, distro-agnostic, offline-capable OCI image import workflow in one pass: replace shell-dependent `init.sh` with a static multi-call `cellglen-init` (booting Alpine, Debian, RHEL/Rocky, slim, or distroless OCI images with numeric UID synthesis when `/etc/passwd` is absent, symlink/RHEL `/etc/pki/tls/certs/ca-bundle.crt` support in `broker_ca.go`, and zero guest package-manager/internet requirements); pull directly via pure-Go OCI Registry HTTP v2 with private registry credentials (Harbor/ECR/ACR/custom CA); inherit OCI `ENV`/`WORKDIR`/`USER` (and optional `Entrypoint`/`Cmd`) without overriding CellGlen CA/proxy trust variables; key cached FC templates by immutable `(manifestDigest, arch, geometry)` via `cellglen template pull <oci-image>` and cache-hit-default `image`-based sandbox creates (`<120 ms` restore on hit; opt-in `autoImport` singleflight `202` on miss), optionally pairing with an immutable `ro1` repo/dependency ext4 layer without runtime `overlaybd`/`ublk` daemons.
- **Scoped orchestrator sandboxes (`SpawnCapability`):** Support safe "sandbox-creating-sandbox" workflows without ever injecting global cluster-admin `X-API-KEY` credentials into a sandbox: mint controller-signed HMAC `SpawnCapability` tokens encoding `{parentID, remainingDepth, maxChildren, parentExpiresAt, allowedTemplates, networkCeiling}`, enforced inside controller handlers (preventing cross-tenant access, privilege escalation, and fork-bombs), while keeping cross-sandbox traffic strictly on token-scoped `data-gateway` endpoints or `virtio-vsock` `sharedDirs`.
- **Throughput Wave 2:** Prioritize demand faults over proactive UFFD reads (startup working-set fault profiling + bounded bulk `UFFDIO_COPY` prefill), compile egress through a typed intermediate representation, narrow cgroup cleanup proofs without weakening custody, and scope PostgreSQL `Idempotency-Key` `WriteGuard` gating narrowly around `claimPostgres` `INSERT` rather than full VM startup RPCs.
- **SharedFS, broker & browser preview:** Support safe relative symlinks confined to each sandbox's authorized directory boundary (`V03`), per-sandbox subdirectory scoping under shared storage roots, external-quota delegation and improved concurrent I/O scaling for network-backed shared directories, and progressive lifecycle controls (in-place per-mount downgrade/revocation, pre-resume directory identity verification, and explicit re-authorization of shared directories and TCP ports on checkpoint restore). Extend dynamic broker routes to keep-alive, compressed responses, HTTP/2 and WebSockets (`N03`), bound dynamic-route response redaction so short non-secret headers cannot cause false-positive body redaction, and add windowed `dns_refused` audit records to `egressaudit`. On both static and dynamic routes, let distinct inbound request placeholders select different host-managed credentials for the same sandbox, origin/URL and HTTP method, keeping raw keys out of the guest. Add opt-in browser/iframe `v2_` port-token preview cookie bootstrap (`SameSite=Lax` default, `Referrer-Policy: no-referrer`, never accepting master `AccessToken`).
- **Metering & cluster events:** Add a durable `eventSink` outbox for replay after delivery failures or restarts (`O02`) and make `GET /v2/cluster/events` multi-replica consistent (eliminating single-controller in-memory ring pagination skew behind a load balancer).
- **Relocatable object-volume failover:** Built on `v0.8.0` node self-fencing, support automated dead-node failover for sandboxes with S3 `ObjectStoreDriver` workspace volumes using explicit PostgreSQL volume-lease `FenceToken` fencing and crash-consistent committed snapshot recovery.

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
