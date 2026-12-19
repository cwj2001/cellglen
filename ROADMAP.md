# CellGlen roadmap

<a id="v030-current-release"></a>
<a id="v020-current-release"></a>
<a id="v010-current-release"></a>
<a id="v020-next"></a>

## v0.3.0 (current release)

Building on the `v0.2.0`/`v0.2.1` resident-helper and high-density baseline, `v0.3.0` ships the AI agent UX, online template loop, and universal cold-start/restore latency improvements:

- **Automatic pause & traffic wake-up**: `autoPause` on `POST /v2/sandboxes` (`cellglen sandbox create --auto-pause`), automatic hibernation on lease expiry with configurable `autoPauseRetentionSeconds` (default 30 days), and `singleflight`-coalesced same-identity wake-up on authenticated data-plane or Code Interpreter traffic.
- **Online OCI/Dockerfile template builds & cluster sync**: `POST /v3/templates` and build status/log streaming (`GET /v3/templates/{templateID}/builds/{buildID}/status`), backed by controller `templateBuild`, local or S3 `templateStore`, and live mTLS distribution to execution nodes without restarts.
- **`getHost` forwarding, RFC 6455 WebSockets & signed file URLs**: `<port>-<sandboxID>.<sandboxDomain>` Host routing, operator opt-in `publicAppPorts`, RFC 6455 WebSocket upgrades on declared `httpPorts`, and `v1_`/`v2_` signed `downloadUrl`/`uploadUrl` access on `envd` `/files`.
- **Code Interpreter API & preset**: Persistent Python execution contexts (`/v1/sandboxes/{id}/code/contexts` and `/execute`) with rich output capture and a built-in `code-interpreter` template preset (`python:3.12-slim` with `numpy`, `pandas`, `matplotlib`, `pillow`).
- **Cold-start & restore engine speedups**: Native Netlink `nf_tables` replacing hot-path `nft` CLI forks in `vmm-helper` (`CELLGLEN_VMM_HELPER_NFT_BACKEND`), slim `envd` readiness handshake with inline native guest network init, and Firecracker UFFD lazy page-in snapshot restore (`CELLGLEN_FC_MEM_BACKEND`, jailed `/run/uffd.sock`).

See [project status and limits](docs/reference/limits.md) and the [CLI reference](docs/reference/cli.md) for the complete shipped scope.

## Previous releases (`v0.1.0` – `v0.2.1`)

- **`v0.2.1`**: Fixed high-load guest `envd` pipe-drain cutoff under vCPU preemption, coalesced burst egress-audit probes, added an `UpdateHook`-invalidated paginated catalog index, cut `data-gateway`/`node-agent` hot-path allocations, and parallelized pooled local `FCSDF1` diff hibernation/restore.
- **`v0.2.0`**: Shipped resident `vmm-helper daemon` (`/run/cellglen/vmm-helper.sock`, `0` per-VM helpers, `0` hot-path `sudo`), warm `netns` pool & async teardown, local sparse compressed diff hibernation (`FCSDF1`), incremental S3 checkpoints (`manifest v2`, active pins, `cellglen checkpoint list|delete|gc`), and data-plane hot-path optimizations.
- **`v0.1.0`**: Initial self-hosted Firecracker microVM runtime, single-host SQLite / multi-node PostgreSQL HA clusters, default-deny `nftables` egress, DNS proxy, host-side HTTPS credential broker, and E2B `2.55.0` SDK compatibility. See [CHANGELOG.md](CHANGELOG.md) for full details.

## v0.4.0 (enterprise storage, fleet autonomy & cloud-native)

- Writable remote workspace volumes with resume and restore reattachment.
- Label-based placement constraints, automated controller/PostgreSQL failover integration, and S3-backed execution-node failover/relocation.
- Optional Kubernetes packaging for controllers, data gateways, and execution nodes.
- Broader Prometheus coverage and alerting, controller-host write-capacity guards, and per-sandbox disk I/O bandwidth caps.
- 100-core bare-metal scaling: sharded node locks, node-wide timer wheel, and SQLite WAL write-transaction reduction.

<a id="v10-production-scale"></a>

## v1.0.0 (production scale & compatibility freeze)

- Mixed-version rolling upgrades and a formal version support policy.
- Live workspace volume attach/detach.
- Large-fleet (>10-node) capacity and endurance qualification.
- Optional ecosystem expansions (`virtio-vsock` data plane and ARM64 execution nodes as needed).
