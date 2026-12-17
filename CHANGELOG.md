# Changelog

All notable changes to CellGlen are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Planned `v0.2.0` work is tracked in [ROADMAP.md](ROADMAP.md).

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

[Unreleased]: https://github.com/cwj2001/cellglen/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.1.0
