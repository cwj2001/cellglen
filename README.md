<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/hero-dark.svg">
    <img src="docs/public/readme/hero-light.svg" width="100%" alt="CellGlen: Self-hosted E2B-compatible Firecracker sandboxes on Linux">
  </picture>
</p>

<p align="center">
  Firecracker microVM sandboxes on Linux hosts with <code>/dev/kvm</code>.<br>
  Use the <code>cellglen</code> CLI, HTTP API, or official E2B JavaScript and Python SDKs (<code>2.55.0</code>).
</p>

<p align="center">
  <a href="docs/getting-started/installation.md"><strong>Install</strong></a> &nbsp;·&nbsp;
  <a href="docs/getting-started/quickstart.md"><strong>Quickstart</strong></a> &nbsp;·&nbsp;
  <a href="docs/getting-started/cluster.md"><strong>Cluster setup</strong></a> &nbsp;·&nbsp;
  <a href="docs/operations/benchmarks.md"><strong>Benchmarks</strong></a> &nbsp;·&nbsp;
  <a href="docs/index.md"><strong>Documentation</strong></a> &nbsp;·&nbsp;
  <a href="ROADMAP.md"><strong>Roadmap</strong></a>
</p>

## Why CellGlen

- **Self-hosted without Kubernetes:** Start on one Linux host with SQLite, or scale across KVM nodes with PostgreSQL (policy and vault only—live sandbox state stays on execution nodes so database outages don't disrupt running VMs) and an optional standalone data gateway.
- **Default-deny egress & host-side secrets:** Outbound traffic is blocked in kernel `nftables` (configured via native Netlink) by default. Allow destinations and inject HTTPS credentials on the host via [egress policy](docs/guides/egress.md) and [credential brokering](docs/guides/credentials.md)—no sidecars, and brokered API keys stay on the host.
- **Auto-pause, hibernate, and restore:** Enable `autoPause` for automatic hibernation on lease expiry with singleflight traffic wake-up, pause or hibernate manually (with local sparse compressed diff hibernation and optional Firecracker UFFD lazy page-in restore), or publish/manage incremental S3 checkpoints (`cellglen checkpoint list|delete|gc`).
- **Online templates, `getHost` & Code Interpreter:** Build OCI/Dockerfile templates online (`POST /v3/templates`) with live mTLS cluster sync, expose declared guest apps over `<port>-<sandboxID>.<sandboxDomain>` with RFC 6455 WebSocket upgrades and signed `downloadUrl`/`uploadUrl`, and run persistent Python sessions with the [Code Interpreter API](docs/reference/api.md#code-interpreter) and `code-interpreter` preset.

## Benchmark highlights

<p align="center">
  <a href="docs/operations/benchmarks.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/benchmarks-dark.svg">
      <img src="docs/public/readme/benchmarks-light.svg" width="100%" alt="CellGlen v0.1.0 development benchmarks: 4,989 active microVMs with 32 MiB dirty RAM each on 104 vCPU 376 GiB bare metal, 206 ms sequential median template create with 28.1 creates/s at 64 concurrency, 2,592 ops/s direct exec peak across 500 VMs with zero errors up to 2,048 concurrency when maxConcurrentGuestRequests is 4096, and 461,892 creates over 24 hours with zero HTTP 500s plus 30.1 s 406-VM node-agent restart recovery">
    </picture>
  </a>
</p>

In **`v0.2.0`** (single-host nested KVM vs. `v0.1.0`): resident `vmm-helper daemon` (`0` per-VM helpers, `0` hot-path `sudo`), **`29.5×` lower helper PSS** at `1,000` idle VMs (`241.6 MiB` vs. `7,122 MiB`), **`+24%` active `32 MiB` density** (`532` vs. `429` VMs on 31.1 GiB; `950/950` on 62.5 GiB), **`15.5×` faster `1,000`-VM teardown** (`21.57 s`), and **`3.84×` sustained data-plane `exec`** (`4,493.1 ops/s`, `220.6 MiB/s` 64 KiB file RT at `c=1000`). Full setups, tables, and `v0.1.0` bare-metal / HA / soak baselines: [benchmarks and sizing](docs/operations/benchmarks.md) · [`validation/benchmarks/`](validation/benchmarks/README.md).

## Quick start

| Step | Guide |
| --- | --- |
| **1. Single-host install** | [Install v0.3.0 & bootstrap with `cellglen up`](docs/getting-started/installation.md) (Linux `/dev/kvm`) |
| **2. First sandbox** | [Run your first sandbox](docs/getting-started/quickstart.md) — CLI · [Python](docs/examples/first-sandbox.py) · [Async](docs/examples/first-sandbox-async.py) · [JavaScript](docs/examples/first-sandbox.mjs) |
| **3. Multi-node HA cluster** | [Deploy controllers, PostgreSQL, KVM nodes & data gateway](docs/getting-started/cluster.md) |
| **4. Zero-trust egress** | [Run the isolation & credential-brokering demo](examples/zero-trust-demo/README.md) |

## How it works

<p align="center">
  <a href="docs/concepts/architecture.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/architecture-dark.svg">
      <img src="docs/public/readme/architecture-light.svg" width="100%" alt="CellGlen architecture: applications send management requests to apiUrl on the controller (backed by SQLite or PostgreSQL for policy and encrypted secrets vault only, with zero live sandbox rows) and sandbox I/O to sandboxUrl via the controller proxy or standalone data-gateway. Both paths reach the owning Linux KVM execution node, which runs jailed Firecracker microVMs through vmm-helper and enforces default-deny nftables egress and host-side HTTPS credential brokering.">
    </picture>
  </a>
</p>

See [Architecture](docs/concepts/architecture.md) for single-host vs. cluster topologies, state ownership, and [project status and limits](docs/reference/limits.md).

## Documentation

- **Reference:** [CLI reference](docs/reference/cli.md) · [HTTP API](docs/reference/api.md) · [SDK compatibility](docs/reference/compatibility.md) · [Project status & limits](docs/reference/limits.md)
- **Operations:** [Security boundaries](docs/operations/security.md) · [Day-two operations](docs/operations/day-two.md) · [Backup & recovery](docs/operations/backup-and-recovery.md)
- **Project:** [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) for attribution.
