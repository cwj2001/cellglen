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

- **Self-hosted without Kubernetes:** Start on one Linux host with SQLite, or scale across KVM nodes with PostgreSQL (cold policy, node registry, and encrypted vault only—live sandbox state stays on execution nodes so database outages don't disrupt running VMs) and an optional standalone `data-gateway` that hot-refreshes from the PostgreSQL node registry without restarting.
- **Default-deny egress, air-gapped `virtio-vsock` & host-side secrets:** Pure-deny sandboxes bypass Linux `netns`/`veth`/`tap`/`nf_tables` via Firecracker's jailed userspace `virtio-vsock` (`+50.9%` burst create throughput at `c=32`, `0` netns delta). Networked sandboxes enforce default-deny kernel `nftables` (native Netlink) with host-side [egress policy](docs/guides/egress.md) and [credential brokering](docs/guides/credentials.md) (`egressbroker` v2 streaming response/header secret redaction, envelope-sealed dynamic rules surviving `autoPause`, and 1-RPC `RemoteCredentialProvider` hooks).
- **Persistent volumes, `<10 ms` checkpoints, rewind & RL tree-search:** Attach up to 8 writable `virtio-blk` workspace volumes (`/v2/volumes`, `discard: true`) and shared read-only base drives (`ro0`/`ro1`), run `<10 ms` in-guest `FICLONE` `/workspace/checkpoints`, rewind a live sandbox in place (`POST .../rewind`), or fan out `1..64` isolated RL branches via `POST /v2/sandboxes/{id}/checkpoints/step/fork` sharing an `S3-FIFO` chunk cache plus `POST /v2/sandboxes/batch` and deterministic rollouts.
- **Auto-pause, chunked UFFD hibernation & live templates:** Enable `autoPause` for automatic hibernation on lease expiry with singleflight traffic wake-up and speculative `/prewarm`, `FCSDC1` zero-disk-write chunk-indexed UFFD paging, `virtio-balloon` + Linux PSI tiered demotion, `parZstd` incremental S3 checkpoints with HTTP Range GET restore, online OCI/Dockerfile template builds (`POST /v3/templates`), `getHost` subdomain + RFC 6455 WebSocket routing, signed URLs, and authenticated `tcpPorts` raw TCP tunnels.

## Benchmark highlights

<p align="center">
  <a href="docs/operations/benchmarks.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/benchmarks-dark.svg">
      <img src="docs/public/readme/benchmarks-light.svg" width="100%" alt="CellGlen v0.1.0 development benchmarks: 4,989 active microVMs with 32 MiB dirty RAM each on 104 vCPU 376 GiB bare metal, 206 ms sequential median template create with 28.1 creates/s at 64 concurrency, 2,592 ops/s direct exec peak across 500 VMs with zero errors up to 2,048 concurrency when maxConcurrentGuestRequests is 4096, and 461,892 creates over 24 hours with zero HTTP 500s plus 30.1 s 406-VM node-agent restart recovery">
    </picture>
  </a>
</p>

Through **`v0.5.0`** (real Firecracker `v1.17.0` KVM baselines): air-gapped `virtio-vsock` bursts reach **`54.41 creates/s` (`+50.9%` vs. `netns`, P50 `-33.6%`)** at `c=32` and **`46.84 creates/s` (`+37.0%`)** at `c=64` with `0` netns/CID collisions; in-guest `FICLONE` `/workspace/checkpoints` hit **`1.87 ms`** create / **`2.02 ms`** restore P50 over public HTTPS; `1 -> 8` dirty `fork-from-step` completes in **`511.97 ms` (`64.0 ms/branch`, `88%` `S3-FIFO` hit ratio)**; 2-node `c=128` scales `+89.0%` (`48.75/s`), `16`-worker `virtio-balloon` reclaims **`6.51 GiB`** across `100` dirty VMs inside a `500`-VM host (`0` OOMs), and `virtio-blk discard` reclaims **`98.8%`** of freed ext4 space; plus `v0.2.0` (`4,493.1 ops/s` `exec`, `220.6 MiB/s` file RT) and `v0.1.0` (`4,989` active VMs on bare metal) baselines. Full setups and tables: [benchmarks and sizing](docs/operations/benchmarks.md) · [`validation/benchmarks/`](validation/benchmarks/README.md).

## Quick start

| Step | Guide |
| --- | --- |
| **1. Single-host install** | [Install v0.5.0 & bootstrap with `cellglen up`](docs/getting-started/installation.md) (Linux `/dev/kvm`) |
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
