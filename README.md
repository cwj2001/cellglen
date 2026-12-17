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

- **Self-hosted without Kubernetes:** Start on one Linux host with SQLite, or scale across KVM nodes with PostgreSQL (zero live sandbox rows) and an optional standalone data gateway.
- **Default-deny egress & host-side secrets:** Outbound traffic is blocked in kernel `nftables` by default. Allow destinations and inject HTTPS credentials on the host via [egress policy](docs/guides/egress.md) and [credential brokering](docs/guides/credentials.md)—no sidecars or raw guest API keys.
- **Pause, hibernate, and restore:** Pause or hibernate sandboxes and resume them with the same ID on their owning node, or restore local snapshots and S3 checkpoints into new sandboxes.

## Benchmark highlights

<p align="center">
  <a href="docs/operations/benchmarks.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/benchmarks-dark.svg">
      <img src="docs/public/readme/benchmarks-light.svg" width="100%" alt="CellGlen v0.1.0 development benchmarks: 4,989 active microVMs with 32 MiB dirty RAM each on 104 vCPU 376 GiB bare metal, 206 ms sequential median template create with 28.1 creates/s at 64 concurrency, 2,592 ops/s direct exec peak across 500 VMs with zero errors up to 2,048 concurrency when maxConcurrentGuestRequests is 4096, and 461,892 creates over 24 hours with zero HTTP 500s plus 30.1 s 406-VM node HA recovery">
    </picture>
  </a>
</p>

Full setups, concurrency tables, and caveats: [benchmarks and sizing](docs/operations/benchmarks.md) · [`validation/benchmarks/`](validation/benchmarks/README.md).

## Quick start

Install on x86_64 Linux with `/dev/kvm` and a non-root `SERVICE_USER` ([prerequisites & jail invariants](docs/getting-started/installation.md#host-jail-invariants)):

```sh
RELEASE=https://github.com/cwj2001/cellglen/releases/download/v0.1.0
curl -fsSLO "$RELEASE/cellglen-v0.1.0-linux-amd64.tar.gz"
curl -fsSLO "$RELEASE/SHA256SUMS" && sha256sum -c SHA256SUMS
tar -xzf cellglen-v0.1.0-linux-amd64.tar.gz
sudo bash cellglen-v0.1.0-linux-amd64/scripts/install.sh --prefix /usr/local
# Writes /etc/sudo.conf & needs /dev/kvm r/w for jailed UIDs (use --skip-sudoers manual setup if needed)
sudo cellglen up --user "$SERVICE_USER" --preset python
```

Run a sandbox with the official E2B SDK (`2.55.0`) and your deployment's configured `client`:

```python
# pip install e2b==2.55.0 · set E2B_CONNECTION_RETRIES=0 before importing e2b
sandbox = client.Sandbox.create(template="python", timeout=300, retries=0)
try:
    print(sandbox.commands.run("printf 'Hello from CellGlen\\n'").stdout, end="")
finally:
    client.Sandbox.kill(sandbox.sandbox_id)
```

Runnable clients & CA setup: [Quickstart](docs/getting-started/quickstart.md) ([Python](docs/examples/first-sandbox.py) · [Async](docs/examples/first-sandbox-async.py) · [JS](docs/examples/first-sandbox.mjs)) · [Cluster](docs/getting-started/cluster.md) · [SDK compatibility](docs/reference/compatibility.md) · [Timeouts](docs/reference/limits.md#handling-timeouts-and-uncertain-outcomes) (never replay creates after a lost reply).

## How it works

<p align="center">
  <a href="docs/concepts/architecture.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/architecture-dark.svg">
      <img src="docs/public/readme/architecture-light.svg" width="100%" alt="CellGlen architecture: applications send management requests to apiUrl on the controller (backed by SQLite or PostgreSQL for policy only) and sandbox I/O to sandboxUrl via the controller proxy or standalone data-gateway. Both paths reach the owning Linux KVM execution node, which runs jailed Firecracker microVMs through vmm-helper and enforces default-deny nftables egress and host-side HTTPS credential brokering.">
    </picture>
  </a>
</p>

See [Architecture](docs/concepts/architecture.md) for single-host vs. cluster topologies, state ownership, and [project status and limits](docs/reference/limits.md).

## Further reading

- [CLI reference](docs/reference/cli.md), [HTTP API](docs/reference/api.md), and [Security boundaries](docs/operations/security.md)
- [Isolation and credential-brokering demo](examples/zero-trust-demo/README.md)
- [Contributing](CONTRIBUTING.md) and [Security policy](SECURITY.md)

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
