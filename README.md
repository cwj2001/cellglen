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

- **Self-hosted without Kubernetes:** Start on one Linux host with SQLite, or scale across execution nodes with PostgreSQL (no live sandbox table in PostgreSQL) and an optional standalone data gateway.
- **Default-deny networking & host-side secrets:** Outbound traffic is denied by default in kernel `nftables`. Grant selected destinations and inject approved HTTPS credentials on the host—no per-sandbox sidecar containers and no raw API keys in guest configuration.
- **Pause, snapshot, and restore:** Pause or hibernate sandboxes and resume them on their owning node with the same ID, or restore full local snapshots and S3 checkpoints into new sandboxes.

## Benchmark highlights

<p align="center">
  <a href="docs/operations/benchmarks.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/benchmarks-dark.svg">
      <img src="docs/public/readme/benchmarks-light.svg" width="100%" alt="CellGlen v0.1.0 development benchmarks: 4,989 active microVMs with 32 MiB dirty RAM each on 104 vCPU 376 GiB bare metal, 206 ms sequential median template create with 28.1 creates/s at 64 concurrency, 2,592 ops/s direct exec peak across 500 VMs with zero errors up to 2,048 concurrency when maxConcurrentGuestRequests is 4096, and 461,892 creates over 24 hours with zero HTTP 500s plus 30.1 s 406-VM node HA recovery">
    </picture>
  </a>
</p>

See [benchmarks and sizing](docs/operations/benchmarks.md) for full hardware setups, concurrency tables, failure rates, and caveats, or [`validation/benchmarks/`](validation/benchmarks/README.md) for destructive benchmark harnesses intended for disposable test deployments.

## Single-host quickstart

Requires an `x86_64` Linux bare-metal host (recommended for high density) or a VM with nested KVM enabled, plus `systemd`, cgroup v2, `ip`, `nftables` with `destroy` support, Docker or Podman for template builds, and at least 8 GiB effective memory. See [Single-host install](docs/getting-started/installation.md) for full prerequisites, [Host jail invariants](docs/getting-started/installation.md#host-jail-invariants), and [Build from source](docs/getting-started/installation.md#build-from-source).

Before running `cellglen up`, note that it writes host-wide `/etc/sudo.conf` (`Set probe_interfaces false`, not skipped by `up`—hosts with IP-based sudoers rules should use the manual setup with `host setup --skip-sudoers`), and jailed Firecracker UIDs need `/dev/kvm` read/write access in addition to `$SERVICE_USER`.

Run as an administrator with `SERVICE_USER` set to a dedicated non-root account:

```sh
(
  : "${SERVICE_USER:?Set the dedicated CellGlen service account}"
  curl -fsSLO https://github.com/cwj2001/cellglen/releases/download/v0.1.0/cellglen-v0.1.0-linux-amd64.tar.gz &&
  curl -fsSLO https://github.com/cwj2001/cellglen/releases/download/v0.1.0/SHA256SUMS &&
  sha256sum -c SHA256SUMS &&
  tar -xzf cellglen-v0.1.0-linux-amd64.tar.gz &&
  sudo bash cellglen-v0.1.0-linux-amd64/scripts/install.sh --prefix /usr/local &&
  cellglen up --user "$SERVICE_USER" --dry-run --preset python &&
  sudo cellglen up --user "$SERVICE_USER" --preset python &&
  cellglen service status --name local
)
```

As `$SERVICE_USER`, run `cellglen template list` to verify `python` is ready. For multi-template catalogs, see [Templates](docs/guides/templates.md#multiple-templates-on-one-node).

## Use with official E2B SDKs

Both snippets assume an explicit `client` bound to your CellGlen `apiUrl`, `sandboxUrl`, `apiKey`, and deployment CA (with retries disabled). See [Your first sandbox](docs/getting-started/quickstart.md) and the complete runnable clients ([Python sync](docs/examples/first-sandbox.py), [Python async](docs/examples/first-sandbox-async.py), [JavaScript](docs/examples/first-sandbox.mjs)) for connection setup and CA trust.

**Python** (`pip install e2b==2.55.0`, set `E2B_CONNECTION_RETRIES=0` before importing `e2b`):

```python
sandbox = client.Sandbox.create(template="python", timeout=300, retries=0)
try:
    print(sandbox.commands.run("printf 'Hello from CellGlen\\n'").stdout, end="")
finally:
    client.Sandbox.kill(sandbox.sandbox_id)
```

**JavaScript / TypeScript** (`npm install e2b@2.55.0`, Node.js 22+):

```js
const sandbox = await client.Sandbox.create('python', { timeoutMs: 300_000, retries: 0 })
try {
  console.log((await sandbox.commands.run("printf 'Hello from CellGlen\\n'")).stdout.trimEnd())
} finally {
  await client.Sandbox.kill(sandbox.sandboxId)
}
```

Do not replay ordinary creates after a lost reply; see [uncertain-outcome recovery](docs/reference/limits.md#handling-timeouts-and-uncertain-outcomes) and [SDK compatibility](docs/reference/compatibility.md).

## Brokered API credentials

Store secrets in the write-only `/secrets` vault for `network.rules`, or configure named operator routes backed by private host files. Both require an explicit node egress ceiling; see [credential brokering](docs/guides/credentials.md), [egress policy](docs/guides/egress.md), and [security boundaries](docs/operations/security.md#brokered-api-credentials).

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/readme-architecture-dark.svg">
    <img src="docs/diagrams/readme-architecture-light.svg" width="380" alt="The controller uses SQLite or PostgreSQL for policy and routes management requests to the execution node. Sandbox I/O reaches that node through the controller proxy or an optional data gateway. Execution nodes run Firecracker microVMs and own guest execution and recovery state.">
  </picture>
</p>

The controller handles management requests and placement; execution nodes run jailed Firecracker microVMs through `vmm-helper` and own guest lifetimes, resources, and `cellglen-envd` traffic (directly via the controller proxy or an optional standalone `data-gateway`). See [Architecture](docs/concepts/architecture.md) and [Project status and limits](docs/reference/limits.md).

## Further reading

- [Architecture](docs/concepts/architecture.md), [CLI reference](docs/reference/cli.md), and [HTTP API](docs/reference/api.md)
- [Isolation and credential-brokering demo](examples/zero-trust-demo/README.md)
- [Contributing](CONTRIBUTING.md) and [Security policy](SECURITY.md)

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
