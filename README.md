<p align="center">
  <a href="#gh-light-mode-only"><img src="docs/public/readme/hero-light.svg#gh-light-mode-only" width="100%" alt="CellGlen: Self-hosted E2B-compatible Firecracker sandboxes on Linux"></a>
  <a href="#gh-dark-mode-only"><img src="docs/public/readme/hero-dark.svg#gh-dark-mode-only" width="100%" alt="CellGlen: Self-hosted E2B-compatible Firecracker sandboxes on Linux"></a>
</p>

CellGlen runs Firecracker microVM sandboxes on Linux hosts with `/dev/kvm`. Use the `cellglen` CLI, the HTTP API, or the official E2B JavaScript and Python SDKs (`2.55.0`) to create sandboxes, run commands, and exchange files.

[Install](docs/getting-started/installation.md) · [Quickstart](docs/getting-started/quickstart.md) · [Cluster setup](docs/getting-started/cluster.md) · [Benchmarks](docs/operations/benchmarks.md) · [Documentation](docs/index.md) · [Roadmap](ROADMAP.md)

## Why CellGlen

- **Self-hosted without Kubernetes:** Start on one Linux host with SQLite, or scale across execution nodes with PostgreSQL (no live sandbox table in PostgreSQL) and an optional standalone data gateway.
- **Default-deny networking & host-side secrets:** Outbound traffic is denied by default in kernel `nftables`. Grant selected destinations and inject approved HTTPS credentials on the host—no per-sandbox sidecar containers and no raw API keys in guest configuration.
- **Pause, snapshot, and restore:** Pause or hibernate sandboxes and resume them on their owning node with the same ID, or restore full local snapshots and S3 checkpoints into new sandboxes.

## Benchmark highlights

<p align="center">
  <a href="docs/operations/benchmarks.md#gh-light-mode-only"><img src="docs/public/readme/benchmarks-light.svg#gh-light-mode-only" width="100%" alt="CellGlen v0.1.0 benchmark highlights: 4,989 active microVMs with 32 MiB dirty RAM each on 104c 376 GiB bare metal, 206 ms median template create, 2,592 ops/s direct exec peak across 500 VMs, and 461,892 creates over 24 hours with zero HTTP 500s"></a>
  <a href="docs/operations/benchmarks.md#gh-dark-mode-only"><img src="docs/public/readme/benchmarks-dark.svg#gh-dark-mode-only" width="100%" alt="CellGlen v0.1.0 benchmark highlights: 4,989 active microVMs with 32 MiB dirty RAM each on 104c 376 GiB bare metal, 206 ms median template create, 2,592 ops/s direct exec peak across 500 VMs, and 461,892 creates over 24 hours with zero HTTP 500s"></a>
</p>

See [benchmarks and sizing](docs/operations/benchmarks.md) for full hardware setups, concurrency tables, failure rates, and caveats, or [`validation/benchmarks/`](validation/benchmarks/README.md) for destructive benchmark harnesses intended for disposable test deployments.

## Single-host quickstart

Requires an `x86_64` Linux bare-metal host (recommended for high density) or a VM with nested KVM enabled, plus `systemd`, cgroup v2, `ip`, `nftables` with `destroy` support, Docker or Podman for template builds, and at least 8 GiB effective memory. See [Single-host install](docs/getting-started/installation.md) for host prerequisites, optional disk quotas, and [Build from source](docs/getting-started/installation.md#build-from-source).

Run as an administrator with `SERVICE_USER` set to a dedicated non-root account that can access `/dev/kvm`:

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
    <img src="docs/diagrams/readme-architecture-light.svg" width="440" alt="The controller uses SQLite or PostgreSQL for policy and routes management requests to the execution node. Sandbox I/O reaches that node through the controller proxy or an optional data gateway. Execution nodes run Firecracker microVMs and own guest execution and recovery state.">
  </picture>
</p>

The controller handles management requests and placement; execution nodes run jailed Firecracker microVMs through `vmm-helper` and own guest lifetimes, resources, and `cellglen-envd` traffic (directly via the controller proxy or an optional standalone `data-gateway`). See [Architecture](docs/concepts/architecture.md) and [Project status and limits](docs/reference/limits.md).

## Further reading

- [Architecture](docs/concepts/architecture.md), [CLI reference](docs/reference/cli.md), and [HTTP API](docs/reference/api.md)
- [Isolation and credential-brokering demo](examples/zero-trust-demo/README.md)
- [Contributing](CONTRIBUTING.md) and [Security policy](SECURITY.md)

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
