<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/hero-dark.svg">
    <img src="docs/public/readme/hero-light.svg" width="100%" alt="CellGlen: Self-hosted Firecracker microVM sandboxes on your Linux KVM infrastructure">
  </picture>
</p>

<p align="center">
  Self-hosted Firecracker microVM sandboxes for AI coding agents and reinforcement learning on Linux <code>/dev/kvm</code>.<br>
  Manage lifecycles, commands, and files with the <code>cellglen</code> CLI, HTTP API, or official E2B SDKs (<code>2.55.0</code>).
</p>

<p align="center">
  <a href="https://github.com/cwj2001/cellglen/releases"><img src="https://img.shields.io/github/v/release/cwj2001/cellglen?style=flat&label=release&color=235CD7&labelColor=142746" alt="Latest release"></a>
  <a href="https://github.com/cwj2001/cellglen/actions/workflows/regression.yml"><img src="https://img.shields.io/github/actions/workflow/status/cwj2001/cellglen/regression.yml?branch=main&style=flat&label=regression&labelColor=142746" alt="Regression CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-586C86?style=flat&labelColor=142746" alt="Apache 2.0 License"></a>
</p>

<p align="center">
  <a href="docs/getting-started/installation.md"><strong>Install</strong></a> &nbsp;·&nbsp;
  <a href="docs/getting-started/quickstart.md"><strong>Quickstart</strong></a> &nbsp;·&nbsp;
  <a href="docs/getting-started/cluster.md"><strong>Cluster</strong></a> &nbsp;·&nbsp;
  <a href="docs/operations/benchmarks.md"><strong>Benchmarks</strong></a> &nbsp;·&nbsp;
  <a href="docs/index.md"><strong>Docs</strong></a> &nbsp;·&nbsp;
  <a href="ROADMAP.md"><strong>Roadmap</strong></a>
</p>

## Why CellGlen

Untrusted agent code and reinforcement learning rollouts outgrow shared-kernel containers, while hosted sandbox clouds move your code, network boundary, and compute outside your infrastructure. CellGlen turns standard Linux `/dev/kvm` hosts into a complete, self-hosted Firecracker microVM sandbox platform—without Kubernetes.

- **Build reusable environments:** Start from built-in presets or build custom [templates](docs/guides/templates.md) from OCI images and Dockerfiles. Enable online builds to distribute new templates across execution nodes without restarting them.
- **Run code interactively & preview apps:** Use the official [E2B Python and JavaScript SDKs](docs/reference/compatibility.md) (`2.55.0`), CLI, or HTTP API for commands, background processes, [reconnectable PTYs, files, and directory watches](docs/guides/pty-and-watch.md). Expose [HTTP and WebSocket previews](docs/guides/application-http.md) or connect TLS-capable TCP clients directly through short-lived SNI endpoints without a local forwarder.
- **Isolate workloads & broker secrets on the host:** Each sandbox boots its own Linux kernel and private filesystem inside a jailed Firecracker microVM with cgroup v2 CPU, memory, disk, and I/O limits. Enforce [default-deny `nftables` egress](docs/guides/egress.md) and [host-side HTTPS credential brokering](docs/guides/credentials.md) with response redaction so raw keys stay out of guest config—or omit the guest NIC altogether over `virtio-vsock`.
- **Hibernate, rewind & branch execution:** Preserve sandbox identity and state with local snapshots, incremental S3 checkpoints, and automatic pause at lease expiry with wake on authenticated traffic. [Rewind a sandbox in place](docs/guides/checkpoints.md) or fork parallel branches from a saved step for agent and RL rollouts.
- **Keep data beyond a single sandbox:** [Attach and detach persistent workspace volumes](docs/reference/api.md#live-workspace-volumes) without restarting a prepared VM. Mount read-only [S3 datasets](docs/guides/storage.md) or share explicitly granted host directories across multiple sandboxes over `virtio-vsock`—even without a guest NIC.
- **Operate one host or an HA fleet:** Start on a single host with embedded SQLite, or deploy [active-active controllers](docs/getting-started/cluster.md) with PostgreSQL, dynamic node registration, async burst queuing, [active node draining](docs/operations/day-two.md), and opt-in checkpoint-based failover. Execution nodes own live leases locally (**zero live VM rows in PostgreSQL**), so standalone data gateways keep serving existing sessions through controller or database outages while their nodes and leases remain valid.

## Quick start

Prepare a Linux `/dev/kvm` host and [install CellGlen](docs/getting-started/installation.md), then bootstrap the `python` preset under your non-root service account:

```sh
sudo cellglen up --user cellglen --preset python
```

Use the official Python E2B SDK (`pip install e2b==2.55.0`, set `CELLGLEN_API_URL`, `CELLGLEN_API_KEY`, and `SSL_CERT_FILE` for local CA trust):

```python
import os, e2b

api_url = os.environ["CELLGLEN_API_URL"]
api_key = os.environ["CELLGLEN_API_KEY"]
client = e2b.E2B(
    api_key=api_key,
    api_url=api_url,
    sandbox_url=os.environ.get("CELLGLEN_SANDBOX_URL", api_url),
    retries=0,
)

sandbox = client.Sandbox.create(template="python", timeout=300, retries=0)
try:
    result = sandbox.commands.run("python3 -c 'print(6 * 7)'")
    print(result.stdout.strip())
finally:
    client.Sandbox.kill(sandbox.sandbox_id)
```

<details>
<summary>JavaScript SDK (<code>e2b@2.55.0</code>, Node.js 22+) and <code>cellglen</code> CLI examples</summary>

```js
import { E2B } from 'e2b'

const apiUrl = process.env.CELLGLEN_API_URL
const apiKey = process.env.CELLGLEN_API_KEY
if (!apiUrl || !apiKey) throw new Error('Set CELLGLEN_API_URL and CELLGLEN_API_KEY')

const client = new E2B({
  apiUrl,
  sandboxUrl: process.env.CELLGLEN_SANDBOX_URL || apiUrl,
  apiKey,
  retries: 0,
})
const sandbox = await client.Sandbox.create('python', { retries: 0 })
try {
  const { stdout } = await sandbox.commands.run('python3 -c "print(6 * 7)"')
  console.log(stdout.trim())
} finally {
  await client.Sandbox.kill(sandbox.sandboxId)
}
```

Or drive the same deployment directly with the CLI:

```sh
cellglen sandbox create --template python
```

</details>

**Next:** [Full quickstart & CA trust setup](docs/getting-started/quickstart.md) · [Multi-node HA cluster](docs/getting-started/cluster.md) · [Zero-trust egress demo](examples/zero-trust-demo/README.md) · [SDK compatibility matrix](docs/reference/compatibility.md)

## How it works

<p align="center">
  <a href="docs/concepts/architecture.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/architecture-dark.svg">
      <img src="docs/public/readme/architecture-light.svg" width="100%" alt="CellGlen architecture: applications send management requests to apiUrl on the controller (backed by SQLite or PostgreSQL for cold policy, node registry, and encrypted secrets vault, with zero live VM rows) and sandbox I/O to sandboxUrl through the controller proxy or standalone data-gateway (HTTP, WebSocket, and optional TLS SNI TCP). Both paths reach the owning Linux KVM execution node running jailed Firecracker microVMs through vmm-jailer with default-deny nftables or air-gapped vsock isolation and host-side HTTPS credential brokering.">
    </picture>
  </a>
</p>

See [Architecture](docs/concepts/architecture.md), [Firecracker runtime internals](docs/architecture/firecracker-runtime.md), and [Limits & non-goals](docs/reference/limits.md).

## Performance

<p align="center">
  <a href="docs/operations/benchmarks.md#v070-live-kvm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/performance-dark.svg">
      <img src="docs/public/readme/performance-light.svg" width="100%" alt="CellGlen measured KVM and bare-metal performance: v0.7.0 single-node 32-vCPU KVM burst reached 52.6 creates/s (64/64 ok, P50 890 ms, P99 1.21 s) on base-vsock and 39.8 creates/s (64/64 ok, P50 1.16 s, P99 1.60 s) on base-v050 with 316 ms live RW volume attach and 337 ms detach; v0.6.1 measured 116 ms P50 warm create, 197 ms P50 same-slot rewind, and 93.1 creates/s synchronous burst across two nodes (48 vCPU); v0.1.0 bare-metal scale reached 4,989 active microVMs with 32 MiB dirty RAM each, 2,592 ops/s direct exec across 500 VMs, and 461,892 creates over 24 hours with zero HTTP 500s.">
    </picture>
  </a>
</p>

Full methodology, concurrency matrices, caveats, and [memory backend sizing (`file` vs. `uffd`)](docs/reference/configuration.md#firecracker-memory-backend-selection): [benchmarks & sizing](docs/operations/benchmarks.md#v070-live-kvm) · [`validation/benchmarks/`](validation/benchmarks/README.md).

## Documentation

- **Guides:** [Egress policy](docs/guides/egress.md) · [Credential brokering](docs/guides/credentials.md) · [Storage & volumes](docs/guides/storage.md) · [Checkpoints & rewind](docs/guides/checkpoints.md) · [Templates](docs/guides/templates.md)
- **Reference:** [Documentation index](docs/index.md) · [CLI](docs/reference/cli.md) · [HTTP API](docs/reference/api.md) · [Configuration](docs/reference/configuration.md) · [Limits & non-goals](docs/reference/limits.md)
- **Operations:** [Security boundaries](docs/operations/security.md) · [Day-two operations](docs/operations/day-two.md) · [Backup & recovery](docs/operations/backup-and-recovery.md) · [Upgrades](docs/operations/upgrades.md)
- **Project:** [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) for attribution.
