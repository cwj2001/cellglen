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

- **Minimal ops, zero Kubernetes:** No Kubernetes, etcd, or containerd. Start on one Linux KVM host with SQLite (`cellglen up`), or scale with PostgreSQL holding only cold policy and vault—execution nodes own live state locally, with built-in Prometheus metrics, W3C `traceparent` correlation, and redacted `debug bundle` triage.
- **Zero-trust isolation & dynamic egress:** Each sandbox boots its own Linux kernel in a jailed Firecracker microVM with [dynamic per-sandbox `nftables` egress](docs/guides/egress.md) (default-deny) and kernel NFLOG audit, [host-side HTTPS credential brokering](docs/guides/credentials.md) (raw keys stay out of guest config), and optional NIC-less `virtio-vsock` mode.
- **Stateful agent & RL workspaces:** Hibernate and wake with state intact, [rewind in place or branch checkpoints](docs/guides/checkpoints.md) for parallel rollouts, and [attach persistent volumes](docs/reference/api.md#live-workspace-volumes) live without restarting a prepared VM.
- **Self-hosted with E2B SDKs:** Keep code, network boundaries, and compute on your own Linux `/dev/kvm` hardware while using the official [E2B Python and JS SDKs](docs/reference/compatibility.md) (`2.55.0`), CLI, or HTTP API.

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
  <a href="docs/operations/benchmarks.md#v071-live-kvm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/performance-dark.svg">
      <img src="docs/public/readme/performance-light.svg" width="100%" alt="CellGlen measured KVM and bare-metal performance: v0.7.1 single-node 32-vCPU KVM burst reached 65.8 creates/s at c=128 (128/128 ok, P50 1.06 s, P99 1.94 s) on base-vsock and 42.6 creates/s at c=64 / 40.3 creates/s at c=128 on base-v050 (plus 116 ms P50 warm start and 197 ms same-slot rewind); v0.7.1 two-node 48-vCPU cluster sustained 89.7 creates/s at c=128 with zero 24-hour drift (H0 89.71/s to H24 89.74/s), 78.0 creates/s at c=256 (100% admitted), and 384 ms submit P99 on async c=1000; v0.7.1 24-hour extreme chaos soak ran 49,000+ microVMs across 41/41 chaos drills and 46/46 oversubscription storms with 100% storm canary availability (6.8 ms baseline P50), 0 kernel OOMs, 0 memory/FD leaks, and 0 daemon errors; v0.7.1 1,000-VM mixed-spec cliff pushed 23.9x vCPU / 9.9x RAM oversubscription to 84.6%/86.9% physical RAM with 120/120 live tiered demotions, 450/450 simultaneous TTL reaps, and 100% canary SLA (v0.1.0 bare-metal scale reached 4,989 active microVMs).">
    </picture>
  </a>
</p>

Full methodology, concurrency matrices, caveats, and [memory backend sizing (`file` vs. `uffd`)](docs/reference/configuration.md#firecracker-memory-backend-selection): [benchmarks & sizing](docs/operations/benchmarks.md#v070-live-kvm) · [`validation/benchmarks/`](validation/benchmarks/README.md).

## Documentation

- **Guides:** [Egress policy](docs/guides/egress.md) · [Credential brokering](docs/guides/credentials.md) · [Storage & volumes](docs/guides/storage.md) · [Checkpoints & rewind](docs/guides/checkpoints.md) · [Templates](docs/guides/templates.md)
- **Reference:** [Documentation index](docs/index.md) · [CLI](docs/reference/cli.md) · [HTTP API](docs/reference/api.md) · [Configuration](docs/reference/configuration.md) · [Limits & non-goals](docs/reference/limits.md)
- **Operations:** [Security boundaries](docs/operations/security.md) · [Day-two operations](docs/operations/day-two.md) · [Observability](docs/operations/observability.md) · [Backup & recovery](docs/operations/backup-and-recovery.md) · [Upgrades](docs/operations/upgrades.md)
- **Project:** [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) for attribution.
