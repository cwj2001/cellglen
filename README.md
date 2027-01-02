<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/hero-dark.svg">
    <img src="docs/public/readme/hero-light.svg" width="100%" alt="CellGlen: Self-hosted Firecracker microVM sandboxes on your Linux KVM infrastructure">
  </picture>
</p>

<p align="center">
  Run an agent inside a microVM, give an external agent an isolated tool, or branch a training rollout.<br>
  Self-hosted Firecracker on Linux x86_64 with <code>/dev/kvm</code>. No Kubernetes required. Apache-2.0.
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
  <a href="https://cwj2001.github.io/cellglen/"><strong>Docs</strong></a> &nbsp;·&nbsp;
  <a href="ROADMAP.md"><strong>Roadmap</strong></a> &nbsp;·&nbsp;
  <a href="README.zh-CN.md"><strong>简体中文</strong></a>
</p>

## Why CellGlen

| Scenario | What runs where |
| --- | --- |
| [Agent-in-Sandbox](docs/scenarios/agent-in-sandbox.md) | Run the agent next to its working tree. Keep upstream keys on the host and wake the same VM when a reviewer replies. |
| [Agent-Uses-Sandbox](docs/scenarios/agent-use-sandbox.md) | Keep the planner outside. Execute generated code in a disposable guest, then verify its output in your application. |
| [Agentic RL](docs/scenarios/agentic-rl.md) | Capture a named step, rewind in place or fork independent branches to compare actions from the same state. |

**Defense in depth.** Each sandbox boots its own kernel in a jailed Firecracker microVM. Use NIC-less `virtio-vsock` for offline jobs or [default-deny `nftables` egress](docs/guides/egress.md) with DNS checks, NFLOG audit and optional [host-side credential brokering](docs/guides/credentials.md). Host memory cgroups contain OOM failures. In supported guests, PID 1 stays outside workload groups so process limits can protect the management path. [Security boundaries](docs/operations/security.md) · [When to choose another runtime](docs/concepts/comparisons.md#when-not-to-choose-cellglen)

## Quick start

[Install CellGlen](docs/getting-started/installation.md) on a Linux x86_64 KVM host. For a non-root service account named `cellglen`, bootstrap the Python template:

```sh
sudo cellglen up --user cellglen --preset python
```

As that service user, activate a Python virtual environment in a source checkout and run `python -m pip install ./sdk/python`. This [native SDK](sdk/python/README.md) example changes a guest file and rewinds the sandbox without creating a second VM.

**Disable shell tracing first.** `cellglen env` emits the management API key and TLS settings. Use a trusted profile, never log the export, and keep the client in the `&&` chain so it cannot run with stale credentials.

```sh
cellglen config check &&
  settings=$(cellglen env) && eval "$settings" &&
  python - <<'PY'
import os
from cellglen import CellGlenClient

with CellGlenClient(
    os.environ["CELLGLEN_API_URL"], os.environ["CELLGLEN_API_KEY"],
    data_url=os.environ["E2B_SANDBOX_URL"],
) as client:
    box = client.create("python", timeout=300, storageMode="none")
    try:
        path = "/tmp/plan.txt"
        box.put_file(path, b"baseline")
        box.step("ready")
        box.put_file(path, b"candidate")
        assert box.get_file(path) == b"candidate"
        box.rewind("ready")
        assert box.get_file(path) == b"baseline"
    finally:
        box.delete()
PY
```

Rewind restores VM state, not external side effects. For the CLI or official E2B Python and JavaScript SDKs (`2.55.0`), follow the [full quickstart](docs/getting-started/quickstart.md) and [compatibility matrix](docs/reference/compatibility.md). Without an `Idempotency-Key`, set `retries=0` on the E2B client and create call.

## Examples

The first three examples use the **`code-interpreter`** preset, not the `python` template above. Their planners need no model key, but execution requires a live sandbox.

- [LangGraph](examples/langgraph-sandbox-agent/README.md) — separate planning, execution and verification.
- [smolagents](examples/smolagents-code-agent/README.md) — share one Python namespace across actions.
- [E2B Code Interpreter](examples/e2b-code-interpreter/README.md) — run two cells in an authenticated context.
- [Isolation and credential brokering](examples/zero-trust-demo/README.md) — test policy, audit and storage boundaries on a disposable deployment.

## How it works

<p align="center">
  <a href="docs/concepts/architecture.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/architecture-dark.svg">
      <img src="docs/public/readme/architecture-light.svg" width="100%" alt="CellGlen architecture: applications send management requests to apiUrl on the controller (backed by SQLite or PostgreSQL for cold policy, node registry, and encrypted secrets vault, with zero live VM rows) and sandbox I/O to sandboxUrl through the controller proxy or standalone data-gateway (HTTP, WebSocket, and optional TLS SNI TCP). Both paths reach the owning Linux KVM execution node running jailed Firecracker microVMs through vmm-jailer with default-deny nftables or air-gapped vsock isolation and host-side HTTPS credential brokering.">
    </picture>
  </a>
</p>

Start on one host with SQLite or run a [PostgreSQL-backed cluster](docs/getting-started/cluster.md). Execution nodes own live VM state. See [architecture](docs/concepts/architecture.md), [Firecracker internals](docs/architecture/firecracker-runtime.md) and [limits](docs/reference/limits.md).

- **Optional Kubernetes deployment:** [CellGlen Helm chart](deploy/helm/cellglen/) in `oci://ghcr.io/cwj2001/charts` (chart name `cellglen`). Execution nodes still need KVM.
- **Operations:** [Three Grafana dashboards and Prometheus alerts](deploy/observability/) cover cluster health, node runtime and security/egress.

## Performance

<p align="center">
  <a href="docs/operations/benchmarks.md#v099-live-kvm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/public/readme/performance-dark.svg">
      <img src="docs/public/readme/performance-light.svg" width="100%" alt="Candidate KVM medians: v0.9.9 solo Alpine dirty forks and Wake + Tool, and a separate v0.9.8 two-node networked standby trial. Values and comparison scopes follow.">
    </picture>
  </a>
</p>

- [v0.9.9 candidate `daf3d8ff`, solo ASB v2 Profile A](docs/operations/benchmarks.md#v099-live-kvm) vs. solo v0.9.8, **same Alpine 3.25.0 disk** on nested KVM (16 vCPUs, 31 GiB, hybrid, standby off): 16-way dirty fork **branch P50** fell from 7,495.9 to 3,384.5 ms (−54.9%). Across 50 dirty turns, **Wake + Tool P50** fell from 1,766.4 to 1,505.6 ms (−14.8%). Wake alone did not improve. The harness corrected the `envd` token headers. The separate Debian comparison used different images and showed a slower fork.
- [v0.9.8 candidate `1d023c7b`, two-node KVM Suite N1](docs/operations/benchmarks.md#v098-live-kvm): **Ready P50** was 310.2 ms cold vs. 148.5 ms with hardened networked standby (−52.1%). This compares modes within one build. The report does not identify the rootfs distribution; two N3 tests were skipped because the image lacked `s3fs`.

These are candidate measurements, not service guarantees. Review [sizing guidance](docs/operations/benchmarks.md#capacity-sizing-and-host-tuning), [memory backends](docs/reference/configuration.md#firecracker-memory-backend-selection) and [benchmark tool precautions](validation/benchmarks/README.md) before testing on your hardware.

## Documentation

- **Guides:** [Egress policy](docs/guides/egress.md) · [Credential brokering](docs/guides/credentials.md) · [Storage & volumes](docs/guides/storage.md) · [Checkpoints & rewind](docs/guides/checkpoints.md) · [Templates](docs/guides/templates.md)
- **Reference:** [Documentation index](docs/index.md) · [CLI](docs/reference/cli.md) · [HTTP API](docs/reference/api.md) · [Configuration](docs/reference/configuration.md) · [Limits & non-goals](docs/reference/limits.md)
- **Operations:** [Security boundaries](docs/operations/security.md) · [Day-two operations](docs/operations/day-two.md) · [Observability](docs/operations/observability.md) · [Backup & recovery](docs/operations/backup-and-recovery.md) · [Upgrades](docs/operations/upgrades.md)
- **Project:** [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) for attribution.
