# CellGlen

Self-hosted sandboxes for AI coding agents and reinforcement learning, on Linux.

- **Hardware isolation.** Each sandbox runs in its own Firecracker microVM with a separate Linux kernel, isolated by KVM.
- **Fast starts and resets.** Start from a template and rewind to a checkpoint in under a second in [warm KVM measurements](docs/operations/benchmarks.md#v061-live-kvm). Attach persistent workspaces without restarting the VM.
- **Keep your E2B SDK.** Point the official JavaScript or Python SDK at CellGlen. Run on one host with SQLite or scale with PostgreSQL—no Kubernetes, etcd, or containerd required at runtime.

## Quick start

[Install v0.7.0 and prepare a Linux KVM host](docs/getting-started/installation.md), then bootstrap the Python template using your dedicated non-root service account:

```sh
sudo cellglen up --user "$SERVICE_USER" --preset python
```

With `e2b@2.55.0`, set your CellGlen URLs, raw API key, and deployment CA trust as described in the [SDK quickstart](docs/getting-started/quickstart.md#3-run-with-official-e2b-javascript-sdk-v2). Existing E2B sandbox calls stay the same:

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
  process.stdout.write((await sandbox.commands.run('echo ready')).stdout)
} finally {
  await client.Sandbox.kill(sandbox.sandboxId)
}
```

[CLI and Python examples](docs/getting-started/quickstart.md) · [Multi-node setup](docs/getting-started/cluster.md) · [SDK compatibility](docs/reference/compatibility.md)

## Where CellGlen fits

| Model | Architecture | Isolation boundary | Operational footprint | Native capabilities |
| --- | --- | --- | --- | --- |
| **CellGlen** | Managed Firecracker microVMs | KVM, separate guest kernel per sandbox | Linux KVM host and SQLite; PostgreSQL for a multi-node cluster | E2B-compatible sandbox API, checkpoint/rewind/fork, live volumes |
| **Firecracker alone** | Virtual machine monitor with a local API | KVM, separate guest kernel per VM | Linux KVM host; you assemble guest images, lifecycle management, and placement | VM boot, virtio devices, VM snapshots |
| **Plain Linux containers** | Namespaced processes with cgroup limits | Shared host kernel | Linux container runtime; orchestration is separate | Container images, process lifecycle, mounted storage |

## What's new in v0.7.0

- **Live workspace volumes:** Attach or detach persistent read-write or read-only volumes without restarting the sandbox.
- **Opt-in shared directories:** Mount named host directories over `virtio-vsock` in multiple sandboxes, including guests with no NIC.
- **Dynamic gateway access:** Update `HTTPPortPolicy` for running sandboxes on direct-peer nodes. TLS-capable TCP clients can connect using a short-lived SNI hostname, without a local forwarder.
- **Firecracker `v1.19+` readiness:** `SharedMemfd` restore and diff capture are covered by tests. Live KVM verified legacy UFFD fallback on Firecracker `v1.17.0`; live `v1.19.x` qualification is still planned.

The [v0.7.0 live KVM run](docs/operations/benchmarks.md#v070-live-kvm) passed **22/22** feature checks. Live read-write attach took **315.6 ms** and detach **337.4 ms**, with the same Firecracker process. Both templates completed **64/64** creates at `c=64` with no errors.

## Choose a memory backend

On Rocky Linux 9 / Linux `< 6.4`, use `file` for idle density (about **10 MiB/VM** of Firecracker PSS in the [500-VM measurement](docs/operations/benchmarks.md#v031-memory-baseline)). Choose `uffd` for create bursts, lazy diff-hibernation restores, or S3 range restore. Linux `>= 6.4` adds KSM `PR_SET_MEMORY_MERGE`; the jailer's setting persists across `execve` from Linux `6.7`. See [configuration and trade-offs](docs/reference/configuration.md#firecracker-memory-backend-selection).

## Documentation

- **Design:** [Architecture](docs/concepts/architecture.md) · [Firecracker runtime internals](docs/architecture/firecracker-runtime.md)
- **Reference:** [Documentation index](docs/index.md) · [CLI reference](docs/reference/cli.md) · [HTTP API](docs/reference/api.md) · [Project status & limits](docs/reference/limits.md)
- **Operations:** [Security boundaries](docs/operations/security.md) · [Day-two operations](docs/operations/day-two.md) · [Backup & recovery](docs/operations/backup-and-recovery.md)
- **Project:** [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) for attribution.
