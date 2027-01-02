---
description: Compare CellGlen with OpenSandbox, E2B Cloud and Embed, Kubernetes agent-sandbox, CubeSandbox, Daytona, Modal and Microsandbox by deployment and state semantics.
---

# Compare sandbox runtimes

Start with two questions: **who operates the execution nodes**, and **what has to survive a retry**? A persistent disk, a new VM created from a snapshot and an in-place rewind give an agent different recovery options. A compatible SDK does not make those contracts interchangeable.

This is a deployment guide, not a benchmark ranking. Links point to upstream documentation; check the version, runtime class and service plan you intend to use. Repository licenses below cover the indicated source, not hosted service terms or every bundled dependency.

## When NOT to choose CellGlen

- **Local execution on macOS, Windows or ARM64:** the client can be remote, but the execution node requires Linux x86_64 with `/dev/kvm`. For a laptop-local VM, evaluate Microsandbox.
- **Kubernetes owns the workload lifecycle:** if you need a Sandbox CRD, cluster-native reconciliation and CSI-backed claims, start with Kubernetes `agent-sandbox`. The CellGlen Helm chart deploys services; it does not turn each VM into a Pod.
- **GPU work inside the sandbox:** choose a GPU-capable execution service or keep the model on a separate inference endpoint. Scheduling a VM on a labeled node is not device passthrough.
- **Managed capacity or tenant billing:** CellGlen does not operate hosts, meter customer invoices or provide a turnkey tenancy portal. Evaluate a managed service and verify its accounting model.
- **Exact replay of external effects:** neither VM rollback nor a seeded start can un-send a request. Use fixtures, idempotent APIs or a transaction log.

## Self-hosted runtimes and Kubernetes

### CellGlen

[CellGlen](architecture.md) runs jailed Firecracker microVMs on one SQLite-backed host or across nodes with PostgreSQL for shared metadata. Kubernetes is optional. Choose NIC-less `virtio-vsock` for [offline tools](../scenarios/agent-use-sandbox.md), or default-deny network egress with DNS grants and [selective-SNI host credential injection](../guides/credentials.md). A [named step](../scenarios/agentic-rl.md) supports same-ID rewind or independent local branches. A portable checkpoint restore creates a new ID. [Apache-2.0](https://github.com/cwj2001/cellglen/blob/main/LICENSE).

### OpenSandbox and Fastlet

[OpenSandbox](https://github.com/opensandbox-group/OpenSandbox) (Apache-2.0) supports Docker and Kubernetes deployments. Its [Fast Sandbox integration](https://open-sandbox.ai/architecture/fast-sandbox) schedules Firecracker microVMs into pools of Fastlet pods on Kubernetes. Each Fastlet shares an [egress process](https://open-sandbox.ai/architecture/fast-sandbox/networking) across guests with per-guest rules. Credential-bound mode selectively decrypts TLS when SNI matches a vault binding. Selective interception is therefore **not unique to CellGlen**. Compare pool placement and [checkpoint and snapshot storage](https://open-sandbox.ai/architecture/fast-sandbox/checkpoints) with CellGlen's node-local step workflow.

### Kubernetes agent-sandbox

[Kubernetes `agent-sandbox`](https://github.com/kubernetes-sigs/agent-sandbox) (Apache-2.0) reconciles stateful singleton workloads, with extensions for templates, claims and warm pools. The Pod runtime supplies the isolation boundary. Review [runtime and network controls](https://github.com/kubernetes-sigs/agent-sandbox/blob/main/docs/security/threat_model.md), workload identity, Secrets and storage classes as part of the cluster design. Reattaching a persistent volume after Pod replacement is not a rewind of process memory.

### CubeSandbox

[CubeSandbox](https://github.com/TencentCloud/CubeSandbox) uses RustVMM and KVM on one node or a cluster. Its [CubeEgress architecture](https://docs.cubesandbox.com/architecture/overview) describes transparent HTTP/HTTPS filtering and authorization header injection with a guest-trusted CA. Review its [snapshot, rollback and pause/resume workflow](https://cubesandbox.com/guide/getting-started) against your disk and memory requirements. Its [license](https://github.com/TencentCloud/CubeSandbox/blob/master/LICENSE) identifies Apache-2.0 and separately licensed components.

## Managed and embedded options

### E2B Cloud and Embed

[E2B Cloud](https://e2b.dev/enterprise) operates the infrastructure. [E2B Embed](https://e2b.dev/resources/introducing-e2b-embed) packages the Firecracker runtime and dashboard for your own machine, including a Docker Compose option on Linux KVM. The [runtime source](https://github.com/e2b-dev/runtime) is Apache-2.0. E2B documents [outbound secret injection](https://docs.e2b.dev/secrets/inject) and [snapshots that spawn new sandboxes](https://docs.e2b.dev/sandbox/snapshots). Check availability on the chosen deployment. If moving a client to CellGlen, check the [method and token matrix](../reference/compatibility.md) rather than assuming full E2B API parity.

### Daytona

[Daytona](https://www.daytona.io/docs/isolation) offers different isolation classes. VM sandboxes have their own kernel and support fork and hot snapshots; do not assume the same semantics for its container class. Compare its [outbound HTTPS secrets](https://www.daytona.io/docs/en/secrets) and network controls if you need managed workspaces. Review [repository licensing](https://github.com/daytonaio/daytona/blob/main/COPYRIGHT) separately from hosted terms: the default is AGPL-3.0 with component-specific exceptions.

### Modal

[Modal Sandboxes](https://modal.com/docs/guide/sandbox) are managed compute with gVisor and VM runtime options. Check [outbound policy and secret injection](https://modal.com/docs/guide/outbound-policies) availability and choose between [directory, filesystem and memory snapshots](https://modal.com/docs/guide/sandbox-snapshots). Evaluate under the service terms and runtime restrictions, particularly if other training jobs already run on Modal.

### Microsandbox

[Microsandbox](https://github.com/superradcompany/microsandbox) (Apache-2.0 repository) offers local microVMs including macOS, as well as hosted options. Its [secret handling](https://github.com/superradcompany/microsandbox/blob/main/docs/security/secrets.mdx) uses host-side placeholder substitution. [Snapshot checkpoints](https://github.com/superradcompany/microsandbox/blob/main/docs/sandboxes/snapshots.mdx) can seed new children. Consider it when a local development VM matters more than matching a Linux Firecracker fleet.
