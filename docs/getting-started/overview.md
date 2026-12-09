# Start with CellGlen

**Self-hosted E2B-compatible Firecracker sandboxes on Linux — no Kubernetes, no Nomad, no Terraform.**

CellGlen is built for small engineering teams running 1–N Linux `/dev/kvm` servers without a dedicated SRE team. Start on a single server in 60 seconds (`sudo cellglen up --preset python`) with 3 clean binaries, zero PostgreSQL, and zero MinIO; run AI agents with zero-sidecar secretless API access; talk to it with unmodified official **E2B JavaScript and Python SDKs (v2)** or the **`cellglen` CLI**; and grow to a multi-node PostgreSQL + S3 cluster using the exact same 3 binaries.

## The pieces you need to recognize

- **Controller (`cellglen serve controller`)**: handles management requests (`create`, `list`, `connect`, `suspend`/`resume`, `snapshots`, `delete`), checks the management API key, and routes creates to an execution node.
- **Execution node (`cellglen serve node-agent`, or embedded inside the local controller)**: runs jailed Firecracker microVMs via `vmm-helper`, owns the local SQLite execution journal, physical CPU/RAM/disk/inode ledger, per-slot `nftables` + DNS proxy, transparent selective-SNI credential broker, and NFLOG egress audit.

<div class="cg-concepts">
  <section class="cg-concept">
    <img src="../public/concepts/image.webp" width="470" height="460" alt="A sealed package representing a preparation input" loading="lazy" />
    <h3>Base image (optional input)</h3>
    <p>A fast built-in preset (<code>--preset base|python|node</code>) or custom Docker/OCI image (<code>--image</code>) passed to <code>cellglen template build</code> offline. Docker is never a runtime dependency.</p>
  </section>
  <section class="cg-concept">
    <img src="../public/concepts/template.webp" width="460" height="465" alt="A pristine guest-state container with RAM and private disk" loading="lazy" />
    <h3>Pristine template</h3>
    <p>An offline-built, credential-free ext4 rootfs and Firecracker snapshot. Fresh sandboxes restore from it in subsecond time.</p>
  </section>
  <section class="cg-concept">
    <img src="../public/concepts/sandbox.webp" width="420" height="465" alt="A guest-state container with a terminal and private file" loading="lazy" />
    <h3>Running sandbox</h3>
    <p>One isolated Linux microVM with its own ID, access token, private ext4 disk, default-deny egress, and finite lifetime. Its bundled pure-Go <strong>cellglen-envd</strong> serves commands and files.</p>
  </section>
  <section class="cg-concept">
    <img src="../public/concepts/checkpoint.webp" width="555" height="390" alt="A running source beside a separate captured RAM and disk copy" loading="lazy" />
    <h3>Checkpoint</h3>
    <p>Captured live RAM and private disk, potentially containing secrets. Restoring a checkpoint creates a new sandbox identity; it does not rewind external S3 datasets.</p>
  </section>
</div>

*Concept artwork, not a runtime view.* You only need one prepared template to run your first sandbox—checkpoints and S3 datasets are optional.

## Where the first request goes

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/deployment-topology-light.svg#gh-light-mode-only" alt="An application asks the controller for a sandbox. The controller uses policy storage and sends execution to a node. The node starts a guest from a pristine Full template; the guest may read an external dataset." />
  <img src="../diagrams/deployment-topology-dark.svg#gh-dark-mode-only" alt="An application asks the controller for a sandbox. The controller uses policy storage and sends execution to a node. The node starts a guest from a pristine Full template; the guest may read an external dataset." />
</p>

*In single-host local mode (`sudo cellglen up` or `cellglen init`), `cellglen serve controller` embeds both the execution node and an automatic private SQLite policy store—zero PostgreSQL and zero MinIO required. In multi-node mode (`cellglen cluster`), the controller uses PostgreSQL for cluster policy and connects to remote `cellglen serve node-agent` hosts over mTLS.*

Clients talk to two HTTPS origins (which share the same URL in single-host mode, while keeping distinct credentials):

- **Management path (`apiUrl`)**: create, list, connect, suspend/resume, snapshots, diagnostics, and delete using `X-API-KEY`.
- **Data path (`sandboxUrl`)**: commands, files, PTY, watch, and optional [declared application HTTP](../guides/application-http.md) using the sandbox's `X-Access-Token` through the controller proxy or an optional standalone `data-gateway`.

## Choose your path

| Your starting point | Read | What you will do |
| --- | --- | --- |
| Fresh single Linux `/dev/kvm` host | [Single-host install](installation.md) | Stand up a 60-second single-host appliance (`sudo cellglen up`) with zero PostgreSQL or MinIO |
| Multiple Linux `/dev/kvm` servers | [Multi-machine cluster](cluster.md) | Provision Controller, mTLS `node-agent` hosts, optional `data-gateway`, and HA replicas in 10 minutes |
| Want agents to call APIs without real keys in the VM | [Secretless credential brokering](../guides/credentials.md) | Configure `egressBroker` selective-SNI routes and run unmodified `curl`/SDKs with `cg_ph_...` placeholders |
| Deployment is running; ready to run code | [Your first sandbox](quickstart.md) | Create a sandbox, run commands, exchange files, and inspect egress audit via CLI, JS `e2b`, or Python `e2b` |
| Want to understand single-host vs. multi-node config | [Configuration walkthrough](configuration.md) | Map public origins, mTLS roles, credentials, and persistent directories |
| Operating an existing deployment | [Deployment](../operations/deployment.md) and [Day-two operations](../operations/day-two.md) | Check health, drain/ready nodes, publish checkpoints, and handle renewals |
| Evaluating architecture and limits | [Architecture](../concepts/architecture.md#why-cellglen-technology-comparison), [Compatibility](../reference/compatibility.md), [Project status](../reference/limits.md) | Compare with Docker/K8s, review live-verified JS & Python SDK methods, and check current boundaries |

> [!TIP]
> **SDK choice**: Official **E2B JavaScript SDK (v2)** (Node.js 20+) and **E2B Python SDK (v2)** (Python 3.11+, sync `Sandbox` and async `AsyncSandbox`) are both live-verified on Firecracker KVM. See [compatibility](../reference/compatibility.md) for the exact per-method support matrix.

## What a safe first run looks like

1. **Create once (`retries: 0`)**: record your run correlation before requesting a finite sandbox. Ordinary `POST /v2/sandboxes` is not idempotent—never put it in a blind retry loop.
2. **Run and export**: run guest commands, write/read private files, and save verified outputs on your application host before deleting the sandbox.
3. **Delete by exact ID**: delete only the owned `sandboxID`. API acknowledgement is normal client completion; operators investigate uncertain cleanup via [scoped recovery](../operations/day-two.md#scoped-cleanup-after-an-uncertain-result).

## Continue

- [Single-host install](installation.md)
- [Secretless credential brokering](../guides/credentials.md)
- [Multi-machine cluster](cluster.md)
- [Your first sandbox](quickstart.md)
- [7-Stage Zero-Trust & Secretless Security Demo](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md)
