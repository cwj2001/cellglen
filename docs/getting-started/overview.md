# Start with CellGlen

CellGlen runs Firecracker microVM sandboxes on Linux hosts with `/dev/kvm`. Create a sandbox, run commands, and exchange files using the `cellglen` CLI, HTTP API, or supported E2B SDKs (`2.55.0`). Start on one host with SQLite, or run a cluster with PostgreSQL and separate execution nodes.

## Choose your path

| Your starting point | Read | What you will do |
| --- | --- | --- |
| One Linux host with `/dev/kvm` | [Single-host install](installation.md) | Set up the host and build the `python` template |
| Multiple hosts | [Multi-machine cluster](cluster.md) | Provision controllers, execution nodes, and an optional data gateway |
| Deployment is running; ready to run code | [Your first sandbox](quickstart.md) | Create a sandbox, run commands, exchange files, and inspect egress audit via CLI or E2B SDKs |
| A sandbox needs authenticated HTTPS access | [Brokered API credentials](../guides/credentials.md) | Use vault-backed rules or operator-configured routes |
| Operating an existing deployment | [Deployment](../operations/deployment.md) and [Day-two operations](../operations/day-two.md) | Verify health, drain/ready nodes, publish checkpoints, and rotate credentials |
| Evaluating architecture, limits, or sizing | [Architecture](../concepts/architecture.md), [Compatibility](../reference/compatibility.md), [Limits](../reference/limits.md), [Benchmarks](../operations/benchmarks.md) | Review components, SDK support, constraints, and observed benchmarks |

## Core concepts

<div class="cg-concepts">
  <section class="cg-concept">
    <img src="../public/concepts/image.webp" width="163" height="160" alt="A sealed package representing a preparation input" loading="lazy" />
    <h3>Base image (optional input)</h3>
    <p>Choose a built-in preset (<code>base</code>, <code>python</code>, or <code>node</code>) or supply a container image to <code>cellglen template build</code>. Building requires Docker or Podman; running a prepared template does not.</p>
  </section>
  <section class="cg-concept">
    <img src="../public/concepts/template.webp" width="158" height="160" alt="A pristine guest-state container with RAM and private disk" loading="lazy" />
    <h3>Prepared template</h3>
    <p>An ext4 root filesystem and Firecracker snapshot prepared before sandbox creation. Keep secrets out of templates.</p>
  </section>
  <section class="cg-concept">
    <img src="../public/concepts/sandbox.webp" width="145" height="160" alt="A guest-state container with a terminal and private file" loading="lazy" />
    <h3>Running sandbox</h3>
    <p>One Linux microVM with its own ID, access token, private ext4 disk, default-deny egress, and finite lifetime. <code>cellglen-envd</code> serves commands and files inside the guest.</p>
  </section>
  <section class="cg-concept">
    <img src="../public/concepts/checkpoint.webp" width="228" height="160" alt="A running source beside a separate captured RAM and disk copy" loading="lazy" />
    <h3>Checkpoint</h3>
    <p>Captured live RAM and private disk, potentially containing secrets. Restoring a checkpoint creates a new sandbox identity; it does not rewind external S3 datasets.</p>
  </section>
</div>

You need one prepared template for your first sandbox; checkpoints and S3 datasets are optional. See [Architecture](../concepts/architecture.md) for daemon roles (`controller`, `node-agent`, optional `data-gateway`) and how `apiUrl` and `sandboxUrl` split management and data requests, or try the [sandbox isolation and credential-brokering demo](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md).
