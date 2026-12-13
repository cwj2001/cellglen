# Start with CellGlen

CellGlen runs Firecracker microVM sandboxes on Linux hosts with `/dev/kvm`. Create a sandbox, run commands, and exchange files using the `cellglen` CLI, HTTP API, or supported E2B SDKs. Start on one host with SQLite, or run a cluster with PostgreSQL and separate execution nodes.

## The pieces you need to recognize

- **Controller (`cellglen serve controller`)**: handles management requests (`create`, `list`, `connect`, `suspend`/`resume`, `snapshots`, `delete`), checks the management API key, and routes creates to an execution node.
- **Execution node (`cellglen serve node-agent`, or embedded in a single-host controller)**: runs jailed Firecracker microVMs via `vmm-helper`. It tracks sandbox lifetimes and resource use and enforces network policy.
- **Data gateway (`cellglen serve gateway`, optional)**: receives commands, files, and other sandbox data requests and forwards them to the node running the sandbox. Without a separate gateway, the controller handles data requests.

<div class="cg-concepts">
  <section class="cg-concept">
    <img src="../public/concepts/image.webp" width="470" height="460" alt="A sealed package representing a preparation input" loading="lazy" />
    <h3>Base image (optional input)</h3>
    <p>Choose a built-in preset (<code>base</code>, <code>python</code>, or <code>node</code>) or supply a container image to <code>cellglen template build</code>. Building this way requires Docker or Podman, but running a prepared template does not.</p>
  </section>
  <section class="cg-concept">
    <img src="../public/concepts/template.webp" width="460" height="465" alt="A pristine guest-state container with RAM and private disk" loading="lazy" />
    <h3>Prepared template</h3>
    <p>An ext4 root filesystem and Firecracker snapshot prepared before sandbox creation. Keep secrets out of templates.</p>
  </section>
  <section class="cg-concept">
    <img src="../public/concepts/sandbox.webp" width="420" height="465" alt="A guest-state container with a terminal and private file" loading="lazy" />
    <h3>Running sandbox</h3>
    <p>One Linux microVM with its own ID, access token, private ext4 disk, default-deny egress, and finite lifetime. <code>cellglen-envd</code> serves commands and files inside the guest.</p>
  </section>
  <section class="cg-concept">
    <img src="../public/concepts/checkpoint.webp" width="555" height="390" alt="A running source beside a separate captured RAM and disk copy" loading="lazy" />
    <h3>Checkpoint</h3>
    <p>Captured live RAM and private disk, potentially containing secrets. Restoring a checkpoint creates a new sandbox identity; it does not rewind external S3 datasets.</p>
  </section>
</div>

You need one prepared template for your first sandbox. Checkpoints and S3 datasets are optional.

## Where the first request goes

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/deployment-topology-light.svg#gh-light-mode-only" alt="An application asks the controller for a sandbox. The controller uses policy storage and sends the request to an execution node, which starts a guest from a prepared template. The guest may read an external dataset." />
  <img src="../diagrams/deployment-topology-dark.svg#gh-dark-mode-only" alt="An application asks the controller for a sandbox. The controller uses policy storage and sends the request to an execution node, which starts a guest from a prepared template. The guest may read an external dataset." />
</p>

Clients talk to two HTTPS origins (which share the same URL in single-host mode, while keeping distinct credentials):

- **Management path (`apiUrl`)**: create, list, connect, suspend/resume, snapshots, diagnostics, and delete using `X-API-KEY`.
- **Data path (`sandboxUrl`)**: commands, files, PTY, watch, and optional [declared application HTTP](../guides/application-http.md) using the sandbox's `X-Access-Token` through the controller proxy or an optional standalone `data-gateway`.

## Choose your path

| Your starting point | Read | What you will do |
| --- | --- | --- |
| One Linux host with `/dev/kvm` | [Single-host install](installation.md) | Set up the host and build the `python` template |
| Multiple hosts | [Multi-machine cluster](cluster.md) | Provision controllers, execution nodes, and an optional data gateway |
| A sandbox needs authenticated HTTPS access | [Brokered API credentials](../guides/credentials.md) | Use vault-backed rules or operator-configured routes |
| Deployment is running; ready to run code | [Your first sandbox](quickstart.md) | Create a sandbox, run commands, exchange files, and inspect egress audit via CLI, JS `e2b`, or Python `e2b` |
| Want to understand single-host vs. multi-node config | [Configuration walkthrough](configuration.md) | Map public origins, mTLS roles, credentials, and persistent directories |
| Operating an existing deployment | [Deployment](../operations/deployment.md) and [Day-two operations](../operations/day-two.md) | Check health, drain/ready nodes, publish checkpoints, and handle renewals |
| Evaluating architecture and limits | [Architecture](../concepts/architecture.md), [Compatibility](../reference/compatibility.md), [Project status](../reference/limits.md) | Check deployment requirements and supported features |

Use E2B JavaScript `2.55.0` with Node.js 22+, or E2B Python `2.55.0` with Python 3.11+ for the sync and async examples.

## What a safe first run looks like

1. **Create once (`retries: 0`)**: record your run correlation before requesting a finite sandbox. Ordinary `POST /v2/sandboxes` is not idempotent—never put it in a blind retry loop.
2. **Run and export**: run guest commands, write/read private files, and save verified outputs on your application host before deleting the sandbox.
3. **Delete by exact ID**: delete only the owned `sandboxID`. API acknowledgement is normal client completion; operators investigate uncertain cleanup via [scoped recovery](../operations/day-two.md#scoped-cleanup-after-an-uncertain-result).

## Continue

- [Single-host install](installation.md)
- [Brokered API credentials](../guides/credentials.md)
- [Multi-machine cluster](cluster.md)
- [Your first sandbox](quickstart.md)
- [Sandbox isolation and credential-brokering demo](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md)
