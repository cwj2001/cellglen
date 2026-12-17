# Architecture: how a sandbox runs

CellGlen runs one Firecracker microVM per sandbox on Linux `x86_64` hosts with `/dev/kvm`. The controller handles management requests and placement; the execution node runs the VM and enforces its lease.

For a runnable walkthrough, see [Your first sandbox](../getting-started/quickstart.md); for how addresses and credentials map into files, see the [configuration walkthrough](../getting-started/configuration.md).

## Core components

- **Controller (`cellglen serve controller`):** Authenticates management requests, reads cluster policy, selects a node for new sandboxes, and routes requests for existing sandboxes to their owning nodes.
- **Execution node (`cellglen serve node-agent`, or part of the local controller):** Runs jailed Firecracker VMs through `vmm-helper`. It records operations and leases in a local SQLite journal, manages host capacity, and enforces sandbox network policy.
- **Guest microVM:** Runs its own Linux kernel and private ext4 filesystem. The `cellglen-envd` guest daemon serves commands, files, PTY, and directory watch on port `49983`.
- **Optional data gateway (`cellglen serve gateway`):** Relays authenticated data requests to the owning node over data-role mTLS. It does not use the policy database or expose management operations.

## Component map

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/deployment-topology-light.svg#gh-light-mode-only" alt="An application sends management requests to the controller. The controller selects an execution node, which starts a guest from a template. The guest can read a separately configured dataset." />
  <img src="../public/diagrams/deployment-topology-dark.svg#gh-dark-mode-only" alt="An application sends management requests to the controller. The controller selects an execution node, which starts a guest from a template. The guest can read a separately configured dataset." />
</p>

<a id="management-and-data-origins-are-different-contracts"></a>

## Management and data requests

Clients use two HTTPS origins with separate credentials. They can share the same URL, as they do in the default single-host setup.

- **`apiUrl`:** Lifecycle operations, inspection, snapshots and checkpoints, and diagnostics use `X-API-KEY`. The controller checks the key against its configured hash.
- **`sandboxUrl`:** Guest commands, file operations, PTY, directory watch, and [declared application HTTP](../guides/application-http.md) use the sandbox ID, guest port, and token in `E2b-Sandbox-Id`, `E2b-Sandbox-Port`, and `X-Access-Token`. The owning node checks the sandbox identity, token, state, lease, and exposed port. Active streams are revoked on expiry or state changes such as deletion, capture, or suspension.

A standalone gateway routes to configured node HTTPS origins and pinned node identities. During a controller outage, an existing SDK handle can still use the gateway if its node is available and its lease is valid. Create, `Sandbox.connect`, list, and delete still require the controller.

<a id="one-command-two-paths"></a>

### From create to delete

1. **Create:** The client sends `POST /v2/sandboxes` to `apiUrl` with the template, lifetime, and any storage or egress options.
2. **Start:** The selected node records the request, allocates capacity, sets up networking, and restores a Firecracker VM from the template. A successful create returns `sandboxID` and `envdAccessToken` after guest readiness checks.
3. **Use the guest:** The SDK or application sends data requests to `sandboxUrl`. The controller proxy or gateway relays them to the owning node and the selected guest port.
4. **Delete:** The client deletes the exact owned sandbox through `apiUrl`. If cleanup is uncertain, check the original sandbox and node before assuming host resources are available.

## Execution belongs to the node

The node's execution journal records accepted operations and sandbox state, including the token and lease expiry (`endAt`). The controller does not move an accepted sandbox to another node. For ordinary create, it considers another node only if the original node confirms it did not accept the request.

Ordinary `POST /v2/sandboxes` is not idempotent, even when metadata is identical. Set SDK `retries: 0` and do not replay a lost create reply. Choose [create intents](../guides/create-intents.md) before submission if you need to recover an outcome by request identity. A management request timeout does not prove that the operation stopped; a guest command Start timeout and a sandbox lease have separate effects. See [lifecycle and outcomes](lifecycle.md).

## Local mode vs. multi-node cluster mode

| Concern | Single-host local mode (`nodes` empty) | Multi-node cluster mode (`nodes` configured) |
| --- | --- | --- |
| Bootstrap | [Single-host install](../getting-started/installation.md) | [Multi-machine cluster](../getting-started/cluster.md) |
| Policy store | SQLite (`dataDir/policy.sqlite`) when `postgresDsnFile` is omitted; PostgreSQL optional | PostgreSQL required. The default TLS policy requires `sslmode=verify-full` for remote databases. |
| Execution journal | Embedded execution node under `dataDir/execution` | Separate `cellglen serve node-agent` process per host with its own `stateDir` |
| Controller-to-node transport | In-process calls | Private HTTPS with role-based TLS 1.3 mutual authentication |
| Data origin | Controller proxy | Controller proxy or standalone data gateway |
| Shared checkpoint store | Optional | Optional, for shared restore and remote hibernation |

For new placement, the controller filters for the requested template and eligible nodes with observations within `nodeLeaseSeconds`. Heartbeats and authenticated node `Info` requests refresh these observations. The node makes the final admission decision; a fresh observation is not a capacity guarantee. An unavailable node is not replaced as owner of its existing sandboxes.

Use controller `GET /readyz` for load-balancer readiness, not `GET /healthz`, which reports process liveness. `/readyz` returns `200` when ready or `503` when not ready. With fresh nodes still observed during a full drain, it can return `200` with `admitting: false` so the load balancer can continue routing requests for running sandboxes.

## Persistent state and its owner

| State or input | Owner | Responsibility |
| --- | --- | --- |
| Policy store (`policy.sqlite` or PostgreSQL) | Controller | Cluster identity, registered nodes, desired node policy, and configuration publication. |
| Controller `dataDir` | Controller host | Local controller state, including the execution journal in single-host mode. See [backup and recovery](../operations/backup-and-recovery.md) for the vault and key inventory. |
| Node `stateDir` | Execution node | SQLite execution journal and current node incarnation. |
| `nodeResources.stateDir` | Execution host | CPU and memory accounting across templates, plus disk, inode, and cache accounting when disk quotas are enrolled. |
| `worker.home` | Execution node | Private runtime directory with template caches, per-VM ext4 disks, local snapshots, and network records. |
| `/etc/cellglen/vmm-helper.json` | Host administrator | Root-owned jail, cgroup, and network policy, including the node's egress ceiling. |

Run the daemons as the unprivileged service user. Keep service state and sensitive configuration private. The node calls the root-owned `vmm-helper` via exact-path `NOPASSWD` sudo; administrator policy changes such as `sudo cellglen host policy-apply` are separate from the node's runtime permissions.

## Storage bindings and templates

- **Templates:** Operators build [templates](../guides/templates.md) ahead of use with `cellglen template build`. A template is a credential-free starting filesystem and snapshot, not an application backup.
- **Guest storage:** The private disk is separate from the optional [read-only S3 dataset](../guides/storage.md) at `/dataset`. Applications select a configured binding ID or `storageMode: "none"`. Dataset credentials are separate from host-only checkpoint store credentials.
- **Snapshots and checkpoints:** A [capture](../guides/checkpoints.md) contains guest memory, VM state, and private disk, not external `/dataset` objects or cluster policy. Protect it as sensitive material.

<a id="why-cellglen-technology-comparison"></a>

## Feature boundaries

Workload egress defaults to deny. Operators set a node ceiling and can enable [credential brokering](../guides/credentials.md) for approved HTTPS destinations. The broker injects keys on the host; captures can still contain other secrets or data returned by the upstream.

Data requests do not wake a suspended sandbox. Writable remote volumes, general WebSocket or TCP forwarding, SDK `getHost` URLs, signed file URLs, and Code Interpreter are not supported in v0.1.0. Accounts, billing, tenant IAM, and workflow orchestration belong to the application. See [project status and limits](../reference/limits.md).

## SDK language support

Use the official E2B SDKs, the `cellglen` CLI, or the HTTP API:

- **JavaScript and TypeScript:** `e2b` `2.55.0`; use Node.js 22+.
- **Python:** `e2b` `2.55.0`; use Python 3.11+ for the `Sandbox` and `AsyncSandbox` examples.

The SDKs cover core lifecycle, commands, and guest files. Create intents and shared S3 checkpoints are CellGlen extensions, not upstream SDK methods. See [SDK compatibility](../reference/compatibility.md) for coverage by method and the [HTTP API](../reference/api.md) for extension routes.

## Next steps

- [Lifecycle and outcomes](lifecycle.md): timeouts, suspension, and recovery after a lost reply.
- [Configuration walkthrough](../getting-started/configuration.md): addresses, credentials, and state directories.
