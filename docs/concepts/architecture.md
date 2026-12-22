# Architecture: how a sandbox runs

CellGlen runs one Firecracker microVM per sandbox on Linux `x86_64` hosts with `/dev/kvm`. The controller handles management requests and placement; the execution node runs the VM and enforces its lease.

For a runnable walkthrough, see [Your first sandbox](../getting-started/quickstart.md); for how addresses and credentials map into files, see the [configuration walkthrough](../getting-started/configuration.md).

## Core components

- **Controller (`cellglen serve controller`):** Authenticates management requests, reads cluster policy, selects a node for new sandboxes, and routes requests for existing sandboxes to their owning nodes.
- **Execution node (`cellglen serve node-agent`, or part of the local controller):** Runs jailed Firecracker VMs through the resident `vmm-helper daemon` (`/run/cellglen/vmm-helper.sock`, zero per-VM proxy/audit processes; automatic `sudo` fallback if absent). It dials guest slot peer IPs directly, multiplexes NFLOG audit sockets in-process, records operations and leases in a local SQLite journal, manages host capacity, and enforces sandbox network policy.
- **Guest microVM:** Runs its own Linux kernel and private ext4 filesystem. The `cellglen-envd` guest daemon serves commands, files, PTY, and directory watch on port `49983`.
- **Optional data gateway (`cellglen serve gateway`):** Relays authenticated data requests to the owning node over data-role mTLS. It does not use the policy database or expose management operations.

## Component map

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/deployment-topology-light.svg#gh-light-mode-only" alt="An application sends management requests to the controller. The controller selects an execution node, which starts a guest from a template. The guest can read a separately configured dataset." />
  <img src="../public/diagrams/deployment-topology-dark.svg#gh-dark-mode-only" alt="An application sends management requests to the controller. The controller selects an execution node, which starts a guest from a template. The guest can read a separately configured dataset." />
</p>

<a id="management-and-data-origins-are-different-contracts"></a>

## Management and data requests

Clients use two HTTPS origins with separate credentials (sharing one URL in single-host mode):

- **`apiUrl` (`X-API-KEY`)**: lifecycle, inspection, snapshots/checkpoints, and diagnostics. Controller verifies the raw key against `apiKeySha256`.
- **`sandboxUrl` (`E2b-Sandbox-Id`, `E2b-Sandbox-Port`, `X-Access-Token`)**: commands, files, PTY, watch, and [declared application HTTP](../guides/application-http.md). The owning node checks token, state, lease, and port; active streams close on expiry, delete, capture, or suspension.
- **Controller outage continuity**: a standalone `data-gateway` keeps serving existing handles while its node and lease remain valid. Management operations (create, `connect`, list, delete) still require a controller.

<a id="one-command-two-paths"></a>

### From create to delete

1. **Create:** The client sends `POST /v2/sandboxes` to `apiUrl` with the template, lifetime, and any storage or egress options.
2. **Start:** The selected node records the request, allocates capacity, sets up networking, and restores a Firecracker VM from the template. A successful create returns `sandboxID` and `envdAccessToken` after guest readiness checks.
3. **Use the guest:** The SDK or application sends data requests to `sandboxUrl`. The controller proxy or gateway relays them to the owning node and the selected guest port.
4. **Delete:** The client deletes the exact owned sandbox through `apiUrl`. If cleanup is uncertain, check the original sandbox and node before assuming host resources are available.

## Execution belongs to the node

- **Pinned ownership**: each node's local SQLite journal owns its accepted operations, tokens, and `endAt`. Controllers never migrate accepted sandboxes and only try another node on create if the first node rejects it before starting.
- **Non-idempotent creates**: ordinary `POST /v2/sandboxes` is not idempotent — pass `retries: 0` and never replay a lost create reply. Use [create intents](../guides/create-intents.md) for recoverable create identity ([lifecycle and outcomes](lifecycle.md)).

## Local mode vs. multi-node cluster mode

| Concern | Single-host local mode (`nodes` empty) | Multi-node cluster mode (`nodes` configured) |
| --- | --- | --- |
| Bootstrap | [Single-host install](../getting-started/installation.md) | [Multi-machine cluster](../getting-started/cluster.md) |
| Policy store | SQLite (`dataDir/policy.sqlite`) when `postgresDsnFile` is omitted; PostgreSQL optional | PostgreSQL required. The default TLS policy requires `sslmode=verify-full` for remote databases. |
| Execution journal | Embedded execution node under `dataDir/execution` | Separate `cellglen serve node-agent` process per host with its own `stateDir` |
| Controller-to-node transport | In-process calls | Private HTTPS with role-based TLS 1.3 mutual authentication |
| Data origin | Controller proxy | Controller proxy or standalone data gateway |
| Shared checkpoint store | Optional | Optional, for shared restore and remote hibernation |

- **Placement**: controllers filter for the requested template and nodes observed within `nodeLeaseSeconds`; the node makes the final admission decision, and an unavailable node retains ownership of existing sandboxes.
- **Load-balancer probes**: point LBs at controller `GET /readyz` (not `/healthz` liveness). During a full drain with fresh nodes, `/readyz` stays `200` with `admitting: false` so traffic for running sandboxes continues.

## Persistent state and its owner

| State or input | Owner | Responsibility |
| --- | --- | --- |
| Policy store (`policy.sqlite` or PostgreSQL) | Controller | Cluster identity, registered nodes, desired node policy, and configuration publication. |
| Controller `dataDir` | Controller host | Local controller state, including the execution journal in single-host mode. See [backup and recovery](../operations/backup-and-recovery.md) for the vault and key inventory. |
| Node `stateDir` | Execution node | SQLite execution journal and current node incarnation. |
| `nodeResources.stateDir` | Execution host | CPU and memory accounting across templates, plus disk, inode, and cache accounting when disk quotas are enrolled. |
| `worker.home` | Execution node | Private runtime directory with template caches, per-VM ext4 disks, local snapshots, and network records. |
| `/etc/cellglen/vmm-helper.json` | Host administrator | Root-owned jail, cgroup, and network policy, including the node's egress ceiling. |

Run daemons as the dedicated non-root service user. On KVM hosts, `cellglen-vmm-helper.service` runs as root behind `/run/cellglen/vmm-helper.sock` (`0660 root:<nodeGID>`, mutual `SO_PEERCRED` auth), with exact-path `NOPASSWD` `sudo` as automatic fallback if the daemon socket is absent; admin changes like `sudo cellglen host policy-apply` stay separate.

## Storage bindings and templates

- **Templates:** Operators build [templates](../guides/templates.md) ahead of use with `cellglen template build` (including the `code-interpreter` preset) or dynamically via `POST /v3/templates` when controller `templateBuild` and node `templateStore` are enabled. A template is a credential-free starting filesystem and snapshot, not an application backup.
- **Guest storage:** The private disk is separate from the optional [read-only S3 dataset](../guides/storage.md) at `/dataset`. Applications select a configured binding ID or `storageMode: "none"`. Dataset credentials are separate from host-only checkpoint store credentials.
- **Snapshots and checkpoints:** A [capture](../guides/checkpoints.md) contains guest memory, VM state, and private disk, not external `/dataset` objects or cluster policy. Protect it as sensitive material.

<a id="why-cellglen-technology-comparison"></a>

## Feature boundaries

- **Default-deny egress & host broker**: operators set a node ceiling and optional [credential brokering](../guides/credentials.md) (host-side key injection; captures can still hold secrets echoed by upstreams).
- **Feature boundaries:** Data traffic wakes only `autoPause` sandboxes. [Live workspace volumes](../reference/api.md#live-workspace-volumes) require prepared template slots. [Raw TCP routing](../reference/api.md#raw-tcp-tunnels-tcpports) requires explicit sandbox port grants; HTTP `CONNECT` and tenant billing/IAM remain out of scope ([limits](../reference/limits.md)).

## SDK language support

Use the official E2B SDKs, the `cellglen` CLI, or the HTTP API:

- **JavaScript and TypeScript:** `e2b` `2.55.0`; use Node.js 22+.
- **Python:** `e2b` `2.55.0`; use Python 3.11+ for the `Sandbox` and `AsyncSandbox` examples.

The SDKs cover core lifecycle, commands, and guest files. Create intents and shared S3 checkpoints are CellGlen extensions, not upstream SDK methods. See [SDK compatibility](../reference/compatibility.md) for coverage by method and the [HTTP API](../reference/api.md) for extension routes.

## Next steps

- [Firecracker runtime internals](../architecture/firecracker-runtime.md): restore paging, diff capture, vsock, and live volume isolation.
- [Lifecycle and outcomes](lifecycle.md): timeouts, suspension, and recovery after a lost reply.
- [Configuration walkthrough](../getting-started/configuration.md): addresses, credentials, and state directories.
