# Architecture: how a sandbox runs

CellGlen runs **self-hosted E2B-compatible Firecracker sandboxes on plain Linux `/dev/kvm` hosts — no Kubernetes, no Nomad, no Terraform**. This page explains how requests flow from your application to a Firecracker microVM, which component owns persistent state, and how single-host local mode scales cleanly to multi-node clusters.

For a runnable walkthrough, see [Your first sandbox](../getting-started/quickstart.md); for how addresses and credentials map into files, see the [configuration walkthrough](../getting-started/configuration.md).

## Core components

CellGlen ships as **3 clean binaries**: unified `cellglen` (CLI + daemon roles), root-owned `vmm-helper`, and native pure-Go guest `cellglen-envd`.

- **Controller (`cellglen serve controller`)**: authenticates management API requests (`X-API-KEY`), maintains cluster/node policy, and routes creates to an eligible execution node.
- **Execution node (`cellglen serve node-agent`, or embedded inside the local controller)**: owns Firecracker microVM execution via the root-owned `vmm-helper` jail, local SQLite execution journal, physical CPU/RAM/disk/inode ledger (`nodeResources`), per-slot `nftables` + node DNS proxy, transparent selective-SNI credential broker (`egressBroker`), and NFLOG egress audit collector.
- **Guest microVM**: one isolated Linux kernel + ext4 private disk running CellGlen's bundled pure-Go `cellglen-envd` guest daemon (port `49983`) for commands, files, PTY, watch, and ephemeral broker CA wiring, plus any operator-declared application HTTP ports.
- **Optional data gateway (`cellglen serve gateway`)**: stateless authenticated data relay routing command/file/application-HTTP traffic to pinned node owners without PostgreSQL or management authority.
- **Template vs. checkpoint**: a **template** is an offline-built, credential-free rootfs + Firecracker snapshot used to start fresh sandboxes in subsecond time. A **checkpoint** captures one running sandbox's live RAM and private disk—it can contain secrets and restores into a new sandbox identity. Neither captures external `/dataset` S3 objects.

## Component map

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/deployment-topology-light.svg#gh-light-mode-only" alt="An application sends management requests to sandboxd. The controller consults policy and sends execution to a node. The node starts and owns a guest from a pristine Full template; the guest may read a separate external dataset." />
  <img src="../diagrams/deployment-topology-dark.svg#gh-dark-mode-only" alt="An application sends management requests to sandboxd. The controller consults policy and sends execution to a node. The node starts and owns a guest from a pristine Full template; the guest may read a separate external dataset." />
</p>

*The controller decides where to place work; the execution node owns everything it accepts.* In **single-host local mode** (`nodes` empty, `postgresDsnFile` omitted), `cellglen serve controller` embeds both the execution node and an automatic private SQLite policy store (`dataDir/policy.sqlite`)—requiring zero PostgreSQL, zero MinIO, and zero external `node-agent`. In **multi-node cluster mode**, separate `cellglen serve node-agent` hosts communicate with the controller over mTLS while PostgreSQL stores cluster policy outside the execution hot path.

## Management and data origins are different contracts

Clients use two HTTPS origins, which may share the same URL (the default in single-host mode) while keeping completely separate credentials:

- **`apiUrl` (management plane)**: create, inspect/list, connect, extend lease, suspend/resume, snapshots/checkpoints, diagnostics, and delete. Authenticated with `X-API-KEY` (compared against the controller's stored `apiKeySha256`).
- **`sandboxUrl` (data plane)**: guest commands, files, PTY, watch (`envd` port `49983`), and optional [declared application HTTP](../guides/application-http.md). Authenticated with `E2b-Sandbox-Id`, `E2b-Sandbox-Port`, and `X-Access-Token`. The owning node re-verifies ownership, readiness, token, and unexpired journal lease on every request—and terminates active HTTP/Connect streams in milliseconds upon expiry, delete, capture, suspension, or integrity fence.

An optional standalone `data-gateway` holds a fixed operator-configured directory of node HTTPS origins, mTLS roles, and persisted incarnations. Because an existing SDK handle already holds its sandbox ID, token, and data URL, active handles continue serving through the gateway during a controller outage—while create, `Sandbox.connect`, list, and delete still require the controller.

### One command, two paths

1. **Create enters `apiUrl`.** The client sends `templateID`, lifetime, storage selection, and optional egress selectors with `X-API-KEY`. The controller selects an eligible node holding that template.
2. **The node accepts custody.** It journals the operation, reserves CPU/RAM/disk/inode/port capacity atomically, installs per-slot `nftables` + DNS proxy rules, boots the jailed Firecracker VM, and returns `sandboxID` + `envdAccessToken`.
3. **Commands and files use `sandboxUrl`.** The handle sends `E2b-Sandbox-Id`, `E2b-Sandbox-Port`, and `X-Access-Token` to the controller proxy or gateway, which relays to the owning node and guest `envd`.
4. **Delete returns to `apiUrl`.** The client deletes the exact owned `sandboxID`. API acknowledgement and physical VMM/slot/ledger reclamation remain distinct observations.

## Execution belongs to the node

Local and remote mTLS paths share the exact same execution interface:

- The node's SQLite execution journal is the single source of truth for accepted operations, sandbox states, tokens, and effective expiry (`endAt`).
- The controller only retries placement on another node when the previous node **definitely did not accept** the request. Any uncertain outcome stays pinned to its original identity.
- Ordinary `POST /v2/sandboxes` is **not idempotent**: every POST creates a new sandbox even with identical metadata. Set SDK `retries: 0`. For durable identity-based create recovery, opt into [create intents](../guides/create-intents.md) before submitting.
- Caller timeouts bound client waiting, never guest execution or lease lifetime. See [lifecycle and outcomes](lifecycle.md).

## Local mode vs. multi-node cluster mode

| Concern | Single-host local mode (`nodes` empty) | Multi-node cluster mode (`nodes` configured) |
| --- | --- | --- |
| Bootstrap CLI | `sudo cellglen up` or `cellglen init` (60-second setup) | `cellglen cluster init` + `node-bundle` / `gateway-bundle` / `controller-bundle` + `join` + `publish` |
| Policy store | Embedded private SQLite (`dataDir/policy.sqlite`) when `postgresDsnFile` is omitted; PostgreSQL optional | PostgreSQL required (`postgresDsnFile`, `sslmode=verify-full` for remote DBs) |
| Execution engine | Embedded inside `cellglen serve controller`; journal at `dataDir/execution` | Separate `cellglen serve node-agent` process per host; journal at node `stateDir` |
| Node transport | In-process execution calls | Private HTTPS with TLS 1.3 role mTLS (`clusterId`, role CNs, SAN verification) |
| Standalone data gateway | Not used (controller serves data proxy directly) | Optional `data-gateway` with pinned node incarnations and data-only mTLS role |
| Templates | Single (`worker.templateDir`) or up to 32 (`worker.templates[]`) | Up to 32 validated templates per node, advertised via `GET /v1/templates` |
| Shared S3 checkpoints | Optional (`checkpointStore` omitted by default) | Optional S3/MinIO `checkpointStore` for cross-node restore and remote hibernate |

In multi-node mode, new placement requires a fresh node observation within `nodeLeaseSeconds`, established by either node heartbeats or controller-initiated authenticated `Info` sweeps. Neither transfers ownership of existing sandboxes or replaces a pinned incarnation.

## Persistent state and its owner

| State or input | Owner | Responsibility |
| --- | --- | --- |
| Policy store (`policy.sqlite` or PostgreSQL) | Controller administration | Cluster identity, registered nodes, desired policy actions, and config publication—never in the VM data path. |
| Controller `dataDir` | Controller host | Ownership binding, plus `dataDir/execution` journal in single-host local mode. |
| Node `stateDir` | Execution node | SQLite execution journal and persisted incarnation; authoritative for accepted ops, grants, and integrity fences. |
| `nodeResources.stateDir` | Physical host / node UID | Shared physical CPU, RAM, disk byte, host inode, and cache-budget ledger across all templates on that host. |
| `worker.home` | Execution node | Private runtime home (`0700`) holding materialized template caches, per-VM ext4 CoW disks, local snapshots, and network records. |
| Root jail config (`/etc/cellglen/vmm-helper.json`) | Host root administrator | Jailed VMM UID pool, `nosuid,noexec` `stateDir`, delegated `cgroupRoot`, `controlAddresses`, egress ceiling, and NFLOG settings. |
| Dataset & checkpoint credentials | Operator provisioning | Read-only `/dataset` S3 credentials are separate from host-only `checkpointStore` credentials; guests never receive checkpoint credentials. |

Run all platform daemons unprivileged as the deployment user with `0700` state directories and regular `0600` config/key files. Only `vmm-helper` runs as root via exact-path `NOPASSWD` sudo; policy updates (`sudo cellglen host policy-apply`) are strictly administrator-only and never granted to the node account.

## Storage bindings and templates

- **Storage bindings**: applications select a logical binding ID (read-only strict-TLS S3 mounted at `/dataset`) or explicit `storageMode: "none"` for private-disk-only execution. Applications never pass host paths, S3 credentials, or arbitrary egress endpoints.
- **Offline templates**: operators build pristine template directories offline with `cellglen template build --preset base|python|node` (opt-in `--with-s3fs`); template builds never execute inside create requests. See [templates](../guides/templates.md).
- **Secretless credentials**: host-only `egressBroker` routes inject real API keys strictly on the outbound host→upstream TLS connection while guests hold only `cg_ph_...` placeholders. See [secretless credential brokering](../guides/credentials.md).
- **Backups**: a checkpoint captures one VM's RAM and private disk, not external `/dataset` objects or cluster policy. See [backup and recovery](../operations/backup-and-recovery.md).

## Why CellGlen: technology comparison

Different sandbox tools sit at different layers. The table below summarizes architectural boundaries without making comparative security-audit or cost-ranking claims.

| Platform / Layer | Isolation & Hosting | Orchestration Required | Guardrails & State Recovery |
| --- | --- | --- | --- |
| **CellGlen** | Jailed Firecracker KVM microVM per sandbox (dedicated guest kernel) | **None** — 3 binaries on plain Linux `/dev/kvm` + systemd (zero K8s/Nomad/Terraform) | Default-deny per-slot `nftables` + node DNS proxy + zero-sidecar selective-SNI credential broker + metadata/rebind block + ext4 disk/inode `ENOSPC` + NFLOG audit; millisecond resident pause/resume, local & S3 remote hibernate, Full RAM+disk checkpoints. |
| [Docker / OCI containers](https://docs.docker.com/reference/cli/docker/container/commit/) | Shared host Linux kernel (namespaces/cgroups) | Local Docker daemon | Host bridge open unless separately configured; `docker commit` saves filesystem only (experimental CRIU checkpoint is separate). |
| Raw [Firecracker](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md) | VMM control API only | Custom integrator must build placement, auth, storage, network, and lifecycle | Snapshot API saves VM state/memory; integrator owns disk copies, jail/network isolation, and recovery custody. |
| [Kata Containers](https://github.com/kata-containers/kata-containers/blob/main/docs/quick-start-guide.md) | VM-backed OCI container runtime | containerd / CRI (often Kubernetes) | Hypervisor-dependent; no built-in E2B SDK surface or portable RAM+disk checkpoint API. |
| [KubeVirt](https://kubevirt.io/user-guide/architecture/architecture/) | Virtual machines managed as Kubernetes resources | Full Kubernetes cluster | Kubernetes-native VM snapshots/migration; requires operating Kubernetes solely to host sandboxes. |

CellGlen's goal is a focused, safe-by-default sandbox layer for small teams running 1–N Linux hosts without adopting a cluster orchestrator. It still requires real host KVM/network preparation, TLS, and disciplined backup/recovery—all streamlined through `cellglen` CLI.

## SDK language support

CellGlen supports unmodified official **E2B SDKs (v2)** alongside the native `cellglen` CLI and HTTP API:

- **JavaScript / TypeScript (`e2b` v2, Node.js 20+)**: core lifecycle, commands, files, stat/directory ops, directory watch, egress selectors, and snapshots/checkpoints are live-verified on Firecracker KVM.
- **Python (`e2b` v2, Python 3.11+, sync & async)**: `Sandbox` / `AsyncSandbox` lifecycle, commands, files, stat/directory ops, sync polling & async streaming watch, and IP/domain egress selectors are live-verified on Firecracker KVM.
- **Code Interpreter (`@e2b/code-interpreter`)**: separate profile deferred to v0.2+.

Check the exact per-method status table in [compatibility](../reference/compatibility.md) before relying on a specific SDK surface.

## Next steps

- [Lifecycle and outcomes](lifecycle.md): authorities, clocks, explicit suspension, and lost-reply recovery.
- [Configuration walkthrough](../getting-started/configuration.md): single-host vs. multi-node config map.
- [Single-host install](../getting-started/installation.md) and [Multi-machine cluster](../getting-started/cluster.md): deploy in 60 seconds on one host or 10 minutes across a cluster.
