# Configuration walkthrough

CellGlen supports two clean deployment models using the exact same 3 binaries (`cellglen`, `vmm-helper`, `cellglen-envd`) and SDKs. You rarely need to hand-write raw server JSON—`sudo cellglen up` / `cellglen init` (single-host) and `cellglen cluster` (multi-node) generate complete, validated configs automatically. Use this page to understand how client settings, HTTPS origins, credentials, and persistent directories fit together.

For exact field definitions and validation rules, see the [configuration reference](../reference/configuration.md).

## Mental model: two deployment modes

| Dimension | Single-host local mode (`cellglen up` / `init`) | Multi-node cluster mode (`cellglen cluster`) |
| --- | --- | --- |
| **Bootstrap command** | `sudo cellglen up --user "$USER" --preset python` (or `cellglen init`) | `cellglen cluster init` + `node-bundle` / `gateway-bundle` / `controller-bundle` + `join` + `publish` |
| **Services running** | `cellglen serve controller` only (embeds execution node) | Controller (`cellglen serve controller`) + N workers (`cellglen serve node-agent`) + optional gateway (`cellglen serve gateway`) |
| **Policy database** | Embedded private SQLite (`dataDir/policy.sqlite`) — **zero PostgreSQL** | PostgreSQL (`postgresDsnFile`, tiered `postgresTlsPolicy`: `strict` default, `verify-ca`, or `insecure`) |
| **S3 / MinIO** | **None required** (use `storageMode: "none"`; S3 optional) | Optional read-only `/dataset` bindings and S3 `checkpointStore` |
| **Public origins** | `apiUrl` and `sandboxUrl` share `https://<host>:8443` | `apiUrl` → controller (`:8443`); `sandboxUrl` → controller or `data-gateway` (`:8444`) |
| **Internal mTLS** | Not needed (in-process execution) | TLS 1.3 role mTLS (`controller`, `node`, `data-gateway`) with distinct role CNs |
| **Root jail config** | `/etc/cellglen/vmm-helper.json` (on the host) | `/etc/cellglen/vmm-helper.json` (on each `node-agent` host) |

## Separate client input from service configuration

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/configuration-map-light.svg#gh-light-mode-only" alt="The application reads apiUrl and sandboxUrl from client.json. apiUrl reaches the controller listener; sandboxUrl uses that same listener or an optional gateway. The controller and gateway configurations point to the private execution-node listener." />
  <img src="../diagrams/configuration-map-dark.svg#gh-dark-mode-only" alt="The application reads apiUrl and sandboxUrl from client.json. apiUrl reaches the controller listener; sandboxUrl uses that same listener or an optional gateway. The controller and gateway configurations point to the private execution-node listener." />
</p>

Two address terms matter throughout:
- A **public origin** (e.g. `https://management.example.test:8443`) is the HTTPS URL your SDK or `cellglen` CLI connects to.
- A **listener** (`listen`, e.g. `0.0.0.0:8443` or `127.0.0.1:8443`) is the local interface/port a daemon binds.

Applications hold only public origins, CA trust, an issued raw `apiKey`, and a logical `templateID`—never node private addresses, role mTLS keys, PostgreSQL DSNs, or host paths.

## Trace `apiUrl` to the controller

Management calls (`POST /v2/sandboxes`, `GET /v2/sandboxes`, `connect`, `suspend`/`resume`, `snapshots`, `diagnostics`, `DELETE /sandboxes/{id}`) go to `apiUrl` with header `X-API-KEY`:

- In **single-host mode**, `cellglen init` generates `config/sandboxd.json` with `nodes: []`, no `postgresDsnFile`, local TLS certs, and `apiKeySha256` matching `client/api-key`.
- In **multi-node mode**, `cellglen cluster init` generates `config/controller.json` with `postgresDsnFile`, `clusterId`, `controllerIdentity`, the Cluster Role CA + controller TLS cert (`tls/controller.{crt,key}`), the Public CA (`tls/public-ca.{crt,key}` for `data-gateway`), `client/{config.json,api-key,ca.crt,operator.crt,operator.key}`, and `nodes[]` entries populated as you generate node bundles.

Validate any config offline without starting daemons:

```sh
# Single-host local mode
cellglen config check --local --controller "$HOME/cellglen-local/config/sandboxd.json"

# Multi-node cluster mode
cellglen config check \
  --controller /srv/cellglen-controller/config/controller.json \
  --node /srv/cellglen-node/config/node-agent.json
```

> [!WARNING]
> Never start `cellglen serve controller` or `cellglen serve node-agent` just to validate JSON syntax—startup claims persistent state, reconciles accepted work, and starts expiry timers. Always validate offline with `cellglen config check` or `cellglen doctor --dir <dir>`.

## Trace the private hop to execution nodes (multi-node)

In multi-node clusters, each `node-agent` binds a private HTTPS listener (for example `:9443`) and sends authenticated heartbeats to the controller's `controlPlaneUrl`. The controller also observes nodes via periodic authenticated `Info` sweeps:

- **Controller** (`controller.json`): lists each node's `id`, fixed HTTPS `address`, `portMin..portMax`, `maxInstances`, and baseline geometry.
- **Worker node** (`node-agent.json`): sets matching `id`, `clusterId`, `controllerIdentity`, `controlPlaneUrl`, `worker` paths/templates, `nodeResources`, and optional `dataGatewayIdentities`.
- Both sides enforce **TLS 1.3 role mTLS**: hostname/SAN verification **and** exact role certificate Common Name matching.

## Trace `sandboxUrl` to commands and files

After create, an SDK handle sends commands, files, PTY, watch, and declared application HTTP to `sandboxUrl` with `E2b-Sandbox-Id`, `E2b-Sandbox-Port`, and `X-Access-Token`:

- **Controller data proxy (default)**: set `sandboxUrl` equal to `apiUrl`. `cellglen serve controller` relays data requests to the owning node.
- **Optional standalone `data-gateway`**: set `sandboxUrl` to the gateway's public HTTPS origin (e.g. `https://data.example.test:8444`). The gateway uses `publicTls` facing clients, a separate data-only mTLS cert (`gatewayIdentity`) facing nodes, and a fixed `nodes[]` directory pinned to each node's persisted `incarnation`. It has no PostgreSQL access or management API key, allowing existing handles to keep working during a controller outage.

## Keep credentials separate

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/credential-map-light.svg#gh-light-mode-only" alt="The application's raw management key is checked by the controller against apiKeySha256. The sandbox handle's access token is checked by the owning node against the effective expiry. Controller and optional gateway role certificates authenticate private node hops; none of these is a dataset credential." />
  <img src="../diagrams/credential-map-dark.svg#gh-dark-mode-only" alt="The application's raw management key is checked by the controller against apiKeySha256. The sandbox handle's access token is checked by the owning node against the effective expiry. Controller and optional gateway role certificates authenticate private node hops; none of these is a dataset credential." />
</p>

| Credential | Who holds it | Verified by |
| --- | --- | --- |
| Raw `apiKey` (`X-API-KEY`) | Application / `cellglen` profile | Controller (`apiKeySha256` SHA-256 hex digest) |
| `envdAccessToken` (`X-Access-Token`) | SDK handle / private CLI handle file | Owning execution node (checked against journal `endAt`) |
| Role mTLS certs (`controller`, `node`, `gateway`) | Cluster daemons & operator CLI profile | Peer TLS 1.3 CA + SAN + exact role CN |
| Dataset & checkpoint S3 credentials | Execution node (`0600` files) | External S3 endpoints (kept separate; guests never receive checkpoint keys) |
| Credential broker `secretFile` keys | Execution node (`0600` files) | Host-side selective-SNI `egressBroker` only (guests receive only `cg_ph_...` placeholders; see [Secretless credential brokering](../guides/credentials.md)) |

## Map the template and storage selections

- **Templates**: client/API requests send **`templateID`** (capital `ID`); server JSON uses **`templateId`** (camelCase) for the optional default template and `worker.templates[]` (or single-template `worker.templateDir`) for the validated offline template directories.
- **Storage**: omit storage fields to use controller `defaultStorageBindingID` if set, else `"none"` when `defaultStorageMode: "none"` (emitted by default by `cellglen init` and `cellglen cluster init` so stock E2B SDK `Sandbox.create()` works out of the box with zero MinIO). You can also select a named binding (`storageMode: "binding", storageBindingID: "..."`) or pass `storageMode: "none"` explicitly. See [Storage bindings](../guides/storage.md).

## Give each persistent directory its own job

Every execution node keeps **three distinct persistent directories** (all owned `0700` by the service user):

| Field | Role | Why it stays separate |
| --- | --- | --- |
| Node `stateDir` (or controller `dataDir/execution` in local mode) | Execution journal (`agent.sqlite`) | Records accepted operations, tokens, effective `endAt`, integrity fences, and persisted node `incarnation`. |
| `nodeResources.stateDir` | Physical resource ledger (`resources.sqlite`) | Shared CPU, RAM, disk byte, inode, and cache-budget commitments for **all** templates on that physical host/UID. |
| `worker.home` | Native Firecracker runtime home | Holds materialized template caches, per-VM ext4 CoW disks, local snapshots, and network records. Works on standard `ext4` via sparse copy (XFS `reflink=1` or btrfs recommended for instant CoW clones); keep a short path for Unix sockets. |

In addition, root-owned `/etc/cellglen/vmm-helper.json` pins `stateDir` (e.g. `/var/lib/cellglen-vmm`, a `0711` **`nosuid,noexec`** bind mount) separately from `worker.home`. Never wipe a non-empty journal or resource ledger to force startup; see [Backup and recovery](../operations/backup-and-recovery.md).

## Assemble the coordinated first-run profile

If you are inspecting or customizing raw JSON manually instead of running `cellglen init` or `cellglen cluster`, start from the coordinated public templates in [`docs/examples/controller.example.json`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/controller.example.json), [`node.example.json`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/node.example.json), and [`gateway.example.json`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/gateway.example.json) (copy into private `0600` files before editing):

<details>
<summary>Manual multi-node substitution checklist (when not using cellglen cluster)</summary>

| Input | Where to update |
| --- | --- |
| Public & private HTTPS origins | Replace example origins consistently in client input, node `controlPlaneUrl`, controller `nodes[].address`, and gateway `nodes[].url`; verify SANs match. |
| Cluster & role identities | Coordinate `clusterId`, `controllerIdentity`, node `id`, `dataGatewayIdentities`, and leaf certificate CNs. |
| Management key digest | Put raw key only in client `apiKey`; put exact 64-hex SHA-256 (no newline) in controller `apiKeySha256`. |
| `managementBodyTimeoutSeconds` | Replace placeholder `0` with an explicit positive integer (e.g., `30`) on controller and each HTTP-serving node. |
| PostgreSQL DSN | Point `postgresDsnFile` to a `0600` URI file (`sslmode=verify-full` for remote DBs). |
| Template & geometry | Set `worker.firecracker`, `kernel`, `helper`, `templateDir`/`templates[]`, and matching `cpuCount`/`memoryMB`/`diskSizeMB`. |
| Capacity & ports | Size `memoryPoolBytes`, `maxInstances`, `maxSnapshots`, `portMin..portMax`, and optional `nodeResources.disk` / `runtimeCPU` to real host capacity. |
| Gateway node `incarnation` | Auto-filled from PostgreSQL by `cellglen cluster gateway-bundle` after `cluster publish` (or read via `cellglen node list`). |

Validate with `cellglen config check --controller ... --node ... [--gateway ...]` before starting services.

</details>

## Next steps

- [Single-host install](installation.md) and [Multi-machine cluster](cluster.md): 60-second single-host and 10-minute cluster CLI workflows.
- [Secretless credential brokering](../guides/credentials.md): host-only `egressBroker` route config and anti-exfiltration invariants.
- [Configuration reference](../reference/configuration.md): complete field-by-field schema and defaults.
- [Deployment](../operations/deployment.md): staged startup, liveness vs. admission checks, and verification.
