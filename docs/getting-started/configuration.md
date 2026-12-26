# Configuration walkthrough

`cellglen up` and `cellglen init` generate single-host configuration. The `cellglen cluster` commands generate configurations for separate controllers, execution nodes, and an optional data gateway. This walkthrough explains how client settings, HTTPS origins, credentials, and persistent files fit together.

For exact field definitions and validation rules, see the [configuration reference](../reference/configuration.md).

<a id="mental-model-two-deployment-modes"></a>

## Deployment modes

| Dimension | Single-host local mode (`cellglen up` / `init`) | Multi-node cluster mode (`cellglen cluster`) |
| --- | --- | --- |
| **Bootstrap command** | Administrator runs `sudo cellglen up --user <service-user> --preset python` (or follow the manual `cellglen init` steps) | `cellglen cluster init` + `node-bundle` / `gateway-bundle` / `controller-bundle` + `join` + `publish` |
| **Services running** | `cellglen serve controller` (embeds the execution node) | Controller (`cellglen serve controller`), execution nodes (`cellglen serve node-agent`), and optional gateway (`cellglen serve gateway`) |
| **Policy database** | SQLite (`dataDir/policy.sqlite`) | PostgreSQL (`postgresDsnFile`; TLS policy defaults to `strict`) |
| **S3** | Optional read-only `/dataset` bindings and `checkpointStore` | Optional read-only `/dataset` bindings and `checkpointStore` |
| **Public origins** | `apiUrl` and `sandboxUrl` share `https://<host>:8443` | `apiUrl` → controller (`:8443`); `sandboxUrl` → controller or `data-gateway` (`:8444`) |
| **Internal mTLS** | Not needed (in-process execution) | TLS 1.3 role mTLS (`controller`, `node`, `data-gateway`) with distinct role CNs |
| **Root jail config** | `/etc/cellglen/vmm-helper.json` (on the host) | `/etc/cellglen/vmm-helper.json` (on each `node-agent` host) |

## Separate client input from service configuration

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/configuration-map-light.svg#gh-light-mode-only" alt="The client input configures apiUrl and sandboxUrl. apiUrl reaches cellglen serve controller (controller.json), and sandboxUrl reaches either the controller or an optional data gateway (data-gateway.json). Both reach the private node-agent listener (node-agent.json)." />
  <img src="../public/diagrams/configuration-map-dark.svg#gh-dark-mode-only" alt="The client input configures apiUrl and sandboxUrl. apiUrl reaches cellglen serve controller (controller.json), and sandboxUrl reaches either the controller or an optional data gateway (data-gateway.json). Both reach the private node-agent listener (node-agent.json)." />
</p>

- **Public origin** (e.g. `https://management.example.test:8443`): HTTPS URL your SDK or CLI calls.
- **Listener** (`listen`, e.g. `0.0.0.0:8443`): local interface/port a daemon binds.
- **Separation**: applications only need `apiUrl`, `sandboxUrl`, CA trust, raw API key, and template ID — never node addresses, cluster role certs, or PostgreSQL DSNs.

## Trace `apiUrl` to the controller

Management calls (`POST /v2/sandboxes`, `GET /v2/sandboxes`, `connect`, `suspend`/`resume`, `snapshots`, `diagnostics`, `DELETE /sandboxes/{id}`) go to `apiUrl` with header `X-API-KEY`:

- **Single-host (`cellglen init`)**: writes `config/sandboxd.json` (no `nodes` or `postgresDsnFile`), local TLS certs, and `apiKeySha256` matching `client/api-key`.
- **Multi-node (`cellglen cluster init`)**: writes `config/controller.json` (`postgresDsnFile`, `clusterId`, `controllerIdentity`, `nodes[]`), Cluster Role & Public CAs, and `client/` operator profile files.

Validate deployment JSON offline without starting daemons. For a multi-node cluster, stage private `0600` copies of the controller JSON and **every** worker's JSON (plus optional gateway JSON) under distinct filenames on one validation host:

```sh
# Single-host local mode
cellglen config check --local --controller "$HOME/cellglen-local/config/sandboxd.json"

# Multi-node cluster mode (staged private copies on one validation host)
cellglen config check \
  --controller "$CHECK_DIR/controller.json" \
  --node "$CHECK_DIR/node-a.json" \
  --node "$CHECK_DIR/node-b.json"
```

> [!WARNING]
> Plain `cellglen config check` checks the client profile, not the server configuration. Use the deployment flags above for offline checks and `cellglen doctor --dir <dir>` for host checks. The offline checker does not verify referenced files or contact services.

## Trace the private hop to execution nodes (multi-node)

In multi-node clusters, each `node-agent` binds a private HTTPS listener (for example `:9443`) and sends authenticated heartbeats to the controller's `controlPlaneUrl`. The controller also observes nodes via periodic authenticated `Info` sweeps:

- **Controller** (`controller.json`): lists each node's `id`, fixed HTTPS `address`, `portMin..portMax`, `maxInstances`, and baseline geometry.
- **Execution node** (`node-agent.json`): sets matching `id`, `clusterId`, `controllerIdentity`, `controlPlaneUrl`, `worker` paths/templates, `nodeResources`, and optional `dataGatewayIdentities`.
- On a role-authenticated TLS connection, the client verifies the server's hostname and expected certificate common name. The server verifies the client certificate chain and checks its role for the requested operation.

## Trace `sandboxUrl` to commands and files

After create, an SDK handle sends commands, files, PTY, watch, and declared application HTTP to `sandboxUrl` with `E2b-Sandbox-Id`, `E2b-Sandbox-Port`, and `X-Access-Token`:

- **Controller data proxy (default)**: `sandboxUrl` equals `apiUrl`; `cellglen serve controller` relays guest I/O to the owning node.
- **Standalone `data-gateway` (optional)**: set `sandboxUrl` (and CLI profile `dataOrigin`) to the gateway origin (e.g. `https://data.example.test:8444`). It uses `publicTls` facing clients and a separate data-only mTLS cert (`gatewayIdentity`) facing nodes. New cluster bundles use the [signed controller directory](../reference/configuration.md#control-streams) and cache it locally without a PostgreSQL or management key. Static deployments pin `nodes[]` to each node's `incarnation`. When switching an existing CLI profile to a gateway, reacquire cached handles (`sandbox connect` or `sandbox create`) while a controller is online, because cached handles enforce an exact `dataOrigin` match.

## Keep credentials separate

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/credential-map-light.svg#gh-light-mode-only" alt="The application's raw management key is checked by the controller against apiKeySha256. The sandbox handle's access token is checked by the owning node against the effective expiry. Controller and optional gateway role certificates authenticate private node hops; none of these is a dataset credential." />
  <img src="../public/diagrams/credential-map-dark.svg#gh-dark-mode-only" alt="The application's raw management key is checked by the controller against apiKeySha256. The sandbox handle's access token is checked by the owning node against the effective expiry. Controller and optional gateway role certificates authenticate private node hops; none of these is a dataset credential." />
</p>

| Credential | Who holds it | Verified by |
| --- | --- | --- |
| Raw `apiKey` (`X-API-KEY`) | Application / private key file named in a `cellglen` profile | Controller (`apiKeySha256`, or `previousApiKeySha256` during rotation) |
| `envdAccessToken` (`X-Access-Token`) | SDK handle / private CLI handle file | Owning execution node (checked against journal `endAt`) |
| Role mTLS certs | Cluster daemons and operator CLI profile | Trusted CA and expected role; the client also checks the server SAN |
| Dataset & checkpoint S3 credentials | Execution node (`0600` files) | External S3 endpoints (kept separate; guests never receive checkpoint keys) |
| Static broker `secretFile` values | Execution node (`0600` files) | Injected into upstream requests by the node; configured guest environment variables hold placeholders |
| Dynamic vault values | Controller (`/secrets`); resolved rules sent to the execution node | Injected into upstream requests by the node. See [brokered API credentials](../guides/credentials.md). |

## Map the template and storage selections

- **Templates**: requests pass `templateID`; server JSON sets default `templateId` and `worker.templateDir` or `worker.templates[]` (single-host `up --preset python` builds `python`; bare `up` uses `base`).
- **Storage**: omitted create selectors fall back to `defaultStorageBindingID`, then `defaultStorageMode: "none"` (emitted by `init`/`cluster init`). Override per request with `storageMode: "binding"` + `storageBindingID`, or `storageMode: "none"` ([storage bindings](../guides/storage.md)).

## Give each persistent directory its own job

Keep these execution-node directories separate:

| Field | Role | Why it stays separate |
| --- | --- | --- |
| Node `stateDir` (or controller `dataDir/execution` in local mode) | Execution journal (`agent.sqlite`) | Records accepted operations, tokens, effective `endAt`, integrity fences, and persisted node `incarnation`. |
| `nodeResources.stateDir` | Resource ledger (`resources.sqlite`) | Tracks CPU, memory, disk, inode, and cache reservations across templates on the host. |
| `worker.home` | Firecracker runtime directory | Holds template caches, private guest disks, local snapshots, and network records. Reflinks can speed up disk copies; sparse copies are the fallback. btrfs supports reflinks but not CellGlen disk quota enrollment. Keep the path short for Unix sockets. |

In addition, root-owned `/etc/cellglen/vmm-helper.json` pins `stateDir` (e.g. `/var/lib/cellglen-vmm`, a `0711` **`nosuid,noexec`** bind mount) separately from `worker.home`. Keep journals and resource ledgers intact across restarts; see [Backup and recovery](../operations/backup-and-recovery.md).

## Assemble the coordinated first-run profile

If you are inspecting or customizing raw JSON manually instead of running `cellglen init` or `cellglen cluster`, start from the coordinated public templates in [`docs/examples/controller.example.json`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/controller.example.json), [`node.example.json`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/node.example.json), and [`gateway.example.json`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/gateway.example.json) (copy into private `0600` files before editing):

<details>
<summary>Manual multi-node substitution checklist (when not using cellglen cluster)</summary>

| Input | Where to update |
| --- | --- |
| Public and private HTTPS origins | Replace example origins consistently in client input, node `controlPlaneUrl`, controller `nodes[].address`, and gateway `nodes[].url`; verify SANs match. |
| Control inventory | Cover every controller, node-management, and data-gateway address with numeric `controlAddresses` and/or canonical `controlCIDRs` in each execution node's helper policy. |
| Cluster and role identities | Coordinate `clusterId`, `controllerIdentity`, node `id`, `dataGatewayIdentities`, and leaf certificate CNs. |
| Management key digest | Give clients the raw key. Set `apiKeySha256` on the controller to the 64-hex-digit SHA-256 digest of the exact key bytes, without a trailing newline in the input. |
| Management JSON timeout | Omit `managementBodyTimeoutSeconds` or set it to `0` for the 10-second default. Set a positive whole-second value to override it. |
| PostgreSQL DSN | Point `postgresDsnFile` to a `0600` URI file (`sslmode=verify-full` for remote DBs under the default policy). |
| Template & geometry | Set `worker.firecracker`, `kernel`, `helper`, `templateDir`/`templates[]`, and matching `cpuCount`/`memoryMB`/`diskSizeMB`. |
| Default storage mode | `controller.example.json` leaves `storageBindings` empty and omits `defaultStorageMode` so requests must pass `storageMode: "none"` explicitly; add `"defaultStorageMode": "none"` (matching `cellglen init`) if you want ordinary SDK creates to work without a storage selector. |
| Capacity & ports | Size `memoryPoolBytes`, `maxInstances`, `maxSnapshots`, and optional `nodeResources.disk` / `runtimeCPU` to real host capacity. Keep `portMin..portMax` for compatibility. |
| Gateway node `incarnation` | Supplied by the signed directory in controller mode. For static pins, read via `cellglen node list` or use the bundler's PostgreSQL lookup after `cluster publish`. |

Before starting services, validate with `cellglen config check --controller ... --node ... [--gateway ...]`, repeating `--node` for every node in the controller configuration.

</details>

## Next steps

- [Single-host install](installation.md) and [multi-machine cluster](cluster.md): bootstrap either deployment mode.
- [Brokered API credentials](../guides/credentials.md): configure vault-backed rules or static routes.
- [Configuration reference](../reference/configuration.md): complete field-by-field schema and defaults.
- [Deployment](../operations/deployment.md): staged startup, liveness vs. admission checks, and verification.
