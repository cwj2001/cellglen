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

The application sends management requests to the controller at `apiUrl`. Its `sandboxUrl` points to that same listener or to a separate data gateway. In a cluster, the controller and gateway know the private execution-node addresses; the application does not need them.

Two address terms matter throughout:
- A **public origin** (e.g. `https://management.example.test:8443`) is the HTTPS URL your SDK or `cellglen` CLI connects to.
- A **listener** (`listen`, e.g. `0.0.0.0:8443` or `127.0.0.1:8443`) is the local interface/port a daemon binds.

An application needs the service origins, CA trust, an issued management key, and the template it wants to run. It does not need node addresses, cluster role keys, or PostgreSQL credentials. The quickstart's `client.json` is input to the example program, not a server configuration or a `cellglen` CLI profile.

## Trace `apiUrl` to the controller

Management calls (`POST /v2/sandboxes`, `GET /v2/sandboxes`, `connect`, `suspend`/`resume`, `snapshots`, `diagnostics`, `DELETE /sandboxes/{id}`) go to `apiUrl` with header `X-API-KEY`:

- In **single-host mode**, `cellglen init` generates `config/sandboxd.json` with no remote `nodes` or `postgresDsnFile`, local TLS certificates, and `apiKeySha256` matching `client/api-key`.
- In **multi-node mode**, `cellglen cluster init` generates `config/controller.json` with `postgresDsnFile`, `clusterId`, `controllerIdentity`, the Cluster Role CA + controller TLS cert (`tls/controller.{crt,key}`), the Public CA (`tls/public-ca.{crt,key}` for `data-gateway`), `client/{config.json,api-key,ca.crt,operator.crt,operator.key}`, and `nodes[]` entries populated as you generate node bundles.

Check deployment JSON without starting daemons. Use `--local --controller` for an embedded node. For a cluster, provide `--controller` and one `--node` JSON file for **every** configured node; the example has one. Add `--gateway` to check a gateway configuration too:

```sh
# Single-host local mode
cellglen config check --local --controller "$HOME/cellglen-local/config/sandboxd.json"

# Multi-node cluster mode
cellglen config check \
  --controller /srv/cellglen-controller/config/controller.json \
  --node /srv/cellglen-node/config/node-agent.json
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

- **Controller data proxy (default)**: set `sandboxUrl` equal to `apiUrl`. `cellglen serve controller` relays data requests to the owning node.
- **Optional standalone `data-gateway`**: set `sandboxUrl` to the gateway's public HTTPS origin (e.g. `https://data.example.test:8444`). The gateway uses `publicTls` facing clients, a separate data-only mTLS cert (`gatewayIdentity`) facing nodes, and a fixed `nodes[]` directory pinned to each node's persisted `incarnation`. It has no PostgreSQL access or management API key, allowing existing handles to keep working during a controller outage.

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

- **Templates:** API requests use `templateID`; server JSON uses `templateId` for the default and `worker.templateDir` or `worker.templates[]` for prepared templates. The single-host install selects `python` with `up --preset python`; bare `up` defaults to `base`. Use the ID present in your node catalog.
- **Storage:** If you omit storage fields, the controller uses `defaultStorageBindingID` when configured, otherwise `defaultStorageMode: "none"` if set. `cellglen init` and `cellglen cluster init` generate the latter default. To override it, use `storageMode: "binding"` with `storageBindingID`, or `storageMode: "none"`. See [storage bindings](../guides/storage.md).

## Give each persistent directory its own job

Keep these execution-node directories separate:

| Field | Role | Why it stays separate |
| --- | --- | --- |
| Node `stateDir` (or controller `dataDir/execution` in local mode) | Execution journal (`agent.sqlite`) | Records accepted operations, tokens, effective `endAt`, integrity fences, and persisted node `incarnation`. |
| `nodeResources.stateDir` | Resource ledger (`resources.sqlite`) | Tracks CPU, memory, disk, inode, and cache reservations across templates on the host. |
| `worker.home` | Firecracker runtime directory | Holds template caches, private guest disks, local snapshots, and network records. Reflinks can speed up disk copies; sparse copies are the fallback. btrfs supports reflinks but not CellGlen disk quota enrollment. Keep the path short for Unix sockets. |

In addition, root-owned `/etc/cellglen/vmm-helper.json` pins `stateDir` (e.g. `/var/lib/cellglen-vmm`, a `0711` **`nosuid,noexec`** bind mount) separately from `worker.home`. Never wipe a non-empty journal or resource ledger to force startup; see [Backup and recovery](../operations/backup-and-recovery.md).

## Assemble the coordinated first-run profile

If you are inspecting or customizing raw JSON manually instead of running `cellglen init` or `cellglen cluster`, start from the coordinated public templates in [`docs/examples/controller.example.json`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/controller.example.json), [`node.example.json`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/node.example.json), and [`gateway.example.json`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/gateway.example.json) (copy into private `0600` files before editing):

<details>
<summary>Manual multi-node substitution checklist (when not using cellglen cluster)</summary>

| Input | Where to update |
| --- | --- |
| Public and private HTTPS origins | Replace example origins consistently in client input, node `controlPlaneUrl`, controller `nodes[].address`, and gateway `nodes[].url`; verify SANs match. |
| Control addresses | List every numeric controller, node-management, and data-gateway address in the root helper's `controlAddresses` on each execution node. |
| Cluster and role identities | Coordinate `clusterId`, `controllerIdentity`, node `id`, `dataGatewayIdentities`, and leaf certificate CNs. |
| Management key digest | Give clients the raw key. Set `apiKeySha256` on the controller to the 64-hex-digit SHA-256 digest of the exact key bytes, without a trailing newline in the input. |
| Management JSON timeout | Replace `managementBodyTimeoutSeconds: 0` with a positive integer in seconds (for example, `30`) on the controller and each HTTP-serving node. |
| PostgreSQL DSN | Point `postgresDsnFile` to a `0600` URI file (`sslmode=verify-full` for remote DBs under the default policy). |
| Template & geometry | Set `worker.firecracker`, `kernel`, `helper`, `templateDir`/`templates[]`, and matching `cpuCount`/`memoryMB`/`diskSizeMB`. |
| Default storage mode | `controller.example.json` leaves `storageBindings` empty and omits `defaultStorageMode` so requests must pass `storageMode: "none"` explicitly; add `"defaultStorageMode": "none"` (matching `cellglen init`) if you want ordinary SDK creates to work without a storage selector. |
| Capacity & ports | Size `memoryPoolBytes`, `maxInstances`, `maxSnapshots`, `portMin..portMax`, and optional `nodeResources.disk` / `runtimeCPU` to real host capacity. |
| Gateway node `incarnation` | Auto-filled from PostgreSQL by `cellglen cluster gateway-bundle` after `cluster publish` (or read via `cellglen node list`). |

Before starting services, validate with `cellglen config check --controller ... --node ... [--gateway ...]`, repeating `--node` for every node in the controller configuration.

</details>

## Next steps

- [Single-host install](installation.md) and [multi-machine cluster](cluster.md): bootstrap either deployment mode.
- [Brokered API credentials](../guides/credentials.md): configure vault-backed rules or static routes.
- [Configuration reference](../reference/configuration.md): complete field-by-field schema and defaults.
- [Deployment](../operations/deployment.md): staged startup, liveness vs. admission checks, and verification.
