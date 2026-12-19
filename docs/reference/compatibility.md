# Compatibility

CellGlen runs Firecracker microVMs on Linux `x86_64` hosts with `/dev/kvm`. Deploy matching versions of `cellglen`, `vmm-helper`, and `cellglen-envd`, and use the Firecracker binary and guest kernel pinned by the template.

## Supported official E2B SDKs and runnable examples

The repository pins **E2B JavaScript and Python `2.55.0`**. Use Node.js **22+** for JavaScript or TypeScript (`npm install e2b@2.55.0`), or Python 3.11+ for the sync and async examples (`pip install e2b==2.55.0`). Point the SDK's management and data origins at your own deployment and trust its CA.

- [First sandbox quickstart](../getting-started/quickstart.md) and [command examples](../guides/commands-and-files.md).
- [JavaScript compatibility runner](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/e2b-compat.mjs) and [Python validation suite](https://github.com/cwj2001/cellglen/blob/main/validation/sdk-python/README.md) for runnable coverage. The matrix documents implemented v0.2.0 behavior against pinned E2B `2.55.0`.

## JS and Python E2B SDK per-method support matrix

### Sandbox lifecycle and management

| Capability | JavaScript | Python | CellGlen behavior |
| --- | --- | --- | --- |
| Create | `Sandbox.create()` | `Sandbox.create()` / `AsyncSandbox.create()` | Non-idempotent. Disable retries and do not replay after a lost reply. Pass the configured template explicitly, for example `python` after `up --preset python`. Native `egress` and `storageMode` are raw HTTP options. |
| Connect | `Sandbox.connect()` | `Sandbox.connect()` / `AsyncSandbox.connect()` | Management connect returns `200` when already running or `201` after resuming a paused, hibernated, or remote-hibernated sandbox, preserving sandbox ID and access token. Omitting `timeout` keeps the existing lease while still resuming suspended sandboxes; a supplied timeout is extend-only. `memory: false` (JS `onResume: 'reboot'`) returns `400`. Data traffic does not wake a sandbox. |
| Check running status | `isRunning()` | `is_running()` | Uses authenticated `GET /health` on guest port `49983`. SDKs treat `502` from this health check as not running; invalid credentials fail with `401` instead of returning false. |
| Inspect | `getInfo()` | `get_info()` | Raw HTTP returns `sandboxID`, `templateID`, `network`, `volumeMounts`, and native `egress`. JavaScript projects `sandboxId` and `templateId`, includes `network` and `volumeMounts`, and does not expose custom `egress`. The HTTP `network.rules` view contains host patterns but no header values. Python has the same state and `envdVersion` parsing limits as listing. |
| List | `Sandbox.list()` | `Sandbox.list()` / `AsyncSandbox.list()` | Raw list supports template/state filters and pagination. Unreachable workers are omitted from `200` listings (`X-Total-Running` counts observed records only), and a running record missing `envdVersion` fails the entire list with `409`. Python only parses `running` and `paused` and requires `envdVersion` — use raw HTTP for hibernated states (`hibernated`, `remote-hibernated`) or filter by `running`. |
| Extend timeout | `setTimeout()` | `set_timeout()` | Extend-only: `endAt = max(endAt, now + timeout)`. It cannot shorten the lease or revive an expired sandbox. |
| Delete | `kill()` | `kill()` | Removes that sandbox ID and revokes its active data streams. |
| Pause | `pause()` (`betaPause()` alias) | `pause()` (`beta_pause()` alias) | `POST /sandboxes/{id}/pause` returns `204` after pausing or `409` if already suspended. Explicit pause is separate from automatic pause on timeout, which is not supported. |
| Snapshot and fork | `createSnapshot()`, `listSnapshots()`, `Sandbox.create(snapshotId)`, `deleteSnapshot()`, `fork()` | `create_snapshot()`, `list_snapshots()`, `Sandbox.create(snapshot_id)`, `delete_snapshot()`, `fork()` | Full snapshots only. Snapshot creation is `POST /sandboxes/{id}/snapshots`, listing is `GET /snapshots`, and removal is `DELETE /templates/{templateID}`. `POST /sandboxes/{id}/fork` returns per-fork results; some forks can fail. Restores and forks use new sandbox identities. |
| Guest metrics | `getMetrics()` | `get_metrics()` | `GET /sandboxes/{id}/metrics` returns one current guest sample or an empty array while suspended. `GET /sandboxes/metrics` is not implemented (`501`). |
| Template discovery | `Template.exists()` | `Template.exists()` | `GET /v2/templates` lists observed templates; alias lookup checks an observed template ID or ready snapshot ID. Build templates ahead of use with `cellglen template build`; `POST /v3/templates` returns `501`. |

### Commands, processes, and PTY

| Capability | JavaScript | Python | CellGlen behavior |
| --- | --- | --- | --- |
| Run commands | `commands.run()` | `commands.run()` | Supports foreground and background execution. The SDK's default Start timeout is 60 seconds and sets a guest process deadline. Use `timeoutMs: 0` (JS) or `timeout=0` (Python) to omit that deadline for long-lived processes. The sandbox lease still applies. |
| Attach, list, send input, close stdin, or kill | `commands.connect()`, `list()`, `sendStdin()`, `closeStdin()`, `kill()` | `commands.connect()`, `list()`, `send_stdin()`, `close_stdin()`, `kill()` | Attach receives new output only. Disconnecting a stream is not the same as killing the process; a Start deadline can still terminate it. |
| PTY | `pty.create()`, `sendInput()`, `resize()`, `connect()`, `kill()` | `pty.create()`, `send_stdin()`, `resize()`, `connect()`, `kill()` | Supports interactive input, resize, and reattachment. A Start timeout also applies to PTY processes. |

### Filesystem and directory watch

| Capability | JavaScript | Python | CellGlen behavior |
| --- | --- | --- | --- |
| File I/O | `files.read()`, `files.write()`, `files.writeFiles()` | `files.read()`, `files.write()`, `files.write_files()` | Uses authenticated `envd` file endpoints. In-place writes may leave partial contents if interrupted; do not assume an atomic replacement. |
| Metadata and directories | `getInfo()`, `exists()`, `makeDir()`, `list()`, `rename()`, `remove()` | `get_info()`, `exists()`, `make_dir()`, `list()`, `rename()`, `remove()` | Operations run in the guest filesystem. |
| Directory watch | `files.watchDir()` | `files.watch_dir()` | Use for advisory notifications on local guest paths. Do not rely on it for lossless delivery or for watching the S3 dataset mount. |

### Egress policy and network selectors

| Capability | JavaScript | Python | CellGlen behavior |
| --- | --- | --- | --- |
| Create-time egress | `allowInternetAccess`, `network.allowOut`, `network.denyOut`, `network.rules` | `allow_internet_access`, `network` with `allow_out`, `deny_out`, `rules` | Default deny; IP/CIDR, exact domains, and subdomain wildcards are bounded by the node's policy. When passing a Python create network object, set `allow_public_traffic=False`; the generated SDK model defaults to `true`, which the API rejects. |
| Replace running policy | `updateNetwork()` | `update_network()` | `PUT /sandboxes/{id}/network` returns `204` and replaces selectors and dynamic rules. Omitted fields are cleared. The node ceiling still applies. |
| Vault values | `Secret` | `Secret` / `AsyncSecret` | `/secrets` accepts values but only returns metadata. Use a deployment-bound SDK client or explicit CellGlen connection options. A rule resolved for a running sandbox uses the value from when the rule was applied. Reapply the complete policy to activate a rotated value. |
| Static credential routes | Raw HTTP or CLI | Raw HTTP or CLI | Use native `egress.credentialRoutes` or `cellglen sandbox create --credential`. These are operator-defined routes backed by private host files, separate from the encrypted vault. |

### Separate extensions and out-of-scope cloud surfaces

| Surface | Boundary |
| --- | --- |
| Guest port URLs, WebSocket, TCP | SDK `getHost()` / `get_host()` URLs are not supported. Operator-declared guest HTTP ports are available through [authenticated data-plane forwarding](../guides/application-http.md), not general WebSocket or TCP forwarding. |
| Signed file URLs | `downloadUrl()` / `uploadUrl()` (Python `download_url()` / `upload_url()`) are not supported as token-free access. Sandbox data requests require the access token header. |
| Create intents and S3 checkpoints | CellGlen extensions documented in the [HTTP API](api.md); not methods of the upstream SDKs. |
| Code Interpreter and writable remote volumes | Planned. Shell commands are not a Code Interpreter API. Current storage supports private disks and optional read-only S3 dataset bindings. |
| Teams, billing, cloud IAM, webhooks, desktop and browser SDKs | Outside the supported surface. |

<a id="observed-single-host-kvm-receipts"></a>

See [benchmarks and sizing](../operations/benchmarks.md) for measured workloads and [project status and limits](limits.md) for deployment constraints.
