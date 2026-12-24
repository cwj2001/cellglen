# Compatibility

CellGlen runs Firecracker microVMs on Linux `x86_64` hosts with `/dev/kvm`. Deploy matching versions of `cellglen`, `vmm-helper`, and `cellglen-envd`, and use the Firecracker binary and guest kernel pinned by the template.

## Supported official E2B SDKs and runnable examples

The repository pins **E2B JavaScript and Python `2.55.0`**. Use Node.js **22+** for JavaScript or TypeScript (`npm install e2b@2.55.0`), or Python 3.11+ for the sync and async examples (`pip install e2b==2.55.0`). Point the SDK's management and data origins at your own deployment and trust its CA.

- [First sandbox quickstart](../getting-started/quickstart.md) and [command examples](../guides/commands-and-files.md).
- [JavaScript compatibility runner](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/e2b-compat.mjs) and [Python validation suite](https://github.com/cwj2001/cellglen/blob/main/validation/sdk-python/README.md) for runnable coverage. The matrix uses the CellGlen v0.7.1 release baseline and notes v0.8.0 workload changes against pinned E2B `2.55.0`.

## JS and Python E2B SDK per-method support matrix

### Sandbox lifecycle and management

| Capability | JavaScript | Python | CellGlen behavior |
| --- | --- | --- | --- |
| Create | `Sandbox.create()` | `Sandbox.create()` / `AsyncSandbox.create()` | Without `Idempotency-Key`, creates are non-idempotent (disable blind retries); with `Idempotency-Key` (raw HTTP), identical retries return the original sandbox across single-node memory or PostgreSQL HA stores (`409` on body mismatch). Pass the configured template explicitly, for example `python` after `up --preset python`. Native `egress`, `storageMode`, `volumes`, `tcpPorts`, `nodeSelector`, `tolerations`, and `deterministic` are raw HTTP options. |
| Connect | `Sandbox.connect()` | `Sandbox.connect()` / `AsyncSandbox.connect()` | Management connect returns `200` when already running or `201` after resuming a paused, hibernated, or remote-hibernated sandbox, preserving sandbox ID and access token. Omitting `timeout` keeps the existing lease while still resuming suspended sandboxes; a supplied timeout is extend-only. `memory: false` (JS `onResume: 'reboot'`) returns `400`. When created with `autoPause: true`, authenticated data-plane requests also trigger a `singleflight`-coalesced same-identity wake-up. |
| Check running status | `isRunning()` | `is_running()` | Uses authenticated `GET /health` on guest port `49983`. SDKs treat `502` from this health check as not running; invalid credentials fail with `401` instead of returning false. |
| Inspect | `getInfo()` | `get_info()` | Raw HTTP returns `sandboxID`, `templateID`, `network`, `volumeMounts`, and native `egress`. JavaScript projects `sandboxId` and `templateId`, includes `network` and `volumeMounts`, and does not expose custom `egress`. The HTTP `network.rules` view contains host patterns but no header values. Python has the same state and `envdVersion` parsing limits as listing. |
| List | `Sandbox.list()` | `Sandbox.list()` / `AsyncSandbox.list()` | Raw list supports template/state filters and pagination. Unreachable workers are omitted from `200` listings (`X-Total-Running` counts observed records only), and a running record missing `envdVersion` fails the entire list with `409`. Python only parses `running` and `paused` and requires `envdVersion` — use raw HTTP for hibernated states (`hibernated`, `remote-hibernated`) or filter by `running`. |
| Extend timeout | `setTimeout()` | `set_timeout()` | Extend-only: `endAt = max(endAt, now + timeout)`. It cannot shorten the lease or revive an expired sandbox. |
| Delete | `kill()` | `kill()` | Removes that sandbox ID and revokes its active data streams. |
| Pause & auto-pause | `pause()` (`betaPause()` alias), `autoPause` | `pause()` (`beta_pause()` alias), `auto_pause` | `POST /sandboxes/{id}/pause` returns `204` after pausing or `409` if already suspended. Setting `autoPause: true` on `POST /v2/sandboxes` (or `cellglen sandbox create --auto-pause`) automatically hibernates the sandbox at lease expiry (falling back to resident pause if `maxSnapshots` is full) for `autoPauseRetentionSeconds` (default 30 days) and wakes it on incoming authenticated traffic. |
| Snapshot and fork | `createSnapshot()`, `listSnapshots()`, `Sandbox.create(snapshotId)`, `deleteSnapshot()`, `fork()` | `create_snapshot()`, `list_snapshots()`, `Sandbox.create(snapshot_id)`, `delete_snapshot()`, `fork()` | Full snapshots only. Snapshot creation is `POST /sandboxes/{id}/snapshots`, listing is `GET /snapshots`, and removal is `DELETE /templates/{templateID}`. `POST /sandboxes/{id}/fork` returns per-fork results; some forks can fail. Restores and forks use new sandbox identities. |
| Guest metrics | `getMetrics()` | `get_metrics()` | `GET /sandboxes/{id}/metrics` returns one current guest sample or an empty array while suspended; `GET /sandboxes/metrics` aggregates current samples across the cluster. |
| Template discovery & builds | `Template.exists()`, `Template.build()` | `Template.exists()`, `Template.build()` | `GET /v2/templates` and `GET /v3/templates` list observed and built templates; alias lookup checks an observed template ID, managed alias, or ready snapshot ID. Build ahead of use with `cellglen template build`, or enable controller `templateBuild` for online OCI/Dockerfile builds via `POST /v3/templates` (`501` when disabled). |

### Commands, processes, and PTY

| Capability | JavaScript | Python | CellGlen behavior |
| --- | --- | --- | --- |
| Run commands | `commands.run()` | `commands.run()` | Supports foreground and background execution. The SDK's default Start timeout is 60 seconds and sets a guest process deadline. Use `timeoutMs: 0` (JS) or `timeout=0` (Python) to omit that deadline for long-lived processes. The sandbox lease still applies. |
| Attach, list, send input, close stdin, or kill | `commands.connect()`, `list()`, `sendStdin()`, `closeStdin()`, `kill()` | `commands.connect()`, `list()`, `send_stdin()`, `close_stdin()`, `kill()` | Attach receives new output only. Disconnecting a stream is not the same as killing the process; a Start deadline can still terminate it. |
| PTY | `pty.create()`, `sendInput()`, `resize()`, `connect()`, `kill()` | `pty.create()`, `send_stdin()`, `resize()`, `connect()`, `kill()` | Supports interactive input, resize, and reattachment. A Start timeout also applies to PTY processes. |

### Filesystem and directory watch

| Capability | JavaScript | Python | CellGlen behavior |
| --- | --- | --- | --- |
| File I/O | `files.read()`, `files.write()`, `files.writeFiles()` | `files.read()`, `files.write()`, `files.write_files()` | With v0.8.0 `envd`, regular files are replaced atomically per file. A multi-file upload is not a transaction. |
| Metadata and directories | `getInfo()`, `exists()`, `makeDir()`, `list()`, `rename()`, `remove()` | `get_info()`, `exists()`, `make_dir()`, `list()`, `rename()`, `remove()` | Operations run in the guest filesystem. |
| Directory watch | `files.watchDir()` | `files.watch_dir()` | Use for advisory notifications on local guest paths. Do not rely on it for lossless delivery or for watching the S3 dataset mount. |
| Signed file URLs | `downloadUrl()`, `uploadUrl()` | `download_url()`, `upload_url()` | Supported on `envd` `/files` (`GET` read, `POST` write) with E2B `v1_` (unpadded standard-base64 SHA-256) and `v2_` (HMAC-SHA256 with required `signature_expiration`) signatures without exposing `envdAccessToken` in the URL. |
| Host URLs & WebSockets | `getHost(port)` | `get_host(port)` | Supported when `sandboxDomain` is configured (`<port>-<sandboxID>.<sandboxDomain>`). Declared application `httpPorts` accept authenticated HTTP and validated RFC 6455 WebSocket upgrades; operator opt-in `publicAppPorts` permits unauthenticated browser/client access. Authenticated raw TCP tunnels require `tcpPorts` (`cellglen tcp forward`); HTTP `CONNECT` returns `403`. |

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
| Code Interpreter / REPL SDKs | The `code-interpreter` **template preset** includes a persistent Python kernel (`cellglen-codeinterp-kernel`), `numpy`, `pandas`, `matplotlib` and `pillow`. Run it through ordinary guest commands. Installing the preset does not implement the separate E2B Code Interpreter SDK or its `runCode` / `run_code` session protocol. |
| Native volumes, checkpoints, rewind, RL rollouts & raw TCP | CellGlen extensions documented in the [HTTP API](api.md): writable `virtio-blk` workspace volumes (`/v2/volumes`), same-ID in-place `rewind`, `fork-from-step`, `POST /v2/sandboxes/batch`, deterministic rollouts, create intents, S3 checkpoints, and authenticated `tcpPorts` raw TCP tunnels (`cellglen tcp forward`). HTTP `CONNECT` returns `403`. |
| Guest `/workspace/checkpoints` | Default ext4 guests use `full_copy`, not `FICLONE`. With an otherwise unused `256 MiB` copy budget, at most `128 MiB` can be restored because staging needs a second copy. The `<10 ms` result applies only to `reflink` on capable mounts. |
| Teams, billing, cloud IAM, webhooks, desktop and browser SDKs | Outside the supported surface. |

<a id="observed-single-host-kvm-receipts"></a>

See [benchmarks and sizing](../operations/benchmarks.md) for measured workloads and [project status and limits](limits.md) for deployment constraints.
