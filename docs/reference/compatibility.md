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
| List | `Sandbox.list()` | `Sandbox.list()` / `AsyncSandbox.list()` | Raw list supports template/state filters and pagination. Unreachable workers are omitted. A row missing `envdVersion` carries a `warning` instead of failing the page; use raw HTTP if the SDK requires that field. E2B lists and details report hibernation as `paused`, with `cellglenState` preserving the native level. |
| Extend timeout | `setTimeout()` | `set_timeout()` | Extend-only: `endAt = max(endAt, now + timeout)`. It cannot shorten the lease or revive an expired sandbox. |
| Delete | `kill()` | `kill()` | Removes that sandbox ID and revokes its active data streams. |
| Pause & auto-pause | `pause()` (`betaPause()` alias), `autoPause` | `pause()` (`beta_pause()` alias), `auto_pause` | `POST /sandboxes/{id}/pause` returns `204` after pausing or `409` if already suspended. `autoPause: true` hibernates at lease expiry (resident pause if snapshot capacity is exhausted) for `autoPauseRetentionSeconds` (default 30 days). Traffic wakes the sandbox unless `autoResume` is disabled. Inspect `lifecycle` in `getInfo()` for the effective settings. |
| Snapshot and fork | `createSnapshot()`, `listSnapshots()`, `Sandbox.create(snapshotId)`, `deleteSnapshot()`, `fork()` | `create_snapshot()`, `list_snapshots()`, `Sandbox.create(snapshot_id)`, `delete_snapshot()`, `fork()` | Full snapshots only. Snapshot creation is `POST /sandboxes/{id}/snapshots`, listing is `GET /snapshots`, and removal is `DELETE /templates/{templateID}`. `POST /sandboxes/{id}/fork` returns per-fork results; some forks can fail. Restores and forks use new sandbox identities. |
| Guest metrics | `getMetrics()` | `get_metrics()` | `GET /sandboxes/{id}/metrics` returns one current guest sample or an empty array while suspended; `GET /sandboxes/metrics` aggregates current samples across the cluster. |
| Template discovery | `Template.exists()` | `Template.exists()` | `GET /v2/templates` and `GET /v3/templates` list templates. Alias lookup checks an observed template ID, managed alias or ready snapshot ID. Builds use the CellGlen-native `POST /v3/templates` API (`501` when disabled) or `cellglen template build`, not the E2B `Template.build()` workflow. |

After abnormal runtime termination, legacy `GET /sandboxes/{id}` returns `404`, so E2B 2.55.0 `getInfo()` / `get_info()` do not encounter an unsupported `failed` state. Both details routes still return `200` with `state: "failed"` for asynchronous startup failures. Use native `GET /v2/sandboxes/{id}` for retained failure details. Lists exclude failures by default; opt in with `GET /v2/sandboxes?state=failed` or `GET /v2/sandboxes?includeTerminal=true`.

Shared lifecycle operations now return `410 Gone` (`sandbox_oom_killed` or `sandbox_failed`) for retained failures, versus `404` after deletion or normal expiry. E2B clients should handle a sandbox error rather than a not-found error for these `410` responses. See [details and list](api.md#details-and-list).

### Commands, processes, and PTY

After abnormal runtime termination, authorized E2B guest routes (`/health`, `/files`, `/process.Process/*`, `/filesystem.Filesystem/*`, and other E2B-compatible `envd` routes) return `502`. Authenticated native `/exec` and `/pty` routes and authorized application HTTP instead return `410 Gone`. See [fixed sandbox data plane](api.md#fixed-sandbox-data-plane).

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

### Optional E2B Code Interpreter

The **v0.9.9+** `code-interpreter` preset starts an unprivileged application on **authenticated HTTP port 49999**, not in `envd`. It includes NumPy, pandas, matplotlib and Pillow. Other presets do not start this service. `up --preset code-interpreter` declares the port on a new installation. When configuring nodes manually, declare it in `httpPorts`, **never** in `publicAppPorts`.

- The [Python example](https://github.com/cwj2001/cellglen/tree/main/examples/e2b-code-interpreter) pairs `e2b==2.55.0` with `e2b-code-interpreter==2.10.3`. Loopback coverage exercises the port-49999 wire contract, not a live VM or every Code Interpreter SDK release. This is a Python and Bash service, not a full Jupyter server. It supports context creation, listing, restart and deletion, streaming output and errors, rich Python display and figure capture. There are up to 16 contexts and 16 concurrent connections, a 4 MiB request limit and bounded output. A disconnect or timeout can terminate the context worker and lose its state.
- The master `X-Access-Token` still works on both `envd` (`49983`) and declared `httpPorts`. Create, connect and explicit resume descriptors also include `trafficAccessToken`. Its header, `E2b-Traffic-Access-Token`, authorizes only declared application HTTP ports, never TCP. Both headers must match when supplied together. On `49983`, the traffic header always returns `401`, even with the master. List, inspect and suspend issue neither credential. See the [credential matrix](../operations/security.md#what-each-credential-permits).
- Fresh creates (including batch items) and `GET /templates/aliases/{alias}` prefer an exact managed or static name, then one configured `templateAliases` mapping, then `code-interpreter-v1` → `code-interpreter` when the latter exists. New non-base `up` deployments map `base` to their template. These mappings do not change pinned restores or failover.
- `POST /sandboxes/{id}/connect` and `/resume` support E2B connect bodies. A resume with `operationID` instead invokes native resume. Network updates accept either `allowInternetAccess` or `allow_internet_access`, not both. `allowPublicTraffic: false` asserts authenticated-only access; it does not expose a public port. `true` returns `400`.

### Separate extensions and out-of-scope cloud surfaces

| Surface | Boundary |
| --- | --- |
| Native volumes, checkpoints, rewind, RL rollouts & raw TCP | CellGlen extensions documented in the [HTTP API](api.md): writable `virtio-blk` workspace volumes (`/v2/volumes`), same-ID in-place `rewind`, `fork-from-step`, `POST /v2/sandboxes/batch`, deterministic rollouts, create intents, S3 checkpoints, and authenticated `tcpPorts` raw TCP tunnels (`cellglen tcp forward`). HTTP `CONNECT` returns `403`. |
| Guest `/workspace/checkpoints` | Removed. Use Git for file history or VM [step checkpoints and rewind](api.md#step-checkpoints-and-rewind) for execution state. Upgrading does not delete existing `/.workspace-checkpoints` directories on persistent guest disks. Back up any files you need before removing them manually. |
| Teams, billing, cloud IAM, webhooks, desktop and browser SDKs | Outside the supported surface. |

<a id="observed-single-host-kvm-receipts"></a>

See [benchmarks and sizing](../operations/benchmarks.md) for measured workloads and [project status and limits](limits.md) for deployment constraints.
