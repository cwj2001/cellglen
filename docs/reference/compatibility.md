# Compatibility

CellGlen runs **Firecracker + jailed `vmm-helper` + native pure-Go `cellglen-envd`** on Linux `x86_64` `/dev/kvm`. Match platform binaries, Firecracker, guest kernel, `cellglen-envd`, offline-built templates, geometry, and storage configuration as one coherent deployment set.

## Supported official E2B SDKs and runnable examples

CellGlen supports unmodified official **E2B JavaScript and Python SDKs (v2)** alongside the `cellglen` CLI and HTTP API:

- **JavaScript / TypeScript (`npm install e2b`, Node.js 20+)** — [`docs/examples/first-sandbox.mjs`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.mjs)
- **Python (`pip install e2b`, Python 3.11+, sync & async)** — [`docs/examples/first-sandbox.py`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.py) and [`docs/examples/first-sandbox-async.py`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox-async.py)
- **Live 7-stage security demo** — [`examples/zero-trust-demo/`](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md) (Python 3.11+ standard library only)

*Verified in CI and on real Firecracker KVM against the official E2B SDK v2.x series.*

## JS and Python E2B SDK per-method support matrix

| Status | Meaning |
| --- | --- |
| **Real-VM Verified** | Exercised on live Firecracker KVM with jailed `vmm-helper` and native `cellglen-envd` with independent zero-residue cleanup. |
| **Partial / Semantic Diff** | Implemented and live-verified with an explicit, documented behavioral difference relative to E2B Cloud. |
| **Planned (v0.2+)** | Not implemented in v0.1.0; tracked on [`ROADMAP.md`](https://github.com/cwj2001/cellglen/blob/main/ROADMAP.md). |
| **Out of Scope** | Cloud/business-layer surface (teams, billing, IAM, webhooks) owned above CellGlen's infrastructure layer. |

### Sandbox lifecycle and management

| Capability | JavaScript (`e2b` v2) | Python (`e2b` v2, sync & async) | Notes and verified boundaries |
| --- | --- | --- | --- |
| Create sandbox | `Sandbox.create()` — **Real-VM Verified** | `Sandbox.create()` / `AsyncSandbox.create()` — **Real-VM Verified** | Non-idempotent; set `retries: 0` (and `E2B_CONNECTION_RETRIES=0` in Python before import). Supports multi-template `templateID`, `timeout`, `metadata`, `envVars`, and no-op `lifecycle: { onTimeout: "kill", autoResume: false }`. Omitting `template` sends `templateID: "base"`—pass `template="python"` when bootstrapped with `--preset python`. `storageMode: "none"` is a CellGlen REST extension (and default via `defaultStorageMode: "none"`). |
| Connect to running or paused sandbox | `Sandbox.connect()` — **Real-VM Verified** | `Sandbox.connect()` / `AsyncSandbox.connect()` — **Real-VM Verified** | Connects to running sandboxes (`200`) and automatically resumes `paused` / `hibernated` / `remote-hibernated` sandboxes (`201`) preserving exact SID, token, and guest memory. Omitted timeout is read-only; explicit timeout is extend-only; filesystem-only `memory: false` override rejected (`400`). |
| Check running status | `sandbox.isRunning()` — **Real-VM Verified** | `sandbox.is_running()` / `AsyncSandbox.is_running()` — **Real-VM Verified** | Calls data-plane `GET /health` on port `49983`; returns `true` (`204`) while running and `false` (`502` after token verification) when stopped, expired, or paused, while keeping `401` for invalid tokens. |
| Inspect sandbox | `Sandbox.getInfo()` — **Real-VM Verified** | `Sandbox.get_info()` / `AsyncSandbox.get_info()` — **Real-VM Verified** | Returns `sandboxID`, `templateID`, `envdVersion`, `state`, `startedAt`, `endAt`, `metadata`, `allowInternetAccess`, `network` (including sanitized `rules` hosts), `volumeMounts`, and public `egress`. |
| List sandboxes | `Sandbox.list()` — **Real-VM Verified** | `Sandbox.list()` / `AsyncSandbox.list()` — **Real-VM Verified (Partial / Semantic Diff)** | Supports `limit`, `order`, `state`, `metadata`, `startedAfter`, `template`, `nextToken`; returns `X-Next-Token` and `X-Total-Running`. Official Python's `SandboxState` enum only accepts `running` and `paused`, so pass `SandboxQuery(state=[SandboxState.RUNNING])` (or `[RUNNING, PAUSED]`) whenever `hibernated` / `remote-hibernated` sandboxes exist. |
| Extend lease timeout | `Sandbox.setTimeout()` — **Real-VM Verified (Partial / Semantic Diff)** | `Sandbox.set_timeout()` / `AsyncSandbox.set_timeout()` — **Real-VM Verified (Partial / Semantic Diff)** | Extend-only journal commit (`endAt = max(endAt, now + timeout)`), never shortens or revives expired sandboxes; confirmed extension re-arms active HTTP streams. |
| Delete sandbox | `Sandbox.kill()` — **Real-VM Verified** | `Sandbox.kill()` / `AsyncSandbox.kill()` — **Real-VM Verified** | Exact-ID deletion (`DELETE /sandboxes/{id}`); terminates active HTTP/Connect streams in **3–15 ms**. API absence and host physical reclamation remain separate observations. |
| Pause, snapshots & fork | `Sandbox.pause()`, `createSnapshot()`, `listSnapshots()`, `Sandbox.create(snapshotId)`, `deleteSnapshot()`, `fork()` — **Real-VM Verified** | `Sandbox.pause()` / `beta_pause()`, `create_snapshot()`, `list_snapshots()`, `delete_snapshot()`, `fork()` — **Real-VM Verified** | Full E2B v2.55+ pause (`POST /sandboxes/{id}/pause` -> `204`/`409`), snapshot CRUD (`POST /sandboxes/{id}/snapshots`, `GET /snapshots`, `DELETE /templates/{id}`), snapshot boot (`POST /v2/sandboxes` with snapshot ID), and parallel `POST /sandboxes/{id}/fork` (`1..20` clones). Explicit `hibernate` / `remote` tiers and S3 checkpoints remain available via CellGlen REST (`/v1/sandboxes/{id}/suspend`, `/v1/checkpoints`) and `cellglen` CLI. Auto-pause on timeout (`onTimeout: "pause"`) remains rejected (`400`). |
| Guest port URL (`getHost`) / WebSocket / TCP | `sandbox.getHost()` — **Planned (v0.2+)** | `sandbox.get_host()` — **Planned (v0.2+)** | Default data plane is `envd` port `49983`. Operator-declared guest HTTP ports are supported via authenticated data headers ([application HTTP](../guides/application-http.md)), not raw TCP/WebSocket or `getHost`. |
| Guest metrics | `sandbox.getMetrics()` — **Real-VM Verified** | `sandbox.get_metrics()` — **Real-VM Verified** | `GET /sandboxes/{sandboxID}/metrics` proxies guest `cellglen-envd /metrics` into E2B `SandboxMetric[]` (`cpuCount`, `cpuUsedPct`, `memTotal`, `memUsed`, `memCache`, `diskTotal`, `diskUsed`). Fleet-wide `GET /sandboxes/metrics` returns `501`. |
| Templates discovery | `Template.exists()`, `GET /v2/templates` — **Real-VM Verified** | `Template.exists()`, `GET /v2/templates` — **Real-VM Verified** | Lists configured node templates and checks template/snapshot existence via `GET /templates/aliases/{alias}`. Remote Dockerfile builds (`POST /v3/templates`) return `501` (use `cellglen template build`). |
| Create intents & S3 checkpoints | CellGlen REST / `cellglen` CLI — **Real-VM Verified** | CellGlen REST / `cellglen` CLI — **Real-VM Verified** | CellGlen extensions (`/v1/create-intents`, `/v1/snapshots`, `/v1/checkpoints`); not upstream E2B SDK methods. |

### Commands, processes, and PTY

| Capability | JavaScript (`e2b` v2) | Python (`e2b` v2, sync & async) | Notes and verified boundaries |
| --- | --- | --- | --- |
| Run foreground & background commands | `commands.run()` — **Real-VM Verified** | `commands.run()` — **Real-VM Verified** | Separate stdout/stderr/exit code, `stdin: false`, and nonzero `CommandExitError`/`CommandExitException`. Matching upstream E2B, `Start` enforces `Connect-Timeout-Ms` (default 60 s); pass `timeoutMs: 0` (JS) / `timeout=0` (Python) for long-lived background commands. Active streams terminate in **3–15 ms** on expiry or delete. |
| Process attach, list & kill | `commands.connect()`, `sendStdin()`, `list()`, `kill()` — **Real-VM Verified** | `commands.connect()`, `send_stdin()`, `list()`, `kill()` — **Real-VM Verified** | Process attach delivers fresh output only (no history replay) and does not guarantee escaped-descendant containment. |
| Close stdin EOF | `commands.closeStdin()` / `handle.closeStdin()` — **Real-VM Verified** | `commands.close_stdin()` / `handle.close_stdin()` — **Real-VM Verified** | Supported by native `cellglen-envd` (`process.Process/CloseStdin`) and live-verified across JS, Python sync/async, and `cellglen exec run --input`. |
| PTY sessions | `pty.create()`, `sendInput()`, `resize()`, `connect()`, `kill()` — **Real-VM Verified** | `pty.create()`, `send_stdin()`, `resize()`, `connect()`, `kill()` — **Real-VM Verified** | Create, I/O (including UTF-8), live `resize` (`stty size`), reconnect, and termination are live-verified on Firecracker KVM for JS and Python (sync & async). Matching upstream E2B, pass `timeoutMs: 0` / `timeout=0` for PTY sessions exceeding the 60 s default timeout. |
| Git helper | `sandbox.git.*` — **Real-VM Verified** | `sandbox.git.*` — **Real-VM Verified** | Client-side wrapper over `commands.run`; works out of the box with all `--preset` templates (`git` preinstalled). |

### Filesystem and directory watch

| Capability | JavaScript (`e2b` v2) | Python (`e2b` v2, sync & async) | Notes and verified boundaries |
| --- | --- | --- | --- |
| Read & write files | `files.read()`, `files.write()`, `writeFiles()` — **Real-VM Verified** | `files.read()`, `files.write()`, `write_files()` — **Real-VM Verified** | Token-authenticated `envd` HTTP `/files`, including `application/octet-stream` streaming uploads, `gzip` transfers, and `X-Metadata-*` attributes. In-place writes can expose partial bytes if interrupted; no atomic replace, fsync, or append contract. |
| Metadata & existence | `files.getInfo()`, `files.exists()` — **Real-VM Verified** | `files.get_info()`, `files.exists()` — **Real-VM Verified** | Verified via `filesystem.Filesystem/Stat` across regular files, mode-0 empty files, directories, and missing paths. |
| Directory lifecycle | `files.makeDir()`, `list()`, `rename()`, `remove()` — **Real-VM Verified** | `files.make_dir()`, `list()`, `rename()`, `remove()` — **Real-VM Verified** | Verified live across JS and Python sync/async. |
| Directory watch | `files.watchDir()` (streaming) — **Real-VM Verified** | Sync `files.watch_dir()` (polling) & async `files.watch_dir()` (streaming) — **Real-VM Verified** | Verified live with kernel `inotify` start/stop proof, including `recursive` and `includeEntry` on local paths. Do not rely on watch for `/dataset` S3 mounts; advisory (not lossless/globally ordered). |
| Signed file URLs (no token header) | `downloadUrl()`, `uploadUrl()` — **Planned (v0.2+)** | `download_url()`, `upload_url()` — **Planned (v0.2+)** | Data plane requires `X-Access-Token`; signature-only URL access is not shipped in v0.1.0. |

### Egress policy and network selectors

| Capability | JavaScript (`e2b` v2) | Python (`e2b` v2, sync & async) | Notes and verified boundaries |
| --- | --- | --- | --- |
| Default-deny & Internet baseline | `allowInternetAccess: false\|true` — **Real-VM Verified** | `allow_internet_access=False\|True` — **Real-VM Verified** | Default is deny. Host, RFC1918/loopback, and metadata (`169.254.169.254`, `fd00:ec2::254`) remain blocked unless explicitly permitted by operator `protectedAllow`. |
| IP/CIDR allowlist & denylist | `network: { allowOut, denyOut }` — **Real-VM Verified** | `network={'allow_public_traffic': False, 'allow_out': [...], 'deny_out': [...]}` — **Real-VM Verified** | The official Python E2B SDK defaults `allowPublicTraffic` to `true` when omitted, which CellGlen rejects (`400`); always pass `allow_public_traffic=False`. |
| Canonical domain & wildcard allowlist | `network: { allowOut: ['api.example.com', '*.cdn.example.com'] }` — **Real-VM Verified** | `network={'allow_public_traffic': False, 'allow_out': ['api.example.com', '*.cdn.example.com']}` — **Real-VM Verified** | Enforced via per-slot node DNS proxy + netlink millisecond `nftables` timeout sets. |
| Runtime network mutation (`updateNetwork`) | `sandbox.updateNetwork()` (`PUT /sandboxes/{id}/network`) — **Real-VM Verified** | `sandbox.update_network()` (`PUT /sandboxes/{id}/network`) — **Real-VM Verified** | Atomically reloads slot `nftables` (`Generation++`, preserving active `envd` streams), updates guest `/etc/resolv.conf`, and synchronizes or purges the ephemeral broker CA, strictly bounded by the root `/etc/cellglen/vmm-helper.json` ceiling. |
| Online Secret Vault & `network.rules` header injection | `Secret.create/update/getInfo/list/destroy/fill` + `network.rules` — **Real-VM Verified** | `Secret.*` + `network.rules` — **Real-VM Verified** | Write-only AES-256-GCM encrypted `/secrets` store (SQLite single-host, PostgreSQL multi-node). `${e2b.secrets.<name>}` resolves on the controller and travels over mTLS to host-RAM-only per-sandbox broker sessions (never persisted to worker disk, journals, snapshots, or logs; zeroed on retirement). Unsupported cloud proxy fields (`egressProxy`, `httpsPorts`, `maskRequestHost`) return `400`. |
| Operator static credential brokering | `egress.credentialRoutes` / `cellglen sandbox create --credential` — **Real-VM Verified** | `egress.credentialRoutes` / `cellglen sandbox create --credential` — **Real-VM Verified** | Zero-sidecar selective-SNI TLS brokering with `0600` `secretFile` routes, `cg_ph_...` placeholders, `SNI==Host` + cross-route `403` + no-redirect invariants, and snapshot zero-secret CA rotation/purge ([guide](../guides/credentials.md)). |
| Forensic egress audit | `cellglen -o json egress audit` / REST — **Real-VM Verified** | `cellglen -o json egress audit` / REST — **Real-VM Verified** | Privilege-dropped NFLOG + `broker:<route>` audit (`allow`/`deny`, protocol, destination, policy digest, `ruleID`, `observedCount`, drop/gap counters). |

### Separate extensions and out-of-scope cloud surfaces

| Surface | Status | Boundary |
| --- | --- | --- |
| Code Interpreter (`@e2b/code-interpreter` / `e2b-code-interpreter`) | **Planned (v0.2+)** | Separate extension package; shell commands do not qualify kernel contexts or MIME outputs. |
| Remote workspace volumes (ST1: S3 RW, JuiceFS, POSIX/NFS) | **Planned (v0.2.0)** | v0.1.0 supports operator-configured strict-TLS read-only S3 bindings or `storageMode: "none"`. |
| Desktop / Browser SDKs, teams, billing, cloud IAM, webhooks | **Out of Scope** | Belong in the application/product layer above CellGlen. |

## Observed single-host KVM receipts

Observed on a **single Linux `x86_64` `/dev/kvm` development host** running Firecracker with jailed `vmm-helper` and native `cellglen-envd`:

- Template-restore sandbox create (cold, no warm pool): **~600–690 ms P50**
- Resident pause / resume: **~19–24 ms P50** (exact guest PID and memory preserved)
- Local hibernate / resume: **~1.27 s hibernate / ~0.8 s resume**
- Remote S3 hibernate / resume: **~4.7–5.3 s hibernate / ~2.35–2.44 s resume**
- Active HTTP/Connect stream cutoff on delete/expiry: **3–15 ms**
- Ext4 disk & inode `ENOSPC` containment + `503` overcommit refusal, per-slot DNS proxy + subsecond netlink TTL expiry + transparent selective-SNI credential brokering + NFLOG/broker audit, multi-template catalogs, JS & Python (sync & async) PTY, and 7-stage security demo: **all live-verified**.

These are observed single-host engineering measurements — **not** multi-node fleet capacity, bare-metal throughput, or SLA commitments.

## Deployment and storage choices

| Area | v0.1.0 behavior |
| --- | --- |
| **Controller & policy store** | Single-host local mode uses embedded SQLite (`dataDir/policy.sqlite`, zero PostgreSQL); multi-node mode uses PostgreSQL and supports active-active controller replicas via `cellglen cluster controller-bundle`. Automated controller failover and readiness probes are planned for v0.2.0. |
| **Data gateways** | Optional standalone `data-gateway` with pinned node incarnations and data-only mTLS role. Active handles survive controller outages until `endAt`; no automatic owner relocation. |
| **Sandbox lifetime** | `endAt = max(endAt, now + timeout)` via node-journal commit; exact operation replay and conflict handling per [lease API](api.md#lease-extension-and-operation-identity). |
| **Explicit suspension** | `resident`, `hibernate`, and `remote` complete as `paused`, `hibernated`, and `remote-hibernated`. Resume preserves exact SID/token/owner/ports and original `endAt` on the same node. |
| **Full recovery** | Receipt-bound sparse zstd checkpoint archives restore to compatible receivers with identical Firecracker/kernel/`cellglen-envd`/geometry and allowed ports/egress ceiling. No incremental transport or shared GC in v0.1.0. |
| **Physical limits** | CPU/RAM admission, optional delegated cgroup v2 `runtimeCPU`, and optional hard ext4 private disk bytes, guest/host inodes, and host cache quotas (`nodeResources.disk`). Controller-host capacity protection and disk I/O bandwidth caps remain outside v0.1.0. |
| **Journal & upgrades** | Node execution journals are versioned with no automatic migration from pre-v0.1.0 formats. Upgrade controller, nodes, and helper together during a drained maintenance window; see [upgrades](../operations/upgrades.md). |

For current release scope and v0.2+ plans, see [Project status](limits.md) and [`ROADMAP.md`](https://github.com/cwj2001/cellglen/blob/main/ROADMAP.md).
