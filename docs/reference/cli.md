# CellGlen CLI

`cellglen` provisions hosts, runs controller/worker/gateway daemons, and manages sandboxes. Install from a verified release archive or build locally (`go build -o ./bin/ ./cmd/cellglen ./cmd/cellglen-envd ./cmd/vmm-helper`). Run `cellglen <group> --help` (or `--help-advanced`) for exact flags.

## Grammar, output, and cached handles

- **Global flags**: `--config FILE`, `--profile NAME`, and `-o table|json|raw|jsonl` can appear before or after ordinary subcommands; put guest command arguments after `--` (foreground `serve` roles take `-config FILE`). Output defaults to `table` (`raw` for `exec run`, `exec attach`, and `diagnostics metrics`).
- **Cached handles**: `create`, `connect`, `resume`, `snapshot restore`, `checkpoint restore`, successful batch creates, and live `fork-step` branches write `0600` handles into `$XDG_STATE_HOME/cellglen/handles/` (fallback `~/.local/state/cellglen/handles/`). `exec`, `file`, and `tcp forward` use cached handles unless `--handle FILE` is passed; successful deletes clear them.

```sh
cellglen sandbox list -o json
cellglen --config /private/config.json template list
```

### SDK environment and CA (v0.9.9+)

`cellglen env [--profile NAME] [--shell sh|fish|powershell|dotenv|json]` prints SDK origins, **the management API key**, optional sandbox domain and TLS trust settings. Disable tracing and never log stdout. Use the [status-checked quickstart](../getting-started/quickstart.md). Shell formats clear a stale `E2B_DOMAIN` when switching to a profile without a domain; JSON and dotenv omit it. `cellglen ca path` and `cellglen ca print` show the selected CA path or PEM certificates.

The API key is not a sandbox token. The master `X-Access-Token` works on `envd` and declared `httpPorts`; `E2b-Traffic-Access-Token` is application-only and always returns `401` on `49983`. Both must match when sent together. See [what each credential permits](../operations/security.md#what-each-credential-permits).

## Bootstrap, cluster, host, and service commands

Operate on local files, PostgreSQL, or systemd (no remote client profile required). Host/service writes require root; preview supported changes with `--dry-run`.

<a id="version-guided-bootstrap-up-daemon-roles-serve-artifacts-and-init"></a>

### Bootstrap and foreground services

`init` and `up` accept repeatable `--http-port PORT`. `init` also accepts repeatable `--template-alias NAME=ID`. `up --preset code-interpreter` adds authenticated port `49999` and checks the port and launch manifest before reusing an installation. Rebuild pre-v0.9.9 interpreter images; do not use `publicAppPorts` to work around a missing declaration.

| Command | Behavior |
| --- | --- |
| `version` | Print compiled build identity offline (no profile loaded). |
| `up [--dir ABS_DIR] [--user USER] [--preset NAME] [--listen HOST:PORT] [--memory-pool-mb N] [--sandbox-domain DNS] [--enable-disk-quota] [--with-s3fs] [--dry-run]` | Guided single-host install (`artifacts fetch` → `init` → jailed KVM preflight → `host setup` → `doctor` → `template build` → `service start`). Live run requires root + non-root `--user`; defaults `127.0.0.1:8443`, `base` (`code-interpreter` defaults to `1024 MiB` RAM / `2048 MiB` disk). |
| `serve controller\|node-agent\|gateway -config FILE` | Run daemon in foreground (`--version` prints offline build info; controller supports `--publish-config --expected-revision N` and `--controller-url HTTPS_ORIGIN` for authenticated live updates). |
| `artifacts fetch [--out ABS_DIR] [--artifacts-file FILE] [--dry-run]` | Download and SHA-256 verify pinned Firecracker + guest kernel into `/opt/cellglen` (honors proxy env vars). |
| `init --dir ABS_DIR [OPTIONS]` | Initialize private single-host deployment (`policy.sqlite`, `defaultStorageMode: "none"`, TLS, client profile); refuses nonempty dir. |

<details>
<summary>cellglen init options</summary>

`up`, `init`, and `cluster node-bundle` compute the default pool from the **machine running the command**: `MemTotal` minus 4096 MiB, clamped to 512–4096 MiB. When bundling for a smaller worker, pass its `--memory-pool-mb` explicitly. `doctor` reports `memory_pool` if the configured pool would consume the reserve.

| Area | Options |
| --- | --- |
| Listener & identity | `--listen` (`127.0.0.1:8443`), `--cluster-id`, `--controller-identity`, `--profile-name`, `--sandbox-domain`, `--tls-host` (repeatable), `--cert-days`, `--set-default-profile` |
| Template & capacity | `--template-id`, `--template-dir`, `--vcpus`, `--memory-mb`, `--disk-mb`, `--max-instances`, `--max-snapshots`, `--memory-pool-mb` |
| Host | `--bin-dir`, `--firecracker`, `--kernel`, `--helper`, `--node-uid`, `--uid-base`, `--slots`, `--vmm-state-dir`, `--cgroup-root`, `--cpu-quota-us`, `--cpu-period-us`, `--cpu-weight`, `--systemd-stop-timeout` |
| Network & audit | `--port-min` (`6000`), `--port-max` (`6999`), `--control-address` (up to 256), `--control-cidr` (up to 64), `--egress-audit-group`, `--egress-audit-rate` |
| Disk quotas | `--enable-disk-quota`, `--disk-pool-gb`, `--disk-headroom-gb`, `--disk-recovery-gb`, `--disk-cache-gb`, `--disk-inode-pool`, `--disk-max-sandbox-inodes` |

</details>

<a id="multi-machine-cluster-provisioning--day-2-lifecycle-cellglen-cluster"></a>

### Cluster provisioning and maintenance

Role bundles are unsigned `0600` archives containing CA-signed leaf certs/keys (no CA private keys) — transfer privately. Commands taking `--advertise HOST:PORT` default `--listen` to `0.0.0.0:PORT` (explicit listen port must match).

| Command | Behavior |
| --- | --- |
| `cluster init --dir ABS_DIR --advertise HOST:PORT --postgres-dsn-file ABS_FILE [OPTIONS]` | Initialize primary controller, role/public CAs, vault key, Ed25519 stream signing seed, and operator profile. |
| `cluster controller-bundle --cluster-dir ABS_DIR --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]` | Bundle a replica with its own leaf cert, the vault key, and (for signed clusters) the shared `tls/stream-signing.key`. |
| `cluster node-bundle --cluster-dir ABS_DIR --node-id ID --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]` | Bundle a KVM worker and update local `controller.json` (target `--node-uid`, default `1000`, plus complete [control IP and CIDR inventory](configuration.md#firecracker-vmm-jail-etccellglenvmm-helperjson); publish separately). |
| `cluster gateway-bundle --cluster-dir ABS_DIR --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]` | Use the signed controller directory without a PostgreSQL lookup. Explicit `--node-incarnation ID=INC` or an unsigned legacy cluster selects static pins; `pending-<id>` cannot route live traffic. |
| `cluster join --bundle FILE --dir ABS_DIR [--dry-run] [--update [--replace-secrets-key] [--allow-ca-rotation]]` | Install or update a replica, worker, or gateway (preview with `--update --dry-run`; see update trust & vault-key rules below). |
| `cluster status --dir ABS_DIR` | Show published PG revision, node/policy state, and drift vs. local `controller.json`. |
| `cluster publish --dir ABS_DIR [--expected-revision N] [--force-offline-node ID]... [--dry-run]` | Publish local `controller.json` to PG (`--force-offline-node` accepts repeatable or comma-separated IDs for permanently offline drained nodes only; does not clean old host). |
| `cluster node-remove --cluster-dir ABS_DIR --node-id ID [--publish [--expected-revision N] [--force-offline]] [--dry-run]` | Remove a worker (refuses last node with `cannot_remove_last_node`; `--publish` writes PG before local JSON; `--force-offline` requires `--publish` and prior drain). |
| `cluster renew-certs --dir ABS_DIR [--cert-days N] [--dry-run]` | Renew local/primary leaf certs (`1..3650` days, default `365`, bounded by CA); restart service to load. |
| `cluster rotate-api-key --dir ABS_DIR [--revoke-previous] [--dry-run]` | Write new `client/api-key` + move old digest to `previousApiKeySha256`; rerun with `--revoke-previous` after client migration. |

<details>
<summary>Complete cluster init / bundle flags and cluster join --update checks</summary>

`cluster init`, `cluster controller-bundle` and `cluster gateway-bundle` also accept `--sandbox-domain DNS`. Public certificates include the wildcard SAN for this suffix, alongside `--tls-host` entries. Bundles inherit the controller suffix by default.

| Command | Complete option list |
| --- | --- |
| `cluster init` | `--cluster-id`, `--listen`, `--postgres-schema`, `--pg-tls-policy strict\|verify-ca\|insecure` (default `strict`), `--bin-dir`, `--controller-uid`, `--controller-identity`, `--gateway-identity`, `--template-id`, `--vcpus`, `--memory-mb`, `--disk-mb`, `--tls-host` (repeatable), `--cert-days`, `--systemd-stop-timeout`, `--set-default-profile`, `--dry-run` |
| `cluster controller-bundle` | `--listen`, `--controller-dir`, `--controller-uid`, `--bin-dir`, `--postgres-dsn-file`, `--tls-host` (repeatable), `--cert-days` |
| `cluster gateway-bundle` | `--listen`, `--gateway-dir`, `--gateway-uid`, `--bin-dir`, `--tls-host` (repeatable), `--cert-days`, `--node-incarnation ID=INC` (repeatable) |
| `cluster node-bundle` | Target: `--listen`, `--node-dir`, `--node-uid`, `--bin-dir`, `--tls-host` (repeatable), `--cert-days` · Template/capacity: `--template-id`, `--memory-pool-mb`, `--max-instances`, `--max-snapshots` · Host: `--firecracker`, `--kernel`, `--helper`, `--uid-base`, `--slots`, `--vmm-state-dir`, `--cgroup-root`, `--cpu-quota-us`, `--cpu-period-us`, `--cpu-weight` · Network/audit: `--port-min` (`6000`), `--port-max` (`6999`), `--control-address` (up to 256), `--control-cidr` (up to 64), `--egress-audit-group`, `--egress-audit-rate` · Quotas: `--enable-disk-quota`, `--disk-pool-gb`, `--disk-headroom-gb`, `--disk-recovery-gb`, `--disk-cache-gb`, `--disk-inode-pool`, `--disk-max-sandbox-inodes` |

- **`cluster join --update` CA checks**: incoming `tls/cluster-ca.crt` must be a subset of the installed Cluster Role CA unless `--allow-ca-rotation` explicitly enables an audited, overlapping trust bridge; for gateways, independently verify public CA and client trust (`join` checks the leaf only against incoming `tls/public-ca.crt`).
- **Config replacement**: `--update` replaces bundle-managed JSON. Preview filenames/actions with `--update --dry-run` (does not print config diffs) and compare the incoming bundle config against your deployed backup to keep host-specific settings.
- **Replica vault key**: review `secretsKeyAction` (`installed`/`unchanged`/`replaced`); `--replace-secrets-key` never re-encrypts vault records.
- **Control streams**: workers and controller-backed gateways receive public `streamVerifyKeys`, `controlPlaneUrls` and private `state/lkg` storage, never the seed. Updates preserve that directory and require overlapping trust. Review `streamSigningKeyAction` on replicas; a new signer ID must retain the old public key in `previousStreamVerifyKeys`. Follow [the three-phase rotation](../operations/day-two.md#rotate-the-stream-signing-key) before retiring keys.

</details>

<a id="multi-role-host-setup-diagnostics-and-systemd-services"></a>

### Host setup, diagnostics, and systemd

| Command | Behavior |
| --- | --- |
| `host setup --dir DEPLOY_DIR [OPTIONS]` | Provision VMM state mount, cgroups, scoped `vmm-helper` sudo rule (`!fqdn, !syslog, !pam_session, !use_pty`), host-wide `/etc/sudo.conf` (`Set probe_interfaces false`, skipped with `--skip-sudoers`), helper policy, and systemd units (installs `cellglen-vmm-helper.service` alongside `local`/`node-agent` with `--install-systemd`, `--sudoers-file`, `--replace`, `--dry-run`; skips KVM on controllers/gateways). |
| `host policy-apply --file FILE [--initial] [--dry-run]` | Validate and atomically install `/etc/cellglen/vmm-helper.json` as root. `--dry-run` checks custody and reports `live`, `drain-required`, or `rejected` and any blocker without installing. |
| `host boot-verify -config FILE` | Check KVM access, VMM mount flags, delegated cgroup ownership and the live CPU and memory settings managed by `/etc/cellglen/host-boot.json` as the service user. Generated KVM units run this before serving. An absent file skips the limit checks; an unsafe or invalid file blocks startup. |
| `upgrade preflight [--dir DEPLOY_DIR] [--url ORIGIN] [-o table\|json]` | Read-only checks for queued starts, node custody, fences and persisted formats. Supply a directory, profile, or URL; operator mTLS enables node checks. Exit `4` means the upgrade is blocked. |
| `doctor [--dir DEPLOY_DIR] [OPTIONS]` | Role-specific host (including `vmm_helper_daemon` socket check) and offline config checks without changing deployment state (`--helper`, `--helper-config`, `--firecracker`, `--kernel`, `--envd`). Separate controller/cluster dirs also check cert expiry and vault keys ([vault key](configuration.md#secret-vault-key)); single-host `sandboxd.json` runs offline config + host checks only. |
| `service status\|start\|stop\|restart\|reload\|logs [--name UNIT]` | Manage installed `cellglen-{local,controller,node-agent,data-gateway,vmm-helper}.service` (`start --enable`; `logs [-n 100] [-f]`; pass `--name` when multiple units exist). `reload` asks systemd to send `SIGHUP` via the generated unit's `ExecReload`; it does not restart the process or reload static settings. |
| `template build --out ABS_DIR [--preset NAME \| --image IMAGE] [--vsock] [OPTIONS]` | Build a pristine Firecracker template. `--vsock` captures without a guest NIC and is local-only. Build and `--dry-run` report the setting in table output or JSON `data.vsock`. See [build flags](../guides/templates.md#build-a-template) and [air-gapped requirements](../guides/templates.md#capture-an-air-gapped-template). |

On KVM hosts with at least 5 GiB of RAM, `host setup` sets `memory.max` to physical RAM minus 10% (reserve bounded to 1–3 GiB). Without swap (`SwapTotal` zero or absent), it sets `memory.high=max` so reclaim at a shared threshold cannot stall all VMs. With swap, it targets the larger of 95% of `memory.max` and the configured memory pool, leaving at least 256 MiB below the maximum. Smaller hosts keep existing limits unless explicitly configured. Use `--dry-run` to inspect the plan.

If `vmm-helper.json` or `host-boot.json` would change, `host setup` requires `--replace` before applying live limits or saving new settings. To keep custom limits, pass the same `--parent-memory-*` flags again. To adopt the new defaults on a drained host, run `cellglen host setup --dir DEPLOY_DIR --replace`.

- `--parent-memory-max-bytes N` sets a hard limit of at least 256 MiB and resets `memory.high=max` even on hosts with swap. Add `--parent-memory-high-bytes N` to opt into a reclaim threshold of at least 128 MiB and below the maximum, with or without swap. Both values must be page-aligned.
- `--parent-memory-unlimited` explicitly resets both limits to `max`. If an older boot file manages neither limit, the helper leaves both untouched but still sets `memory.oom.group=0` when available. If the file itself is absent, the helper sizes from host RAM and swap without reading node configuration.
- Drain before lowering a live limit. At or above 90% of the proposed maximum, setup refuses the reduction unless you pass `--force-memory-limit`. Forcing it can immediately reclaim memory or kill VMs.

## Configuration checks, node admin, and diagnostics

| Command | Behavior |
| --- | --- |
| `config check` | Validate selected client profile offline. Add `--local --controller FILE`, or `--controller FILE --node FILE [--node FILE ...] [--gateway FILE] [--allow-example-placeholders]` for [deployment JSON checks](configuration.md#offline-json-and-consistency-checks). |
| `policy publish --file PATH` | Publish a [policy bundle](configuration.md#control-streams) (up to 2 MiB; `-` reads stdin). Optional target override: `--scope cluster`, `--scope node --node-id ID`, or `--scope canary --selector KEY=VALUE` (repeatable selectors). |
| `policy revisions` | List scope, parent, issuance time and digest for each revision, plus node acknowledgements and applied revisions. |
| `policy rollback --revision N` | Append a new revision restoring **all scopes** as of positive revision `N`. Later cluster, canary and node changes no longer apply. |
| `template list` | Read observed template catalog (`GET /v1/templates`). |
| `template inspect ID [--show-dockerfile]` | Read [v3 template details](api.md#online-template-builds), including provenance and readiness for the selected generation. The table hides Dockerfile text unless requested; JSON includes the full recipe when available. Build argument values are never returned. |
| `template build --remote [--id ID] [--preset NAME \| --image IMAGE]` · `template delete ID` | Submit a controller build and wait for terminal status, or delete a managed template. Requires [online template builds](api.md#online-template-builds). |
| `node explain ID [--json]` | Show effective node policy, observations and custody blockers using operator mTLS. Stream and last-known-good status require a reporting node. |
| `node cordon ID` · `node quiesce ID [--wait-timeout DURATION]` | Stop placement without eviction. Quiesce also waits for the node to empty. Both use operator mTLS. |
| `node evacuate ID [--grace-period DURATION] [--dry-run]` | Explicitly cordon and evict using the management API. Preview with `--dry-run` and set availability limits as for active drain. |
| `node list` · `node sandboxes ID` · `node policy get ID` · `node action ACTION_ID` | Inspect nodes, per-node sandboxes, desired policy, or durable CAS policy action (controller-role mTLS). |
| `node registry` | List [dynamic registry](api.md#dynamic-node-registry) records, including each node's revision, incarnation, labels, and fence. Unlike `node list`, this is not a lease or health report. |
| `node register ID --address HTTPS_ORIGIN --identity CN --incarnation INC [--revision N] [--label KEY=VALUE]... [--taint KEY[=VALUE]:EFFECT]...` | The certificate CN must equal `ID`. Use the record revision for replacement. Effects: `NoSchedule`, `PreferNoSchedule`. |
| `node label ID --revision N (--label KEY=VALUE ... \| --clear)` | Replace **all** labels. Repeat `--label` for each label to keep, or use `--clear` to remove all labels. |
| `node taints ID --revision N (--taint KEY[=VALUE]:EFFECT ... \| --clear)` | Replace all taints using the registry record revision, keeping labels, identity and fence. Effects: `NoSchedule`, `PreferNoSchedule`. |
| `node fence ID --incarnation INC` | Revoke routes and instruct that exact incarnation to stop its VMs. This is not a drain. |
| `node remove ID --revision N [--force]` | Fence the exact incarnation first, even after lease expiry. `--force` skips that check but does not isolate the host. Removal retires the incarnation and prevents reuse. |
| `volumes force-detach ID [--node NODE_ID] [--sandbox SANDBOX_ID]` | Release a dead owner's leases, including suspended bindings. Requires a fenced or absent owner. Unsynced guest writes are lost. |
| `node drain ID [--wait [--wait-timeout DURATION]] [--reason TEXT] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]` | CAS drain (omit all 4 CAS flags to auto-read current revision; `--wait-timeout` requires `--wait`, default `5m`, `50ms`–`24h`; wait failure never undoes drain). |
| `node ready ID [--reason TEXT] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]` | CAS re-enable (`--reason` recorded locally; inspect uncertain exit `6` via `node action`). |
| `diagnostics node ID` · `diagnostics sandbox ID [--limit N --cursor C]` · `diagnostics operations\|backlog --node ID [--limit N --cursor C]` · `diagnostics operation --node ID --key KEY` · `diagnostics metrics --node ID` | Read-only diagnostics (`X-API-KEY`; see [HTTP diagnostics limits](api.md#diagnostics)). |
| `egress audit SID [--limit N --cursor C]` | Inspect one page of NFLOG + broker audit events (`-o json` for counters; bounded 24 h / 48 MiB retention). |

`policy` commands accept `-o table` or `-o json`. They use the profile's management API key, or the controller-role `operatorTLS` certificate when `managementKeyFile` is omitted. The CLI does not retry a write with another credential. Publish and rollback return `revision` and `effectiveDigest`; if the response is lost, inspect `policy revisions` before resubmitting.

Registry commands use the same profile `operatorTLS` controller certificate and key as `node drain`. For `--revision`, use the **node's** revision from `node registry`, not the directory revision or `node policy get`. On `409`, refresh the registry and review the current record before changing it.

```sh
cellglen node register worker-1 --address https://worker-1.example:9443 --identity worker-1 --incarnation boot-1 --label zone=west
cellglen node registry -o json
```

## Sandbox, snapshot, checkpoint, and secret commands

| Command | Behavior |
| --- | --- |
| `sandbox create [OPTIONS]` | Non-idempotent `POST /v2/sandboxes` (`--template`, `--storage-mode none\|binding`, `--storage-binding`, repeatable `--credential`, `--auto-pause`, `--request-file`, `--receipt`). Without `--request-file`, falls back to `profile.defaults.templateID`; **with `--request-file`, the profile default is skipped** so the file or `--template` must supply a template ID. Request files omit `volumeMounts` and dynamic `network.rules` (use `sandbox network set`). |
| `sandbox create-intent --request-file FILE` · `sandbox intent-get` | Submit a scoped create intent or inspect read-only via `--request-file FILE` or `--descriptor DESCRIPTOR` ([create intents](../guides/create-intents.md)). |
| `sandbox get\|list\|delete` | Inspect (`get ID`), filter/paginate (`list --limit --next-token --order --state --filter-template`), or remove (`delete ID`). |
| `sandbox inspect ID [--limit N] [--since TIME]` | Show the last VM exit, OOM evidence and redacted serial tail. `TIME` is RFC3339 or Unix seconds. |
| `sandbox shell ID [--user USER] [--handle FILE] [--detach]` | Open an interactive HTTP PTY. The default session is deleted on exit. `--detach` prints the shell ID and leaves it running. |
| `sandbox connect\|timeout` | Get/resume handle (`connect ID [--seconds N]`; omitted `--seconds` preserves lease) or extend-only lease update (`timeout ID --seconds N`, `1..86400`). |
| `sandbox suspend\|pause\|hibernate\|resume` | Same-ID suspension and resume (`suspend ID --level resident\|hibernate\|remote`; `hibernate ID [--level hibernate\|remote]`). |
| `sandbox volume attach SID VOLUME_ID [--mount-path PATH] [--read-only]` · `sandbox volume detach SID VOLUME_ID` · `sandbox volume list SID` | Manage [live workspace volumes](api.md#live-workspace-volumes) with the management profile. Close files before detaching. |
| `snapshot list\|get\|create\|restore\|delete` | Local full snapshots (`list [--sandbox SID]`, `create SID`, `restore ID [--credential NAME] [--request-file FILE]`, `delete ID`). Restores create a new sandbox and require a fresh `--credential` grant for static routes. |
| `checkpoint publish\|get\|restore\|list\|delete\|gc` | Shared S3 checkpoints (`publish SNAPSHOT_ID`, `get ID --manifest-sha256 HEX [--node ID]`, `restore ID`, `list [--limit N] [--cursor ID]`, `delete ID`, and direct S3 `gc` — see full flags below and [checkpoint API](api.md#shared-full-checkpoints)). |
| `secret create\|update\|list\|get\|delete` | Vault CRUD using `--value-file FILE` or `--value-stdin` (strips one trailing LF/CRLF; returns metadata only; never pass secrets as CLI arguments). |
| `secret rewrap [-o table\|json]` | Reread the controller's [vault keyring](configuration.md#secret-vault-key) and migrate ciphertext to the active key. Requires the management API key. Returns the `rewrapped` count without values or key material. |
| `sandbox network set SID [OPTIONS]` | Replaces workload egress and dynamic rules (`--allow-internet`, `--allow-out`, `--deny-out`, `--rule HOST:HEADER=VALUE`, or `--clear` alone; single-quote `${e2b.secrets.<name>}`). |
| `sandbox step SID STEP [--overwrite]` · `sandbox steps SID` · `sandbox rewind SID STEP` | Capture a named same-ID step checkpoint, list steps with the current generation, or rewind in place ([step checkpoints](api.md#step-checkpoints-and-rewind)). Rewind preserves sandbox ID, access token, and lease. `409` can mean the step exists (pass `--overwrite`), the sandbox is busy, writable volumes are attached, or the read-only volumes no longer match the step. |
| `sandbox batch --file FILE` | Submit one [JSON batch](api.md#batch-sandbox-operations) of `1..64` independent create, rewind, or delete operations (up to `256 KiB`). Use `--file -` for stdin. |
| `sandbox fork-step SID STEP --count N [--rollback-on-error] [--seed S --fixed-clock UNIX]` | Fork `1..64` new sandboxes from a [named step](api.md#fork-from-a-step). Pass both deterministic flags or neither. On failure, `--rollback-on-error` requests cleanup of branches already created. |
| `operation get\|recover --receipt FILE` | Inspect saved receipt (`$XDG_STATE_HOME/cellglen/operations/`) or replay saved `sandbox timeout`, `connect`, `suspend`, `pause`, `hibernate`, `resume` only (refuses create/capture/exec/upload). |

`batch` and `fork-step` use the management API key. Exit `0` means the controller returned a result, **not** that every item succeeded. Inspect `failed` and the individual `results` or `branches` (under `.data` with `-o json`). The CLI caches access tokens privately rather than printing them. Do not resubmit an entire batch to retry one failed item.

If rollback leaves live branches (`500`), `fork-step` exits unsuccessfully, reports the surviving sandbox IDs and saves their private handles. Inspect or delete those sandboxes before retrying.

```sh
cellglen sandbox batch --file batch.json
printf '%s\n' '{"items":[{"op":"create","templateID":"base"}]}' | cellglen sandbox batch --file - -o json
cellglen sandbox fork-step "$SID" s1 --count 4 --rollback-on-error --seed 1 --fixed-clock 0
```

<details>
<summary>Checkpoint subcommand options and receipt coverage</summary>

- **`checkpoint publish`**: `SNAPSHOT_ID [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]`
- **`checkpoint get`**: `CHECKPOINT_ID --manifest-sha256 HEX [--node ID]`
- **`checkpoint restore`**: `CHECKPOINT_ID [--manifest-sha256 HEX] [--template ID] [--node ID] [--timeout N] [--storage-mode none|binding] [--storage-binding ID] [--credential NAME] [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]` (initial restore with `--operation-id` requires `--node`).
- **`checkpoint list`**: `[--limit N] [--cursor CHECKPOINT_ID | --next-token CHECKPOINT_ID]` (`limit` `1..200`, default `50`; requires `checkpointStore` on the controller).
- **`checkpoint delete`**: `CHECKPOINT_ID [--receipt NEW_FILE]` (tombstones an unpinned checkpoint; returns `409` if pinned by an active remote-hibernated sandbox; requires `checkpointStore` on the controller).
- **`checkpoint unpin`**: `CHECKPOINT_ID --sandbox SANDBOX_ID [--node NODE_ID] [--force]` removes one dead owner's pin via the controller. Offline recovery with `--direct-s3` and the store settings below requires `--force`. Verify the host is isolated and the checkpoint is no longer needed for resume.
- **`checkpoint gc`**: `[--config FILE] [--dry-run] [--grace DURATION] [--output table|json] [--endpoint URL] [--bucket NAME] [--region NAME] [--prefix PREFIX] [--credentials-file FILE] [--ca-file FILE] [--allow-insecure-http] [--max-archive-bytes N]` — runs mark-and-sweep directly against S3 without a controller profile or PostgreSQL rows (`--config` reads a controller/node config with `checkpointStore` or a direct checkpoint-store JSON file; `--grace` defaults to `24h` and must be at least `2h` unless `--dry-run` is set; live runs use a conditional 5-minute lease `v1/gc/lease.json` and exit `4` on `gc_lease_held`).
- **Receipts (`--receipt NEW_FILE`)**: supported on mutating `sandbox`, `snapshot`, `checkpoint` (`publish`/`restore`/`delete`), `exec`, `file`, and `node drain`/`ready` commands — not `secret`, `sandbox network set`, step, rewind, batch, fork-step, registry commands, `checkpoint gc`, or local cluster/host commands.

</details>

## Exec and files

Uses the cached handle (or `--handle FILE`); default guest user is `user` (`--user USER` to override). Nonzero/signaled guest exit returns CLI exit `10` (guest code in `remoteExitCode`). Mutating `exec` and `file` commands accept `[--receipt NEW_FILE]`.

- **Local file rules & limits**: `file put` streams a regular non-symlink file; it does not require a private parent or apply the CLI's 1 MiB secret-input limit. File-backed `exec` input still requires a private file in a caller-owned `0700` directory and is capped at 1 MiB. `file get` writes a new `0600` file, up to 64 MiB, and can leave partial output if interrupted.

```sh
if SID=$(cellglen sandbox create --template python --storage-mode none -o json | jq -er '.data.sandboxID'); then
  cellglen exec run "$SID" -- /bin/echo hello
  cellglen sandbox delete "$SID"
fi
```

- `exec run SID [--input FILE | --stdin] [--receipt NEW_FILE] -- PROGRAM [ARG ...]` (literal argv, no implicit shell; `-o raw` or `-o jsonl` only)
- `exec attach SID --pid PID` · `exec stdin SID --pid PID --input FILE [--receipt NEW_FILE]` · `exec kill SID --pid PID [--receipt NEW_FILE]`
- `file get SID REMOTE --out NEW_FILE` (new `0600` file, never overwrites) · `file put SID REMOTE --input FILE [--receipt NEW_FILE]` (in-place)
- `file push SID LOCAL_DIR REMOTE_DIR` · `file pull SID REMOTE_DIR LOCAL_DIR` (bounded tar streams; completed entries may remain after an interrupted transfer)
- `file info|list SID REMOTE` · `file mkdir|remove SID REMOTE [--receipt NEW_FILE]`

## Raw TCP forwarding

`tcp forward SID PORT [--listen ADDR | --stdio] [--handle FILE]` bridges local bytes to a guest port that was opted in with `tcpPorts` at create time (never `49983`). It uses the cached handle (or `--handle FILE`) and the profile's `dataOrigin` (falling back to `managementOrigin`), and sends only the sandbox access token, never the management key.

- **Listener (default `--listen 127.0.0.1:0`)**: prints the bound address to stderr (`-o json` prints it as one envelope on stdout) and opens one tunnel per accepted connection until interrupted.
- **`--stdio`**: bridges stdin/stdout for a single connection; errors go to stderr only.
- **Half-close**: EOF on either side is forwarded as a TCP half-close instead of tearing down the connection.

```sh
ssh -o ProxyCommand="cellglen tcp forward $SID 22 --stdio" user@sandbox
cellglen tcp forward "$SID" 5432 --listen 127.0.0.1:15432
```

For a TLS-first client, `cellglen tcp endpoint "$SID" --port 6379 --ttl-seconds 60` uses the management profile to mint a [native TLS endpoint](api.md#native-tls-endpoints). Use `-o json` for connection details. Treat the hostname as a credential, not a permanent address.

## Connection profile, output modes, and exit codes

Config resolution: `--config FILE` → `CELLGLEN_CONFIG` → `$XDG_CONFIG_HOME/cellglen/config.json` (`~/.config/cellglen/config.json`). Profile: `--profile` → `CELLGLEN_PROFILE` → `currentProfile`. Profiles hold `clusterId`, `managementOrigin`, `dataOrigin`, `caFile`, `managementKeyFile`, and optional `operatorTLS.{certFile,keyFile}`. API/data clients never follow redirects or use proxy env vars (`artifacts fetch` is separate).

<a id="output-modes-and-exit-codes"></a>

| Exit code | Meaning |
| --- | --- |
| `0` | Success — also returned for `202` continuations and `intent-get` HTTP `200` responses in `pending`, `failed`, or `unknown` state (always inspect `acceptance`/`state` or `.httpStatus`). |
| `1` | Local/internal error (server may already have acted). |
| `2` | Usage, argument, profile, or input-file error (also non-root live `up`). |
| `3` | Authorization failure or root required. |
| `4` | Resource not found, `gc_lease_held` on `checkpoint gc`, or `upgrade_blocked` on `upgrade preflight`. |
| `5` | Definite refusal or conflict. |
| `6` | Operation outcome unresolved — inspect original identity/receipt. |
| `7` | Unsupported command or capability. |
| `8` | Observation unavailable, server error (including incomplete `fork-step` rollback), or post-exit stream presentation error. |
| `10` | Observed nonzero or signal-terminated guest process. |
| `130` | Interrupted execution (note: interrupting `node drain --wait` after commit does **not** undo the drain — inspect the saved `actionId` via `node action`). |

API commands with `-o json` emit `schemaVersion`, `command`, `status`, plus `cliOperationId`, `httpStatus`, `receipt`, `handle`, `data`, and `error` when applicable (diagnostics write to stderr).

For a structured refusal, `error.code` identifies the CLI failure. Inspect `error.serverCode` and `error.message` for safe controller details when available. Error bodies are not printed verbatim.
