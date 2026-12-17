# CellGlen CLI

`cellglen` provisions hosts, runs controller/worker/gateway daemons, and manages sandboxes. Install from a verified v0.1.0 release archive or build locally (`go build -o ./bin/ ./cmd/cellglen ./cmd/cellglen-envd ./cmd/vmm-helper`). Run `cellglen <group> --help` (or `--help-advanced`) for exact flags.

## Grammar, output, and cached handles

- **Global flags**: `--config FILE`, `--profile NAME`, and `-o table|json|raw|jsonl` can appear before or after ordinary subcommands; put guest command arguments after `--` (foreground `serve` roles take `-config FILE`). Output defaults to `table` (`raw` for `exec run`, `exec attach`, and `diagnostics metrics`).
- **Cached handles**: `create`, `connect`, `resume`, `snapshot restore`, and `checkpoint restore` write `0600` handles into `$XDG_STATE_HOME/cellglen/handles/` (fallback `~/.local/state/cellglen/handles/`). `exec` and `file` use cached handles unless `--handle FILE` is passed; `sandbox delete` clears them.

```sh
cellglen sandbox list -o json
cellglen --config /private/config.json template list
```

## Bootstrap, cluster, host, and service commands

Operate on local files, PostgreSQL, or systemd (no remote client profile required). Host/service writes require root; preview supported changes with `--dry-run`.

<a id="version-guided-bootstrap-up-daemon-roles-serve-artifacts-and-init"></a>

### Bootstrap and foreground services

| Command | Behavior |
| --- | --- |
| `version` | Print compiled build identity offline (no profile loaded). |
| `up [--dir ABS_DIR] [--user USER] [--preset base\|python\|node] [--listen HOST:PORT] [--enable-disk-quota] [--with-s3fs] [--dry-run]` | Guided single-host install (`artifacts fetch` → `init` → `host setup` → `doctor` → `template build` → `service start`). Live run requires root + non-root `--user`; defaults `127.0.0.1:8443`, `base`. |
| `serve controller\|node-agent\|gateway -config FILE` | Run daemon in foreground (`--version` prints offline build info; controller supports `--publish-config --expected-revision N`). |
| `artifacts fetch [--out ABS_DIR] [--artifacts-file FILE] [--dry-run]` | Download and SHA-256 verify pinned Firecracker + guest kernel into `/opt/cellglen` (honors proxy env vars). |
| `init --dir ABS_DIR [OPTIONS]` | Initialize private single-host deployment (`policy.sqlite`, `defaultStorageMode: "none"`, TLS, client profile); refuses nonempty dir. |

<details>
<summary>cellglen init options</summary>

| Area | Options |
| --- | --- |
| Listener & identity | `--listen` (`127.0.0.1:8443`), `--cluster-id`, `--controller-identity`, `--profile-name`, `--tls-host` (repeatable), `--cert-days`, `--set-default-profile` |
| Template & capacity | `--template-id`, `--template-dir`, `--vcpus`, `--memory-mb`, `--disk-mb`, `--max-instances`, `--max-snapshots`, `--memory-pool-mb` |
| Host | `--bin-dir`, `--firecracker`, `--kernel`, `--helper`, `--node-uid`, `--uid-base`, `--slots`, `--vmm-state-dir`, `--cgroup-root`, `--cpu-quota-us`, `--cpu-period-us`, `--cpu-weight`, `--systemd-stop-timeout` |
| Network & audit | `--port-min` (`6000`), `--port-max` (`6999`), `--control-address` (repeatable), `--egress-audit-group`, `--egress-audit-rate` |
| Disk quotas | `--enable-disk-quota`, `--disk-pool-gb`, `--disk-headroom-gb`, `--disk-recovery-gb`, `--disk-cache-gb`, `--disk-inode-pool`, `--disk-max-sandbox-inodes` |

</details>

<a id="multi-machine-cluster-provisioning--day-2-lifecycle-cellglen-cluster"></a>

### Cluster provisioning and maintenance

Role bundles are unsigned `0600` archives containing CA-signed leaf certs/keys (no CA private keys) — transfer privately. Commands taking `--advertise HOST:PORT` default `--listen` to `0.0.0.0:PORT` (explicit listen port must match).

| Command | Behavior |
| --- | --- |
| `cluster init --dir ABS_DIR --advertise HOST:PORT --postgres-dsn-file ABS_FILE [OPTIONS]` | Initialize primary controller, role/public CAs, vault key, and operator profile (see complete flags below). |
| `cluster controller-bundle --cluster-dir ABS_DIR --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]` | Bundle a replica with its own leaf cert + primary's `data/secrets.key` (see complete flags below). |
| `cluster node-bundle --cluster-dir ABS_DIR --node-id ID --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]` | Bundle a KVM worker and update local `controller.json` (target `--node-uid`, default `1000`, plus complete [`--control-address`](configuration.md#firecracker-vmm-jail-etccellglenvmm-helperjson) inventory; publish separately). |
| `cluster gateway-bundle --cluster-dir ABS_DIR --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]` | Bundle a standalone `data-gateway` (auto-reads node incarnations from PG or pass `--node-incarnation ID=INC`; `pending-<id>` cannot route live traffic). |
| `cluster join --bundle FILE --dir ABS_DIR [--dry-run] [--update [--replace-secrets-key]]` | Install or update a replica, worker, or gateway (preview with `--update --dry-run`; see update trust & vault-key rules below). |
| `cluster status --dir ABS_DIR` | Show published PG revision, node/policy state, and drift vs. local `controller.json`. |
| `cluster publish --dir ABS_DIR [--expected-revision N] [--force-offline-node ID]... [--dry-run]` | Publish local `controller.json` to PG (`--force-offline-node` accepts repeatable or comma-separated IDs for permanently offline drained nodes only; does not clean old host). |
| `cluster node-remove --cluster-dir ABS_DIR --node-id ID [--publish [--expected-revision N] [--force-offline]] [--dry-run]` | Remove a worker (refuses last node with `cannot_remove_last_node`; `--publish` writes PG before local JSON; `--force-offline` requires `--publish` and prior drain). |
| `cluster renew-certs --dir ABS_DIR [--cert-days N] [--dry-run]` | Renew local/primary leaf certs (`1..3650` days, default `365`, bounded by CA); restart service to load. |
| `cluster rotate-api-key --dir ABS_DIR [--revoke-previous] [--dry-run]` | Write new `client/api-key` + move old digest to `previousApiKeySha256`; rerun with `--revoke-previous` after client migration. |

<details>
<summary>Complete cluster init / bundle flags and cluster join --update checks</summary>

| Command | Complete option list |
| --- | --- |
| `cluster init` | `--cluster-id`, `--listen`, `--postgres-schema`, `--pg-tls-policy strict\|verify-ca\|insecure` (default `strict`), `--bin-dir`, `--controller-uid`, `--controller-identity`, `--gateway-identity`, `--template-id`, `--vcpus`, `--memory-mb`, `--disk-mb`, `--tls-host` (repeatable), `--cert-days`, `--systemd-stop-timeout`, `--set-default-profile`, `--dry-run` |
| `cluster controller-bundle` | `--listen`, `--controller-dir`, `--controller-uid`, `--bin-dir`, `--postgres-dsn-file`, `--tls-host` (repeatable), `--cert-days` |
| `cluster gateway-bundle` | `--listen`, `--gateway-dir`, `--gateway-uid`, `--bin-dir`, `--tls-host` (repeatable), `--cert-days`, `--node-incarnation ID=INC` (repeatable) |
| `cluster node-bundle` | Target: `--listen`, `--node-dir`, `--node-uid`, `--bin-dir`, `--tls-host` (repeatable), `--cert-days` · Template/capacity: `--template-id`, `--memory-pool-mb`, `--max-instances`, `--max-snapshots` · Host: `--firecracker`, `--kernel`, `--helper`, `--uid-base`, `--slots`, `--vmm-state-dir`, `--cgroup-root`, `--cpu-quota-us`, `--cpu-period-us`, `--cpu-weight` · Network/audit: `--port-min` (`6000`), `--port-max` (`6999`), `--control-address` (repeatable), `--egress-audit-group`, `--egress-audit-rate` · Quotas: `--enable-disk-quota`, `--disk-pool-gb`, `--disk-headroom-gb`, `--disk-recovery-gb`, `--disk-cache-gb`, `--disk-inode-pool`, `--disk-max-sandbox-inodes` |

- **`cluster join --update` checks**: Incoming `tls/cluster-ca.crt` must be a subset of the installed Cluster Role CA. For gateways, independently verify the public CA and client trust (join validates the leaf only against incoming `tls/public-ca.crt`). `--update` replaces bundle-managed config — preview the update plan with `--update --dry-run` (reports filenames and actions, not config contents) and compare the **incoming bundle configuration** against your deployed backup to retain host-specific settings. For replicas, review `secretsKeyAction` (`installed`/`unchanged`/`replaced`; `--replace-secrets-key` never re-encrypts vault records).

</details>

<a id="multi-role-host-setup-diagnostics-and-systemd-services"></a>

### Host setup, diagnostics, and systemd

| Command | Behavior |
| --- | --- |
| `host setup --dir DEPLOY_DIR [--install-systemd] [--sudoers-file PATH] [--skip-sudoers] [--replace] [--dry-run]` | Provision VMM state mount, cgroups, scoped `vmm-helper` sudo rule (`!fqdn, !syslog, !pam_session, !use_pty`), host-wide `/etc/sudo.conf` (`Set probe_interfaces false`, skipped with `--skip-sudoers`), helper policy, and systemd unit (skips KVM on controllers/gateways). |
| `host policy-apply --file FILE [--initial] [--dry-run]` | Validate and atomically install `/etc/cellglen/vmm-helper.json` (root + drained slots required). |
| `doctor [--dir DEPLOY_DIR] [--helper FILE] [--helper-config FILE] [--firecracker FILE] [--kernel FILE] [--envd FILE]` | Role-specific host checks without changing deployment state (brief temp FS probe files; checks `CELLGLEN_SECRETS_KEY_FILE` or `dataDir/secrets.key` — [vault key](configuration.md#secret-vault-key)). |
| `service status [--name UNIT]` · `service start [--name UNIT] [--enable] [--dry-run]` · `service stop\|restart [--name UNIT] [--dry-run]` · `service logs [--name UNIT] [-n LINES] [-f] [--dry-run]` | Manage installed `cellglen-{local,controller,node-agent,data-gateway}.service` (`logs` defaults `-n 100`, `-f` follows in table mode; pass `--name` if multiple units or custom renderer units exist). |
| `template build --out ABS_DIR [--preset base\|python\|node \| --image IMAGE] [--id ID] [--with-s3fs] [--rootfs FILE] [--helper FILE] [--envd FILE] [--source DIR] [--slot N] [--port N] [--vcpus N] [--memory N] [--disk-size-mib N] [--group NAME] [--dry-run]` | Build a pristine Firecracker template using a free slot (preset builds fetch images/packages; register in node catalog before use). |

## Configuration checks, node admin, and diagnostics

| Command | Behavior |
| --- | --- |
| `config check` | Validate selected client profile offline. Add `--local --controller FILE`, or `--controller FILE --node FILE [--node FILE ...] [--gateway FILE] [--allow-example-placeholders]` for [deployment JSON checks](configuration.md#offline-json-and-consistency-checks). |
| `template list` | Read observed template catalog (`GET /v1/templates`). |
| `node list` · `node sandboxes ID` · `node policy get ID` · `node action ACTION_ID` | Inspect nodes, per-node sandboxes, desired policy, or durable CAS policy action (controller-role mTLS). |
| `node drain ID [--wait [--wait-timeout DURATION]] [--reason TEXT] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]` | CAS drain (omit all 4 CAS flags to auto-read current revision; `--wait-timeout` requires `--wait`, default `5m`, `50ms`–`24h`; wait failure never undoes drain). |
| `node ready ID [--reason TEXT] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]` | CAS re-enable (`--reason` recorded locally; inspect uncertain exit `6` via `node action`). |
| `diagnostics node ID` · `diagnostics sandbox ID [--limit N --cursor C]` · `diagnostics operations\|backlog --node ID [--limit N --cursor C]` · `diagnostics operation --node ID --key KEY` · `diagnostics metrics --node ID` | Read-only diagnostics (`X-API-KEY`; see [HTTP diagnostics limits](api.md#diagnostics)). |
| `egress audit SID [--limit N --cursor C]` | Inspect one page of NFLOG + broker audit events (`-o json` for counters; missing records never prove absence of traffic). |

## Sandbox, snapshot, checkpoint, and secret commands

| Command | Behavior |
| --- | --- |
| `sandbox create [--template ID] [--storage-mode none\|binding] [--storage-binding ID] [--credential NAME] [--request-file FILE] [--receipt NEW_FILE]` | Non-idempotent `POST /v2/sandboxes` (template from `--template`, request file, or `profile.defaults.templateID`; repeatable `--credential` cannot mix with E2B selectors). Request file accepts `templateID`, `storageMode`, `storageBindingID`, `timeout`, `metadata`, `envVars`, `allow_internet_access`, `network`, `egress` — **not** `volumeMounts`, lifecycle overrides, or `network.rules` (use `sandbox network set`). |
| `sandbox create-intent --request-file FILE [--receipt NEW_FILE]` · `sandbox intent-get (--request-file FILE \| --descriptor DESCRIPTOR)` | Submit a scoped create intent or inspect its outcome read-only without resubmitting. |
| `sandbox get ID` · `sandbox list [--limit N --next-token TOKEN --order asc\|desc --state STATES --filter-template ID]` · `sandbox delete ID [--receipt NEW_FILE]` | Inspect, list, or delete sandboxes. |
| `sandbox connect ID [--seconds N] [--receipt NEW_FILE]` · `sandbox timeout ID --seconds N [--receipt NEW_FILE]` | Get handle (resumes suspended sandboxes; omitted `--seconds` preserves lease) or extend-only lease update (`1..86400`, capped by `maxTimeoutSeconds`). |
| `sandbox suspend ID --level resident\|hibernate\|remote [--receipt NEW_FILE]` · `sandbox pause ID [--receipt NEW_FILE]` · `sandbox hibernate ID [--level hibernate\|remote] [--receipt NEW_FILE]` · `sandbox resume ID [--receipt NEW_FILE]` | Same-ID suspension and resume (`suspend` requires `--level`). |
| `snapshot list [--sandbox SID] [--limit N] [--next-token TOKEN]` · `snapshot get ID` · `snapshot create SID [--receipt NEW_FILE]` · `snapshot restore ID [--credential NAME] [--request-file FILE] [--receipt NEW_FILE]` · `snapshot delete ID [--receipt NEW_FILE]` | Local full snapshots (`restore` creates a new sandbox and requires a fresh `--credential` grant for static routes). |
| `checkpoint publish SNAPSHOT_ID [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]` · `checkpoint get CHECKPOINT_ID --manifest-sha256 HEX [--node ID]` · `checkpoint restore CHECKPOINT_ID [--manifest-sha256 HEX] [--template ID] [--node ID] [--timeout N] [--storage-mode none\|binding] [--storage-binding ID] [--credential NAME] [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]` | Shared S3 checkpoints (initial restore with `--operation-id` requires `--node`; distinguish `201` vs. `202` continuation — [checkpoint API](api.md#shared-full-checkpoints)). |
| `secret create NAME (--value-file FILE \| --value-stdin) [--metadata K=V]...` · `secret update ID_OR_NAME (--value-file FILE \| --value-stdin) [--metadata K=V]...` · `secret list [--limit N --next-token TOKEN]` · `secret get\|delete ID_OR_NAME` | Vault CRUD (returns metadata only; strips one trailing LF/CRLF; never pass secrets as CLI arguments). |
| `sandbox network set SID [--allow-internet] [--allow-out DEST]... [--deny-out DEST]... [--rule HOST:HEADER=VALUE]... [--clear]` | Replaces workload egress + dynamic rules (`--clear` must be used by itself; single-quote `${e2b.secrets.<name>}`; reapply after vault update). |
| `operation get --receipt FILE` · `operation recover --receipt FILE` | Inspect saved receipt (`$XDG_STATE_HOME/cellglen/operations/`) or replay saved `sandbox timeout`, `connect`, `suspend`, `pause`, `hibernate`, `resume` only (refuses create/capture/exec/upload). Receipts apply to mutating sandbox, snapshot, checkpoint, exec, file, and node drain/ready commands — not `secret`, `sandbox network set`, or local cluster/host commands. |

## Exec and files

Uses the cached handle (or `--handle FILE`); default guest user is `user` (`--user USER` to override). Nonzero/signaled guest exit returns CLI exit `10` (guest code in `remoteExitCode`). Mutating `exec` and `file` commands accept `[--receipt NEW_FILE]`.

```sh
if SID=$(cellglen sandbox create --template python --storage-mode none -o json | jq -er '.data.sandboxID'); then
  cellglen exec run "$SID" -- /bin/echo hello
  cellglen sandbox delete "$SID"
fi
```

- `exec run SID [--input FILE | --stdin] [--receipt NEW_FILE] -- PROGRAM [ARG ...]` (literal argv, no implicit shell; `-o raw` or `-o jsonl` only)
- `exec attach SID --pid PID` · `exec stdin SID --pid PID --input FILE [--receipt NEW_FILE]` · `exec kill SID --pid PID [--receipt NEW_FILE]`
- `file get SID REMOTE --out NEW_FILE` (new `0600` file, never overwrites) · `file put SID REMOTE --input FILE [--receipt NEW_FILE]` (in-place)
- `file info|list SID REMOTE` · `file mkdir|remove SID REMOTE [--receipt NEW_FILE]`

## Connection profile, output modes, and exit codes

Config resolution: `--config FILE` → `CELLGLEN_CONFIG` → `$XDG_CONFIG_HOME/cellglen/config.json` (`~/.config/cellglen/config.json`). Profile: `--profile` → `CELLGLEN_PROFILE` → `currentProfile`. Profiles hold `clusterId`, `managementOrigin`, `dataOrigin`, `caFile`, `managementKeyFile`, and optional `operatorTLS.{certFile,keyFile}`. API/data clients never follow redirects or use proxy env vars (`artifacts fetch` is separate).

<a id="output-modes-and-exit-codes"></a>

| Exit code | Meaning |
| --- | --- |
| `0` | Success (or recognized `202` continuation — inspect before treating as complete). |
| `1` | Local/internal error (server may already have acted). |
| `2` | Usage, argument, profile, or input-file error (also non-root live `up`). |
| `3` | Authorization failure or root required. |
| `4` | Resource not found. |
| `5` | Definite refusal or conflict. |
| `6` | Operation outcome unresolved — inspect original identity/receipt. |
| `7` | Unsupported command or capability. |
| `8` | Observation unavailable or post-exit stream presentation error. |
| `10` | Observed nonzero or signal-terminated guest process. |
| `130` | Interrupted before effect dispatch. |

API commands with `-o json` emit `schemaVersion`, `command`, `status`, plus `cliOperationId`, `httpStatus`, `receipt`, `handle`, `data`, and `error` when applicable (diagnostics write to stderr).
