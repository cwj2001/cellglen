# CellGlen CLI

`cellglen` is one of CellGlen's **3 clean binaries** (`cellglen`, `vmm-helper`, `cellglen-envd`), covering guided 60-second single-host bootstrap (`up`), foreground daemon roles (`serve controller|node-agent|gateway`), multi-machine cluster mTLS bundling and day-2 topology changes, host provisioning, systemd service management, diagnostics, fast preset template builds, node maintenance, checkpoints, egress & broker audit, and sandbox lifecycle/data operations.

Build with `go build ./cmd/cellglen ./cmd/cellglen-envd ./cmd/vmm-helper` or install from a verified release archive via `scripts/install.sh`. Ordinary API, read, and diagnostics commands run **unprivileged** and never invoke `sudo`, start daemons, or touch host networking. Explicit host-mutating commands (`up`, `host setup`, `host policy-apply`, `service start|stop|restart`) support `--dry-run` unprivileged and require root (`sudo cellglen ...`) when applying changes.

## Command grammar, help, and ergonomics

Global flags (`--config FILE`, `--profile NAME`, `-o table|json|raw|jsonl`) may appear **before or after** the subcommand—parsing stops strictly at `--` so guest command flags (for example `cellglen exec run "$SID" -- sh -c 'echo -o'`) are never intercepted:

```sh
cellglen sandbox list -o json
cellglen --config /private/config.json template list
cellglen exec run "$SID" -- uname -a
```

- **Categorized help**: `cellglen --help` shows the primary `kubectl`-style overview (`Setup & Cluster`, `Sandboxes & Templates`, `Operations & Diagnostics`, `Global Flags`). Run `cellglen <group> --help` for concise per-group usage and examples across all command groups, or `--help-advanced` / `<group> --help-advanced` for low-level tuning and protocol flags (all advanced flags remain 100% invocation-compatible).
- **Aligned human tables & smart output defaults**: `-o table` renders aligned columns (`text/tabwriter`) for `sandbox list`, `sandbox get`, `template list`, `node list`, `egress audit`, `cluster status`, `doctor`, and `service status`. When `-o` is omitted, `exec run`, `exec attach`, and `diagnostics metrics` default cleanly to `raw` (explicit `-o jsonl` / `-o table` / `-o json` retain their exact contracts).
- **Automatic private `0600` handle cache**: `sandbox create`, `sandbox connect`, `sandbox resume`, `snapshot restore`, and `checkpoint restore` automatically cache the sandbox handle in `$XDG_STATE_HOME/cellglen/handles/<sid>.json` (fallback `~/.local/state/cellglen/handles/<sid>.json`, mode `0600` inside a `0700` directory). `exec` and `file` subcommands auto-resolve this cached handle when `--handle` is omitted (explicit `--handle FILE` overrides), and `sandbox delete <sid>` removes the cached handle cleanly.
- **Actionable secret-free hints**: invalid flags and private-file permission errors print concise recovery hints (`chmod 0700` / `chmod 0600`) to stderr while keeping JSON `error.code` values and exit codes stable and never echoing secrets.

## Bootstrap, cluster, host, and service commands

These commands operate locally on host files, bundles, PostgreSQL cluster policy, or systemd (no remote server profile required):

### Version, guided bootstrap (`up`), daemon roles (`serve`), artifacts, and init

- `version`, `--help`, `--help-advanced`, `<group> --help`, `<group> --help-advanced`: offline; reads no profile or credentials.
- `up [--dir ABS_DIR] [--user USERNAME] [--preset base|python|node] [--listen HOST:PORT] [--enable-disk-quota] [--with-s3fs] [--dry-run]`: guided 60-second single-host bootstrap executing six idempotent steps (`artifacts fetch` → `init` → `host setup` → `doctor` → `template build` → `service start --enable`). `--dry-run` runs unprivileged; live execution requires `sudo cellglen up --user "$USER" ...` and always refuses `root` as the service user.
- `serve controller|node-agent|gateway -config FILE [--version] [--publish-config --expected-revision N]`: runs a foreground CellGlen daemon role (used by `systemd` units and direct foreground supervision; handles `SIGINT`/`SIGTERM` cleanly). `--publish-config` and `--expected-revision` apply to `serve controller` only.
- `artifacts fetch [--out ABS_DIR] [--artifacts-file FILE] [--dry-run]`: downloads (honoring `HTTPS_PROXY`/`HTTP_PROXY`) and SHA-256 verifies pinned Firecracker `v1.17.0` (`0755`) and FUSE-capable `vmlinux` (`0644`) into `ABS_DIR` (default `/opt/cellglen`), skipping already-verified files. `--dry-run` prints planned URLs, target paths, and digests without network calls or writes.
- `init --dir ABS_PATH [--listen HOST:PORT --template-id ID --enable-disk-quota --set-default-profile ...]`: generates a complete, private, zero-PostgreSQL, zero-MinIO single-host local deployment (`config/sandboxd.json` with `"defaultStorageMode": "none"`, `config/vmm-helper.json`, `config/cellglen-local.service`, local TLS PKI, and `client/{config.json,api-key}`). Refuses non-empty targets. Pass `--set-default-profile` to safely write/update `~/.config/cellglen/config.json` (`0600` inside `0700`, refusing symlinks) with this profile active so subsequent `cellglen` commands need no `--config` flag.

### Multi-machine cluster provisioning & day-2 lifecycle (`cellglen cluster`)

CA private keys stay strictly `0600` in `<cluster-dir>/tls/` on the controller host and **never** enter node, gateway, or controller-replica bundles:

- `cluster init --dir ABS_DIR --advertise HOST:PORT --postgres-dsn-file ABS_FILE [OPTIONS]`: initializes a multi-node controller directory (`config/controller.json` with `"defaultStorageMode": "none"`, `config/cellglen-controller.service`, Public CA `tls/public-ca.{crt,key}` for `data-gateway`, Cluster Role CA `tls/cluster-ca.{crt,key}`, Controller TLS cert/key `tls/controller.{crt,key}` signed by the Cluster Role CA, the private `0600` vault key `data/secrets.key`, and `client/{config.json,api-key,ca.crt,operator.crt,operator.key}` with the combined CA bundle and operator mTLS identity).
  - Primary options: `--cluster-id cellglen`, `--listen 0.0.0.0:8443`, `--postgres-schema NAME`, `--pg-tls-policy strict|verify-ca|insecure` (default `strict`; sets optional `postgresTlsPolicy` in `controller.json` when non-default), `--template-id base`, `--vcpus 1`, `--memory-mb 512`, `--disk-mb 1024`, `--set-default-profile`, `--tls-host HOST` (repeatable), `--dry-run`.
  - Advanced options (`cluster --help-advanced`): `--bin-dir /usr/local/bin`, `--controller-uid N`, `--controller-identity controller-management`, `--gateway-identity gateway-data`, `--cert-days 365`, `--systemd-stop-timeout 31`.
- `cluster controller-bundle --cluster-dir ABS_DIR --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]`: signs a fresh per-replica Controller mTLS cert (`tls/controller.{crt,key}`, CN=`controllerIdentity`, `ServerAuth`+`ClientAuth` EKU, SANs from `--advertise`/`--listen`/`--tls-host`) using the Cluster Role CA, copies `tls/cluster-ca.crt` + `tls/public-ca.crt` + replica `config/controller.json` (preserving cluster identity, `apiKeySha256`, `postgresSchema`, `postgresTlsPolicy`, `defaultStorageMode`, `nodes`, and `maxSnapshots`) + hardened `config/cellglen-controller.service`, and packs a deterministic `0600` `.tar.gz` bundle with **zero CA private keys**. Includes the primary's `data/secrets.key`. If the primary is uninitialized and the key is missing, it provisions one; on an initialized primary, restore the original key from backup. Worker and gateway bundles never include the vault key.
  - Options: `--listen 0.0.0.0:<adv-port>`, `--controller-dir /srv/cellglen-controller`, `--controller-uid N`, `--bin-dir /usr/local/bin`, `--postgres-dsn-file ABS_FILE`, `--tls-host HOST` (repeatable), `--cert-days N`.
- `cluster node-bundle --cluster-dir ABS_DIR --node-id ID --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]`: signs the worker node's Cluster CA leaf certificate, atomically upserts the node into `<cluster-dir>/config/controller.json`, and packs a `0600` `.tar.gz` bundle containing `bundle-manifest.json`, `tls/{cluster-ca.crt,node.crt,node.key}`, and `config/{node-agent.json,vmm-helper.json,cellglen-node-agent.service}` (zero CA private keys).
  - Primary options: `--listen 0.0.0.0:9443`, `--node-dir /srv/cellglen-node`, `--node-uid 1000`, `--template-id ID`, `--memory-pool-mb 4096`, `--enable-disk-quota`, `--max-instances 16`, `--max-snapshots 32`, `--control-address IP` (repeatable), `--tls-host HOST` (repeatable).
  - Advanced options (`cluster --help-advanced`): `--bin-dir /usr/local/bin`, `--firecracker /opt/cellglen/firecracker`, `--kernel /opt/cellglen/vmlinux`, `--helper <bin-dir>/vmm-helper`, `--uid-base 2000000`, `--slots 64`, `--vmm-state-dir /var/lib/cellglen-vmm`, `--cgroup-root /sys/fs/cgroup/cellglen-workload`, `--cpu-quota-us N`, `--cpu-period-us 100000`, `--cpu-weight 100`, `--disk-pool-gb 20`, `--disk-headroom-gb 4`, `--disk-recovery-gb 2`, `--disk-cache-gb 8`, `--disk-inode-pool 200000`, `--disk-max-sandbox-inodes 65536`, `--port-min 24000`, `--port-max 24199`, `--egress-audit-group 42`, `--egress-audit-rate 100`, `--cert-days N`.
- `cluster gateway-bundle --cluster-dir ABS_DIR --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]`: requires at least one registered node; signs the gateway's public cert (Public CA) and data-role mTLS client cert (Cluster CA), generates `config/data-gateway.json` and `config/cellglen-data-gateway.service`, and packs a `0600` `.tar.gz` bundle.
  - Options: `--listen 0.0.0.0:8444`, `--gateway-dir /srv/cellglen-gateway`, `--gateway-uid N`, `--bin-dir /usr/local/bin`, `--tls-host HOST` (repeatable), `--node-incarnation NODE_ID=INC` (repeatable), `--cert-days N`.
  - **Auto-incarnation**: when `--node-incarnation` is omitted for a node, `gateway-bundle` opportunistically reads registered live incarnations from PostgreSQL (if `postgresDsnFile` is readable locally), falling back to fail-closed `pending-<id>` with a warning only for unregistered nodes.
- `cluster join --bundle FILE --dir ABS_DIR [--dry-run] [--update [--replace-secrets-key]]`: validates and extracts worker, gateway, or controller replica bundles, rewrites internal paths and systemd `ExecStart=` for a different `--dir`, and self-checks the installed files. Updates require an existing Cluster Role CA file and may include only CA certificates already trusted by that target. Fresh controller joins install `data/secrets.key`. Updates report `secretsKeyAction` as `installed`, `unchanged`, or `replaced`; applying a replacement requires `--replace-secrets-key` and does not re-encrypt existing records. Both primary and replica hosts must run a CLI that supports `data/secrets.key` in controller bundles. Regenerate older bundles that omit the key with the current `cluster controller-bundle`.
- `cluster status --dir ABS_DIR`: loads `<dir>/config/controller.json`, opens PostgreSQL policy storage read-only, and displays the published configuration revision, registered `cluster_nodes` (ID, address, state, incarnation, max instances), `node_policy` versions, and any drift between `controller.json` and PostgreSQL (`-o table|json`).
- `cluster publish --dir ABS_DIR [--expected-revision N] [--dry-run]`: publishes `<dir>/config/controller.json` to PostgreSQL via `server.PublishConfiguration`—eliminating manual `serve controller --publish-config` flags. When `--expected-revision` is omitted, automatically reads the current published revision from PostgreSQL. `--dry-run` prints the current revision and node add/remove diff without mutating PostgreSQL.
- `cluster node-remove --cluster-dir ABS_DIR --node-id ID [--publish] [--expected-revision N] [--dry-run]`: removes a worker node cleanly from `<cluster-dir>/config/controller.json` (refuses removing the last remaining node with `cannot_remove_last_node`). When `--publish` is set, publishes the candidate removal to PostgreSQL **before** rewriting `controller.json`—if the node still owns running sandboxes, `controller.json` stays untouched and `cellglen` prints an actionable hint to run `cellglen node drain <id>` and wait for active sandboxes to finish before retrying.

### Multi-role host setup, diagnostics, and systemd services

- `host setup --dir DEPLOY_DIR [--dry-run] [--install-systemd] [--sudoers-file PATH] [--skip-sudoers] [--replace]`: auto-detects the deployment role from `DEPLOY_DIR/config/`:
  - **`local` (`sandboxd.json`) or `node-agent` (`node-agent.json`)**: idempotently sets `fs.protected_hardlinks=1`, provisions the root-owned `0711` `nosuid,noexec` bind mount for `stateDir`, delegates `cgroupRoot` (`+cpu` and finite `cpu.max`), writes `/etc/sudoers.d/cellglen` (`0440`, validated with `visudo -cf`, granting `NOPASSWD` **only** to `vmm-helper` — never `cellglen`), publishes `/etc/cellglen/vmm-helper.json` atomically in-process as root, and (with `--install-systemd`) installs the role's systemd unit and runs `systemctl daemon-reload`.
  - **`controller` (`controller.json`) or `data-gateway` (`data-gateway.json`)**: skips KVM/cgroup/sudoers/helper-policy steps and installs the hardened systemd unit cleanly when `--install-systemd` is passed.
  - Always preview with `--dry-run` first; without `--dry-run`, refuses non-root execution (exit `3`).
- `host policy-apply --file FILE [--initial] [--dry-run]`: validates `FILE` locally with `firecracker.DecodeJailConfig`, then applies it atomically in-process as root (`UID 0 / EUID 0`, requires drained slots).
- `doctor [--dir DEPLOY_DIR] [--helper FILE] [--helper-config FILE] [--firecracker FILE] [--kernel FILE] [--envd FILE]`: unprivileged read-only readiness check, auto-detecting `local`, `node-agent`, `controller`, or `data-gateway` from `--dir` (refusing ambiguous multi-role directories explicitly):
  - On KVM hosts (`local`, `node-agent`, or no `--dir`): checks `/dev/kvm`, `nft`, `fs.protected_hardlinks`, `reflink` support (emits non-fatal `warn` on non-CoW filesystems such as Ubuntu `ext4` where sparse copy fallback succeeds, recommending XFS `reflink=1` or btrfs for instant clones), `vmm-helper` + `/etc/cellglen/vmm-helper.json`, `nosuid,noexec` `stateDir`, delegated cgroup v2 (`+cpu`, finite `cpu.max`, node UID ownership), pinned Firecracker/`vmlinux`/`cellglen-envd`, configured `egressBroker` secret/CA file permissions, offline `deploymentcheck`, and a non-fatal **`host_forward_policy`** warning check detecting host `FORWARD DROP` / Docker `docker0` interference.
  - On `controller` dirs: skips KVM/reflink/vmm checks and validates `controller.json`, TLS files, the private `0700` `dataDir`, and `postgresDsnFile`. It warns when `postgresTlsPolicy` is `insecure`. **`secrets_vault_key`** validates the effective key: `CELLGLEN_SECRETS_KEY_FILE` when set, otherwise `dataDir/secrets.key`. Set the same override in the systemd service if you use one. A missing override or a missing key on a joined or PostgreSQL-bound controller fails; an unbound primary without an override only warns.
  - On `data-gateway` dirs: skips KVM/reflink/vmm checks and validates `data-gateway.json` + TLS files.
  - Exits `0` when all required checks pass (warnings do not fail exit code) and `1` with actionable fix steps otherwise.
- `service status|start|stop|restart|logs`: thin wrapper over standard Linux `systemctl` and `journalctl`. Auto-detects a single installed unit in `/etc/systemd/system/` among `cellglen-{local,controller,node-agent,data-gateway}.service` and refuses ambiguity if more than one is installed (pass `--name local|controller|node-agent|data-gateway|<unit>.service`):
  - `service status [--name UNIT]` (unprivileged; `-o table|json`; reports `ActiveState`, `SubState`, `MainPID`, `ActiveEnterTimestamp`, `UnitFileState`, `LoadState`).
  - `service start [--name UNIT] [--enable] [--dry-run]` (`--enable` runs `systemctl enable --now`; root required unless `--dry-run`; verifies `ActiveState=active`).
  - `service stop [--name UNIT] [--dry-run]` (root required unless `--dry-run`).
  - `service restart [--name UNIT] [--dry-run]` (root required unless `--dry-run`; verifies `ActiveState=active`).
  - `service logs [--name UNIT] [-n LINES] [-f] [--dry-run]` (`-n` default `100`, range `1..10000`; `-f` follows logs in `table` mode).
- `template build --out ABS_DIR [--preset base|python|node | --image IMAGE] [--id ID] [--with-s3fs] [--rootfs FILE] [--helper FILE --envd FILE --source DIR --vcpus N --memory N --disk-size-mib N --slot N --dry-run]`: builds and SHA-256 verifies a pristine Firecracker template in-process (`--preset` selects fast ~20-second `alpine:3.23`, `python:3.12-alpine`, or `node:22-alpine` recipes; `--with-s3fs` opts into compiling `s3fs-fuse` for S3 `/dataset` bindings; `--id` defaults to preset name or `base`). Auto-detects bundled native pure-Go `cellglen-envd` from `<exe-dir>/../share/cellglen/envd`, `/usr/local/share/cellglen/envd`, or `/opt/cellglen/envd`.

## Configuration checks, templates, node admin, and diagnostics

- `config check`: validates the selected client connection profile offline.
- `config check --local --controller FILE` or `config check --controller FILE --node FILE [--node FILE ...] [--gateway FILE] [--allow-example-placeholders]`: runs the offline deployment checker directly on supplied JSON files.
- `template list`: management-authenticated `GET /v1/templates` returning `defaultTemplateID`, `complete`, and `templates`.
- `node list`: controller-role mTLS `GET /internal/nodes`.
- `node policy get ID`: controller-role mTLS `GET /internal/nodes/{id}/policy`.
- `node drain ID [--reason TEXT] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]`: controller-role mTLS `POST /internal/nodes/{id}/drain`. Automatically fetches current CAS policy tuple when omitted, writes a private receipt before dispatch, and returns exit `6` UNKNOWN on lost reply or `5xx` (inspectable via `node action`).
- `node ready ID [--reason TEXT] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]`: controller-role mTLS `POST /internal/nodes/{id}/ready` with identical CAS and receipt invariants.
- `node action ACTION_ID`: controller-role mTLS `GET /internal/node-policy-actions/{actionID}` returning durable `decision`, `application`, and `relevance`.
- `diagnostics node ID`, `diagnostics sandbox ID [--limit N --cursor C]`.
- `diagnostics operations --node ID [--limit N --cursor C]`, `diagnostics backlog --node ID [--limit N --cursor C]`.
- `diagnostics operation --node ID --key KEY`: exact node-scoped operation lookup.
- `diagnostics metrics --node ID`: bounded Prometheus text gauges (`<=64 KiB`; defaults to `-o raw` when `-o` is omitted).
- `egress audit SID [--limit N --cursor C]`: one bounded page of NFLOG and credential-broker egress audit records (`1..100`, default `25`). Displays aligned columns in `-o table`, or pass `-o json` for the full record schema (`verdict`, `protocol`, destination, `ruleID` including `broker:<route>`, `broker` metadata, `observedCount`, drop/gap counters).

Pages are never followed automatically. Read-only diagnostics never reconcile, retry, or release resources.

## Sandbox, snapshot, and checkpoint commands

- `sandbox create [--template ID] [--storage-mode none|binding] [--storage-binding ID] [--credential NAME] [--request-file FILE] [--receipt NEW_FILE]`: sends **exactly one** `POST /v2/sandboxes` (never retried). When `--template` and `--request-file` are omitted, inherits `profile.defaults.templateID`. Repeatable `--credential NAME` attaches operator-configured [secretless credential routes](../guides/credentials.md) (compiling to `egress: {"mode": "deny", "credentialRoutes": [...]}` when `--request-file` has no `egress` object). Accepts all [ordinary create fields](./api.md#create-request), validates egress selector syntax locally (exit `2` before HTTP dispatch on invalid input), and caches the returned handle privately for `exec`/`file`.
- `sandbox create-intent --request-file FILE [--receipt NEW_FILE]` (advanced): submits one owner-scoped `POST /v1/create-intents` (cluster must match profile).
- `sandbox intent-get --request-file ORIGINAL_FILE` or `--descriptor DESCRIPTOR` (advanced): read-only `GET` of the original intent outcome without resubmitting work.
- `sandbox get ID`, `sandbox list [--limit N --next-token TOKEN --order asc|desc --state STATES --filter-template ID]`.
- `sandbox connect ID [--seconds N]`: connects to the same running SID (omitted `--seconds` is read-only; explicit `--seconds` extends the lease) and updates the cached handle.
- `sandbox timeout ID --seconds N`: extend-only lease update (`1..86400`, bounded by controller `maxTimeoutSeconds`).
- `sandbox delete ID`: exact-ID removal (`DELETE /sandboxes/{id}`) and cleans up the cached handle file.
- `sandbox suspend ID --level resident|hibernate|remote`, `sandbox pause ID`, `sandbox hibernate ID [--level hibernate|remote]`, `sandbox resume ID`: explicit same-SID suspension and resume retaining original ID, token, and lease.
- `snapshot create SID`, `snapshot get ID`, `snapshot restore ID [--credential NAME] [--request-file FILE]`, `snapshot delete ID`: node-local Full snapshot lifecycle (`snapshot restore` inherits zero credential routes unless `--credential` is supplied explicitly).
- `checkpoint publish SNAPSHOT_ID [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]`: publishes to S3 `checkpointStore` (`201` committed receipt, `202` pending/unknown descriptor, or exit `7` if typed `501` unconfigured).
- `checkpoint get CHECKPOINT_ID --manifest-sha256 HEX [--node ID]`: verifies and reads a published checkpoint descriptor.
- `checkpoint restore CHECKPOINT_ID [--manifest-sha256 HEX] [--template ID] [--node ID] [--timeout N] [--storage-mode none|binding] [--storage-binding ID] [--credential NAME] [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]`: restores a new sandbox identity from a published checkpoint (`201` saves & caches private `0600` handle and redacts token; `202` returns pending descriptor).

### Operation receipts and recovery (advanced)

Every mutating command accepts `--receipt NEW_FILE` (default `$XDG_STATE_HOME/cellglen/operations/`, fallback `~/.local/state/cellglen/operations/`). Before dispatch, `cellglen` syncs an exclusive `0600` receipt and prints its correlation ID and path to stderr. Credentials returned by create/connect/restore/resume are saved only to private `0600` handle files—never printed to stdout.

- `operation get --receipt FILE`: displays safe saved identities and observations without credentials or raw request content.
- `operation recover --receipt FILE`: deliberately replays **only** saved lease-extension (`timeout`/`connect` with `--seconds`) and same-SID `suspend`/`resume` operations using the exact unchanged protocol ID, body, and origin. Ordinary create, capture/restore, exec start, and file upload are refused by recovery—there is no global retry flag.

## Exec and files

Data commands automatically look up the cached `0600` sandbox handle for `SID` (or accept an explicit `--handle FILE` override). Handles are bound to cluster, origins, and exact SID and never load the management key or role cert. Pass `--user USER` to select a guest user (default `user`).

```sh
cellglen sandbox create --template base --storage-mode none -o json
# Subsequent exec and file commands auto-resolve the cached handle for $SID (and exec defaults to -o raw):
cellglen exec run "$SID" -- /bin/echo hello
cellglen file put "$SID" /tmp/in --input /private/in
cellglen file get "$SID" /tmp/in --out /private/out
```

- `exec run SID [--handle FILE] [--input FILE | --stdin] -- PROGRAM [ARG ...]`: literal argv execution (no implicit shell). Defaults to `-o raw` when `-o` is omitted; `-o jsonl` is also supported (buffered `-o json` is refused before start).
- `exec attach SID [--handle FILE] --pid PID`: attaches to a running guest PID (defaults to `-o raw`; `-o jsonl` supported).
- `exec stdin SID [--handle FILE] --pid PID --input FILE` and `exec kill SID [--handle FILE] --pid PID`.
- `file get SID REMOTE [--handle FILE] --out NEW_FILE` (`<=64 MiB`, exclusive new `0600` file; never overwrites).
- `file put SID REMOTE [--handle FILE] --input FILE` (`<=1 MiB`, in-place guest upload).
- `file info|list|mkdir|remove SID REMOTE [--handle FILE]`.

For `exec`, a nonzero or signal-terminated guest process returns CLI exit **`10`** with exact `remoteExitCode` (so guest exit `6` is never confused with infrastructure exit `6` UNKNOWN).

## Private connection profile

Config file resolution order: `--config FILE` > `CELLGLEN_CONFIG` environment variable > `$XDG_CONFIG_HOME/cellglen/config.json` (fallback `~/.config/cellglen/config.json`). Profile selection order: `--profile`, `CELLGLEN_PROFILE`, `currentProfile`. Passing `--set-default-profile` to `cellglen init` or `cellglen cluster init` configures `~/.config/cellglen/config.json` automatically.

```json
{
  "version": 1,
  "currentProfile": "prod",
  "profiles": {
    "prod": {
      "clusterId": "cellglen",
      "managementOrigin": "https://10.0.1.10:8443",
      "dataOrigin": "https://10.0.1.10:8443",
      "caFile": "/srv/cellglen-controller/client/ca.crt",
      "managementKeyFile": "/srv/cellglen-controller/client/api-key",
      "operatorTLS": {
        "certFile": "/srv/cellglen-controller/client/operator.crt",
        "keyFile": "/srv/cellglen-controller/client/operator.key"
      },
      "requestTimeoutSeconds": 30
    }
  }
}
```

- All paths must be absolute and lexically clean; symlinks, hardlinks, foreign ownership, and group/world-writable paths are refused. Secret-free `config.json` accepts `0755` directories and `0644` regular files owned by caller or root (`init` / `cluster init --set-default-profile` still writes `0700`/`0600`), while all secret files (`api-key`, `operator.key`, `pg.dsn`, handles, receipts, and request inputs) strictly require owned `0400`/`0600` regular files inside `0700` parent directories.
- Only required credentials are loaded per command. Cluster API/data requests never follow redirects or proxy environment variables (`artifacts fetch` honors standard `HTTPS_PROXY`/`HTTP_PROXY`).

## Output modes and exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | Successful read, completed mutation, or explicitly accepted `202` submission |
| `1` | Internal, local persistence, or output error (any already-known server outcome is preserved) |
| `2` | Usage, invalid argument, invalid profile, or private-input permission failure (pre-dispatch) |
| `3` | Authentication, role-mTLS denial, or non-root refusal on privileged `host`/`service` apply |
| `4` | Resource not found (`404`) |
| `5` | Definite refusal or conflict (`409`, redirect refusal) |
| `6` | `UNKNOWN` / unresolved completion (lost reply, timeout, or unqualified effect `5xx`) |
| `7` | Unsupported command or typed `501` capability refusal |
| `8` | Read observation unavailable (`5xx` on read) or post-exit stream presentation error |
| `10` | Observed nonzero or signal-terminated guest process (`remoteExitCode` reported separately) |
| `130` | Interrupted before effect dispatch |

`-o json` emits a single envelope `{schemaVersion, command, cliOperationId, status, httpStatus?, receipt?, handle?, data?, error?}`. Diagnostics and hints print to stderr separately from JSON stdout.
