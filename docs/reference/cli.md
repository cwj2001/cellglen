# CellGlen CLI

`cellglen` provisions hosts, runs controller, execution-node, and gateway services, and manages sandboxes. Build the CLI, guest service, and privileged helper into a directory:

```sh
go build -o ./bin/ ./cmd/cellglen ./cmd/cellglen-envd ./cmd/vmm-helper
```

Or install from a verified v0.1.0 release archive. Use `--help` on the deployed binary to inspect exact options.

## Command grammar, help, and ergonomics

Global flags `--config FILE`, `--profile NAME`, and `-o table|json|raw|jsonl` can appear before or after an ordinary subcommand. Put guest arguments after `--`. Foreground `serve` roles have their own `-config` flag.

```sh
cellglen sandbox list -o json
cellglen --config /private/config.json template list
```

Use `cellglen <group> --help` for common commands and `--help-advanced` for provisioning and protocol options. Output defaults to `table`, except `exec run`, `exec attach`, and `diagnostics metrics`, which default to `raw`. Supported formats vary by command.

Create, connect, resume, snapshot restore, and checkpoint restore save sandbox handles in `$XDG_STATE_HOME/cellglen/handles/` (fallback `~/.local/state/cellglen/handles/`). Each handle file uses mode `0600` in a private directory. `exec` and `file` use the cached handle unless `--handle FILE` is given. Successful `sandbox delete` clears the cached handle.

## Bootstrap, cluster, host, and service commands

These commands use local files and, where applicable, PostgreSQL or systemd. They do not require a remote client profile. Applying host and service changes requires root; preview supported changes with `--dry-run`.

<a id="version-guided-bootstrap-up-daemon-roles-serve-artifacts-and-init"></a>

### Bootstrap and foreground services

- `version`: prints the compiled build identity without loading a profile.
- `up [--dir ABS_DIR] [--user USER] [--preset base|python|node] [--listen HOST:PORT] [--enable-disk-quota] [--with-s3fs] [--dry-run]`: fetches artifacts, initializes a local deployment, sets up the host, runs `doctor`, builds a preset, and enables the service. Live use requires root and a non-root service user. The default listener is `127.0.0.1:8443` and the default preset is `base`.
- `serve controller|node-agent|gateway -config FILE`: runs the selected role in the foreground. Run `serve ROLE --version` for offline build information. `serve controller -config FILE --publish-config --expected-revision N` publishes cluster configuration without serving.
- `artifacts fetch [--out ABS_DIR] [--artifacts-file FILE] [--dry-run]`: downloads and SHA-256 verifies the pinned Firecracker binary and guest kernel (default output `/opt/cellglen`). Honors proxy environment variables. A dry run does not download or write.
- `init --dir ABS_DIR [OPTIONS]`: initializes a private single-host deployment with TLS, SQLite policy storage, `defaultStorageMode: "none"`, and a client profile. It refuses a nonempty target. `--set-default-profile` updates the default client configuration.

`init` options:

| Area | Options |
| --- | --- |
| Listener and identity | `--listen` (default `127.0.0.1:8443`), `--cluster-id`, `--controller-identity`, `--profile-name`, `--tls-host` (repeatable), `--cert-days`, `--set-default-profile` |
| Template and capacity | `--template-id`, `--template-dir`, `--vcpus`, `--memory-mb`, `--disk-mb`, `--max-instances`, `--max-snapshots`, `--memory-pool-mb` |
| Host | `--bin-dir`, `--firecracker`, `--kernel`, `--helper`, `--node-uid`, `--uid-base`, `--slots`, `--vmm-state-dir`, `--cgroup-root`, `--cpu-quota-us`, `--cpu-period-us`, `--cpu-weight`, `--systemd-stop-timeout` |
| Network and audit | `--port-min` (default `6000`), `--port-max` (default `6999`), `--control-address` (repeatable), `--egress-audit-group`, `--egress-audit-rate` |
| Disk quotas | `--enable-disk-quota`, `--disk-pool-gb`, `--disk-headroom-gb`, `--disk-recovery-gb`, `--disk-cache-gb`, `--disk-inode-pool`, `--disk-max-sandbox-inodes` |

<a id="multi-machine-cluster-provisioning--day-2-lifecycle-cellglen-cluster"></a>

### Cluster provisioning and maintenance

`cluster` bundles contain CA-signed leaf certificates and private deployment material. The archive itself is not signed and does not contain the CA private keys. Transfer it privately. The cluster commands that take `--advertise HOST:PORT` default to `0.0.0.0` on the advertised port when `--listen` is omitted; an explicit listen port must match the advertised port.

- `cluster init --dir ABS_DIR --advertise HOST:PORT --postgres-dsn-file ABS_FILE [OPTIONS]`: initializes a controller, role and public CAs, and a client profile. Options: `--cluster-id`, `--listen`, `--postgres-schema`, `--pg-tls-policy strict|verify-ca|insecure` (default `strict`), `--bin-dir`, `--controller-uid`, `--controller-identity`, `--gateway-identity`, `--template-id`, `--vcpus`, `--memory-mb`, `--disk-mb`, `--tls-host` (repeatable), `--cert-days`, `--systemd-stop-timeout`, `--set-default-profile`, `--dry-run`.
- `cluster controller-bundle --cluster-dir ABS_DIR --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]`: prepares a replica with its own controller leaf certificate and the primary's private `data/secrets.key`. Options: `--listen`, `--controller-dir`, `--controller-uid`, `--bin-dir`, `--postgres-dsn-file`, `--tls-host` (repeatable), `--cert-days`.
- `cluster node-bundle --cluster-dir ABS_DIR --node-id ID --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]`: prepares an execution node and adds it to the local controller configuration. This does not itself publish the directory to PostgreSQL. Use `--node-uid` for the service user on the target (default `1000`), and include the [complete control-address inventory](configuration.md#firecracker-vmm-jail-etccellglenvmm-helperjson).
- `cluster gateway-bundle --cluster-dir ABS_DIR --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]`: prepares a gateway with separate public and data-role TLS certificates. Options: `--listen`, `--gateway-dir`, `--gateway-uid`, `--bin-dir`, `--tls-host` (repeatable), `--cert-days`, `--node-incarnation ID=INC` (repeatable). Omit an incarnation to let the CLI look it up in PostgreSQL where available; a `pending-<id>` entry is not usable for real traffic.
- `cluster join --bundle FILE --dir ABS_DIR [--dry-run] [--update [--replace-secrets-key]]`: installs the bundle for a replica, execution node, or gateway; rewrites deployment paths for the target directory. On update, incoming `tls/cluster-ca.crt` must contain only Cluster Role CAs already trusted by the target. This subset check does not pin the gateway public CA: the gateway public leaf is verified against `tls/public-ca.crt` from the incoming archive. Verify that CA separately and confirm client trust before exposing the gateway. Preview with `--update --dry-run` and compare incoming configuration to the deployed files; an update replaces bundle-managed configuration. Preserve intentional host-specific settings before restarting. For controller updates, the preview reports `secretsKeyAction` (`installed`, `unchanged`, or `replaced`). `--replace-secrets-key` permits replacing a different key; it does not re-encrypt existing vault records.
- `cluster status --dir ABS_DIR`: reads the published PostgreSQL revision, node and policy state, and differences from the local configuration.
- `cluster publish --dir ABS_DIR [--expected-revision N] [--force-offline-node ID]... [--dry-run]`: publishes local `controller.json` to PostgreSQL. Without `--expected-revision`, it reads the current revision first. `--force-offline-node` also takes comma-separated IDs. Use it only to remove a permanently offline node after its lease has expired; it does not reclaim resources on that host.
- `cluster node-remove --cluster-dir ABS_DIR --node-id ID [--publish [--expected-revision N] [--force-offline]] [--dry-run]`: refuses removal of the last node (`cannot_remove_last_node`). With `--publish`, it publishes to PostgreSQL before writing `controller.json`; the two writes are not atomic together. Drain and verify the node first. `--force-offline` requires `--publish` and is for permanently offline nodes with expired leases.
- `cluster renew-certs --dir ABS_DIR [--cert-days N] [--dry-run]`: renews the local or primary controller leaf certificates using the existing CA private key. `--cert-days` defaults to `365`, range `1..3650`; renewed certificates cannot outlive the CA. Restart the relevant service to load them.
- `cluster rotate-api-key --dir ABS_DIR [--revoke-previous] [--dry-run]`: creates a new key in `client/api-key` and moves the old digest to `previousApiKeySha256`. Deploy and reload the configuration across controllers before migrating clients. Then use `--revoke-previous` and reload again to stop accepting the old key.

`cluster node-bundle` options:

| Area | Options |
| --- | --- |
| Target | `--listen`, `--node-dir`, `--node-uid`, `--bin-dir`, `--tls-host` (repeatable), `--cert-days` |
| Template and capacity | `--template-id`, `--memory-pool-mb`, `--max-instances`, `--max-snapshots` |
| Host | `--firecracker`, `--kernel`, `--helper`, `--uid-base`, `--slots`, `--vmm-state-dir`, `--cgroup-root`, `--cpu-quota-us`, `--cpu-period-us`, `--cpu-weight` |
| Network and audit | `--port-min` (default `6000`), `--port-max` (default `6999`), `--control-address` (repeatable), `--egress-audit-group`, `--egress-audit-rate` |
| Disk quotas | `--enable-disk-quota`, `--disk-pool-gb`, `--disk-headroom-gb`, `--disk-recovery-gb`, `--disk-cache-gb`, `--disk-inode-pool`, `--disk-max-sandbox-inodes` |

<a id="multi-role-host-setup-diagnostics-and-systemd-services"></a>

### Host setup, diagnostics, and systemd

- `host setup --dir DEPLOY_DIR [--install-systemd] [--sudoers-file PATH] [--skip-sudoers] [--replace] [--dry-run]`: detects the deployment role. For local and execution-node deployments, provisions the VMM state mount, cgroups, scoped `vmm-helper` sudo rule (`!fqdn, !syslog, !pam_session, !use_pty`), host-wide `/etc/sudo.conf` (`Set probe_interfaces false`, skipped with `--skip-sudoers`), and helper policy. For remote controllers and gateways, it skips KVM setup. `--install-systemd` installs the bundled unit.
- `host policy-apply --file FILE [--initial] [--dry-run]`: validates and publishes root helper policy. Applying it requires root and drained slots. For an unprivileged preview, place the candidate in a private path readable by your user.
- `doctor [--dir DEPLOY_DIR] [--helper FILE] [--helper-config FILE] [--firecracker FILE] [--kernel FILE] [--envd FILE]`: role-specific host checks that do not change deployment state. It creates and removes temporary files for filesystem probes. For controllers, the vault key check uses `CELLGLEN_SECRETS_KEY_FILE` when set, otherwise `dataDir/secrets.key`. See [vault key configuration](configuration.md#secret-vault-key).
- `service status [--name UNIT]`; `service start [--name UNIT] [--enable] [--dry-run]`; `service stop|restart [--name UNIT] [--dry-run]`; `service logs [--name UNIT] [-n LINES] [-f] [--dry-run]`. The default log count is `100`; `-f` follows in table mode. `--enable` starts the service and enables it on boot.

With no `--name`, the service wrapper looks for a single installed `cellglen-local.service`, `cellglen-controller.service`, `cellglen-node-agent.service`, or `cellglen-data-gateway.service`. Pass the role or an explicit unit name to resolve ambiguity. If using the standalone renderer rather than cluster bundles, pass its actual unit name; its naming and config layout differ.

- `template build --out ABS_DIR [--preset base|python|node | --image IMAGE] [--id ID] [--with-s3fs] [--rootfs FILE] [--helper FILE] [--envd FILE] [--source DIR] [--slot N] [--port N] [--vcpus N] [--memory N] [--disk-size-mib N] [--group NAME] [--dry-run]`: builds a pristine Firecracker template. Reserve a free slot for the build. Preset container builds may fetch images and packages. Add the result to the node catalog before applications use it.

## Configuration checks, templates, node admin, and diagnostics

- `config check`: validate the selected client profile offline.
- `config check --local --controller FILE`, or `config check --controller FILE --node FILE [--node FILE ...] [--gateway FILE] [--allow-example-placeholders]`: validate deployment JSON with the offline checker. See [configuration](configuration.md#offline-json-and-consistency-checks).
- `template list`: read the observed catalog through `GET /v1/templates`.
- `node list`, `node sandboxes ID`, `node policy get ID`, `node action ACTION_ID`: inspect nodes, the sandbox inventory on a specific node, its desired policy, or a recorded policy action. These use the controller-role mTLS profile.
- `node drain ID [--wait [--wait-timeout DURATION]] [--reason TEXT] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]`: set the node to draining. Omit all four revision-check flags to read the current values before dispatch. `--wait` polls until a fresh observation of the same draining node reports zero active instances. `--wait-timeout` requires `--wait`, defaults to `5m`, and accepts `50ms` to `24h`. A wait failure does not undo the drain.
- `node ready ID [--reason TEXT] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]`: re-enable admission with the same revision-check and receipt rules. `--reason` is recorded locally, not sent to the controller. Inspect an uncertain policy action with `node action`.
- `diagnostics node ID`; `diagnostics sandbox ID [--limit N --cursor C]`; `diagnostics operations|backlog --node ID [--limit N --cursor C]`; `diagnostics operation --node ID --key KEY`; `diagnostics metrics --node ID`. See the [HTTP diagnostics reference](api.md#diagnostics) for the observation limits.
- `egress audit SID [--limit N --cursor C]`: inspect one page of NFLOG and broker events. Pass `-o json` for record fields and observation counters. An unavailable or incomplete audit store is not evidence that no traffic occurred.

## Sandbox, snapshot, and checkpoint commands

- `sandbox create [--template ID] [--storage-mode none|binding] [--storage-binding ID] [--credential NAME] [--request-file FILE] [--receipt NEW_FILE]`: sends one non-idempotent `POST /v2/sandboxes`. Supply a template via flag, request file, or, when neither is present, `profile.defaults.templateID`. The private request file accepts `templateID`, `storageMode`, `storageBindingID`, `timeout`, `metadata`, `envVars`, `allow_internet_access`, `network`, and `egress`. Unlike raw HTTP, the CLI does not accept `volumeMounts`, lifecycle overrides, or `network.rules` in a create file. Use `sandbox network set` for dynamic rules. Repeatable `--credential NAME` selects static routes and cannot be combined with E2B selectors.
- `sandbox create-intent --request-file FILE [--receipt NEW_FILE]`; `sandbox intent-get --request-file ORIGINAL_FILE` or `sandbox intent-get --descriptor DESCRIPTOR`: submit a scoped intent or read its outcome. Reading does not resubmit it.
- `sandbox get ID`; `sandbox list [--limit N --next-token TOKEN --order asc|desc --state STATES --filter-template ID]`; `sandbox delete ID [--receipt NEW_FILE]`.
- `sandbox connect ID [--seconds N] [--receipt NEW_FILE]`: returns a handle for the running sandbox; resumes paused, hibernated, or remote-hibernated sandboxes. Omitting `--seconds` preserves the lease; a positive value can only extend it.
- `sandbox timeout ID --seconds N [--receipt NEW_FILE]`: extend-only lease update, `1..86400` and bounded by the controller's `maxTimeoutSeconds`.
- `sandbox suspend ID --level resident|hibernate|remote`, `sandbox pause ID`, `sandbox hibernate ID [--level hibernate|remote]`, `sandbox resume ID`: same-ID suspension and resume; all accept `--receipt NEW_FILE`.
- `snapshot list [--sandbox SID] [--limit N] [--next-token TOKEN]`; `snapshot get ID`; `snapshot create SID`; `snapshot restore ID [--credential NAME] [--request-file FILE]`; `snapshot delete ID`. Snapshot mutations accept `--receipt NEW_FILE`. Restore creates a new sandbox and requires a fresh grant to use named credential routes.
- `checkpoint publish SNAPSHOT_ID [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]`; `checkpoint get CHECKPOINT_ID --manifest-sha256 HEX [--node ID]`; `checkpoint restore CHECKPOINT_ID [--manifest-sha256 HEX] [--template ID] [--node ID] [--timeout N] [--storage-mode none|binding] [--storage-binding ID] [--credential NAME] [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]`. An initial restore with `--operation-id` requires `--node`. For publish and restore, distinguish `201` completion from a `202` continuation descriptor before using the result. See [checkpoint API](api.md#shared-full-checkpoints).

### Secrets and runtime network policy

- `secret create NAME (--value-file FILE | --value-stdin) [--metadata KEY=VALUE]...`
- `secret update ID_OR_NAME (--value-file FILE | --value-stdin) [--metadata KEY=VALUE]...`
- `secret list [--limit N] [--next-token TOKEN]`
- `secret get ID_OR_NAME`
- `secret delete ID_OR_NAME`
- `sandbox network set SID [--allow-internet] [--allow-out DEST]... [--deny-out DEST]... [--rule HOST:HEADER=VALUE]... [--clear]`

Secret commands return metadata, not values. Use a private `--value-file` or standard input; both strip one trailing LF or CRLF. Do not pass secret values as arguments. Network set replaces the workload egress policy and dynamic header rules. Use `--clear` by itself to reset them. Reference vault values as `${e2b.secrets.<name>}` in a single-quoted `--rule` argument so the shell does not expand it. Each destination must satisfy the node ceiling. Reapply the intended rules after a vault update to activate a new value in a running sandbox.

### Operation receipts and recovery (advanced)

`--receipt NEW_FILE` applies to mutating sandbox lifecycle, snapshot, checkpoint, exec, and file commands, and to node drain and ready. It does **not** apply to any `secret` command, `sandbox network set`, or local cluster and host commands. Supported mutations write a private receipt before dispatch, defaulting to `$XDG_STATE_HOME/cellglen/operations/` or `~/.local/state/cellglen/operations/`. Sandbox access tokens go in private handles, not standard output.

- `operation get --receipt FILE`: inspect saved identities and observations.
- `operation recover --receipt FILE`: resend the saved request for `sandbox timeout`, `connect`, `suspend`, `pause`, `hibernate`, or `resume`, using the saved origin and protocol identity. This is not a general retry command: it refuses ordinary create, capture/restore, exec start, and file upload. A replayed connect reports the current state; do not assume the original resume and lease extension are a single operation.

## Exec and files

Use the cached handle or pass `--handle FILE`. The default guest user is `user`; override it with `--user USER`.

```sh
# Uses the python preset from the single-host quickstart and requires jq.
if SID=$(cellglen sandbox create --template python --storage-mode none -o json | jq -er '.data.sandboxID'); then
  cellglen exec run "$SID" -- /bin/echo hello
  cellglen sandbox delete "$SID"
fi
```

- `exec run SID [--input FILE | --stdin] -- PROGRAM [ARG ...]`: literal argv, no implicit shell. Use `-o raw` or `-o jsonl`; buffered `-o json` is not accepted.
- `exec attach SID --pid PID`; `exec stdin SID --pid PID --input FILE`; `exec kill SID --pid PID`.
- `file get SID REMOTE --out NEW_FILE`: a new `0600` output file; does not overwrite an existing file. `file put SID REMOTE --input FILE`: upload in place.
- `file info|list|mkdir|remove SID REMOTE`.

For `exec`, an observed nonzero or signal-terminated guest exit returns CLI exit `10`; the guest exit is reported separately as `remoteExitCode`.

## Private connection profile

The CLI resolves the config in this order: `--config FILE`, `CELLGLEN_CONFIG`, then `$XDG_CONFIG_HOME/cellglen/config.json` (fallback `~/.config/cellglen/config.json`). Profile selection uses `--profile`, `CELLGLEN_PROFILE`, then `currentProfile`. `init --set-default-profile` and `cluster init --set-default-profile` set a default profile.

Profiles name `clusterId`, `managementOrigin`, `dataOrigin`, `caFile`, and `managementKeyFile`; controller-role commands use `operatorTLS.certFile` and `operatorTLS.keyFile`. Only required credentials are loaded for each command. Keep private input files, receipts, handles, and keys in private directories. API/data clients do not follow redirects or use proxy environment variables; `artifacts fetch` is separate.

## Output modes and exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | Successful read or mutation, or a recognized continuation response. Inspect the result before treating a continuation as complete. |
| `1` | Local or internal error, including a persistence or output error. The server can already have acted. |
| `2` | Usage, argument, profile, or input-file error; also returned by live `up` when not run as root. |
| `3` | Authorization failure or root required for a privileged host or service command. |
| `4` | Resource not found. |
| `5` | Definite refusal or conflict. |
| `6` | Operation outcome unresolved. Inspect the original identity and any saved receipt. |
| `7` | Unsupported command or recognized unsupported capability. |
| `8` | Observation unavailable or post-exit stream presentation error. |
| `10` | Observed nonzero or signal-terminated guest process. |
| `130` | Interrupted before effect dispatch. |

For API commands, `-o json` emits an envelope with `schemaVersion`, `command`, and `status`, and, where applicable, `cliOperationId`, `httpStatus`, `receipt`, `handle`, `data`, and `error`. Diagnostics print separately to stderr.
