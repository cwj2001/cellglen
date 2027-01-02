# Upgrades

Run CellGlen upgrades inside a stopped maintenance window — mixed-version rolling upgrades are not supported yet. Record current and candidate binary digests, Firecracker/kernel/`envd` versions, and template geometry before changing any host.

## Compatibility and rollback rules

- **Back up first**: follow [Backup and recovery](backup-and-recovery.md) (vault DB, `data/secrets.key` / `CELLGLEN_SECRETS_KEY_FILE`, broker `secretFile` files, stopped node metadata, committed checkpoint receipts/objects, and S3 datasets).
- **No automatic state downgrade**: reverting binaries does not roll back persisted state or schema changes. Startup checks journal compatibility on a private copy first — if rejected, preserve it (no in-place migration from older journal formats; finish or recover workloads onto a fresh node).
- **Dynamic broker sessions**: resolved dynamic credentials live in worker memory only and fail closed after restarts; reapply complete network policies to affected running sandboxes before reopening ([Brokered API credentials](security.md#brokered-api-credentials)).
- **Upgrading to v0.9.0**: upgrade controllers, node agents, their co-located `vmm-helper` binaries and data gateways together. Existing journals remain readable. Reapply named policy-stream routes with a [network update](../reference/api.md#update-a-running-sandbox) before using them on pre-upgrade sandboxes: the old grants recorded names only and cannot authorize a current route by name alone.

| Change | Compatibility rule | Required action |
| --- | --- | --- |
| **Same-boot daemon restart** | Reuses journal, incarnation, and ledger only when identities still match | Keep `stateDir`, `nodeResources.stateDir`, `worker.home`, and cgroups in place; `sudo cellglen service restart`. |
| **Platform binary update** | Mixed versions unsupported | Update `cellglen`, `vmm-helper`, and `/usr/local/share/cellglen/envd` together before restart (restart `cellglen-vmm-helper.service` on KVM hosts so the resident daemon runs the new `vmm-helper` binary). Note: installing a new `envd` binary does **not** update existing prepared templates — rebuild and qualify templates to upgrade guest `envd`, while retaining matching artifacts for existing checkpoints. |
| **Runtime or template catalog change** | Checkpoints need matching runtime digests; journal needs matching normalized catalog | Keep compatible runtime set for checkpoints; build/configure new catalogs on a fresh node rather than editing an existing node's catalog. |
| **Helper policy (`/etc/cellglen/vmm-helper.json`)** | Tiered live vs. drain-gated rules since `v0.7.1` | Expanding `slots`/`maxCaptureMiB`, updating `controlAddresses`/`controlCIDRs`, updating `egressAudit`, and monotonic egress ceiling widening can be applied live via `cellglen host policy-apply` without draining active sandboxes (`vmm-helper daemon` detects changes automatically or on `SIGHUP`). Narrowing ceilings or changing `uidBase`, `stateDir`, or `networkIPv6` still requires draining all sandboxes and snapshots first. |
| **Host reboot, replacement, or resource changes** | Crash recovery across boots requires unchanged `runtimeCPU` policy and parent limits. Changing quotas or shrinking a pool requires a drained node. | Publish checkpoints and drain before planned reboots. See [cluster recovery order](backup-and-recovery.md#bring-a-multi-node-cluster-back-in-order). |

### Upgrading from v0.9.8 to v0.9.9

1. Save the pre-upgrade controller and node configurations, private client profile and matching template artifacts. In a **stopped** window use the installer from the same release as the archive. Upgrade controllers, gateways, nodes, helpers and CLI together. Rebuild the `code-interpreter` template to add the service and declare `49999` in `httpPorts`, never `publicAppPorts`.
2. Allow the first startup to finish adding provenance columns and scrubbing legacy `BuildArgs` in batches. Schema versions stay at PostgreSQL v7 and SQLite v4. For builds with arguments, CellGlen withholds legacy logs without the `buildArgsRedacted` marker. Reinstalling older binaries cannot recover scrubbed values.
3. Rebuild templates with the new `envd` before setting a nonzero `worker.workloadPidsMax`. Fresh guest initialization requires verified enforcement; RAM restores inherit captured limits. The node omits this setting from journal custody so the strict v0.9.8 decoder can reopen it.
4. Check [credential compatibility](security.md#what-each-credential-permits) before reopening traffic. Existing master `X-Access-Token` clients still work on `envd` and declared HTTP ports. `E2b-Traffic-Access-Token` is application-only: both must match when sent together, and `49983` always rejects the traffic header with `401`.
5. **Rollback while stopped:** drain and run `cellglen upgrade preflight` against the rollback candidate first. Use the v0.9.8 installer with its matching archive, restore the saved pre-upgrade configurations and client profile, and use the matching templates. Older binaries may reject `templateAliases`, `worker.workloadPidsMax` or profile `sandboxDomain`. Do not downgrade live nodes or assume reinstalling binaries restores state.

### Upgrading from v0.9.7 to v0.9.8

1. Upgrade `vmm-helper` and the `cellglen` node agent together. Restart `cellglen-vmm-helper.service` before enabling networked standbys in [the local `standbyPool`](../reference/configuration.md#local-warm-standby-pool). Restart the node agent to apply pool changes.
2. Update clients to handle [retained failures](../reference/api.md#details-and-list). Native `GET /v2/sandboxes/{id}` can return `state: "failed"`; new lifecycle mutations, connect, and exec return `410 Gone` (Python SDK: `GoneError`). Inspect the exit details rather than retrying the operation. Legacy details still return `404` after abnormal runtime termination.
3. Merged RAM parents use the existing `FCSDC1` format. No snapshot conversion is required. Keep the matching base snapshots and runtime artifacts for restores.
4. Before rolling back to `v0.9.7`, disable the pool and drain both idle standbys and active sandboxes claimed from networked standbys. Run `cellglen upgrade preflight` against the rollback candidate and resolve any retained ownership with the current binaries.

### Upgrading from v0.9.6 to v0.9.7

1. Upgrade `vmm-helper` together with the `cellglen` node agent and restart the resident helper before enabling [the standby pool](../reference/configuration.md#local-warm-standby-pool). `standbyPool` is disabled by default; a node-agent restart is required to change it.
2. Before rolling back to `v0.9.6`, disable the pool and let standbys settle and drain. Run `cellglen upgrade preflight` against the rollback candidate and check for retained `native_owner:*`, `native_binding:*`, and `volume-stage-owner:*` rows. Do not roll back while preflight reports retained custody or staging state; resolve it with the current binaries rather than deleting metadata by hand.

### Upgrading from v0.9.2 to v0.9.3

1. Pause scheduled and manual checkpoint GC and wait for active sweeps to finish. Older publishers and collectors do not share the new archive and spec leases.
2. Upgrade every controller before starting upgraded workers. Older controllers cannot publish the larger object-volume manifests and chunk sizes that new workers may prepare.
3. Resume checkpoint GC only after all checkpoint writers and GC runners have been upgraded.

### Upgrading from v0.9.1 to v0.9.2

1. Disable shared RAM restores and drain all workloads using `SharedMemfd` **before replacing the helper**. An older node agent with this option enabled sends a flag the new helper no longer accepts.
2. Upgrade `vmm-helper` and `vmm-jailer` first, then controllers and node agents within the maintenance window. Remove `sharedMemfd`, `baseRootfsDir` and `balloonReclaim.enableFreePageReporting` from local configuration. Helm accepts inactive v0.9.1 defaults for one release with `--reuse-values`, but rejects active values and the `fake` build backend.
3. Do not edit `agent.sqlite` or discard policy history. The agent keeps its incarnation and journal schema version 8, normalizes the old worker field on reopen and ignores the retired boolean when replaying policy records. New policy submissions must omit it.
4. For privileged Kubernetes sidecars, set `nodeAgent.vmmHelper.sidecar.livenessProbe.timeoutSeconds` to **1–30 seconds** (default `2`). The chart passes this timeout to `socket-check --ping`; the helper rejects longer timeouts.

Upgrade every execution node before introducing template QoS or create overrides. Before downgrading a deployment that has used QoS, clear template QoS and drain all affected slots, including template-only limits. Verify that all QoS-bearing bindings, intents, results and forks (including terminal history) have been removed or garbage-collected. Empty slots alone do not prove downgrade compatibility.

### Template builder work directories when upgrading from v0.9.1 to v0.9.2

Stop both the controller's in-process template builder and any standalone template builder (`cellglen builder serve`) before upgrading. If they used the same `workDir`, **do not restart the standalone builder first**. Start the upgraded controller with its existing work directory and metadata store, wait for startup reconciliation to finish, then start the upgraded standalone builder. Alternatively, assign the standalone builder a fresh, dedicated `workDir` before starting it.

The standalone builder refuses to start on an unresolved legacy work directory if it finds an ambiguous build workspace. The controller only removes inactive legacy workspaces it can match to build metadata in a work directory owned by its service user and not writable by group or others. Unmatched legacy directories are left in place. Do not manually remove base pins or rebuild published templates to clear this startup check: those pins still protect the bases of published templates.

### Upgrading from v0.9.0 to v0.9.1

1. Upgrade `cellglen`, `vmm-helper` **and `vmm-jailer` together**. The new helper sends the OOM score even for `vmmOOMScoreAdj: 0`; an old jailer cannot accept it. Re-run `sudo cellglen host setup --dir "$DEPLOYMENT_DIR" --install-systemd` on every systemd host (adding `--replace` on KVM hosts) and restart the services: a daemon reload alone does not apply `OOMScoreAdjust=-900`, unlimited restart recovery (`StartLimitIntervalSec=0`, `Restart=always`, `RuntimeDirectoryPreserve=yes`, `Wants=`), or reset stale finite `memory.high` to `max` on `Swap=0` KVM hosts. Check `/proc/<MainPID>/oom_score_adj` for `-900` and newly launched VMMs for the configured score (default `500`).
2. In Kubernetes privileged sidecar mode (`nodeAgent.vmmHelper.mode=sidecar`), upgrade the host-mounted `/opt/cellglen/vmm-helper` binary on every KVM node to `v0.9.1` **before** upgrading the Helm chart with `nodeAgent.vmmHelper.sidecar.livenessProbe.enabled=true` (or temporarily disable the probe during the rollout).
3. Verify existing reservations and helper slots before enabling [workload memory limits](../reference/cli.md#multi-role-host-setup-diagnostics-and-systemd-services), per-VM NIC/drive/conntrack rate limiters, or a startup CPU boost. Keep a copy of the original host boot settings, helper policy, node configuration and service units.
4. Before rollback, drain slots installed with connection limits and runs created with nonzero `startupWeight`, and restore the older configurations and units. The previous binaries do not understand the new memory fields, OOM setting, connection-limit rules, or startup-weight receipts.

### Rolling back to v0.9.1

Settle pending `runtimeCPU` retirements before starting v0.9.1. An interrupted retirement can leave its original run receipt marked as an intent even after its cgroup has been removed. v0.9.1 cannot distinguish that marker from interrupted creation and may fence custody.

Keep admission closed and use the newer binary to recover and drain affected runs. If recovery cannot record a retirement because the resource ledger is busy or out of space, resolve that condition and retry startup with the newer binary. Do not edit the ledger or remove cgroups by hand. Stop the writer cleanly and use the newer binary's `cellglen upgrade preflight --dir "$DEPLOYMENT_DIR"` to check for pending retirements before switching binaries.

### Workspace volume compatibility

Drain guests using older volume-capable templates before upgrading. Rebuild the templates with the matching `envd` and a guest kernel supporting `openat2` and mount IDs. The worker no longer falls back to shell commands for volume operations.

For `volumes.catalogMode: "controller"`, upgrade every controller before starting the new workers. Only the controller should have permission to update `head.json`; workers need read access to the volume and write access to immutable chunks and manifests. Keep the same catalog and object prefix.

The node upgrades an existing step catalog on startup. Keep a stopped backup for rollback. Steps taken with attached volumes before the upgrade lack the image identity required for rewind; take a new step instead.

### Updating `/etc/cellglen/vmm-helper.json` safely

Never edit `/etc/cellglen/vmm-helper.json` in place or add `cellglen` to node sudoers. For **live-safe** updates (expanding `slots`/`maxCaptureMiB`, updating `controlAddresses`/`controlCIDRs`, updating `egressAudit`, or monotonically widening egress rules), you may apply directly without draining; for **drain-gated** changes (narrowing egress rules, or modifying `uidBase`, `stateDir`, or `networkIPv6`), drain and confirm slots are empty first. Stage a `0600` candidate and apply as administrator:

```sh
CANDIDATE_POLICY="$HOME/cellglen-maintenance/new-vmm-helper.json"
sudo cellglen host policy-apply --file "$CANDIDATE_POLICY" --dry-run &&
  sudo cellglen host policy-apply --file "$CANDIDATE_POLICY"
```

If admission becomes blocked (`egress_ceiling_changed_requires_drain`), retire retained snapshots and settle unfinished ops before restarting (or restore the previous policy file and restart `node-agent`; see [admission checks](troubleshooting.md#admission-leases-and-node-policy)); also verify `host_ip_forward` and `host_forward_policy`.

## Inspect candidate binaries offline

From an administrator-owned `0700` staging directory (`umask 077`, `STAGING_DIR=$(mktemp -d "$HOME/cellglen-upgrade.XXXXXXXX")`) containing only the official archive and `SHA256SUMS`:

```sh
RELEASE_DIR=cellglen-v0.7.1-linux-amd64
ARCHIVE="$RELEASE_DIR.tar.gz"

ACTUAL=$(sha256sum -- "$ARCHIVE") &&
  grep -Fxq -- "$ACTUAL" SHA256SUMS &&
  tar -xzf "$ARCHIVE" &&
  bash "$RELEASE_DIR/scripts/install.sh" --dry-run --prefix /usr/local &&
  "./$RELEASE_DIR/bin/cellglen" version &&
  "./$RELEASE_DIR/bin/cellglen" serve controller --version
```

Require the entire chain to succeed before installing (if anything fails, discard and start in a fresh directory). Validate configs via [offline validation](deployment.md#pre-flight-validation-offline) and `cellglen doctor --dir "$DEPLOYMENT_DIR"`.

## Upgrading from v0.7.1 to v0.8.0

Run `cellglen upgrade preflight --dir "$DEPLOYMENT_DIR" -o json` with the candidate binary. Include a controller profile with operator mTLS for remote checks. Resolve queued starts, stale or fenced nodes, outstanding template jobs, and incompatible persisted formats before proceeding. Exit `4` indicates blockers; preflight never migrates state.

For local SQLite checks, stop the writer cleanly before using `--dir`. Preflight refuses nonempty `-wal` or `-journal` files because its read-only, immutable view would miss pending changes. Do not delete sidecars to clear a blocker.

For object volumes, upgrade the controller first. Switch remote workers to `volumes.catalogMode: "controller"` and remove their PostgreSQL DSN, secret projection and database access. Keep the original catalog and S3 prefix. An explicit `postgresDsnFile` still selects legacy PostgreSQL mode if `catalogMode` is omitted. Never use `local-sqlite` as a substitute for an unavailable shared catalog.

- **Back up the stopped controller policy store.** The first upgraded start migrates PostgreSQL and local SQLite policy history. Restore a pre-upgrade backup rather than starting older controllers on the upgraded store.
- **Direct-peer ports**: a local restart can change `portMin`, `portMax`, and `httpPorts` without replacing the owner. Keep every existing legacy host allocation within the new range. For a static remote range change, drain the node and retire retained work and native snapshots, stop the controllers, install the updated worker bundle with `cluster join --update`, and restart the worker. Publish the matching new `nodes[]` range while the original worker is reachable and quiescent. Then restart controllers. Keep `httpPorts` on the worker, not the remote controller.
- **Parent CPU capacity**: if `host setup` will change the delegated `cpu.max`, drain all residents and CPU runs first. Keep the delegated root and resource authority intact and the per-sandbox quota within the new parent capacity. Reopen the node before resuming placement.
- **Reload**: install the regenerated systemd units before using `cellglen service reload --name node-agent` or the equivalent role command. Reload is not a substitute for restarting after static configuration changes.

## Upgrading from v0.7.0 to v0.7.1

- **One-way persisted state format (back up before upgrading)**: `v0.7.1` writes new fields into persisted custody and checkpoint metadata — specifically `journalCustody.cgroupRoot`, `egressCustody.policyDigest`, and checkpoint `captureVersion` / `workspaceLeases`. Because `v0.7.0` decodes persisted records with `DisallowUnknownFields()`, **directly downgrading binaries back to `v0.7.0` after `v0.7.1` has written state is not supported**. Always take a consistent stopped backup before upgrading; to roll back after writing `v0.7.1` state, restore from your pre-upgrade backup or migrate workloads onto fresh nodes.
- **Direct-peer ports and CPU quotas**: `v0.7.1` relaxed the worker's restart checks for `operationTimeoutSeconds`, `balloon`, and direct-peer port ranges, and allowed zero-resident pool shrink and `runtimeCPU` quota updates. The controller and bundle steps for changing ranges and parent capacity require `v0.8.0`.
- **Failover checkpoint evidence**: `v0.7.1` checks checkpoint `workspaceLeases` / `WorkspaceFree` evidence before automated failover relocation; checkpoints published under older versions without that metadata will not be automatically relocated across nodes.

<details>
<summary>Historical notes: upgrading from v0.1.0 to v0.2.0</summary>

In addition to the standard stopped-window procedure below, apply these `v0.2.0` steps on each host before reopening traffic:

- **Install `cellglen-vmm-helper.service` on KVM hosts**: After installing the `v0.2.0` binaries, re-run `sudo cellglen host setup --dir "$DEPLOYMENT_DIR" --install-systemd` on every single-host or `node-agent` machine. This installs `/etc/systemd/system/cellglen-vmm-helper.service` (`KillMode=process`, `LimitNOFILE=1048576`) and updates `cellglen-local.service` / `cellglen-node-agent.service` with `Wants=`/`After=cellglen-vmm-helper.service`.
- **Enable & verify the resident daemon**: Run `sudo cellglen service start --name vmm-helper --enable` (or start the role unit, which pulls it in via `Wants=`) and confirm `vmm_helper_daemon` passes in `cellglen doctor --dir "$DEPLOYMENT_DIR"`. If omitted, `cellglen` falls back automatically to legacy `sudo -n vmm-helper` (with a `doctor` warning).
- **Backwards compatibility**: Existing `v0.1.0` uncompressed local hibernation snapshots and S3 `manifest v1` checkpoints remain readable. New local hibernations emit sparse compressed `FCSDF1` diffs, and remote hibernations auto-publish the shared `template-<sha256>` `v1` base once per template and emit `manifest v2` (`FCSDF2`) diffs.
- **Controller `checkpointStore` (optional)**: Add `checkpointStore` to `controller.json` (in addition to workers) if you want controllers to serve `GET /v1/checkpoints` and `DELETE /v1/checkpoints/{id}` (`cellglen checkpoint gc` reads S3 config directly and needs no controller endpoint).

</details>

## Ordered upgrade procedure

1. **Close external traffic** at the load balancer while keeping administrative access open (never retry uncertain mutations under a new identity).
2. **Publish checkpoints & back up stopped state**: follow [consistent backup preparation](backup-and-recovery.md#prepare-a-consistent-backup). Remember `KillMode=process` does not stop running Firecracker VMs — verify VMM exit before copying state.
3. **Install verified binaries & validate**:
   As the **administrator**, install from the same staging directory (and apply any staged helper policy change):
   ```sh
   sudo bash "${STAGING_DIR:?Set STAGING_DIR}/${RELEASE_DIR:?Set RELEASE_DIR}/scripts/install.sh" --prefix /usr/local
   ```
   As the **service user**, validate the deployment before starting:
   ```sh
   cellglen doctor --dir "${DEPLOYMENT_DIR:?Set DEPLOYMENT_DIR}"
   ```
4. **Start in order & verify**:
   - Start `cellglen-vmm-helper.service` (pulled in automatically by `Wants=` on KVM hosts) → execution nodes → controllers → optional data gateways (`sudo cellglen service start`; local mode: `cellglen-local.service`). For fresh remote workers, follow [cluster recovery order](backup-and-recovery.md#bring-a-multi-node-cluster-back-in-order).
   - Verify `service status`, `service logs -n 50`, controller `GET /readyz`, and fresh leases (`node list -o json`).
   - Keep external traffic closed: on clusters run `cellglen node ready "$NODE_ID" --reason upgrade-check`, check `template list`, run a [canary](deployment.md#verify-before-opening-admission) (confirming placement in `cellglen node sandboxes "$NODE_ID"` on clusters; single-host uses embedded node `local`), test checkpoint restore if runtime compatibility changed, then reopen external traffic.

## Failure and rollback decisions

| Failure | Safe response |
| --- | --- |
| Checksum, config, or `doctor` fails before start | Do not start candidate; keep old binaries or fix inputs before retrying. |
| Startup rejects journal, pool identity, or manifest | Keep admission closed, preserve state and the exact error, and follow [Troubleshooting](troubleshooting.md). |
| Health passes (`204`), but canary or `/dataset` fails | Keep traffic closed, re-drain the node, and inspect `cellglen diagnostics` + `service logs`. |
| Operation outcome is `UNKNOWN` | Retain original operation/SID/resources — reverting binaries will not undo completed operations. |

## Related manuals

- [Backup and recovery](backup-and-recovery.md) · [Day-two operations](day-two.md) · [Troubleshooting](troubleshooting.md)
