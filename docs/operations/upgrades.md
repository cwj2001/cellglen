# Upgrades

Use a stopped maintenance window for v0.1.0 upgrades. Mixed-version rolling upgrades are not supported. Record the current and candidate binary digests, Firecracker, kernel and `envd` versions, and template geometry before changing any host.

## Compatibility and rollback rules

- Follow [Backup and recovery](backup-and-recovery.md) before installing. Include the local `secrets.sqlite` or PostgreSQL vault, `data/secrets.key` and any `CELLGLEN_SECRETS_KEY_FILE` override, operator-managed broker `secretFile` files, stopped node metadata, committed checkpoint receipts and objects, and external dataset versions.
- Reverting binaries does not undo persisted writes or guarantee that the older binaries can read the new state. Retain the runtime versions needed by your checkpoints. With `runtimeCPU`, an ordinary file copy is not a restorable replacement for the original resource ledger.
- Startup checks the journal version on a private copy before opening the original journal for writes. If it refuses an incompatible journal, preserve it. There is no in-place migration from older journal formats; finish or recover workloads before provisioning a new node.

## Decide the direction before maintenance

| Change | Compatibility rule | Required action |
| --- | --- | --- |
| Same-boot daemon restart | Reuses the original journal, node incarnation, and resource ledger only when their identities still match | Keep `stateDir`, `nodeResources.stateDir`, `worker.home`, and the delegated cgroups in place. Restart with `sudo cellglen service restart`. |
| Platform binary update | Mixed-version operation is not supported | Update `cellglen`, `vmm-helper`, and bundled `cellglen-envd` together before restarting the deployment. |
| Firecracker, kernel, `cellglen-envd`, or template catalog change | Checkpoints require matching runtime digests and geometry. The execution journal requires the same normalized worker configuration, including the template catalog. | Keep a compatible runtime set while checkpoints depend on it. For template additions or changes, build and configure the catalog before first start on a fresh node. Drain the old node and preserve its state; do not edit its catalog and restart. |
| Root egress ceiling or `/etc/cellglen/vmm-helper.json` change | A changed ceiling can block new admission with `egress_ceiling_changed_requires_drain` while old bindings remain | Drain the node and finish sandbox and snapshot cleanup before applying the new policy. |
| Host reboot, host replacement, or `httpPorts` change | Standard `runtimeCPU` recovery cannot cross a boot. A changed node identity or port configuration cannot reopen the original journal. | Publish needed checkpoints and arrange compatible replacement capacity before maintenance. Follow the [replacement and cluster startup sequence](backup-and-recovery.md#bring-a-multi-node-cluster-back-in-order) for fresh remote workers. |

Resolved dynamic broker credentials live only in execution-node memory. If a restart loses the session, matching broker destinations fail closed. Reapply the complete intended network policy, including dynamic rules, to affected running sandboxes and verify authenticated upstream traffic before reopening. See [Brokered API credentials](security.md#brokered-api-credentials).

### Updating `/etc/cellglen/vmm-helper.json` safely

Do not edit `/etc/cellglen/vmm-helper.json` directly or grant the node user sudo access to `cellglen`. After draining and confirming that slots are clear, stage the candidate as a `0600` file in a private directory readable by the administrator running the preview:

```sh
CANDIDATE_POLICY="$HOME/cellglen-maintenance/new-vmm-helper.json"
cellglen host policy-apply --file "$CANDIDATE_POLICY" --dry-run &&
  sudo cellglen host policy-apply --file "$CANDIDATE_POLICY"
```

The preview validates the candidate file. Applying it as root also checks that the affected state directories are drained.

If a node reopens with a different ceiling while bindings or snapshots remain, existing sandboxes stay intact and removable, but admission is blocked by `egress_ceiling_changed_requires_drain`. Keep it drained, retire retained snapshots, and settle unfinished operations before restarting. Follow the [egress admission checks](troubleshooting.md#admission-leases-and-node-policy) if the restriction persists. During host verification, check both `host_ip_forward` and `host_forward_policy`.

## Inspect candidate binaries offline

Create a fresh, administrator-owned `0700` staging directory, for example with `STAGING_DIR=$(mktemp -d "$HOME/cellglen-upgrade.XXXXXXXX")` under `umask 077`. Download only the selected archive and its published `SHA256SUMS` there from the official release. Change into `"$STAGING_DIR"` before running the checks below. Both filenames come from one release identifier; the checksum line must match the exact archive name and digest.

```sh
RELEASE_DIR=cellglen-v0.1.0-linux-amd64
ARCHIVE="$RELEASE_DIR.tar.gz"

ACTUAL=$(sha256sum -- "$ARCHIVE") &&
  grep -Fxq -- "$ACTUAL" SHA256SUMS &&
  tar -xzf "$ARCHIVE" &&
  bash "$RELEASE_DIR/scripts/install.sh" --dry-run --prefix /usr/local &&
  "./$RELEASE_DIR/bin/cellglen" version &&
  "./$RELEASE_DIR/bin/cellglen" serve controller --version
```

Require the entire chain to succeed before installing. Keep the verified archive and extracted directory together in the private staging directory, unchanged until installation. If any check fails, stop and start over in a fresh directory. Use the [offline deployment config check](deployment.md#pre-flight-validation-offline) and `cellglen doctor --dir "$DEPLOYMENT_DIR"` instead of starting a foreground service to test a config.

## Ordered upgrade procedure

### 1. Close external traffic

Close external traffic at the load balancer. Keep administrative access for draining nodes, publishing checkpoints, and inspecting unresolved work. Do not retry an uncertain mutation under a new identity.

### 2. Publish checkpoints and take a stopped backup

Follow [consistent backup preparation](backup-and-recovery.md#prepare-a-consistent-backup). Publish needed checkpoints before stopping services. If the upgrade requires a reboot, prepare a compatible replacement before rebooting; copied metadata does not let the original `runtimeCPU` ledger reopen across boots. The node unit's `KillMode=process` does not stop running Firecracker VMs; verify separately that they have exited before copying shared execution state.

### 3. Install verified binaries and validate offline

Only after all candidate checks pass, install from the same private staging directory with `sudo bash "$STAGING_DIR/$RELEASE_DIR/scripts/install.sh" --prefix /usr/local`. Apply any changed helper policy as described above. Set `DEPLOYMENT_DIR` to the actual deployment directory on each host and validate the installed files:

```sh
cellglen doctor --dir "$DEPLOYMENT_DIR"
```

### 4. Start in order and verify

1. Start execution nodes, then controllers, then optional data gateways with `sudo cellglen service start`. If using fresh remote worker state, onboard the replacement, publish its roster entry and verify PostgreSQL registration before starting controllers, then apply refreshed replica and gateway bundles. Follow [cluster recovery order](backup-and-recovery.md#bring-a-multi-node-cluster-back-in-order). For local mode, start `cellglen-local.service` only.
2. Check `cellglen service status`, `cellglen service logs -n 50`, controller `GET /readyz`, and fresh leases in `cellglen node list -o json`.
3. Keep external traffic closed. Run `cellglen node ready node-a --reason upgrade-check` for each drained node and verify that it accepts new work.
4. Check `cellglen template list` and run the [deployment canary](deployment.md#verify-before-opening-admission). Before deleting the canary, check its placement with `cellglen node sandboxes node-a`; a canary on another node does not verify the upgraded node. If runtime or checkpoint compatibility changed, test a checkpoint restore on a compatible receiver before retiring the old runtime. Reopen external traffic only after the checks pass.

## Failure and rollback decisions

| Failure | Safe response |
| --- | --- |
| Checksum, config, or `cellglen doctor` failure before start | Do not start the candidate. If it is not installed, keep the old binaries; otherwise follow the rollback compatibility rules above. Fix the input without bypassing digests or TLS. |
| Startup rejects journal version, pool identity, or template manifest | Keep admission closed and preserve state + exact error; never edit SQLite schemas or ledger rows. |
| Health passes (`204`), but canary or `/dataset` check fails | Keep external traffic closed, drain the affected node again, and investigate with `cellglen diagnostics` and `cellglen service logs`. |
| Operation outcome is `UNKNOWN` | Retain original operation/SID/resources—reverting binaries never undoes external effects. |

## Related manuals

- [Backup and recovery](backup-and-recovery.md)
- [Day-two operations](day-two.md)
- [Troubleshooting](troubleshooting.md)
