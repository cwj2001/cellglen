# Upgrades

Run v0.1.0 upgrades inside a stopped maintenance window — mixed-version rolling upgrades are not supported. Record current and candidate binary digests, Firecracker/kernel/`envd` versions, and template geometry before changing any host.

## Compatibility and rollback rules

- **Back up first**: follow [Backup and recovery](backup-and-recovery.md) (vault DB, `data/secrets.key` / `CELLGLEN_SECRETS_KEY_FILE`, broker `secretFile` files, stopped node metadata, committed checkpoint receipts/objects, and S3 datasets).
- **No automatic state downgrade**: reverting binaries does not roll back persisted state or schema changes. Startup checks journal compatibility on a private copy first — if rejected, preserve it (no in-place migration from older journal formats; finish or recover workloads onto a fresh node).
- **Dynamic broker sessions**: resolved dynamic credentials live in worker memory only and fail closed after restarts; reapply complete network policies to affected running sandboxes before reopening ([Brokered API credentials](security.md#brokered-api-credentials)).

| Change | Compatibility rule | Required action |
| --- | --- | --- |
| **Same-boot daemon restart** | Reuses journal, incarnation, and ledger only when identities still match | Keep `stateDir`, `nodeResources.stateDir`, `worker.home`, and cgroups in place; `sudo cellglen service restart`. |
| **Platform binary update** | Mixed versions unsupported | Update `cellglen`, `vmm-helper`, and `/usr/local/share/cellglen/envd` together before restart. Note: installing a new `envd` binary does **not** update existing prepared templates — rebuild and qualify templates to upgrade guest `envd`, while retaining matching artifacts for existing checkpoints. |
| **Runtime or template catalog change** | Checkpoints need matching runtime digests; journal needs matching normalized catalog | Keep compatible runtime set for checkpoints; build/configure new catalogs on a fresh node rather than editing an existing node's catalog. |
| **Helper policy (`/etc/cellglen/vmm-helper.json`)** | Changed ceiling blocks admission (`egress_ceiling_changed_requires_drain`) while bindings/snapshots remain | Drain, finish sandbox & snapshot cleanup, then apply with `host policy-apply`. |
| **Host reboot, replacement, or `httpPorts` change** | `runtimeCPU` cannot cross boots; changed identity/ports cannot reopen old journal | Publish checkpoints first and onboard replacement capacity ([cluster recovery order](backup-and-recovery.md#bring-a-multi-node-cluster-back-in-order)). |

### Updating `/etc/cellglen/vmm-helper.json` safely

Never edit `/etc/cellglen/vmm-helper.json` in place or add `cellglen` to node sudoers. After draining and confirming slots are empty, stage a `0600` candidate and apply as administrator:

```sh
CANDIDATE_POLICY="$HOME/cellglen-maintenance/new-vmm-helper.json"
cellglen host policy-apply --file "$CANDIDATE_POLICY" --dry-run &&
  sudo cellglen host policy-apply --file "$CANDIDATE_POLICY"
```

If admission remains blocked (`egress_ceiling_changed_requires_drain`), retire retained snapshots and settle unfinished ops before restarting ([admission checks](troubleshooting.md#admission-leases-and-node-policy)); also verify `host_ip_forward` and `host_forward_policy`.

## Inspect candidate binaries offline

From an administrator-owned `0700` staging directory (`umask 077`, `STAGING_DIR=$(mktemp -d "$HOME/cellglen-upgrade.XXXXXXXX")`) containing only the official archive and `SHA256SUMS`:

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

Require the entire chain to succeed before installing (if anything fails, discard and start in a fresh directory). Validate configs via [offline validation](deployment.md#pre-flight-validation-offline) and `cellglen doctor --dir "$DEPLOYMENT_DIR"`.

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
   - Start execution nodes → controllers → optional data gateways (`sudo cellglen service start`; local mode: `cellglen-local.service`). For fresh remote workers, follow [cluster recovery order](backup-and-recovery.md#bring-a-multi-node-cluster-back-in-order).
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
