# Upgrades

Upgrades in v0.1.0 use a **planned stopped maintenance window** (rolling mixed-version upgrades are planned for v1.0). Record your current and candidate binary digests, Firecracker/kernel/`envd` pins, template geometry, and four-domain backups before changing any host.

## Compatibility and rollback rules

- **Four-domain backups first**: before upgrading, back up policy (`policy.sqlite` or PostgreSQL + `dataDir`), stopped node execution metadata (`stateDir` + `nodeResources.stateDir`), committed checkpoint receipts, and external `/dataset` versions per [Backup and recovery](backup-and-recovery.md).
- **Code rollback is not state rollback**: reverting binaries does not undo persisted writes or guarantee that an older binary can read a newer schema. Keep cold backups and the exact runtime set needed for any retained checkpoints.
- **Node journal compatibility**: CellGlen v0.1.0 uses a versioned SQLite execution journal (including durable integrity fences). Incompatible journal versions are refused with files left untouched—there is no in-place migrator from pre-v0.1.0 formats. Moving from an older journal format requires a drained node, settled custody, a cold backup, and a fresh `stateDir`.
- **Startup WAL/header safety**: under the node authority flock, startup inspects a temporary private copy (bounded to 1 GiB, requiring 64 KiB free headroom in `TMPDIR`) before opening the writable journal, refusing incompatible versions without touching original files.

## Decide the direction before maintenance

| Change | Compatibility rule | Required action |
| --- | --- | --- |
| **Same-version restart** | Preserves journal, incarnation, and physical resource ledger | Restart cleanly with `sudo cellglen service restart`; keep all three node paths unchanged. |
| **Platform binary update** | Newer nodes may advertise fields older controllers reject | Upgrade the 3-binary release (`cellglen`, `vmm-helper`, bundled `cellglen-envd`) on controller hosts first, then worker node hosts, then optional gateway hosts. |
| **Firecracker, kernel, `cellglen-envd`, or template geometry change** | Existing shared checkpoint archives require identical runtime digests and geometry | Keep the matching old runtime set available while checkpoints depend on it; rebuild new templates into fresh directories with `cellglen template build`. |
| **Root egress ceiling or `/etc/cellglen/vmm-helper.json` change** | No live ceiling mutation; changed ceiling fences new admission (`egress_ceiling_changed_requires_drain`) until drained | Drain and settle all active sandboxes/snapshots, then apply atomically with `sudo cellglen host policy-apply --file <FILE>`. |
| **Host replacement or `httpPorts` change** | `httpPorts` and node incarnation are immutable journal custody | Provision a new drained authority and update gateway pins via a fresh `cellglen cluster gateway-bundle` rather than editing journals. |

### Updating `/etc/cellglen/vmm-helper.json` safely

Never edit `/etc/cellglen/vmm-helper.json` by hand or grant `cellglen` in node sudoers (`sudoers` must permit ONLY `vmm-helper`). After draining the node and confirming zero live/unsettled slots:

```sh
# Validate candidate policy offline (unprivileged)
cellglen host policy-apply --file /root/new-vmm-helper.json --dry-run

# Publish atomically in-process as root (checks old & new stateDirs are drained, retains .previous)
sudo cellglen host policy-apply --file /root/new-vmm-helper.json
```

If a node reopens with a different ceiling while bindings or snapshots remain, existing sandboxes stay intact and removable while new admission closes cleanly (`egress_ceiling_changed_requires_drain`) until drained.

## Inspect candidate binaries offline

Verify new release archives (`sha256sum -c SHA256SUMS`, extract, and run `bash cellglen-<ver>-linux-amd64/scripts/install.sh --dry-run --prefix /usr/local`) and inspect binary build identities before touching live services:

```sh
cellglen version
cellglen serve controller --version
```

Verify release archive SHA-256 digests against `SHA256SUMS` and inspect `--version` output offline. Never start `cellglen serve controller` or `cellglen serve node-agent` just to test a config file—always run `cellglen config check` and `cellglen doctor --dir <dir>` first.

## Ordered upgrade procedure

### 1. Freeze admission and drain

```sh
cellglen node drain node-a --reason "upgrade-v0.1.x"
cellglen diagnostics backlog --node node-a
```

Wait for accepted sandboxes to finish (or publish checkpoints for workloads you must preserve). Keep any UNKNOWN operations under their original identities.

### 2. Stop services and take a consistent backup

```sh
sudo cellglen service stop
```

Complete [consistent backup preparation](backup-and-recovery.md#prepare-a-consistent-backup) while services are stopped and zero owned `firecracker` processes are running.

### 3. Install verified binaries and validate offline

Verify and extract the release archive (`sha256sum -c SHA256SUMS && tar -xzf cellglen-<ver>-linux-amd64.tar.gz`), install with `sudo bash cellglen-<ver>-linux-amd64/scripts/install.sh --prefix /usr/local` (or `sudo bash scripts/install.sh --archive ... --checksums SHA256SUMS --prefix /usr/local` from a source checkout), update any changed `/etc/cellglen/vmm-helper.json` via `sudo cellglen host policy-apply`, and run read-only verification:

```sh
cellglen doctor --dir "$DEPLOYMENT_DIR"
```

### 4. Start in order and verify

1. Start controller and worker hosts with `sudo cellglen service start` (for single-host local mode, start `cellglen-local.service`).
2. Start optional `data-gateway` hosts (after refreshing their node directory if any node incarnation changed).
3. Verify each layer independently:
   - Service status: `cellglen service status` and `cellglen service logs -n 50`
   - Node admission & lease freshness (multi-node): `cellglen node list`
   - Templates & owned canary: `cellglen template list` + bounded sandbox create/exec/delete
   - Checkpoint restore (if your upgrade touches runtime/checkpoint paths): test restore of a real checkpoint before retiring old runtimes.
4. Return drained nodes to service:
   ```sh
   cellglen node ready node-a --reason "upgrade-verified"
   ```

## Failure and rollback decisions

| Failure | Safe response |
| --- | --- |
| Checksum, config, or `cellglen doctor` failure before start | Keep old binaries; fix the input without bypassing digests or TLS. |
| Startup rejects journal version, pool identity, or template manifest | Keep admission closed and preserve state + exact error; never edit SQLite schemas or ledger rows. |
| Health passes (`204`), but canary or `/dataset` check fails | Leave node drained and investigate via `cellglen diagnostics` and `cellglen service logs`. |
| Operation outcome is `UNKNOWN` | Retain original operation/SID/resources—reverting binaries never undoes external effects. |

## Related manuals

- [Backup and recovery](backup-and-recovery.md)
- [Day-two operations](day-two.md)
- [Troubleshooting](troubleshooting.md)
