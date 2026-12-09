# Backup and recovery

CellGlen separates policy, execution metadata, VM state, and external datasets into **four independent recovery domains**. Back them up cleanly while stopped, and never start two owners against the same execution journal.

> [!NOTE]
> Looking to investigate a timed-out request rather than restore a backup? Start with [Troubleshooting](troubleshooting.md#choose-the-recovery-route)—restoring a backup never recovers an in-flight operation.

## Inventory the four domains

| Domain | What to back up | Does NOT cover |
| --- | --- | --- |
| **1. Policy and registration** | **Single-host local mode**: `dataDir/policy.sqlite` (copied while `cellglen-local.service` is stopped). **Multi-node mode**: consistent PostgreSQL backup + controller `dataDir` binding and config. | Node journal, VM RAM/disk, external `/dataset` |
| **2. Node execution metadata** | While the node is stopped: node `stateDir` (`agent.sqlite`) + `nodeResources.stateDir` (`resources.sqlite`) from the **exact same stopped point**, plus node config and `/etc/cellglen/vmm-helper.json`. | VM RAM/disk, external `/dataset` |
| **3. Guest state** | Committed shared checkpoint receipts (`{id, manifestSHA256}` from `cellglen checkpoint publish`) + S3 `checkpointStore` objects + the exact matching Firecracker, kernel, `envd`, and template set. | Current `/dataset` contents, cluster policy |
| **4. External dataset** | S3 bucket versioning/backups, binding definition, read-only credentials, and CA trust. | VM RAM/disk, operations, cluster policy |

Keep a private manifest linking all four domains to the same backup point. Checkpoint archives contain live guest RAM and can hold secrets—protect them like credentials.

## Prepare a consistent backup

1. **Drain affected nodes** (multi-node) and close external admission:
   ```sh
   cellglen node drain node-a --reason "scheduled-backup"
   cellglen node list
   ```
   Confirm accepted work has finished or inspect remaining unsettled work with `cellglen diagnostics backlog --node node-a`.
2. **Publish any VM state you must retain** before stopping (local snapshots and `202` pending publications are not cross-host durable backups):
   ```sh
   cellglen -o json snapshot create "$SID"
   cellglen -o json checkpoint publish "$SNAP_ID"
   # Save the 201 receipt: { id, manifestSHA256 }
   ```
3. **Stop services cleanly** so no SQLite WAL writes or live Firecracker processes remain:
   ```sh
   sudo cellglen service stop
   ```
   Verify the service is inactive (`cellglen service status`) and no owned `firecracker` processes remain.
4. **Copy metadata while stopped**:
   - Copy node `stateDir` (or `dataDir/execution` in local mode) and `nodeResources.stateDir` **together** preserving `0700`/`0600` modes and ownership. Never copy live SQLite files (a live main DB file can miss committed WAL frames).
   - Take a consistent PostgreSQL dump (multi-node) or copy stopped `dataDir/policy.sqlite` (single-host), plus controller `dataDir` and `/etc/cellglen/vmm-helper.json`.
   - Snapshot external S3 datasets using your storage provider's backup/versioning tools.
5. **Verify completeness** across all four domains before restarting or modifying binaries.

## Restore node metadata

Restore `stateDir` and `nodeResources.stateDir` **together** on the **same host** with matching configuration while the service is stopped:

- Never run the original node and a restored copy simultaneously.
- Do not move a node's journal/resource ledger to a different physical host—the ledger pins host-specific process, cgroup, and filesystem identities. To move workloads across hosts, restore a committed Full checkpoint instead.
- On startup (`sudo cellglen service start`), the node reconciles retained accepted work and expires elapsed leases automatically.

## Recover a committed Full checkpoint

Use `cellglen checkpoint` (or the [checkpoint HTTP API](../guides/checkpoints.md))—never manually copy archive objects into a node home:

1. Locate your committed `201` receipt (`CHECKPOINT_ID` and `MANIFEST_SHA256`) and verify or restore the matching external `/dataset` version.
2. Inspect metadata on a compatible receiver node (matching Firecracker, kernel, `envd`, geometry, `httpPorts`, and egress ceiling):
   ```sh
   cellglen -o json checkpoint get "$CHECKPOINT_ID" \
     --manifest-sha256 "$MANIFEST_SHA256" \
     --node node-b
   ```
3. Restore on the pinned receiver with a stable `--operation-id`:
   ```sh
   cellglen -o json checkpoint restore "$CHECKPOINT_ID" \
     --manifest-sha256 "$MANIFEST_SHA256" \
     --node node-b \
     --timeout 300 \
     --operation-id restore-dr-001
   ```
4. Handle the result cleanly:
   - **`201` (`succeeded`)**: connect using the new `sandboxID` and private handle file, verify application state, and fence external side effects before allowing source and fork to both act.
   - **`202` (`accepted`)**: save the complete returned descriptor and re-submit unchanged to continue on the **same** receiver.
   - **`400`/`409`**: inspect digest, receiver compatibility, storage selection, or egress/port ceiling (never edit expected digests).
   - **`501` (exit `7`)**: `checkpointStore` is not configured on that node.
   - **Exit `6` (`UNKNOWN`)**: retain the operation receipt (`cellglen operation get --receipt ...`) and inspect via `cellglen diagnostics` before acting.

## Bring a multi-node cluster back in order

1. Restore PostgreSQL policy and controller `dataDir` binding.
2. Restore stopped node metadata (`stateDir` + `nodeResources.stateDir`) and verify matching templates/datasets.
3. Start worker `node-agent` hosts (`sudo cellglen service start`), then controller hosts, then optional `data-gateway` hosts (with matching pinned node incarnations).
4. Verify health (`cellglen service status`), registration/leases (`cellglen node list`), and an owned canary before running `cellglen node ready`.

## Retention notes

Keep committed checkpoint archives, receipts, and the exact Firecracker/kernel/`envd`/template set required to restore them. v0.1.0 has no automatic shared-checkpoint garbage collection—retire local snapshots via `cellglen snapshot delete` and verify uncertain host cleanup with [owned-resource release](troubleshooting.md#owned-resource-release-after-an-uncertain-operation).
