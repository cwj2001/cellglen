# Backup and recovery

Back up policy and credentials, node metadata, guest state, and external datasets separately. Publish checkpoints while the node is running; copy execution metadata only after services stop. Never run two services against the same execution journal.

> [!NOTE]
> Investigating a timed-out request rather than restoring from backup? Start with [Troubleshooting](troubleshooting.md#choose-the-recovery-route) — restoring a backup never recovers an in-flight operation.

## Inventory the four domains

| Domain | What to back up |
| --- | --- |
| **Policy & credentials** | **Local**: stopped controller `dataDir` (`policy.sqlite` + `secrets.sqlite`). **Cluster**: consistent PostgreSQL backup + each controller's `dataDir`/config. Both: `data/secrets.key` (and `CELLGLEN_SECRETS_KEY_FILE` target if set), broker `secretFile` files, TLS certs/keys/CAs, and PG DSN. |
| **Node metadata** | Stopped `stateDir` (`agent.sqlite`) + `nodeResources.stateDir` (`resources.sqlite`) from the same point, node config, and `/etc/cellglen/vmm-helper.json` (see [restore limits](#restore-node-metadata)). |
| **Guest state** | Committed `checkpoint publish` receipts (`id`, `manifestSHA256`), S3 `checkpointStore` objects/config, and matching Firecracker, kernel, `envd`, and templates. |
| **External dataset** | S3 object versions/backups, binding definition, read-only credentials, and CA trust for `/dataset` (excluded from checkpoint archives). |

Also retain in your private inventory:
- Primary `cluster-state.json` (needed to generate bundles) and each joined host's `bundle-manifest.json` (needed for bundle updates).
- Operator CLI profile (`CELLGLEN_CONFIG` or `~/.config/cellglen/config.json`), its referenced CA, management key, `operatorTLS` cert/key, and generated `client/` files.
- Protect vault keys separately from encrypted databases; treat checkpoint archives as sensitive material.

## Prepare a consistent backup

1. **Close external traffic** at the load balancer and drain affected cluster workers (`cellglen node drain "$NODE_ID" --reason scheduled-backup`; single-host mode uses `NODE_ID=local` and has no drain step).
2. **Publish shared checkpoints** for any sandboxes you need to recover. Snapshots require a **running, unexpired** source — resume suspended sandboxes and verify readiness before capture (or rely on an already-committed checkpoint):
   ```sh
   SNAP_ID=$(cellglen -o json snapshot create "$SID" |
     jq -er 'select(.httpStatus == 201 and .data.state == "ready") | .data.id')
   cellglen -o json checkpoint publish "$SNAP_ID"
   ```
   Save `CHECKPOINT_ID` (`.data.id`) and `MANIFEST_SHA256` (`.data.manifestSHA256`) once `.httpStatus` returns `201` (if `202`, follow [continuing a 202 checkpoint response](../guides/checkpoints.md#quick-cli-workflow)).
3. **Clear remaining sandboxes** through the API and verify `cellglen diagnostics backlog --node "$NODE_ID"` is empty (on clusters, also check `cellglen node sandboxes "$NODE_ID"`). Leave state untouched if cleanup is uncertain.
4. **Stop writing services & confirm VMM exit**: run `sudo cellglen service stop` and verify `cellglen service status`. Because local/node units use `KillMode=process`, separately verify Firecracker VMMs have exited before copying state ([host checks](troubleshooting.md#owned-resource-release-after-an-uncertain-operation)).
5. **Copy stopped state**: copy entire `stateDir` (local: `dataDir/execution`) and `nodeResources.stateDir` directories together (including SQLite WAL/SHM sidecars; preserve ownership/permissions), back up PostgreSQL, deployment metadata, operator profile, and S3 datasets, then verify completeness across all four domains.

## Restore node metadata

Keep `stateDir`, `nodeResources.stateDir`, and `worker.home` in place with matching config for a same-boot daemon restart. Never start the original node and a restored copy in parallel.

- **Same-boot `runtimeCPU` limit**: both `cellglen init` and `cluster node-bundle` enable `runtimeCPU` by default. Automatic ledger reopening works **only within the same Linux boot** and requires unchanged device/inode identities for `resources.sqlite` and `authority.lock`, original delegated cgroups, and unchanged CPU policy/parent limit (disk quotas independently check backing mount identities).
- **Host reboots & replacements**: a `runtimeCPU` ledger cannot reopen after a reboot, and metadata backups do not restore running VMs. Publish checkpoints before planned reboots; if original state cannot reopen, preserve it for inspection and [restore checkpoints](#recover-a-committed-full-checkpoint) onto a compatible node with fresh state.

## Recover a committed full checkpoint

Always use `cellglen checkpoint` (or the [checkpoint API](../guides/checkpoints.md)) — never copy archive objects into `worker.home` manually:

1. Verify or restore the matching `/dataset` S3 version and confirm a ready, compatible receiver node (matching Firecracker, kernel, `envd`, VM geometry, egress ceiling, and `httpPorts`).
2. Inspect metadata on a compatible receiver first (set `RECEIVER_NODE=local` on single-host deployments, or a cluster worker ID such as `node-b`):
   ```sh
   RECEIVER_NODE=local   # or e.g. node-b on a multi-node cluster
   cellglen -o json checkpoint get "${CHECKPOINT_ID:?Set CHECKPOINT_ID}" \
     --manifest-sha256 "${MANIFEST_SHA256:?Set MANIFEST_SHA256}" --node "$RECEIVER_NODE"
   ```
3. Only after the metadata check succeeds (`200`), restore on the **same** receiver with a unique `--operation-id` (`--timeout 300` sets the sandbox lease):
   ```sh
   cellglen -o json checkpoint restore "$CHECKPOINT_ID" \
     --manifest-sha256 "$MANIFEST_SHA256" --node "$RECEIVER_NODE" \
     --timeout 300 --operation-id restore-dr-001
   ```
4. Handle the response:
   - **`201`**: use the new `.data.sandboxID` and saved CLI handle; prevent duplicate writes if the original sandbox is still running.
   - **`202`**: continue on the same receiver using `--request-file "$CONTINUATION_FILE"` ([continuation steps](../guides/checkpoints.md#quick-cli-workflow)).
   - **`400` / `409`**: fix receiver compatibility, storage selection, or ceiling (never edit expected digests). If `409` reports `runtime_version_unavailable`, the restored sandbox may already exist — preserve the response body and inspect the returned SID before retrying.
   - **`501` (exit `7`)**: `checkpointStore` is not configured on that node.
   - **Exit `6` (`UNKNOWN`)**: retain the receipt (`cellglen operation get --receipt ...`) and inspect via `cellglen diagnostics operations --node "$RECEIVER_NODE"`.

## Bring a multi-node cluster back in order

1. **Restore control data (traffic closed)**: restore PostgreSQL, controller state/config, and the matching original vault key.
2. **Prepare workers**: reuse execution state only for same-boot daemon restarts. For fresh remote workers, onboard a **new node ID** ([worker onboarding](day-two.md#add-or-remove-execution-nodes)), prepare templates/datasets, start `node-agent`, publish with the primary stopped (`cellglen cluster publish`), verify via `cluster status`, and retire old workers separately.
3. **Start & refresh in order**: start execution nodes → controllers → optional data gateways. After any roster or incarnation change, refresh replica and gateway bundles ([bundle updates](day-two.md#restart-certificate-renewal-and-directory-refresh)), verify gateway incarnation pins, `service status`, `/readyz`, and fresh leases (`node list -o json`), then run `cellglen node ready NODE_ID` and restore checkpoints.
4. **Canary before reopening**: with external LB still closed, run a [canary](deployment.md#verify-before-opening-admission), verify its ID appears in `cellglen node sandboxes node-a` before deleting it, then reopen external traffic.

## Retention notes

Keep committed checkpoint archives, receipts, and the exact Firecracker/kernel/`envd`/template set required to restore them. Retire local snapshots via `cellglen snapshot delete`, list and tombstone unneeded S3 checkpoints via `cellglen checkpoint list` and `cellglen checkpoint delete` (active remote-hibernated pins are protected with `409`), and reclaim expired S3 objects directly with `cellglen checkpoint gc --config <FILE> --dry-run` / `--grace 24h` ([checkpoint retention and GC](../guides/checkpoints.md#retention-and-cleanup)). Verify uncertain host cleanup with [owned-resource release](troubleshooting.md#owned-resource-release-after-an-uncertain-operation).
