# Backup and recovery

Back up policy and credentials, node metadata, guest state, and external datasets separately. Publish checkpoints while the node is running; copy execution metadata only after it has stopped. Never run two services against the same execution journal.

> [!NOTE]
> Looking to investigate a timed-out request rather than restore a backup? Start with [Troubleshooting](troubleshooting.md#choose-the-recovery-route)—restoring a backup never recovers an in-flight operation.

## Inventory the four domains

| Domain | What to back up |
| --- | --- |
| Policy and credentials | Local: stopped controller `dataDir`, including `policy.sqlite` and the separate vault `secrets.sqlite`. Cluster: consistent PostgreSQL backup including the vault, plus each controller's `dataDir` and config. In both modes save `data/secrets.key` (the default is `secrets.key` under `dataDir`), the actual key file named by `CELLGLEN_SECRETS_KEY_FILE` if set, and operator-managed broker `secretFile` files. Include deployment configuration, separately managed TLS certificates, keys and CA trust, and the PostgreSQL DSN if used. |
| Node execution metadata | Node `stateDir` (`agent.sqlite`) and `nodeResources.stateDir` (`resources.sqlite`) from the same stopped point, plus the node config and `/etc/cellglen/vmm-helper.json`. See [restore limits](#restore-node-metadata) before relying on a file copy. |
| Guest state | Committed `cellglen checkpoint publish` receipts (`id` and `manifestSHA256`), the S3 `checkpointStore` objects and access configuration, and the matching Firecracker, kernel, `envd`, and templates. |
| External dataset | S3 object versions or backups, the binding definition, read-only credentials, and CA trust for `/dataset`. Checkpoint archives do not include the dataset. |

Keep a private inventory linking the four backups. Include these deployment and operator files alongside the policy and credential backup:

- The primary's `cluster-state.json`, required to generate new role bundles, and each joined deployment's `bundle-manifest.json`, required for bundle updates.
- The operator CLI profile JSON (the selected `CELLGLEN_CONFIG` or the default `$XDG_CONFIG_HOME/cellglen/config.json`, normally `~/.config/cellglen/config.json`) and its referenced CA trust, management API key, and `operatorTLS` certificate and private key. Include the generated deployment `client/` files where present. Record any external paths so the profile can find its files after recovery.

Restore the vault with the original encryption key; an override takes precedence over the default key file. Protect key and credential backups separately from the encrypted database. Checkpoint archives can contain secrets from guest RAM or disk; protect them as sensitive material.

## Prepare a consistent backup

1. **Close external traffic** at the load balancer or ingress. For a cluster, drain each affected execution node (`cellglen node drain node-a --reason scheduled-backup`). Keep administrative access available.
2. **Publish checkpoints for sandboxes you need to recover.** Set `SID` to the existing sandbox ID and run:
   ```sh
   cellglen -o json snapshot create "$SID"
   ```
   Set `SNAP_ID` to the returned `.data.id`, then run:
   ```sh
   cellglen -o json checkpoint publish "$SNAP_ID"
   ```
   If `.httpStatus` is `201`, save `.data` and record its `id` as `CHECKPOINT_ID` and `manifestSHA256` as `MANIFEST_SHA256`. If it is `202`, save the latest response's complete `.data` descriptor unchanged. Before creating response or continuation files, set `umask 077`; use caller-owned `0600` files in a caller-owned `0700` directory, for example one created with `mktemp -d`. Set `CONTINUATION_FILE` to the file's canonical absolute path and continue with `cellglen -o json checkpoint publish "$SNAP_ID" --request-file "$CONTINUATION_FILE"`. Check each new response, continuing with the latest descriptor until publication returns `201`. A local snapshot or unresolved publication is not a shared backup.
3. **Finish or delete the remaining sandboxes** through the normal API. On a cluster, use `cellglen node sandboxes node-a` and `cellglen diagnostics backlog --node node-a` to check for remaining sandboxes and unresolved operations. Leave the original state in place if cleanup is uncertain.
4. **Stop every service that can write the state you are copying.** Run `sudo cellglen service stop` for each affected service and confirm it is inactive with `cellglen service status`. The node and local units use `KillMode=process`: systemd stops the main process, not running Firecracker VMs. Separately verify that the affected VMMs have exited on each host before copying shared execution state. See [host checks for sandbox cleanup](troubleshooting.md#owned-resource-release-after-an-uncertain-operation).
5. **Copy the stopped state for the backup; leave the originals in place.** Copy `stateDir` (local: `dataDir/execution`) and `nodeResources.stateDir` together. Copy entire stopped SQLite directories, including any sidecar files; the main file alone can omit committed WAL frames. Preserve ownership and private permissions. Take the PostgreSQL backup if applicable, save the deployment metadata and operator-profile files listed above, and back up the external S3 dataset.
6. **Verify completeness** across all four domains before restarting services or replacing binaries.

## Restore node metadata

For a process restart, keep `stateDir`, `nodeResources.stateDir`, and `worker.home` in place with matching configuration. If startup accepts the original state, it reconciles retained work and expired leases. Never start the original node and a restored copy in parallel.

Both standard provisioning paths (`cellglen init` and `cellglen cluster node-bundle`) enable `runtimeCPU`. Automatic recovery is limited to a process restart on the same host **within the same Linux boot**. It requires the original device and inode identities for `resources.sqlite` and `authority.lock`, the original delegated cgroup root and any tracked child cgroups, and unchanged CPU policy and parent limit. Replacing a file or cgroup at the same path does not preserve its identity, and rebooting changes the boot ID. When enrolled, disk quotas independently verify the original backing directory and resource-state mount identities.
+
+An ordinary file copy is not a restorable substitute for the original `runtimeCPU` ledger. Even without `runtimeCPU`, paired copies from the same stopped point do not restore VMs or prove the host resources still match. Before a planned reboot, publish needed checkpoints and arrange compatible replacement capacity. If the original state cannot reopen, preserve it for inspection and [restore a committed checkpoint](#recover-a-committed-full-checkpoint) on a compatible node with fresh state. For a remote worker, follow the registration and roster steps below rather than overwriting the original ledger or reusing its registration.

## Recover a committed full checkpoint

Use `cellglen checkpoint` (or the [checkpoint HTTP API](../guides/checkpoints.md))—never manually copy archive objects into a node home:

1. Set `CHECKPOINT_ID` and `MANIFEST_SHA256` from `id` and `manifestSHA256` in the committed publication receipt. Verify or restore the matching external `/dataset` version. The receiver must be ready to admit the restored sandbox.
2. Inspect metadata on a compatible receiver node (matching Firecracker, kernel, `envd`, and VM geometry, with a compatible egress ceiling and the required `httpPorts`):
   ```sh
   cellglen -o json checkpoint get "$CHECKPOINT_ID" \
     --manifest-sha256 "$MANIFEST_SHA256" \
     --node node-b
   ```
3. After the metadata check succeeds, restore on the same receiver with an `--operation-id` unique to this restore. `--timeout 300` sets a five-minute sandbox lease, not a command or HTTP deadline:
   ```sh
   cellglen -o json checkpoint restore "$CHECKPOINT_ID" \
     --manifest-sha256 "$MANIFEST_SHA256" \
     --node node-b \
     --timeout 300 \
     --operation-id restore-dr-001
   ```
4. Check `.httpStatus` in the JSON result:
   - **`201`**: use the new `.data.sandboxID` and the CLI's saved private handle. Verify the application state. Prevent duplicate writes or jobs if the original sandbox is still running.
   - **`202`**: set `umask 077` before writing the complete `.data` descriptor unchanged to a caller-owned `0600` file in a caller-owned `0700` directory. Set `CONTINUATION_FILE` to its canonical absolute path and use `cellglen -o json checkpoint restore "$CHECKPOINT_ID" --request-file "$CONTINUATION_FILE"`. Keep the same receiver and check the latest response before acting.
   - **`400`/`409`**: inspect digest, receiver compatibility, storage selection, or egress/port ceiling (never edit expected digests).
   - **`501` (exit `7`)**: `checkpointStore` is not configured on that node.
   - **Exit `6` (`UNKNOWN`)**: retain the operation receipt (`cellglen operation get --receipt ...`) and inspect via `cellglen diagnostics` before acting.

## Bring a multi-node cluster back in order

1. Keep external traffic closed. Restore PostgreSQL, controller state and configuration, and the vault key that matches the database.
2. For a same-boot daemon restart, reuse original execution state only within the limits above. If a remote worker needs fresh state, use [full worker onboarding](day-two.md#add-or-remove-execution-nodes) with a new node ID. Prepare compatible templates and datasets and start the worker before publishing. With the primary stopped, use `cellglen cluster publish` to publish the new roster and register the new worker in PostgreSQL; confirm the published roster and registration with `cellglen cluster status`. Retire the old worker separately using the applicable removal procedure.
3. Start execution nodes, then controllers, then optional data gateways. After a roster or incarnation change, regenerate and apply replica and gateway bundles via the [bundle update procedure](day-two.md#restart-certificate-renewal-and-directory-refresh) before returning those services to traffic. Verify gateway incarnation pins, `cellglen service status`, controller `GET /readyz`, and fresh leases in `cellglen node list -o json`. Run `cellglen node ready NODE_ID` for each drained receiver, verify admission, then restore any needed checkpoints.
4. With the load balancer still closed to external traffic, run the [deployment canary](deployment.md#verify-before-opening-admission) and confirm its ID appears in `cellglen node sandboxes node-a` before deleting it. A canary placed on a different node does not verify the recovered node. Reopen external traffic only after the checks pass.

## Retention notes

Keep committed checkpoint archives, receipts, and the exact Firecracker/kernel/`envd`/template set required to restore them. v0.1.0 has no automatic shared-checkpoint garbage collection—retire local snapshots via `cellglen snapshot delete` and verify uncertain host cleanup with [owned-resource release](troubleshooting.md#owned-resource-release-after-an-uncertain-operation).
