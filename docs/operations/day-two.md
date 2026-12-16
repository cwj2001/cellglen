# Day-two operations

Use this guide to inspect a running v0.1.0 deployment, take execution nodes out of service, and rotate credentials.

**Three independent checks** govern every operational decision:
- **Liveness**: is the daemon running and answering `/healthz` (`204`)?
- **Readiness and admission**: does the controller's `/readyz` return `200`, and does its JSON report `admitting: true`? Check node leases, policy, and capacity before attributing a create failure to the controller.
- **Data path**: can an authorized sandbox handle run commands and read files through `sandboxUrl`?

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/deployment-checks-light.svg#gh-light-mode-only" alt="Prepare identities and persistent stores, start nodes, controller and optional gateway in order, then verify liveness, admission and an owned data path before opening admission." />
  <img src="../diagrams/deployment-checks-dark.svg#gh-dark-mode-only" alt="Prepare identities and persistent stores, start nodes, controller and optional gateway in order, then verify liveness, admission and an owned data path before opening admission." />
</p>

## The routine observation sequence

When users report "existing sandboxes work, but new creates fail," run these checks in order and stop at the first discrepancy. None changes cluster or sandbox state:

```sh
# 1. Check local systemd service status and recent logs (pass --name if >1 CellGlen unit exists on the host)
cellglen service status
cellglen service logs -n 100

# 2. Check host and config health (checks depend on the deployment role)
cellglen doctor --dir "$DEPLOY_DIR"

# 3. Check cluster PostgreSQL revision, drift, and node leases/admission (multi-node; uses default profile or CELLGLEN_CONFIG)
cellglen cluster status --dir /srv/cellglen-controller
cellglen node list -o json

# 4. Check observed template catalog
cellglen template list
```

| Question | CLI command | What to look for |
| --- | --- | --- |
| Is the service running? | `cellglen service status` / `GET /healthz` (`204`) | `ActiveState=active`, `SubState=running`; process liveness does not prove admission. |
| Is cluster config in sync with PG? | `cellglen cluster status --dir <ctrl-dir>` | Published PG revision, registered nodes, policy versions, zero config drift. |
| Is the controller ready to serve traffic? | `GET /readyz` | `200` with `ready: true`; check `admitting` separately for new placement. |
| Can the node accept new work? | `cellglen node list -o json` | Expected `incarnation`, `leaseFresh: true`, `state: "ready"`, `accepting: true`. The default table summarizes lease and admission in `HEALTH`. |
| What is unsettled on a node? | `cellglen diagnostics node <id>` & `diagnostics backlog --node <id>` | `available`, `admissionReasonCode`, capacity gauges, unsettled ops (missing field = unknown, not zero). |
| What did egress & broker allow/deny? | `cellglen egress audit <sid>` (add `-o json` for full schema) | `verdict`, destination, `ruleID` (NFLOG + `broker:<route>`), `observedCount`, `persistenceAvailable`, drop/gap counts. |

In multi-node clusters, node freshness is maintained by both node heartbeats and the controller's background authenticated `Info` observer (up to 8 workers, 2 s per read, sweeping every `nodeLeaseSeconds / 3`). Public diagnostic reads are strictly read-only and never trigger reconciliation or policy application.

Use `GET /readyz`, not `/healthz`, for controller load-balancer readiness. It uses the controller's cached node observations. If all fresh nodes are draining, it can return `200` with `admitting: false` so existing traffic can continue. A `503` reports `configuration_superseded` or `no_eligible_nodes` (no usable fresh observation). Readiness does not establish available capacity for a particular template or that a sandbox's data path works.

### High-density host and certificate checks

Run `cellglen doctor --dir "$DEPLOY_DIR"` with the role's deployment directory. It does not change cluster or sandbox state. On local and worker hosts, it creates and removes brief temporary probe files to verify filesystem permissions and reflink support. Check `arp_neighbor_table` (the IPv4 neighbor table needs at least `3 × maxInstances + 128` entries) and `port_range_overlap` (forwarded ports and unreserved slot DNS/broker ports must not collide with the host's ephemeral range). TLS material checks on controllers, workers, and gateways flag invalid or expired certificates and warn when checked certificates expire within 30 days.

- `nested_kvm_density`: Keep `maxInstances <= 900` per host on nested KVM. Some cloud hypervisors can experience shadow-EPT/VMCS thrashing near 1,000 nested microVMs. Use bare-metal KVM for higher density.
- `sudo_probe_interfaces`: Ensure `/etc/sudo.conf` sets `Set probe_interfaces false` (configured automatically by `cellglen host setup`) so `sudo` does not scan every `cgv*` host veth via `getifaddrs()` under `rtnl_lock` on each `vmm-helper` call.
- `kvm_jail_access`: Jailed Firecracker VMM UIDs (`uidBase + slot`) open the bind-mounted `/dev/kvm` without supplementary groups. On distributions such as Ubuntu 24.04 where `udev` defaults `/dev/kvm` to `0660 root:kvm`, grant `0666` persistently with `/etc/udev/rules.d/99-kvm-cellglen.rules` (`KERNEL=="kvm", MODE="0666"`).

On hosts running NetworkManager, exclude CellGlen's host-side sandbox veths from NetworkManager with this rule in `/etc/NetworkManager/conf.d/99-cellglen-unmanaged.conf`. It does not disable udev processing:

```ini
[keyfile]
unmanaged-devices=interface-name:cgv*
```

On Ubuntu hosts running `systemd-networkd`, also mark `cgv*` unmanaged in `/etc/systemd/network/10-cellglen-unmanaged.network` (and disable `networkd-dispatcher` if unused) so host network daemons do not spawn per-interface hooks at high sandbox density:

```ini
[Match]
Name=cgv*

[Link]
Unmanaged=yes
```

See [benchmarks and host tuning](benchmarks.md) before sizing a high-density deployment.

## Diagnose without advancing execution

All `cellglen diagnostics` commands use the management API key (`X-API-KEY`) and are strictly read-only:

```sh
# Node summary, capacity, and admissionReasonCode
cellglen diagnostics node node-a -o json

# Unsettled bindings, cancellations, and operations (default 25, max 100 per page)
cellglen diagnostics backlog --node node-a --limit 25 -o json

# Recent operations or one exact node-scoped operation key
cellglen diagnostics operations --node node-a --limit 25 -o json
cellglen diagnostics operation --node node-a --key "$OP_KEY" -o json

# Sandbox binding/operation view and NFLOG + credential-broker egress audit
cellglen diagnostics sandbox "$SID" -o json
cellglen egress audit "$SID" --limit 25

# Bounded Prometheus text metrics (defaults to -o raw; <=64 KiB)
cellglen diagnostics metrics --node node-a
```

Important reading rules:
- Pages do not auto-follow `nextCursor`; pass it back with `--cursor` to the same query. Restarting the execution-node process invalidates its diagnostic cursors.
- Several backlog rows can reference one sandbox—do not sum rows as live VMs.
- Missing optional metrics mean **unknown**, never zero; a `404` on diagnostics does not prove physical host resources are absent.
- For Prometheus scraping, poll `GET /v1/diagnostics/nodes/{nodeID}/metrics` over authenticated HTTPS (`X-API-KEY`) from a private scrape job; never expose diagnostic endpoints publicly.

## Drain and ready a node

`cellglen node drain` and `cellglen node ready` use controller-role mTLS (`operatorTLS`). By default the CLI reads the current policy revision, then sends the command with that revision so it cannot overwrite a newer policy. It saves a private receipt before sending the request.

```sh
# 1. Inspect the current policy
cellglen node policy get node-a -o json

# 2. Drain node-a and wait until the controller reports zero active sandboxes
cellglen node drain node-a --reason "service-maintenance" --wait --wait-timeout 5m

# 3. Check for live sandboxes and unsettled work before restarting the daemon
cellglen node sandboxes node-a -o json
cellglen diagnostics backlog --node node-a -o json
```

Draining stops new placements; it does not terminate or migrate sandboxes. `--wait` polls until a fresh observation of the same draining node reports zero active instances. `--wait-timeout` requires `--wait`; it defaults to `5m` and accepts `50ms` to `24h`. A timeout or expired lease exits with code `8` and does not undo the drain. Even after a successful wait, use `node sandboxes` and `diagnostics backlog` to verify that work has finished. Stopping the node service does not stop running Firecracker VMs.

To find snapshots to keep before maintenance, use `cellglen snapshot list --sandbox "$SID" --limit 25`; pass `--next-token` with the returned `nextToken` for another page. With the standard `runtimeCPU` setup, automatic recovery applies to a same-boot daemon restart with the original state and host resources in place, not a host reboot. Before rebooting, publish the checkpoints you need and arrange compatible replacement capacity. See [restart and restore limits](backup-and-recovery.md#restore-node-metadata).

For a daemon restart, run the following only after the maintenance and [post-restart checks](#restart-certificate-renewal-and-directory-refresh) pass, with the node's original incarnation and a fresh lease. Keep external traffic closed until the canary passes.

```sh
cellglen node ready node-a --reason "maintenance-complete"
```

### Add or remove execution nodes

- **Add a worker**: follow the [full cluster onboarding sequence](../getting-started/cluster.md#generate-worker-bundles). Build the complete `controlAddresses` inventory and update existing workers first if any new address was not already covered—draining them, retiring retained local snapshots (after publishing any needed checkpoints) so a public-address change does not trigger `egress_ceiling_changed_requires_drain`, applying the helper policy, and restarting/verifying admission per [Configure the node ceiling](../guides/egress.md#configure-the-node-ceiling). Generate and transfer the bundle privately, join and set up the host, prepare its templates, and start the worker. Stop the primary before publishing the new roster and verifying registration. Restart it and refresh replica controller and standalone gateway bundles before reopening traffic.
- **Remove a worker cleanly**: drain the worker and verify its workload and PostgreSQL state while the controller and worker are still running:
  ```sh
  cellglen node drain node-b --wait
  cellglen node sandboxes node-b
  cellglen diagnostics backlog --node node-b -o json
  sudo -u "${CONTROLLER_USER:?Set the controller service account}" \
    cellglen cluster status --dir /srv/cellglen-controller
  ```
  Zero active sandboxes does not prove the worker is quiescent. `cellglen snapshot list` returns only IDs and names, and `cellglen snapshot get` does not expose the owning node (imported checkpoints can also retain another node's `sourceId`). Inspect the retiring worker's local snapshot inventory (for example under its configured `worker.home/snapshots/` directory) alongside your operator receipts to verify exact snapshot IDs owned by `node-b`, and stop if ownership is uncertain. Publish any snapshots you need to keep and confirm committed receipts before deleting only those verified `node-b` IDs with `cellglen snapshot delete`. Settle unfinished publications and imports, including saved continuation requests, before removal. Keep the worker running and reachable. Once cleanup is complete and PostgreSQL shows `draining`, run the removal from an administrator shell, switching to `CONTROLLER_USER` for the controller-owned `cluster node-remove` calls so the service account can read its `0600` PostgreSQL DSN file:
  ```sh
  : "${CONTROLLER_USER:?Set the controller service account}"
  sudo -u "$CONTROLLER_USER" cellglen cluster node-remove \
    --cluster-dir /srv/cellglen-controller --node-id node-b --publish --dry-run &&
    sudo cellglen service stop --name controller &&
    sudo -u "$CONTROLLER_USER" cellglen cluster node-remove \
      --cluster-dir /srv/cellglen-controller --node-id node-b --publish &&
    sudo cellglen service start --name controller
  ```
  `node-remove --publish` needs the local controller's exclusive data-directory lock and live quiescence proof from the worker. It publishes the removal to PostgreSQL **before** updating `controller.json` and refuses to remove the last remaining node. A dry run previews the change; it does not obtain a quiescence proof. After removal, stop `node-agent` on that host and refresh any replica controllers and standalone data gateways with updated bundles.
- **Remove a permanently offline node**: confirm outside CellGlen that the host is permanently offline or cannot return to the cluster. Record and verify the drain while the controller is still running:
  ```sh
  cellglen node drain node-b
  sudo -u "${CONTROLLER_USER:?Set the controller service account}" \
    cellglen cluster status --dir /srv/cellglen-controller
  ```
  Confirm PostgreSQL shows `draining` and the node lease has expired (`cellglen node list`). From an administrator shell with `CONTROLLER_USER` set to the controller service account, stop the local controller and publish the removal:
  ```sh
  : "${CONTROLLER_USER:?Set the controller service account}"
  sudo cellglen service stop --name controller &&
    sudo -u "$CONTROLLER_USER" cellglen cluster node-remove \
      --cluster-dir /srv/cellglen-controller --node-id node-b --publish --force-offline &&
    sudo cellglen service start --name controller
  ```
  The override permits removal after an inconclusive transport failure or unusable reply only if PostgreSQL already records the node as draining. It is not a way to override an authenticated refusal, evidence of remaining workloads, or an identity mismatch. Removal does not stop sandboxes or clean up the old host. Refresh replica and gateway bundles as for a clean removal.

  If the local `controller.json` already omits the offline node, use `cellglen cluster publish --dir /srv/cellglen-controller --force-offline-node node-b` with the local controller stopped instead. The flag is repeatable for a directory update that removes several permanently offline nodes. Record and verify the drain for each first.

**If removal or publication fails or its outcome is uncertain**, leave the primary stopped once it has been stopped. Use `cellglen cluster status --dir /srv/cellglen-controller` to compare the published PostgreSQL revision and roster with local `controller.json`. If PostgreSQL already has the intended roster and only the local file still lists the removed node, repair the local file with `cluster node-remove` without `--publish`. Reconcile any other drift before restarting; do not publish again from a stale local roster.

### Check an uncertain drain or ready result

If `node drain` or `node ready` times out or returns `503` (exit `6`), **never blindly re-run with a new revision or compensate with the opposite state**. Inspect the durable outcome using the `actionId` recorded in your receipt:

```sh
cellglen node action "$ACTION_ID" -o json
```

`node action` reads durable policy history without mutating state and separates:
- **`decision`**: whether the action committed (`committed` / `refused`).
- **`application`**: historical node-application evidence (`applied` / `unknown`).
- **`relevance`**: whether this action is still `current`, `superseded` by a newer revision, or `not_applicable`.

<details>
<summary>HTTP status reference and low-level CAS policy contract</summary>

| Status | Meaning and action |
| --- | --- |
| `204` | Drain committed (confirm live application before maintenance); Ready committed and applied (confirm `node list` freshness before reopening). |
| `400` / `403` | Invalid 5-field CAS body or wrong mTLS role (controller-role cert required; `X-API-KEY` cannot substitute). |
| `409` | Action ID reuse conflict, stale `expectedRevision`/limits, or stale lease on `ready`. Re-read `node policy get` before making a new operator decision. |
| `503` / timeout | Outcome may have committed or applied—query `cellglen node action <actionId>` instead of substituting a newer revision. |

See [internal operator routes](../reference/api.md#internal-operator-and-transport-routes) for the `/internal/nodes/{id}/policy` CAS endpoints.

</details>

## Restart, certificate renewal and directory refresh

Schedule a brief maintenance window—active connections and streams disconnect on restart (running daemons do not hot-reload certificates):

1. **Drain affected nodes**, [verify they have no live or unresolved work](#drain-and-ready-a-node), and take affected endpoints out of the external load balancer.
2. **Renew or refresh leaf certificates**:
   - On a primary controller or single-host deployment, preview with `cellglen cluster renew-certs --dir "$DEPLOY_DIR" --dry-run`, then run `cellglen cluster renew-certs --dir "$DEPLOY_DIR"`. This renews the deployment leaf and any existing operator certificate, preserving the server identity and DNS/IP SANs. The primary controller uses the renewed leaf for both public HTTPS and internal mTLS. Use `--cert-days` if the default 365 days would outlast the CA; this command does not rotate the CA.
   - **For replica controllers, workers, and gateways**, privately back up the deployed role config, TLS files, bundle manifest, and any helper-policy candidate and installed helper policy and unit. Regenerate the matching `controller-bundle`, `node-bundle`, or `gateway-bundle` on the primary using the original provisioning flags and, for workers, the complete current `controlAddresses` list. Use a fresh gateway bundle after node incarnations change; the deployed gateway does not discover them from PostgreSQL. Transfer bundles over an authenticated, encrypted channel as `0600` archives in a caller-owned `0700` directory.
   - **Preview and compare before applying.** Require `cellglen cluster join --bundle "$BUNDLE" --dir "$DEPLOY_DIR" --update --dry-run` to succeed. Compare the incoming role config, helper-policy candidate, and unit against the deployed versions, accounting for target path rewriting. The update replaces deployment files, not runtime state or templates. Preserve custom template catalogs, CPU and disk resource policies, storage bindings, broker settings, and `httpPorts`. If the generated bundle omits host-specific settings, plan how to retain them and reconcile the deployed config against the backup after applying, before restart.
   - **Check the two CA trusts separately.** The bundle's `tls/cluster-ca.crt` must be a subset of the target's installed cluster role CA file. For gateways, join verifies the public leaf against the incoming `tls/public-ca.crt`; it does not check that CA against the previously trusted public CA. Independently verify the gateway public certificate chain and origin hostname or IP against the CA that clients are meant to trust.
   - **For controller replicas**, review `secretsKeyAction` in the preview. An update installs a missing `data/secrets.key` and leaves a matching key alone. Use `--replace-secrets-key` only after verifying the incoming key matches the vault. Replacement does not re-encrypt existing records. Keep a private backup of the original key and check `CELLGLEN_SECRETS_KEY_FILE`, which takes precedence over the bundled file.
   - **Apply and reconcile.** Once the preview and trust checks pass, run `cellglen cluster join --bundle "$BUNDLE" --dir "$DEPLOY_DIR" --update`. Check that the deployed config retains the required settings before proceeding. The join does not install the root-owned helper policy or systemd unit. If those should change, apply the intended helper policy while drained with `cellglen host policy-apply` and install any intended unit update separately through host administration.
   - For a CA rotation, install combined old and new trust over an authenticated administrative channel, separately from `cluster join --update`. Restart peers before switching leaf certificates. Remove the old trust only after verifying every peer.
3. **Check and restart services cleanly**:
   ```sh
   cellglen doctor --dir "$DEPLOY_DIR"
   sudo cellglen service restart
   cellglen service status
   cellglen service logs -n 50
   ```
   The controller and gateway allow up to 30 seconds for HTTP shutdown. The execution node closes its listener and streams without waiting for a graceful HTTP drain.
4. **Verify and reopen**: check `cellglen service status`, controller `GET /readyz`, and `cellglen node list`. Run `cellglen node ready NODE_ID` before creating a [canary](deployment.md#verify-before-opening-admission). Confirm the canary ran on the affected node and reopen external traffic only after verification.

## Rotate the management API key

Use overlapping rotation only for planned changes. For an exposed key, follow [compromise response](security.md#suspected-secret-exposure) without an overlap window.

1. Preview with `cellglen cluster rotate-api-key --dir "$DEPLOY_DIR" --dry-run`, then run `cellglen cluster rotate-api-key --dir "$DEPLOY_DIR"` on the primary controller or single-host deployment. It moves `apiKeySha256` to `previousApiKeySha256` and writes the new raw key to `client/api-key` with mode `0600`.
2. Refresh replica controller bundles with `cellglen cluster join --update` as above, and restart each controller (or the local service) before migrating clients. Both keys are accepted once the updated configuration is loaded. Distribute the new key securely and verify clients have switched before revoking the old one.
3. Run `cellglen cluster rotate-api-key --dir "$DEPLOY_DIR" --revoke-previous`. Refresh replicas again and restart the services so none still accept the previous key.

## Scoped cleanup after an uncertain result

Normal application completion ends with `cellglen sandbox delete "$SID"` (or SDK `sandbox.kill()`). When a delete reply is lost, capacity stays charged, or a host is being retired, follow the [owned-resource release procedure](troubleshooting.md#owned-resource-release-after-an-uncertain-operation)—preserve the original `SID`, operation receipt, journal (`stateDir`), and ledger (`nodeResources.stateDir`), and never manually delete namespaces, cgroups, or SQLite rows behind the node's ledger.

## Related manuals

- [Deployment](deployment.md), [Troubleshooting](troubleshooting.md), [Backup and recovery](backup-and-recovery.md), [Upgrades](upgrades.md), [Security](security.md)
- [CLI reference](../reference/cli.md) and [HTTP API reference](../reference/api.md)
