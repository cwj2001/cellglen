# Day-two operations

Use this guide to observe a running v0.1.0 deployment, drain or remove execution nodes, and rotate credentials.

Every operational check separates **three independent signals**:
- **Liveness**: service running (`cellglen service status`) and `GET /healthz` (`204`) on controllers/gateways.
- **Readiness & admission**: controller `GET /readyz` (`200`) and `admitting: true` (plus node leases, policy, and capacity).
- **Data path**: an authorized sandbox handle executes commands and reads files through `sandboxUrl`.

## Routine observation sequence

When users report "existing sandboxes work, but new creates fail," run these read-only checks in order and stop at the first discrepancy:

```sh
cellglen service status && cellglen service logs -n 100
cellglen doctor --dir "$DEPLOY_DIR"
cellglen cluster status --dir /srv/cellglen-controller   # multi-node
cellglen node list -o json                               # multi-node
cellglen template list
```

| Question | Command / endpoint | What to verify |
| --- | --- | --- |
| Service running? | `cellglen service status`, `GET /healthz` (`204`) | `ActiveState=active`, `SubState=running` (liveness does not prove admission). |
| Config synced with PG? | `cellglen cluster status --dir <ctrl-dir>` | Published PG revision, registered nodes, policy versions, zero config drift. |
| Controller ready? | `GET /readyz` | `200` (`ready: true`); check `admitting` separately for new placements. |
| Node accepting work? | `cellglen node list -o json` | Expected `incarnation`, `leaseFresh: true`, `state: "ready"`, `accepting: true` (`HEALTH` in table). |
| Unsettled node work? | `cellglen diagnostics node <id>` & `diagnostics backlog --node <id>` | `available`, `admissionReasonCode`, capacity gauges, unsettled ops (missing = unknown). |
| Egress & broker audit? | `cellglen egress audit <sid>` (`-o json`) | `verdict`, destination, `ruleID` (NFLOG + `broker:<route>`), `persistenceAvailable`, drop/gap counts. |

> [!NOTE]
> Use `GET /readyz` (not `/healthz`) for controller load balancers. It uses cached node observations: when all fresh nodes are draining, `/readyz` returns `200` with `admitting: false` so existing traffic continues; `503` reports `configuration_superseded` or `no_eligible_nodes`. Public diagnostic reads never mutate state or trigger reconciliation.

### High-density host and certificate checks

Run `cellglen doctor --dir "$DEPLOY_DIR"` (read-only on cluster state; briefly creates/removes local probe files on workers to test permissions and reflinks):

| Check | What `doctor` verifies |
| --- | --- |
| `arp_neighbor_table` | IPv4 neighbor table has at least `3 × maxInstances + 128` entries. |
| `port_range_overlap` | Forwarded ports and unreserved slot DNS/broker ports do not overlap host ephemeral ports. |
| `nested_kvm_density` | Advises `maxInstances <= 900` per host on nested KVM (use bare-metal KVM for higher density). |
| `sudo_probe_interfaces` | Checks `/etc/sudo.conf` for `Set probe_interfaces false` (host-wide; review if using IP-based sudoers — [Host jail invariants](../getting-started/installation.md#host-jail-invariants)). |
| `kvm_jail_access` | Checks `/dev/kvm` permissions against a world-R/W mode heuristic (`0666` / ACL warning) so jailed Firecracker UIDs (`uidBase + slot`, no supplementary groups) can open `/dev/kvm` — not a live UID probe. |
| TLS certificates | Flags invalid/expired certs and warns within 30 days of expiry on controllers, workers, and gateways. |

<details>
<summary>Exclude cgv* sandbox veths from NetworkManager and systemd-networkd</summary>

NetworkManager (`/etc/NetworkManager/conf.d/99-cellglen-unmanaged.conf` — note this does not disable udev):

```ini
[keyfile]
unmanaged-devices=interface-name:cgv*
```

Ubuntu `systemd-networkd` (`/etc/systemd/network/10-cellglen-unmanaged.network`; disable `networkd-dispatcher` if unused):

```ini
[Match]
Name=cgv*

[Link]
Unmanaged=yes
```

See [benchmarks and host tuning](benchmarks.md) before sizing high-density hosts.

</details>

## Diagnose without advancing execution

All `cellglen diagnostics` commands use `X-API-KEY` and are strictly read-only:

```sh
cellglen diagnostics node node-a -o json
cellglen diagnostics backlog --node node-a --limit 25 -o json       # max 100/page
cellglen diagnostics operations --node node-a --limit 25 -o json
cellglen diagnostics operation --node node-a --key "$OP_KEY" -o json
cellglen diagnostics sandbox "$SID" -o json
cellglen egress audit "$SID" --limit 25
cellglen diagnostics metrics --node node-a                          # raw Prometheus text, <=64 KiB
```

- **Pagination**: pass returned `nextCursor` back via `--cursor` (restarting the worker invalidates cursors).
- **Interpretation**: multiple backlog rows can reference one sandbox; missing optional metrics mean **unknown** (never zero); `404` does not prove host resources are absent.
- **Prometheus**: scrape `GET /v1/diagnostics/nodes/{nodeID}/metrics` over private authenticated HTTPS (`X-API-KEY`) only.

## Drain and ready a node

`cellglen node drain` and `cellglen node ready` use controller-role mTLS (`operatorTLS`), send the current policy revision via multi-field CAS, and save a private receipt before dispatching:

```sh
cellglen node policy get node-a -o json
cellglen node drain node-a --reason "service-maintenance" --wait --wait-timeout 5m
cellglen node sandboxes node-a -o json
cellglen diagnostics backlog --node node-a -o json
```

- **Wait semantics**: draining stops new placements without terminating or migrating sandboxes. `--wait` polls until a fresh observation reports zero active instances (`--wait-timeout` defaults to `5m`, accepts `50ms`–`24h`; timeout or expired lease exits `8` without undoing the drain). Stopping the node service does **not** stop running Firecracker VMs.
- **Snapshots & reboots**: list snapshots with `cellglen snapshot list --sandbox "$SID" --limit 25` (`--next-token` to paginate). With standard `runtimeCPU`, automatic recovery applies only to same-boot daemon restarts — publish checkpoints before planned host reboots ([restore limits](backup-and-recovery.md#restore-node-metadata)).
- **Re-open admission**: after maintenance and [post-restart checks](#restart-certificate-renewal-and-directory-refresh) pass (original incarnation, fresh lease, external LB still closed until canary passes):

```sh
cellglen node ready node-a --reason "maintenance-complete"
```

### Add or remove execution nodes

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/node-drain-eviction-light.svg#gh-light-mode-only" alt="Worker drain and safe node eviction flow: CAS drain with /readyz 200 and admitting false, then either clean online removal via live mTLS quiescence proof or fenced offline override after out-of-band power-off and expired lease, followed by publishing the updated PostgreSQL roster" />
  <img src="../public/diagrams/node-drain-eviction-dark.svg#gh-dark-mode-only" alt="Worker drain and safe node eviction flow: CAS drain with /readyz 200 and admitting false, then either clean online removal via live mTLS quiescence proof or fenced offline override after out-of-band power-off and expired lease, followed by publishing the updated PostgreSQL roster" />
</p>

- **Add a worker**: follow the [cluster onboarding sequence](../getting-started/cluster.md#generate-worker-bundles). If the new worker adds an unplanned control address, update existing workers' `controlAddresses` first (drain, retire local snapshots after publishing checkpoints, `host policy-apply`, restart/verify per [Configure the node ceiling](../guides/egress.md#configure-the-node-ceiling)). Then join/start the new worker, stop the primary, publish, restart, and refresh replicas/gateways.
- **Remove a worker cleanly**: drain and verify zero sandboxes, empty backlog, and `draining` in PostgreSQL while the worker stays running and reachable:

```sh
cellglen node drain node-b --wait
cellglen node sandboxes node-b
cellglen diagnostics backlog --node node-b -o json
sudo -u "${CONTROLLER_USER:?Set the controller service account}" \
  cellglen cluster status --dir /srv/cellglen-controller
```

  Retire all local snapshots owned by `node-b` and settle unfinished transfers (see checklist below), then preview, stop the primary controller, publish the removal (obtains live mTLS quiescence proof and writes PostgreSQL before updating `controller.json`; refuses removing the last node), and restart:

```sh
: "${CONTROLLER_USER:?Set the controller service account}"
sudo -u "$CONTROLLER_USER" cellglen cluster node-remove \
  --cluster-dir /srv/cellglen-controller --node-id node-b --publish --dry-run &&
  sudo cellglen service stop --name controller &&
  sudo -u "$CONTROLLER_USER" cellglen cluster node-remove \
    --cluster-dir /srv/cellglen-controller --node-id node-b --publish &&
  sudo cellglen service start --name controller
```

  After removal, stop `node-agent` on `node-b` and refresh replica controllers and standalone gateways.

- **Remove a permanently offline node**: confirm **outside CellGlen** that the host is permanently fenced/powered off, record the drain (`cellglen node drain node-b`), confirm `draining` in `cluster status` and expired lease in `cellglen node list`, then publish with `--force-offline`:

```sh
: "${CONTROLLER_USER:?Set the controller service account}"
sudo cellglen service stop --name controller &&
  sudo -u "$CONTROLLER_USER" cellglen cluster node-remove \
    --cluster-dir /srv/cellglen-controller --node-id node-b --publish --force-offline &&
  sudo cellglen service start --name controller
```

  `--force-offline` only overrides an inconclusive probe when PostgreSQL already records `draining` (never overrides an authenticated refusal, active workload, or identity mismatch) and does **not** clean up the old host. Refresh replicas and gateways afterward.

<details>
<summary>Snapshot ownership verification, bulk offline publish, and uncertain-removal recovery</summary>

- **Verify local snapshot ownership before clean removal**: zero active sandboxes does not prove quiescence, and `snapshot list`/`get` do not expose the owning node (imported checkpoints can retain another node's `sourceId`). Inspect `worker.home/snapshots/` on `node-b` alongside operator receipts, publish anything needed, confirm receipts, delete only verified `node-b` IDs with `cellglen snapshot delete`, and settle unfinished publications/imports.
- **When local `controller.json` already omits offline nodes**: with the local controller stopped, run `cellglen cluster publish --dir /srv/cellglen-controller --force-offline-node node-b` (repeatable; record and verify `draining` for each first).
- **If removal or publication fails or is uncertain**: keep the primary stopped and compare PostgreSQL vs. local `controller.json` via `cellglen cluster status --dir /srv/cellglen-controller`. If PostgreSQL already committed the intended roster, repair local `controller.json` using `cluster node-remove` **without** `--publish`; reconcile any other drift before restarting and never republish from a stale roster.

</details>

### Check an uncertain drain or ready result

If `node drain` or `node ready` times out or returns `503` (exit `6`), **never blindly re-run with a new revision or compensate with the opposite state**. Inspect the durable outcome using the `actionId` from your receipt:

```sh
cellglen node action "$ACTION_ID" -o json
```

`node action` is read-only and reports `decision` (`committed`/`refused`), `application` (`applied`/`unknown`), and `relevance` (`current`/`superseded`/`not_applicable`).

<details>
<summary>HTTP status reference and low-level CAS policy contract</summary>

| Status | Meaning and action |
| --- | --- |
| `204` | Drain committed (confirm live application before maintenance); Ready committed and applied (confirm `node list` freshness before reopening). |
| `400` / `403` | Invalid 5-field CAS body or wrong mTLS role (controller-role cert required; `X-API-KEY` cannot substitute). |
| `409` | Action ID reuse conflict, stale `expectedRevision`/limits, or stale lease on `ready`. Re-read `node policy get` before deciding. |
| `503` / timeout | Outcome may have committed or applied — query `cellglen node action <actionId>` instead of substituting a newer revision. |

See [internal operator routes](../reference/api.md#internal-operator-and-transport-routes) for `/internal/nodes/{id}/policy`.

</details>

## Restart, certificate renewal and directory refresh

Schedule a brief maintenance window — running daemons do not hot-reload certificates and active streams disconnect on restart:

1. **Drain & isolate**: drain affected nodes ([verify zero active/unresolved work](#drain-and-ready-a-node)) and remove affected endpoints from external load balancers.
2. **Renew certificates**:
   - **Primary controller or single-host**: preview with `cellglen cluster renew-certs --dir "$DEPLOY_DIR" --dry-run`, then run without `--dry-run` (renews deployment leaf + existing operator cert while preserving identity/SANs; pass `--cert-days` if 365 days would outlast the CA; does not rotate the CA).
   - **Replica controllers, workers, and gateways**: privately back up role config, TLS files, `bundle-manifest.json`, and helper policy/unit first, then regenerate the role bundle on the primary (using original provisioning flags and current `controlAddresses`; regenerate gateway bundles whenever node incarnations change), transfer privately (`0600` in `0700` dir), and verify **before applying**:
     - Run `cellglen cluster join --bundle "$BUNDLE" --dir "${DEPLOY_DIR:?Set DEPLOY_DIR}" --update --dry-run` to verify the update plan, and inspect/compare the **incoming bundle configuration** against your deployed backup to preserve custom template catalogs, CPU/disk policies, storage bindings, broker settings, and `httpPorts` (`--dry-run` reports filenames and actions, not config diffs; `--update` replaces bundle-managed config and does **not** install `/etc/cellglen/vmm-helper.json` or systemd units).
     - **Verify both CA trusts separately**: incoming `tls/cluster-ca.crt` must be a subset of the installed cluster CA; for gateways, independently verify the public leaf and SAN against the client-trusted CA.
     - **Controller replica vault key**: inspect `secretsKeyAction` in the preview (`--update` installs a missing `data/secrets.key` and leaves a matching key intact; use `--replace-secrets-key` only after verifying the key matches the vault — it never re-encrypts records, and `CELLGLEN_SECRETS_KEY_FILE` still takes precedence).
     - Only after preview and trust checks pass, run `cellglen cluster join --bundle "$BUNDLE" --dir "$DEPLOY_DIR" --update` (and apply any helper-policy updates separately while drained via `cellglen host policy-apply`). For a CA rotation, distribute combined old + new CA trust out of band, restart all peers before switching leaf certs, and remove old trust only after verifying every peer.
3. **Validate & restart**:
   As the **service user**, run `doctor`:
   ```sh
   cellglen doctor --dir "${DEPLOY_DIR:?Set DEPLOY_DIR}"
   ```
   As the **administrator**, restart the unit, then verify status and logs as the **service user**:
   ```sh
   sudo cellglen service restart
   ```
   ```sh
   cellglen service status && cellglen service logs -n 50
   ```
   Controllers and gateways allow up to 30 s for HTTP shutdown; execution nodes close listeners immediately.
4. **Verify & reopen**: check `service status`, controller `GET /readyz`, and `cellglen node list`. Run `cellglen node ready NODE_ID`, confirm a [canary](deployment.md#verify-before-opening-admission) executes on the affected node, then reopen external traffic.

## Rotate the management API key

Use overlapping rotation only for planned changes (for an exposed key, follow [compromise response](security.md#suspected-secret-exposure) with zero overlap):

1. Preview and rotate on the primary or local host (`moves apiKeySha256 → previousApiKeySha256`, writes new `0600` key to `client/api-key`):
   ```sh
   cellglen cluster rotate-api-key --dir "$DEPLOY_DIR" --dry-run &&
   cellglen cluster rotate-api-key --dir "$DEPLOY_DIR"
   ```
2. Refresh replica bundles (`cluster join --update`), restart controllers (both keys now accepted), distribute the new key, and verify clients switched.
3. Revoke the previous key (`cellglen cluster rotate-api-key --dir "$DEPLOY_DIR" --revoke-previous`), refresh replicas again, and restart services.

## Scoped cleanup after an uncertain result

Normal completion ends with `cellglen sandbox delete "$SID"` (or SDK `sandbox.kill()`). If a delete reply is lost or capacity stays charged, follow [owned-resource release](troubleshooting.md#owned-resource-release-after-an-uncertain-operation) — preserve `SID`, receipts, journal (`stateDir`), and ledger (`nodeResources.stateDir`); never manually delete namespaces, cgroups, or SQLite rows.

## Related manuals

- [Deployment](deployment.md) · [Troubleshooting](troubleshooting.md) · [Backup and recovery](backup-and-recovery.md) · [Upgrades](upgrades.md) · [Security](security.md)
- [CLI reference](../reference/cli.md) · [HTTP API reference](../reference/api.md)
