# Day-two operations

Observe a running CellGlen deployment, drain or remove execution nodes, apply helper policy updates, and rotate credentials.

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
| Service running? | `cellglen service status` (`--name vmm-helper` on KVM hosts), `GET /healthz` (`204`) | `ActiveState=active`, `SubState=running` for role unit and `cellglen-vmm-helper.service` (liveness only; check `/readyz` for admission). |
| Config synced with PG? | `cellglen cluster status --dir <ctrl-dir>` | Published PG revision, registered nodes, policy versions, zero config drift. |
| Controller ready? | `GET /readyz` | `200` (`ready: true`); check `admitting` separately for new placements. |
| Node accepting work? | `cellglen node list -o json` | Expected `incarnation`, `leaseFresh: true`, `state: "ready"`, `accepting: true` (`HEALTH` in table). |
| Unsettled node work? | `cellglen diagnostics node <id>` & `diagnostics backlog --node <id>` | `available`, `admissionReasonCode`, capacity gauges, unsettled ops (missing = unknown). |
| Egress & broker audit? | `cellglen egress audit <sid>` (`-o json`) | `verdict`, destination, `ruleID` (NFLOG + `broker:<route>`), `persistenceAvailable`, drop/gap counts. |

> [!NOTE]
> Use `GET /readyz` (not `/healthz`) for controller load balancers. When all fresh nodes are draining, a healthy controller returns `200` with `admitting: false` so existing traffic continues. For dependency checks and `503` reasons, see [health and readiness probes](observability.md#health-and-readiness-probes).

### High-density host and certificate checks

Run `cellglen doctor --dir "$DEPLOY_DIR"` (read-only on cluster state; briefly creates/removes local probe files on workers to test permissions and reflinks):

| Check | What `doctor` verifies |
| --- | --- |
| `vmm_helper_daemon` | Verifies `/run/cellglen/vmm-helper.sock` is a root-owned `0660` Unix socket (`cellglen-vmm-helper.service`); warns when absent and falling back to per-call `sudo`. |
| `arp_neighbor_table` | IPv4 neighbor table has at least `3 × maxInstances + 128` entries. |
| `port_range_overlap` | Legacy `portMin..portMax` and unreserved slot DNS/broker ports (`15353`, `18080`) do not overlap host ephemeral ports. |
| `nested_kvm_density` | Advises `maxInstances <= 900` per host on nested KVM (use bare-metal KVM for higher density). |
| `sudo_probe_interfaces` | Checks `/etc/sudo.conf` for `Set probe_interfaces false` (for legacy `sudo` fallback; host-wide — review if using IP-based sudoers — [Host jail invariants](../getting-started/installation.md#host-jail-invariants)). |
| `kvm_jail_access` | Checks `/dev/kvm` permissions (`0666` / ACL warning) so jailed Firecracker UIDs (`uidBase + slot`, no supplementary groups) can open `/dev/kvm` (file-mode check only). |
| TLS certificates & vault key | On separate cluster roles (controllers, workers, gateways), flags invalid/expired certs (warning within 30 days) and checks the controller vault key. On single-host local mode (`sandboxd.json`), verify local cert expiry and `data/secrets.key` separately. |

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
- **Interpretation**: multiple backlog rows can reference one sandbox; missing optional metrics mean **unknown** (never zero); `404` means no live record was found, not that host cleanup finished.
- **Prometheus**: scrape `GET /v1/diagnostics/nodes/{nodeID}/metrics` over private HTTPS with `X-API-KEY` or `Authorization: Bearer`, never both. See [observability](observability.md#prometheus-metrics) for the controller RED, node, gateway, and audit scrape contracts.

## Drain and ready a node

`cellglen node drain` and `cellglen node ready` use controller-role mTLS (`operatorTLS`), send the current policy revision via multi-field CAS, and save a private receipt before dispatching:

```sh
cellglen node policy get node-a -o json
cellglen node drain node-a --reason "service-maintenance" --wait --wait-timeout 5m
cellglen node sandboxes node-a -o json
cellglen diagnostics backlog --node node-a -o json
```

- **Wait semantics**: draining stops new placements without terminating or migrating sandboxes. `--wait` polls until a fresh observation reports zero active instances (`--wait-timeout` defaults to `5m`, accepts `50ms`–`24h`; timeout or expired lease exits `8` without undoing the drain). Stopping the node service does **not** stop running Firecracker VMs.
- **Snapshots & reboots**: list snapshots with `cellglen snapshot list --sandbox "$SID" --limit 25` (`--next-token` to paginate). With standard `runtimeCPU`, publish checkpoints and fully drain the node before planned host reboots ([restore limits](backup-and-recovery.md#restore-node-metadata)).
- **Re-open admission**: after maintenance and [post-restart checks](#restart-certificate-renewal-and-directory-refresh) pass (original incarnation, fresh lease, external LB still closed until canary passes):

```sh
cellglen node ready node-a --reason "maintenance-complete"
```

### Add or remove execution nodes

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/node-drain-eviction-light.svg#gh-light-mode-only" alt="Worker drain and safe node eviction flow: CAS drain with /readyz 200 and admitting false, then either clean online removal via live mTLS quiescence proof or fenced offline override after out-of-band power-off and expired lease, followed by publishing the updated PostgreSQL roster" />
  <img src="../public/diagrams/node-drain-eviction-dark.svg#gh-dark-mode-only" alt="Worker drain and safe node eviction flow: CAS drain with /readyz 200 and admitting false, then either clean online removal via live mTLS quiescence proof or fenced offline override after out-of-band power-off and expired lease, followed by publishing the updated PostgreSQL roster" />
</p>

- **Add a worker**: follow the [cluster onboarding sequence](../getting-started/cluster.md#generate-worker-bundles). If the new worker introduces a new control-plane address outside existing `controlCIDRs`, update existing workers' `/etc/cellglen/vmm-helper.json` first via `cellglen host policy-apply` (since `v0.7.1`, updating `controlAddresses`/`controlCIDRs` applies live without draining active sandboxes; see [Upgrades](upgrades.md#updating-etc-cellglen-vmm-helper-json-safely)). Then join and start the new worker. With dynamic `nodeRegistry.enabled: true`, register the node without restarting controllers or gateways; in static `nodes[]` mode, stop the primary, publish, restart, and refresh replicas/gateways.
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

- **Verify local snapshot ownership before clean removal**: zero active sandboxes is not enough — local snapshots also block removal, and `snapshot list`/`get` omit owning node (imported checkpoints can retain another node's `sourceId`).
- **Drain local snapshots**: inspect `worker.home/snapshots/` on `node-b` with operator receipts, publish needed checkpoints, delete only verified `node-b` IDs via `cellglen snapshot delete`, and settle unfinished publications/imports.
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

### Publish policy without stopping the controller

Publish a complete [policy declaration](../reference/configuration.md#control-streams) for one scope. Match `clusterId` to the selected profile. The controller assigns the revision, parent and timestamp. For example, target only nodes labeled `zone=west`:

```sh
cellglen policy publish --file - -o json <<'JSON'
{"schemaVersion":1,"clusterId":"cellglen","scope":{"kind":"canary","selector":{"zone":"west"}},"governance":{"maxAsyncQueued":32}}
JSON
cellglen policy revisions -o json
```

Compare `.data.nodes` acknowledgements and `appliedRevision` with the published revision. `rejected_lkg` means the node kept its last working policy. To restore **all policy scopes** to their state at a previous revision, run `cellglen policy rollback --revision "$REV"`. This appends a revision without erasing history or rewinding identity. It also removes canary and node overrides added after the target. To change just one scope, publish a new declaration for it instead.

### Publish controller configuration

Use `cellglen serve controller --config "$CONFIG" --publish-config --expected-revision "$REV" --controller-url "$CONTROLLER_URL"` with the controller role certificate. For a static inventory, this changes capacity limits only; keep every node, address, port range and execution profile unchanged. Apply the same receipt to running replicas before their supersession guard latches, or restart them with the published configuration. For registry policy, specify one registered node's `nodeLabels` or `nodeTaints` and use that row's revision. Omit `--controller-url` for offline publication. For label canaries, policy acknowledgements and rollback, see [control streams](../reference/configuration.md#control-streams).

<a id="restart-certificate-renewal-and-directory-refresh"></a>

## Certificate renewal, live reload, and directory refresh

Serving roles reload TLS leaves and cluster CA trust every 60 seconds or immediately on `SIGHUP`. The same cycle refreshes controller API key hashes, vault keys, and worker `dynamicRulesKeyFile` keyrings from their startup paths. New connections use the new trust bundle; in-flight requests can finish. `SIGHUP` also reloads [runtime policy](../reference/configuration.md#control-streams) and local `worker.sharedFS` exports. Static listener, filesystem and hardware changes still require a planned restart.

1. **Drain & isolate (only when restarting or rotating the cluster CA)**: for leaf-only renewal you can replace files in place without draining; for restarts or CA rotation, drain affected nodes ([verify zero active/unresolved work](#drain-and-ready-a-node)) and remove affected endpoints from external load balancers.
2. **Renew leaf certificates**:
   - **Primary controller or single-host**: preview with `cellglen cluster renew-certs --dir "$DEPLOY_DIR" --dry-run`, then run without `--dry-run` (renews deployment leaf + existing operator cert while preserving identity/SANs; pass `--cert-days` if 365 days would outlast the CA; does not rotate the CA). Running processes pick up the new `0600` leaf certificate automatically within 60 s (or immediately on `SIGHUP`).
   - **Bundled replicas, workers, and gateways**:
     1. Back up role config, TLS files, `bundle-manifest.json`, and helper policy/unit privately.
     2. Regenerate the role bundle on the primary (same flags + current `controlAddresses`; regenerate gateway bundles when node incarnations change in static mode) and transfer privately (`0600` in a `0700` dir).
     3. Preview with `cellglen cluster join --bundle "$BUNDLE" --dir "$DEPLOY_DIR" --update --dry-run` (reports filenames/actions, not diffs) and compare incoming bundle JSON against your backup so custom templates, quotas, bindings, broker routes, and `httpPorts` are preserved.
     4. Verify CA trusts (`tls/cluster-ca.crt` must be a subset of the installed cluster CA — `join --update` intentionally rejects new root CAs; for gateways, check the public leaf and SAN against the client-trusted CA). On replicas, check `secretsKeyAction` (`--replace-secrets-key` never re-encrypts vault records; `CELLGLEN_SECRETS_KEY_FILE` still wins).
     5. Apply with `cellglen cluster join --bundle "$BUNDLE" --dir "$DEPLOY_DIR" --update` (does not install `/etc/cellglen/vmm-helper.json` or systemd units — apply helper policy separately via `cellglen host policy-apply`).
   - **CA rotation**: distribute a combined old + new CA trust bundle with `cluster join --update --allow-ca-rotation`. Check the audit receipt and reload all peers before switching leaves. Remove the old CA only after every peer verifies cleanly. The explicit flag requires at least one shared CA; a disjoint replacement is rejected.
3. **Validate & reload/restart**:
   As the **service user**, run `doctor`:
   ```sh
   cellglen doctor --dir "${DEPLOY_DIR:?Set DEPLOY_DIR}"
   ```
   For leaf-only cert renewal, send `SIGHUP` (or wait up to 60 s for the automatic watcher) and check logs for successful reload. For changes to static settings, restart the unit as the **administrator**, then verify status and logs as the **service user**:
   ```sh
   sudo cellglen service restart
   ```
   ```sh
   cellglen service status && cellglen service logs -n 50
   ```
   Controllers and gateways allow up to 30 s for HTTP shutdown; execution nodes close listeners immediately.
4. **Verify & reopen**: check `service status`, controller `GET /readyz`, and `cellglen node list`. If drained, run `cellglen node ready NODE_ID`, confirm a [canary](deployment.md#verify-before-opening-admission) executes on the affected node, then reopen external traffic.

## Rotate the stream signing key

Use this sequence for planned rotations on a signed cluster. Prepare a new independent Ed25519 seed on the controller hosts and a fresh ID, for example `k2`. Distribute **only the public keys** to workers and gateways through authenticated local configuration management. Replace files atomically, owned by the service user (`0600`). All three roles reload stream credentials every minute or on `SIGHUP` (`sudo cellglen service reload --name ROLE`). A rejected key update leaves the working generation in service.

1. **Expand trust.** Add `k2` alongside the current ID (`default` on a new cluster) in each node and controller-backed gateway's `streamVerifyKeys`. Keep the old public key unchanged. Reload every consumer and check for reload errors before switching controllers.
2. **Switch signers.** On every controller, set `streamSigningKeyFile` to the new seed path, `streamSigningKeyId` to `k2`, and `previousStreamVerifyKeys` to the old ID and its public key. The controller verifies the existing head before publishing a new signed revision. No previous private key is needed. Confirm every replica has switched and each consumer's `lkgDir/identity-lkg.json` shows `signerKeyId: "k2"` and an advancing revision. A policy acknowledgement is not evidence of identity rotation.
3. **Retire old trust.** Remove the old ID from each consumer's local map, leaving `k2`. Remove the previous entry on controllers and reload. A disconnected consumer with an old cached signature needs the overlapping trust set until it catches up; do not delete its cache to bypass verification.

Never reuse a signer ID for a new key. Enabling or disabling the identity stream on an existing unsigned deployment requires a restart. Trust roots are never learned from the network.

## Controller-backed volume renewal

List all reachable HTTPS controllers in `controlPlaneUrls`. On a transient catalog failure, the worker wakes its heartbeat loop to verify a reachable replica. It never retries a potentially committed mutation against a second endpoint within the same call. After the two fast retries, it waits a quarter of the remaining lease, bounded to 1–15 seconds and never past expiry. A transport fault alone does not kill a guest; an authoritative fence or an expired lease still does.

## Rotate the management API key

Use overlapping rotation only for planned changes (for an exposed key, follow [compromise response](security.md#suspected-secret-exposure) with zero overlap):

1. Preview and rotate on the primary or local host (`moves apiKeySha256 → previousApiKeySha256`, writes new `0600` key to `client/api-key`):
   ```sh
   cellglen cluster rotate-api-key --dir "$DEPLOY_DIR" --dry-run &&
   cellglen cluster rotate-api-key --dir "$DEPLOY_DIR"
   ```
2. Refresh replica bundles (`cluster join --update`). Running controllers hot-reload `apiKeySha256` and `previousApiKeySha256` automatically within 60 s (or immediately on `SIGHUP`) with zero restart; distribute the new key and verify clients have switched.
3. Revoke the previous key (`cellglen cluster rotate-api-key --dir "$DEPLOY_DIR" --revoke-previous`) and refresh replicas again; controllers pick up the revocation via hot reload (send `SIGHUP` if you want immediate cutover without waiting up to 60 s).

## Scoped cleanup after an uncertain result

Normal completion ends with `cellglen sandbox delete "$SID"` (or SDK `sandbox.kill()`). If a delete reply is lost or capacity stays charged, follow [owned-resource release](troubleshooting.md#owned-resource-release-after-an-uncertain-operation) — keep `SID`, receipts, and node state intact rather than manually deleting namespaces, cgroups, or SQLite rows.

## Related manuals

- [Deployment](deployment.md) · [Troubleshooting](troubleshooting.md) · [Backup and recovery](backup-and-recovery.md) · [Upgrades](upgrades.md) · [Security](security.md)
- [CLI reference](../reference/cli.md) · [HTTP API reference](../reference/api.md)
