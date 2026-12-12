# Day-two operations

Operate a running CellGlen deployment using `cellglen` CLI commands first—check service health, inspect node admission and diagnostics without mutating state, drain/ready nodes safely with CAS protection, renew certificates, and investigate uncertain cleanup.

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

Use `/readyz`, not `/healthz`, for controller load-balancer readiness. If all fresh nodes are draining, `/readyz` stays `200` with `admitting: false` so the load balancer can keep serving existing sandboxes. A `503` reports `configuration_superseded` or `no_eligible_nodes` (no usable fresh observation); `/healthz` can still return `204`. Readiness does not prove that a specific sandbox's data path works.

### High-density host and certificate checks

Run `cellglen doctor --dir "$DEPLOY_DIR"` with the role's deployment directory. It does not change cluster or sandbox state. On local and worker hosts, it creates and removes brief temporary probe files to verify filesystem permissions and reflink support. Check `arp_neighbor_table` (the IPv4 neighbor table needs at least `3 × maxInstances + 128` entries) and `port_range_overlap` (forwarded ports and unreserved slot DNS/broker ports must not collide with the host's ephemeral range). TLS material checks on controllers, workers, and gateways flag invalid or expired certificates and warn when checked certificates expire within 30 days.

On hosts running NetworkManager, keep it from managing CellGlen's transient sandbox veths by including this rule in `/etc/NetworkManager/conf.d/99-cellglen-unmanaged.conf`:

```ini
[keyfile]
unmanaged-devices=interface-name:cgv*
```

See the [verified v0.1.0 benchmarks and host tuning guidance](benchmarks.md) before sizing a high-density deployment.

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
- Pages never auto-follow `nextCursor`; pass `--cursor` within the same process (restarts invalidate cursors).
- Several backlog rows can reference one sandbox—do not sum rows as live VMs.
- Missing optional metrics mean **unknown**, never zero; a `404` on diagnostics does not prove physical host resources are absent.
- For Prometheus scraping, poll `GET /v1/diagnostics/nodes/{nodeID}/metrics` over authenticated HTTPS (`X-API-KEY`) from a private scrape job; never expose diagnostic endpoints publicly.

## Drain and ready a node

`cellglen node drain` and `cellglen node ready` execute strict revision-fenced (CAS) maintenance transitions over controller-role mTLS (`operatorTLS`), automatically reading `GET /internal/nodes/{id}/policy`, writing a private operation receipt before dispatch, and preserving exact recovery on timeout:

```sh
# 1. Inspect current joined desired policy
cellglen node policy get node-a -o json

# 2. Drain node-a and wait until the controller reports zero active sandboxes
cellglen node drain node-a --reason "kernel-maintenance" --wait --wait-timeout 5m

# 3. Confirm no live sandboxes or unsettled work before stopping or restarting the host
cellglen node sandboxes node-a -o json
cellglen diagnostics backlog --node node-a -o json

# 4. After maintenance and post-restart checks, return node-a to service
cellglen node ready node-a --reason "maintenance-complete"
```

Draining stops new placements; it does not terminate or migrate existing sandboxes. `--wait` polls the controller's node status, which can reflect the latest cached heartbeat or observation. It defaults to five minutes and exits with code `8` if the wait times out or the node lease expires; neither outcome reverses the drain. Even if the wait succeeds, confirm zero live workloads and check for unsettled operations with `cellglen node sandboxes NODE_ID` and `cellglen diagnostics backlog --node NODE_ID -o json` before stopping or restarting the host. `node sandboxes` uses controller-role mTLS to inspect the node directly through the controller.

To find snapshots to keep before maintenance, use `cellglen snapshot list --sandbox "$SID" --limit 25`; pass `--next-token` with the returned `nextToken` for another page. Publish a shared checkpoint if the workload must be restorable on a different node.

### Adding or decommissioning cluster worker nodes

- **Add a worker**: run `cellglen cluster node-bundle` on the controller, then join and start the worker. Stop the local controller, run `cellglen cluster publish --dir /srv/cellglen-controller`, then start the controller again.
- **Remove a worker cleanly**: drain the worker and verify its workload and PostgreSQL state while the controller and worker are still running:
  ```sh
  cellglen node drain node-b --wait
  cellglen node sandboxes node-b
  cellglen diagnostics backlog --node node-b -o json
  cellglen cluster status --dir /srv/cellglen-controller
  ```
  After confirming no live sandboxes or unsettled work and that PostgreSQL shows `draining`, run:
  ```sh
  cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id node-b --publish --dry-run
  sudo cellglen service stop --name controller
  cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id node-b --publish
  sudo cellglen service start --name controller
  ```
  `node-remove --publish` needs the local controller's exclusive data-directory lock and live quiescence proof from the worker. It publishes the removal to PostgreSQL **before** updating `controller.json` and refuses to remove the last remaining node. A dry run previews the change; it does not obtain a quiescence proof. After removal, stop `node-agent` on that host and refresh any replica controllers and standalone data gateways with updated bundles.
- **Evict a permanently offline worker**: confirm outside CellGlen that the host is permanently offline or cannot return to the cluster. Record and verify the drain while the controller is still running:
  ```sh
  cellglen node drain node-b
  cellglen cluster status --dir /srv/cellglen-controller
  ```
  After confirming PostgreSQL shows `draining`, release the local controller's data-directory lock before publishing:
  ```sh
  sudo cellglen service stop --name controller
  cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id node-b --publish --force-offline
  sudo cellglen service start --name controller
  ```
  The override permits removal after an inconclusive transport failure or unusable reply (such as a plain HTTP `503`) only if PostgreSQL already records the node as draining. It still refuses an authenticated error, a non-quiescent proof, or an ownership or TLS identity mismatch. Eviction does not stop sandboxes or clean up the old host. Refresh replica and gateway bundles as for a clean removal.

### Recovering an uncertain drain/ready (`exit 6 UNKNOWN`)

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

1. **Drain affected nodes**, [verify they have no live or unsettled work](#drain-and-ready-a-node), and remove affected frontdoors from external admission.
2. **Renew or refresh leaf certificates**:
   - On a primary controller or single-host deployment, preview with `cellglen cluster renew-certs --dir "$DEPLOY_DIR" --dry-run`, then run `cellglen cluster renew-certs --dir "$DEPLOY_DIR"`. This renews the deployment leaf and any existing operator certificate, preserving the server identity and DNS/IP SANs. The primary controller uses the renewed leaf for both public HTTPS and internal mTLS. Use `--cert-days` if the default 365 days would outlast the CA; this command does not rotate the CA.
   - For replica controllers, workers, and gateways, regenerate the matching `controller-bundle`, `node-bundle`, or `gateway-bundle` on the primary. Apply it with `cellglen cluster join --bundle "$BUNDLE" --dir "$DEPLOY_DIR" --update`. This refreshes config, TLS, and the bundle manifest without replacing runtime state, home, templates, or other data. The target must already have a Cluster Role CA file that contains every CA in the incoming bundle. For a gateway whose node incarnation pins have changed, use a fresh gateway bundle; the gateway doesn't discover new incarnations from PostgreSQL.
   - For controller replicas, use `--update --dry-run` to review `data/secrets.key`: the update installs a missing key, leaves a matching key alone, and refuses to replace a different or invalid key without `--replace-secrets-key`. Replacement does not re-encrypt existing vault records. Securely back up any independently generated replica key before replacing it if that replica may have written vault secrets. Review local configuration overrides, especially `CELLGLEN_SECRETS_KEY_FILE`, before restarting.
   - For a CA rotation, install combined old and new trust over an authenticated administrative channel, separately from `cluster join --update`. Restart peers before switching leaf certificates. Remove the old trust only after verifying every peer.
3. **Check and restart services cleanly**:
   ```sh
   cellglen doctor --dir "$DEPLOY_DIR"
   sudo cellglen service restart
   cellglen service status
   cellglen service logs -n 50
   ```
   (Controller and gateway allow up to 30 s graceful HTTP shutdown; node shutdown terminates active streams immediately.)
4. **Verify and reopen**: check `cellglen service status`, `cellglen node list`, and `cellglen template list`. Reopen the affected node with `cellglen node ready NODE_ID`, then verify an owned canary sandbox. If other nodes stayed ready, you can verify their data path with a canary before reopening the drained node.

## Rotate the management API key

1. Preview with `cellglen cluster rotate-api-key --dir "$DEPLOY_DIR" --dry-run`, then run `cellglen cluster rotate-api-key --dir "$DEPLOY_DIR"` on the primary controller or single-host deployment. It moves `apiKeySha256` to `previousApiKeySha256` and writes the new raw key to `client/api-key` with mode `0600`.
2. Refresh replica controller bundles with `cellglen cluster join --update` as above, and restart each controller (or the local service) before migrating clients. Both keys are accepted once the updated configuration is loaded. Distribute the new key securely and verify clients have switched before revoking the old one.
3. Run `cellglen cluster rotate-api-key --dir "$DEPLOY_DIR" --revoke-previous`. Refresh replicas again and restart the services so none still accept the previous key.

## Scoped cleanup after an uncertain result

Normal application completion ends with `cellglen sandbox delete "$SID"` (or SDK `sandbox.kill()`). When a delete reply is lost, capacity stays charged, or a host is being retired, follow the [owned-resource release procedure](troubleshooting.md#owned-resource-release-after-an-uncertain-operation)—preserve the original `SID`, operation receipt, journal (`stateDir`), and ledger (`nodeResources.stateDir`), and never manually delete namespaces, cgroups, or SQLite rows behind the node's ledger.

## Related manuals

- [Deployment](deployment.md), [Troubleshooting](troubleshooting.md), [Backup and recovery](backup-and-recovery.md), [Upgrades](upgrades.md), [Security](security.md)
- [CLI reference](../reference/cli.md) and [HTTP API reference](../reference/api.md)
