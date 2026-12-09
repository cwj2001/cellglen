# Day-two operations

Operate a running CellGlen deployment using `cellglen` CLI commands first—check service health, inspect node admission and diagnostics without mutating state, drain/ready nodes safely with CAS protection, renew certificates, and investigate uncertain cleanup.

**Three independent checks** govern every operational decision:
- **Liveness**: is the daemon running and answering `/healthz` (`204`)?
- **Admission**: does the node have a fresh lease, ready policy, and available CPU/RAM/disk/port capacity?
- **Data path**: can an authorized sandbox handle run commands and read files through `sandboxUrl`?

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/deployment-checks-light.svg#gh-light-mode-only" alt="Prepare identities and persistent stores, start nodes, controller and optional gateway in order, then verify liveness, admission and an owned data path before opening admission." />
  <img src="../diagrams/deployment-checks-dark.svg#gh-dark-mode-only" alt="Prepare identities and persistent stores, start nodes, controller and optional gateway in order, then verify liveness, admission and an owned data path before opening admission." />
</p>

## The routine observation sequence

When users report "existing sandboxes work, but new creates fail," run these read-only checks in order and stop at the first discrepancy:

```sh
# 1. Check local systemd service status and recent logs (pass --name if >1 CellGlen unit exists on the host)
cellglen service status
cellglen service logs -n 100

# 2. Check host & config health (unprivileged; detects KVM, cgroup, policy, PG TLS, and Docker FORWARD DROP warnings)
cellglen doctor --dir "$DEPLOY_DIR"

# 3. Check cluster PostgreSQL revision, drift, and node leases/admission (multi-node; uses default profile or CELLGLEN_CONFIG)
cellglen cluster status --dir /srv/cellglen-controller
cellglen node list

# 4. Check observed template catalog
cellglen template list
```

| Question | CLI command | What to look for |
| --- | --- | --- |
| Is the service running? | `cellglen service status` / `GET /healthz` (`204`) | `ActiveState=active`, `SubState=running`; process liveness does not prove admission. |
| Is cluster config in sync with PG? | `cellglen cluster status --dir <ctrl-dir>` | Published PG revision, registered nodes, policy versions, zero config drift. |
| Can the node accept new work? | `cellglen node list` | Expected `incarnation`, fresh `leaseUntil` (> now), `state: "ready"`, `accepting: true`. |
| What is unsettled on a node? | `cellglen diagnostics node <id>` & `diagnostics backlog --node <id>` | `available`, `admissionReasonCode`, capacity gauges, unsettled ops (missing field = unknown, not zero). |
| What did egress & broker allow/deny? | `cellglen egress audit <sid>` (add `-o json` for full schema) | `verdict`, destination, `ruleID` (NFLOG + `broker:<route>`), `observedCount`, `persistenceAvailable`, drop/gap counts. |

In multi-node clusters, node freshness is maintained by both node heartbeats and the controller's background authenticated `Info` observer (up to 8 workers, 2 s per read, sweeping every `nodeLeaseSeconds / 3`). Public diagnostic reads are strictly read-only and never trigger reconciliation or policy application.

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

# 2. Drain node-a (stops new placement; existing sandboxes keep running until done/deleted)
cellglen node drain node-a --reason "kernel-maintenance"

# 3. Verify unsettled backlog clears (or publish checkpoints for workloads you must keep)
cellglen diagnostics backlog --node node-a -o json

# 4. After maintenance and post-restart checks, return node-a to service
cellglen node ready node-a --reason "maintenance-complete"
```

### Adding or decommissioning cluster worker nodes

- **Add a worker**: run `cellglen cluster node-bundle` on the controller, join & start the worker, then run `cellglen cluster publish --dir /srv/cellglen-controller` and `sudo cellglen service restart` on the controller.
- **Remove a worker cleanly**: drain the worker (`cellglen node drain node-b`), wait until active sandboxes finish, then run:
  ```sh
  cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id node-b --publish --dry-run
  cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id node-b --publish
  sudo cellglen service restart
  ```
  `node-remove --publish` validates quiescence against PostgreSQL **before** updating `controller.json` (and refuses removing the last remaining node). Afterward, stop `node-agent` on the removed host and regenerate `gateway-bundle` if using a standalone `data-gateway`.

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

1. **Drain affected nodes** (`cellglen node drain`) and remove affected frontdoors from external admission.
2. **Stage renewed `0600` certs/keys** keeping role CNs, SANs, usages, `clusterId`, and persistent directories intact. For CA rotation, bundle old + new CA trust across peers and restart peers *before* switching leaf certs; remove old CA trust only after every peer is verified.
3. **Restart services cleanly**:
   ```sh
   sudo cellglen service restart
   cellglen service status
   cellglen service logs -n 50
   ```
   (Controller and gateway allow up to 30 s graceful HTTP shutdown; node shutdown terminates active streams immediately.)
4. **Refresh `data-gateway` if a node incarnation changed**: generate a fresh pinned bundle with `cellglen cluster gateway-bundle --node-incarnation ...`, join, and restart `data-gateway` (gateways do not rediscover incarnations from PostgreSQL).
5. **Verify and reopen**: confirm `cellglen service status`, `cellglen node list`, `cellglen template list`, and an owned canary before running `cellglen node ready`.

## Scoped cleanup after an uncertain result

Normal application completion ends with `cellglen sandbox delete "$SID"` (or SDK `sandbox.kill()`). When a delete reply is lost, capacity stays charged, or a host is being retired, follow the [owned-resource release procedure](troubleshooting.md#owned-resource-release-after-an-uncertain-operation)—preserve the original `SID`, operation receipt, journal (`stateDir`), and ledger (`nodeResources.stateDir`), and never manually delete namespaces, cgroups, or SQLite rows behind the node's ledger.

## Related manuals

- [Deployment](deployment.md), [Troubleshooting](troubleshooting.md), [Backup and recovery](backup-and-recovery.md), [Upgrades](upgrades.md), [Security](security.md)
- [CLI reference](../reference/cli.md) and [HTTP API reference](../reference/api.md)
