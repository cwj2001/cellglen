# Troubleshooting

Inspect what happened to an operation before acting. Keep state directories and SQLite journals intact, and do not replay uncertain mutations under a new identity.

Start with `cellglen doctor`, `cellglen service status` / `logs`, `cellglen node list`, and `cellglen diagnostics`. These commands do not change deployment or sandbox state; `doctor` can create and remove brief temporary filesystem probe files.

For a slow start, use [trace correlation and startup timings](observability.md#trace-correlation-and-startup-timings). For a support handoff, [collect and review a redacted diagnostic bundle](observability.md#collect-a-one-shot-diagnostic-bundle) before sharing.

## Choose the recovery route

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/recovery-path-light.svg#gh-light-mode-only" alt="Observe an unknown outcome using the same ID and preserve the original state. For metadata recovery, restart within the same boot or replace the node. To recover guest state, restore a published checkpoint to a new sandbox ID and token." />
  <img src="../public/diagrams/recovery-path-dark.svg#gh-dark-mode-only" alt="Observe an unknown outcome using the same ID and preserve the original state. For metadata recovery, restart within the same boot or replace the node. To recover guest state, restore a published checkpoint to a new sandbox ID and token." />
</p>

1. **Known failure before acceptance** (for example `400`, `401`, `403`, or typed `501` unconfigured store): fix the input, credentials, or prerequisite before submitting a new authorized request.
2. **Unknown outcome** (client timeout, `502`, lost reply, or `cellglen` exit `6`):
   - **CLI receipt**: inspect via `cellglen operation get --receipt <file>`. For lease extensions or suspend/resume only, replay explicitly with `cellglen operation recover --receipt <file>`.
   - **Create intent**: query read-only via `cellglen sandbox intent-get --descriptor <desc>` (or `--request-file <file>`).
   - **Node policy action**: query via `cellglen node action <actionId>`.
   - **Ordinary create**: never replay create. Inspect the owning node via `cellglen diagnostics backlog --node <id>`.
3. **Node metadata or host identity loss**: preserve the original `stateDir`, `nodeResources.stateDir`, and `worker.home`. With the standard `runtimeCPU` setup, automatic recovery is a same-boot daemon restart with the original state and host resources intact. A file copy cannot recreate those identities. If the original state cannot reopen, follow [restart and restore limits](backup-and-recovery.md#restore-node-metadata) and use a compatible replacement node with published checkpoints.
4. **Guest state recovery**: restore a committed `201` Full checkpoint receipt onto a compatible receiver via `cellglen checkpoint restore` (creates a new `sandboxID` and rotated token).

## Fast triage commands

```sh
# 1. Host, kernel, mount, cgroup, config & Docker FORWARD DROP check
cellglen doctor --dir "$DEPLOY_DIR"

# 2. Daemon state & recent systemd logs
cellglen service status
cellglen service logs -n 200

# 3. Node admission, leases, backlog, and egress audit
cellglen --config "$CLIENT_CFG" -o json node list
cellglen --config "$CLIENT_CFG" -o json diagnostics node "$NODE_ID"
cellglen --config "$CLIENT_CFG" -o json diagnostics backlog --node "$NODE_ID"
cellglen --config "$CLIENT_CFG" -o json egress audit "$SID"
```

## Startup, host, and connectivity

| Symptom | Check | Safe fix |
| --- | --- | --- |
| Config rejected before start | [Run the offline deployment check](deployment.md#pre-flight-validation-offline) with the role configuration files, including every configured worker for a cluster. | Fix unknown fields, file mode (`0600`), symlinks, or negative or overflowing `managementBodyTimeoutSeconds`. |
| `stateDir must be on a nosuid,noexec mount` or `fs.protected_hardlinks must equal 1` | `cellglen doctor --dir "$DEPLOY_DIR"` (`findmnt -T /var/lib/cellglen-vmm`, `sysctl fs.protected_hardlinks`) | Run `sudo cellglen host setup --dir "$DEPLOY_DIR"` to provision the root-owned `0711` `nosuid,noexec` bind mount and sysctl. Never remove `nosuid,noexec`. |
| **Egress audit says `allow`, but guest DNS/TCP times out** | `cellglen doctor --dir "$DEPLOY_DIR"` (`host_ip_forward`, `host_forward_policy`), `iptables -S DOCKER-USER` | Enable `net.ipv4.ip_forward=1` and add scoped `DOCKER-USER` rules per the [host forwarding prerequisite](../guides/egress.md#host-forwarding-prerequisite). |
| Controller fails to start on PostgreSQL | `cellglen doctor --dir /srv/cellglen-controller` and `cellglen cluster status --dir /srv/cellglen-controller` | Restore DB connectivity, fix `0700`/`0600` DSN permissions, or set [`postgresTlsPolicy`](../reference/configuration.md#controller-server-config) (`strict`, `verify-ca`, or `insecure`). |
| TLS handshake, SAN, or role failure | Check CA chain, origin SANs, cert expiry, role CN (`controllerIdentity`, node `id`, `gatewayIdentity`), and node `dataGatewayIdentities` | Renew or re-bundle (`cellglen cluster node-bundle` / `gateway-bundle`) and restart per [certificate renewal](day-two.md#restart-certificate-renewal-and-directory-refresh). |
| `node-agent` startup fails | Check `cellglen service logs -n 100` for config, template, or resource-ledger errors | Fix the reported cause and rerun `cellglen doctor`. See [restart and restore limits](backup-and-recovery.md#restore-node-metadata) if the ledger no longer matches the host. |
| Gateway `/healthz` is `204`, but sandbox data fails | Compare gateway `nodes[].incarnation` with `cellglen node list -o json`, `dataGatewayIdentities`, and sandbox lease/token | Regenerate the gateway bundle, transfer privately, preview/apply via `cluster join --update`, and restart per [bundle refresh](day-two.md#restart-certificate-renewal-and-directory-refresh). |
| `capture exceeds configured maxCaptureMiB` | Compare VM `memoryMB` + snapshot state overhead against `maxCaptureMiB` in `/etc/cellglen/vmm-helper.json` | Drain node and update `maxCaptureMiB` via `sudo cellglen host policy-apply --file <FILE>`. |
| Firecracker fails to open `/dev/kvm` (`permission denied` / `os error 13`) | `cellglen doctor --dir "$DEPLOY_DIR"` (`kvm_jail_access`) and `stat -c '%a %U:%G' /dev/kvm` | Grant jailed VMM UIDs (`uidBase + slot`) read/write access via a persistent udev permission policy or equivalent ACLs; see [Host jail invariants](../getting-started/installation.md#host-jail-invariants). |
| `vmm_helper_daemon` warning or `connect vmm-helper daemon` error | `cellglen doctor --dir "$DEPLOY_DIR"`, `cellglen service status --name vmm-helper`, `stat -c '%a %U:%G' /run/cellglen/vmm-helper.sock` | Enable and start `cellglen-vmm-helper.service` (`sudo systemctl enable --now cellglen-vmm-helper.service`). Verify `/run/cellglen/vmm-helper.sock` is a root-owned `0660` socket matching `nodeGID`. Note that explicitly setting `CELLGLEN_VMM_HELPER_SOCKET` to a path fails closed when unreachable; leave it unset for auto-discovery with `sudo` fallback. |
| Create/delete slows down sharply above ~300 VMs (high `sudo` latency) | `cellglen doctor --dir "$DEPLOY_DIR"` (`vmm_helper_daemon`, `sudo_probe_interfaces`) | Enable `cellglen-vmm-helper.service` to eliminate hot-path `sudo` calls (`0` invocations). If running in legacy `sudo` fallback mode, set `Set probe_interfaces false` in `/etc/sudo.conf` (host-wide; check IP-based sudoers rules first) and `!fqdn, !use_pty` in `/etc/sudoers.d/cellglen`; see [Host jail invariants](../getting-started/installation.md#host-jail-invariants). |

## Admission, leases, and node policy

| Symptom | Check | Safe fix |
| --- | --- | --- |
| `/healthz` returns `204`, but create fails (`503`) | `cellglen node list` and `cellglen diagnostics node <id>` (`admissionReasonCode`, `leaseUntil`, `state`, `accepting`) | Address stale lease, drained state, disk/RAM/slot exhaustion, or `egress_ceiling_changed_requires_drain`. |
| `node drain` or `node ready` returns `409` | `cellglen node policy get <id>` and `cellglen node list` | Inspect stale `expectedRevision`, reused `actionId`, or stale lease (for `ready`). Start a new decision after checking current policy. |
| `node drain` or `node ready` times out (`exit 6` / `503`) | `cellglen node action <actionId>` | Read durable `decision`, `application`, and `relevance` before taking any new action—never auto-compensate. |
| `egress_ceiling_changed_requires_drain` | `cellglen node sandboxes`, `cellglen snapshot list`, `cellglen diagnostics backlog --node <id>` | Keep the node drained, clear remaining sandboxes/snapshots/backlog, do a same-boot restart if the restriction persists, then run `cellglen node ready <id>` ([node ceiling procedure](../guides/egress.md#configure-the-node-ceiling)). |
| Guest forwarding returns `503` | Check `maxConcurrentGuestRequests` (default `256`) and long-lived open response bodies across sandboxes | Close finished streams cleanly; distinguish node forwarding-budget `503` (`Retry-After: 1`, pre-guest) from an application-generated `503` (post-effect). |

## Lost responses, streams, and timeouts

| Symptom | Check | Safe fix |
| --- | --- | --- |
| Ordinary create times out or returns `502` | `cellglen diagnostics backlog --node <id>` | Never replay ordinary create. Retain correlation metadata and inspect; opt into [create intents](../guides/create-intents.md) for future recoverable creates. |
| Active HTTP/Connect stream terminates mid-response | Check `cellglen sandbox get <id>` and `cellglen diagnostics sandbox <id>` | Expiry, deletion, capture, suspension, storage refresh, an uncertain lease update, or an integrity failure can revoke active streams. The client may see EOF or a reset after receiving headers. |
| Explicit-timeout `connect` fails to return handle | Inspect `X-CellGlen-Operation-ID` and `X-CellGlen-Lifetime-Outcome` | Both `setTimeout` and explicit-timeout `connect` are extend-only (`endAt = max(endAt, now + timeout)`). `X-CellGlen-Lifetime-Outcome: succeeded` means the lease extension committed even if the descriptor read failed; never recreate the sandbox. |
| Command stream times out or disconnects | Distinguish the guest `Start` RPC from a process `Connect` attachment | `Start` deadlines terminate the process; `Connect` disconnects only stop waiting ([timeout scopes](../concepts/lifecycle.md#four-different-clocks)). Reattach via `cellglen exec attach "$SID" --pid "$PID"` or kill explicitly. |
| File upload interrupted | Read target guest path back | `envd` writes in place with truncate (partial bytes may remain; no automatic rollback). |

## Suspension and resume

Use `cellglen sandbox suspend`, `pause`, `hibernate`, or `resume` for explicit lifecycle changes. Keep the CLI receipt so you can inspect or recover an operation if the reply is lost.

| Symptom | Check and action |
| --- | --- |
| Data requests fail while `paused`, `hibernated`, or `remote-hibernated` | Data requests do not wake suspended sandboxes. Resume with management `connect()` or `cellglen sandbox resume "$SID"` ([suspension contract](../concepts/lifecycle.md#explicit-same-node-suspension)). |
| Suspend or resume times out (`exit 6` / `502`) | Inspect `cellglen operation get --receipt <file>` and `cellglen diagnostics sandbox "$SID"`, then recover the exact same operation with `cellglen operation recover --receipt <file>`. |
| Remote hibernate fails without `checkpointStore` | Remote cluster workers return authenticated HTTP `501` (CLI exit `7`, `remote_suspension_unsupported`); an embedded single-host node returns HTTP `503` (CLI exit `6`) — configure `checkpointStore` or choose local `hibernate`/`resident` pause. |
| Lease expired while suspended | Expired sandboxes stay terminal and enter normal cleanup—resume never extends `endAt`. |

## Checkpoint and storage failures

| Symptom | Check and action |
| --- | --- |
| Binding-backed startup fails `/dataset` readiness | Check S3 endpoint HTTPS/CA, pinned IPv4 `addresses`, `egress.infrastructure` grant in `/etc/cellglen/vmm-helper.json`, read-only credentials, and `/dataset/.cellglen-readiness` SHA-256. Never fall back silently to `storageMode: "none"`. |
| Storage refresh returns `409` | Either open guest handles hold `/dataset` busy (close handles first; refresh never force-unmounts) or the sandbox uses `storageMode: "none"`. |
| Checkpoint restore returns `400` | Check the request and `manifestSHA256`. For `egress_restore_incompatible`, select a receiver with a compatible egress ceiling. |
| Checkpoint restore returns `409` | Check runtime/template geometry, allowed `httpPorts`, storage selection, or target conflicts. If `409` reports `runtime_version_unavailable`, the restored sandbox may already exist — preserve the response body and inspect the returned SID before retrying. |
| Publish or restore returns `202` | Save every continuation field in a [private request file](backup-and-recovery.md#recover-a-committed-full-checkpoint) and resubmit unchanged to the same route and receiver. |
| `DELETE /v1/checkpoints/{id}` returns `409` or `501` | `409` (`checkpoint is pinned by active remote-hibernated sandbox`) means an active `remote-hibernated` sandbox holds an S3 pin (`v1/pins/<cpID>/<sbID>.json`) — resume or delete that sandbox first. `501` means `checkpointStore` is not configured on the controller. |
| `cellglen checkpoint gc` exits `4` (`gc_lease_held`) | Another GC process holds `v1/gc/lease.json` (5-minute lease) or the lease expired during sweep. Wait for lease expiry and inspect remaining work with `cellglen checkpoint gc --dry-run`. |

## Owned-resource release after an uncertain operation

Use this operator procedure when a delete reply is lost, capacity stays charged, or a host is being retired (routine completed jobs do **not** require SSH):

### 1. Identify the affected sandbox and node

Record the exact sandbox ID (`SID`), node ID (`NODE_ID`) and incarnation, operation key (`OP_KEY`), receipt, `worker.home`, and any related snapshot IDs. Use a CLI profile for this deployment (`CLIENT_CFG` below). Do not kill all Firecracker processes on the host.

### 2. Inspect via read-only diagnostics

```sh
cellglen --config "$CLIENT_CFG" -o json diagnostics sandbox "$SID"
cellglen --config "$CLIENT_CFG" -o json diagnostics node "$NODE_ID"
cellglen --config "$CLIENT_CFG" -o json diagnostics operation --node "$NODE_ID" --key "$OP_KEY"
```

### 3. Check host resources on the execution node

Use the configured, root-owned `vmm-helper` executable for manual host inspection (shown at its standard installation path; works alongside the resident daemon). Get the slot from the helper record before checking the namespace:

```sh
sudo -n /usr/local/bin/vmm-helper status --id "$SID"
sudo -n /usr/local/bin/vmm-helper list
```

With `SLOT` set to the recorded slot number:

```sh
ip netns list | grep -E "^cgvm-${SLOT}([[:space:]]|$)"
```

Key paths on the owning node:
- Node-owned disk & network/snapshot metadata: `<worker.home>/vms/<SID>/rootfs.ext4`, `<worker.home>/networks/<SID>.json`, `<worker.home>/snapshots/<snap-id>/`, `<worker.home>/worker-private/suspension-<SID>.json`.
- Under the helper's root-owned `stateDir` from `/etc/cellglen/vmm-helper.json`: `vms/<SID>/{serial.log,root/,out/,staging/}` and `slots/<slot>.json`. This is not the node execution journal's directory.

### 4. Use the lifecycle API to release resources

| Resource | What to check | What to do |
| --- | --- | --- |
| VMM process | `vmm-helper status --id` and the recorded PID and start time | Compare with host process state to distinguish the recorded process from a reused PID. An inactive service or missing PID alone does not guarantee all VMM threads and resources have exited. |
| Journal and resource ledger | `stateDir/agent.sqlite` and `nodeResources.stateDir/resources.sqlite` | Leave SQLite state intact; release charges through the lifecycle API. |
| Network namespace and cgroup | `cgvm-<slot>` and the workload cgroup under `cgroupRoot` | Use `cellglen sandbox delete "$SID"` for cleanup, then verify that host namespaces and cgroups are cleared after an uncertain operation. |

If evidence remains inconsistent after exact-ID deletion, drain the node, stop `node-agent` (`sudo cellglen service stop`), preserve `stateDir`, `nodeResources.stateDir`, and `worker.home` intact, and escalate with sanitized `cellglen diagnostics` output (never sharing keys, tokens, DSNs, or raw guest data).
