# Troubleshooting

Determine what actually happened to an operation and choose a safe next action—never delete state files, rewrite SQLite rows, or blindly replay an uncertain mutation to make an error disappear.

Start with `cellglen doctor`, `cellglen service status` / `logs`, `cellglen node list`, and `cellglen diagnostics` (all read-only).

## Choose the recovery route

<p class="docs-diagram docs-diagram-compact" tabindex="0">
  <img src="../diagrams/recovery-path-light.svg#gh-light-mode-only" alt="Classify the original outcome: a known failure leads to correcting its cause; an unknown outcome leads to same-identity observation and preserved resources. Only a separate recovery need leads to node metadata restore or committed Full recovery, followed by independent checks." />
  <img src="../diagrams/recovery-path-dark.svg#gh-dark-mode-only" alt="Classify the original outcome: a known failure leads to correcting its cause; an unknown outcome leads to same-identity observation and preserved resources. Only a separate recovery need leads to node metadata restore or committed Full recovery, followed by independent checks." />
</p>

*Decision guide, not an automatic retry loop.*

1. **Known failure before acceptance** (for example `400`, `401`, `403`, or typed `501` unconfigured store): fix the input, credentials, or prerequisite before submitting a new authorized request.
2. **Unknown outcome** (client timeout, `502`, lost reply, or `cellglen` exit `6`):
   - **CLI receipt**: inspect via `cellglen operation get --receipt <file>`. For lease extensions or suspend/resume only, replay explicitly with `cellglen operation recover --receipt <file>`.
   - **Create intent**: query read-only via `cellglen sandbox intent-get --descriptor <desc>` (or `--request-file <file>`).
   - **Node policy action**: query via `cellglen node action <actionId>`.
   - **Ordinary create**: never replay create. Inspect the owning node via `cellglen diagnostics backlog --node <id>`.
3. **Node metadata loss**: restore stopped `stateDir` + `nodeResources.stateDir` together on the same host per [Restore node metadata](backup-and-recovery.md#restore-node-metadata).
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
| Config rejected before start | `cellglen config check --local --controller ...` (or `--controller ... --node ...`) | Fix unknown fields, file mode (`0600`), symlinks, or missing positive `managementBodyTimeoutSeconds`. Never delete a journal to work around an error. |
| `stateDir must be on a nosuid,noexec mount` or `fs.protected_hardlinks must equal 1` | `cellglen doctor --dir "$DEPLOY_DIR"` (`findmnt -T /var/lib/cellglen-vmm`, `sysctl fs.protected_hardlinks`) | Run `sudo cellglen host setup --dir "$DEPLOY_DIR"` to provision the root-owned `0711` `nosuid,noexec` bind mount and sysctl. Never remove `nosuid,noexec`. |
| **Egress audit says `allow`, but guest DNS/TCP times out (Docker host)** | Run `cellglen doctor --dir "$DEPLOY_DIR"` and check the **`host_forward_policy`** warning (`iptables -S FORWARD`, `iptables -S DOCKER-USER`, `ip route get <dest>`) | Docker sets host `FORWARD` policy to `DROP`, dropping slot `cgv+` packets even after per-slot namespace nftables `allow`. Add scoped administrator-owned `DOCKER-USER` accept rules for the slot interface pair per [host forwarding prerequisite](../guides/egress.md#host-forwarding-prerequisite). Never flush host firewalls or set global `FORWARD ACCEPT`. |
| Controller fails to start on PostgreSQL | Check `cellglen doctor --dir /srv/cellglen-controller` and `cellglen cluster status --dir /srv/cellglen-controller` (private `0700` dir, `0600` DSN file, and `postgresTlsPolicy`: `strict` requires `sslmode=verify-full` remotely; `verify-ca` allows `verify-ca`; `insecure` is opt-in for LAN tests with explicit warning) | Restore DB connectivity, fix permissions/DSN, or select the appropriate `--pg-tls-policy` / `postgresTlsPolicy`. (Single-host local mode needs no PostgreSQL when `nodes` and `postgresDsnFile` are empty.) |
| TLS handshake, SAN, or role failure | Check CA chain, origin SANs, cert expiry, role CN (`controllerIdentity`, node `id`, `gatewayIdentity`), and node `dataGatewayIdentities` | Renew or re-bundle (`cellglen cluster node-bundle` / `gateway-bundle`) and restart per [certificate renewal](day-two.md#restart-certificate-renewal-and-directory-refresh). Never disable TLS verification. |
| `node-agent` startup fails | Check `cellglen service logs -n 100` (wraps exact underlying resource-authority or engine cause such as unreadable `/etc/cellglen/vmm-helper.json`) | Fix the reported underlying path, permission, or template mismatch and re-run `cellglen doctor`. |
| Gateway `/healthz` is `204`, but sandbox data fails | Check gateway `nodes[].incarnation` against `cellglen node list`, `dataGatewayIdentities`, and sandbox token/expiry | Regenerate the pinned bundle with `cellglen cluster gateway-bundle` (auto-fills live incarnations from PG) and restart `data-gateway`. |
| `capture exceeds configured maxCaptureMiB` | Compare VM `memoryMB` + snapshot state overhead against `maxCaptureMiB` in `/etc/cellglen/vmm-helper.json` | Drain node and update `maxCaptureMiB` via `sudo cellglen host policy-apply --file <FILE>`. |

## Admission, leases, and node policy

| Symptom | Check | Safe fix |
| --- | --- | --- |
| `/healthz` returns `204`, but create fails (`503`) | `cellglen node list` and `cellglen diagnostics node <id>` (`admissionReasonCode`, `leaseUntil`, `state`, `accepting`) | Address stale lease, drained state, disk/RAM/slot exhaustion, or `egress_ceiling_changed_requires_drain`. |
| `node drain` or `node ready` returns `409` | `cellglen node policy get <id>` and `cellglen node list` | Inspect stale `expectedRevision`, reused `actionId`, or stale lease (for `ready`). Start a new decision after checking current policy. |
| `node drain` or `node ready` times out (`exit 6` / `503`) | `cellglen node action <actionId>` | Read durable `decision`, `application`, and `relevance` before taking any new action—never auto-compensate. |
| `egress_ceiling_changed_requires_drain` | `cellglen diagnostics backlog --node <id>` | Drain/finish remaining sandboxes and local snapshots so the node accepts the new `/etc/cellglen/vmm-helper.json` ceiling. |
| Guest forwarding returns `503` | Check `maxConcurrentGuestRequests` (default `64`) and long-lived open response bodies across sandboxes | Close finished streams cleanly; distinguish node forwarding-budget `503` (pre-guest) from an application-generated `503` (post-effect). |

## Lost responses, streams, and timeouts

| Symptom | Check | Safe fix |
| --- | --- | --- |
| Ordinary create times out or returns `502` | `cellglen diagnostics backlog --node <id>` | Never replay ordinary create. Retain correlation metadata and inspect; opt into [create intents](../guides/create-intents.md) for future recoverable creates. |
| Active HTTP/Connect stream terminates mid-response | Check `cellglen sandbox get <id>` and `cellglen diagnostics sandbox <id>` | Expiry, deletion, capture, suspension, storage refresh, ambiguous lease commit, or integrity fence revoke active HTTP/Connect streams in **3–15 ms** (appearing as EOF/reset after headers). |
| Explicit-timeout `connect` fails to return handle | Inspect `X-CellGlen-Operation-ID` and `X-CellGlen-Lifetime-Outcome` | Both `setTimeout` and explicit-timeout `connect` are extend-only (`endAt = max(endAt, now + timeout)`). `X-CellGlen-Lifetime-Outcome: succeeded` means the lease extension committed even if the descriptor read failed; never recreate the sandbox. |
| Command stream disconnects or aborts | Check guest PID via `exec attach` or `commands.connect(pid)` | Client disconnect/timeout does not kill guest processes—terminate explicitly via `exec kill` / `commands.kill(pid)` when required. |
| File upload interrupted | Read target guest path back | `envd` writes in place with truncate (partial bytes may remain; no automatic rollback). |

## Suspension and resume

Use explicit same-node suspension (`cellglen sandbox suspend`/`pause`/`hibernate`/`resume`), persisting each `operationID` before dispatch:

| Symptom | Check and action |
| --- | --- |
| Data requests fail with `409` while `paused`, `hibernated`, or `remote-hibernated` | Expected—connect and data traffic never wake suspended sandboxes. Explicitly run `cellglen sandbox resume "$SID"`. |
| Suspend or resume times out (`exit 6` / `502`) | Inspect `cellglen operation get --receipt <file>` and `cellglen diagnostics sandbox "$SID"`, then recover the exact same operation with `cellglen operation recover --receipt <file>`. |
| Remote hibernate returns typed `501` (`exit 7`) | `checkpointStore` is not configured on that node (`remote_suspension_unsupported`); configure S3 `checkpointStore` or use local `hibernate` / `resident`. |
| Lease expired while suspended | Expired sandboxes stay terminal and enter normal cleanup—resume never extends `endAt`. |

## Checkpoint and storage failures

| Symptom | Check and action |
| --- | --- |
| Binding-backed startup fails `/dataset` readiness | Check S3 endpoint HTTPS/CA, pinned IPv4 `addresses`, `egress.infrastructure` grant in `/etc/cellglen/vmm-helper.json`, read-only credentials, and `/dataset/.cellglen-readiness` SHA-256. Never fall back silently to `storageMode: "none"`. |
| Storage refresh returns `409` | Either open guest handles hold `/dataset` busy (close handles first; refresh never force-unmounts) or the sandbox uses `storageMode: "none"`. |
| Checkpoint restore returns `409` | Verify matching Firecracker/kernel/`envd`/template geometry, allowed `httpPorts`, compatible receiver egress ceiling (`egress_restore_incompatible`), and valid `manifestSHA256`. |
| Publish or restore returns `202` | Persist every returned continuation field and resubmit unchanged to the same route and receiver. |

## Owned-resource release after an uncertain operation

Use this operator procedure when a delete reply is lost, capacity stays charged, or a host is being retired (routine completed jobs do **not** require SSH):

### 1. Fix the exact scope first

Record the exact `SID`, operation receipt/key, node `id`/`incarnation`, `worker.home`, and any owned snapshot IDs. Never run unscoped global process kills.

### 2. Inspect via read-only diagnostics

```sh
cellglen --config "$CLIENT_CFG" -o json diagnostics sandbox "$SID"
cellglen --config "$CLIENT_CFG" -o json diagnostics node "$NODE_ID"
cellglen --config "$CLIENT_CFG" -o json diagnostics operation --node "$NODE_ID" --key "$OP_KEY"
```

### 3. Inspect host VM artifacts (read-only on the owning node)

Check authoritative root-owned helper slot records (not node-writable files) and kernel state:

```sh
sudo -n /usr/local/bin/vmm-helper status --id "$SID"
sudo -n /usr/local/bin/vmm-helper list
ip netns list | grep "^cgvm-$SLOT\b"
```

Key paths on the owning node:
- Node-owned disk & network/snapshot metadata: `<worker.home>/vms/<SID>/rootfs.ext4`, `<worker.home>/networks/<SID>.json`, `<worker.home>/snapshots/<snap-id>/`, `<worker.home>/worker-private/suspension-<SID>.json`.
- Helper root-owned jail & slot state: `<stateDir>/vms/<SID>/{serial.log,root/,out/,staging/}` and `<stateDir>/slots/<slot>.json`.

### 4. Settle through normal lifecycle—never behind the ledger

| Dimension | Authoritative evidence | Rule |
| --- | --- | --- |
| **VMM run** | `vmm-helper status --id` + `/proc/<pid>/stat` start ticks | Missing `/proc/<pid>` or different ticks confirms exit; never kill a VMM behind the node ledger unless draining/retiring an abandoned host. |
| **Journal & ledger** | `stateDir/agent.sqlite` + `nodeResources.stateDir/resources.sqlite` | Never edit rows or delete the ledger to clear a charge. |
| **Network slot & cgroup** | `cgvm-<slot>` namespace & workload cgroup under `cgroupRoot` | Release via `cellglen sandbox delete "$SID"` so node custody clears atomically. |

If evidence remains inconsistent after exact-ID deletion, drain the node, stop `node-agent` (`sudo cellglen service stop`), preserve `stateDir`, `nodeResources.stateDir`, and `worker.home` intact, and escalate with sanitized `cellglen diagnostics` output (never sharing keys, tokens, DSNs, or raw guest data).
