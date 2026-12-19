<a id="sandbox-lifecycle-and-authority"></a>

# Sandbox lifecycle

A sandbox is a Firecracker microVM with its own ID, access token, private ext4 disk, and execution node. Its lease ends at `endAt` unless you extend it or delete the sandbox sooner.

For exact per-method JS and Python E2B SDK coverage, see [compatibility](../reference/compatibility.md).

## Create once, then use the returned identity

Your application submits a template ID and can specify a lifetime, storage selection, and egress policy. The controller selects an eligible execution node. On success, the response includes the `sandboxID` and its secret `envdAccessToken`.

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/lifecycle-outcomes-light.svg#gh-light-mode-only" alt="Creation can succeed, be refused, or leave the result uncertain. An error or timeout may occur after the sandbox has already started. Inspect the original request instead of creating a replacement." />
  <img src="../public/diagrams/lifecycle-outcomes-dark.svg#gh-dark-mode-only" alt="Creation can succeed, be refused, or leave the result uncertain. An error or timeout may occur after the sandbox has already started. Inspect the original request instead of creating a replacement." />
</p>

Sandbox details and lists expose `running`, `paused`, `hibernated`, and `remote-hibernated` states, not outstanding or removed sandboxes. Use diagnostics for uncertain operations.

For ordinary SDK creation:

1. Select an operator-configured template. Use the [HTTP API](../reference/api.md#create-request) or CLI if you need to choose a CellGlen storage mode.
2. Disable automatic create retries: pass `retries: 0` (and in Python, set `E2B_CONNECTION_RETRIES=0` before importing `e2b`).
3. Submit `Sandbox.create(...)` once and save the returned `sandboxId` alongside your application correlation metadata.
4. Use that handle for commands and files; call `Sandbox.connect` only when a fresh handle is needed.
5. Delete the exact owned sandbox when finished—do not rely on client process exit.

Repeating ordinary `POST /v2/sandboxes` can create another sandbox, even with identical metadata. If you need to recover a lost reply, set up a [create intent](../guides/create-intents.md) before submission.

<a id="the-three-authorities"></a>

## Credentials and access

| Credential | Scope |
| --- | --- |
| Management API key (`X-API-KEY`) | Deployment-wide management API access: create, inspect, connect, extend, suspend, resume, capture, restore, and delete |
| Sandbox ID and access token (`X-Access-Token`) | Commands, files, PTY, watch, and declared application HTTP for that running sandbox until its lease expires; no management access |
| Role-specific mTLS certificate | Internal requests between controllers, execution nodes, and data gateways, including node drain and ready operations with the controller role |

Treat `envdAccessToken` (returned on create, connect, restore, and resume) as a secret — keep it out of logs and URLs (the CLI redacts output and stores tokens in `0600` handle files; details/list omit tokens). A sandbox ID routes requests; it is not a credential.

<a id="four-different-clocks"></a>

## Timeouts and deadlines

A client timeout stops waiting; it does not cancel work on the server. The same SDK option name, `timeoutMs` (`timeout` in Python), means different things on sandbox, process start, and process attach calls.

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/timeout-scopes-light.svg#gh-light-mode-only" alt="Ending a client wait, terminating a guest process, and removing a sandbox are separate actions." />
  <img src="../public/diagrams/timeout-scopes-dark.svg#gh-dark-mode-only" alt="Ending a client wait, terminating a guest process, and removing a sandbox are separate actions." />
</p>

| Deadline | Where it is set | Effect |
| --- | --- | --- |
| Sandbox lease | Management SDK `timeoutMs` / `timeout` or REST `timeout` in seconds | Sets or extends `endAt`; expiry prevents data access and starts sandbox removal |
| HTTP request | SDK `requestTimeoutMs` / `request_timeout` or client abort | Bounds client waiting, such as the initial stream handshake in JavaScript; stops waiting without cancelling server work |
| Process start | `commands.run()` or `pty.create()` | Sets a deadline for the initial stream and the guest process. The SDK default is 60 seconds; `0` omits that deadline, not the sandbox lease |
| Process attach | `commands.connect()` or `pty.connect()` | Bounds the attachment only. It does not change the original process deadline or kill the process |
| Execution-node operation | Operator `operationTimeoutSeconds` | Bounds a VM operation; the result can remain uncertain after timeout |

- **Python 2.55.0 note**: `timeout` bounds command/PTY streams (and opening streams in sync calls, where `request_timeout` is ignored); async calls use `request_timeout` only while waiting for the first event.

### Lease extension rules

- **Inspect vs. extend**: `GET /sandboxes/{id}` reads `endAt` without waking the sandbox. `setTimeout` (`POST /sandboxes/{id}/timeout`) and explicit-timeout `connect` are extend-only (`endAt = max(endAt, now + timeout)`) and never revive expired sandboxes.
- **Stream updates**: confirmed extensions re-arm active streams; expiry, delete, capture, suspension, storage refresh, ambiguous lease commits, or network integrity failures revoke them ([lease extension & operation ID](../reference/api.md#lease-extension-and-operation-identity)).

<a id="explicit-same-node-suspension"></a>

## Pause, hibernate, and resume

Suspension keeps the sandbox on its owning node. Choose a level based on where to retain the VM state:

| Level | Completed state | Retained state |
| --- | --- | --- |
| `resident` | `paused` | Paused VM in host memory |
| `hibernate` | `hibernated` | Local sparse compressed diff bundle (`FCSDF1`, dirty RAM + `FIEMAP` rootfs diff + zstd) on the node with immediate R1 disk cache shrink |
| `remote` | `remote-hibernated` | Incremental `manifest v2` (`FCSDF2`) diff archive in S3 `checkpointStore` (sharing a `template-<sha256>` `v1` base), protected by an active S3 pin |

Choose one suspension command for a running sandbox:

```sh
cellglen sandbox pause "$SID"                         # Resident
cellglen sandbox hibernate "$SID"                    # Node-local
cellglen sandbox hibernate "$SID" --level remote      # Requires checkpointStore
```

- **CLI & native HTTP**: `cellglen sandbox resume "$SID"` resumes without extending `endAt` when `autoPause` is off. Native HTTP uses `POST /v1/sandboxes/{id}/suspend` (`level` + `operationID`) and `/resume` (`operationID`) with `X-API-KEY` (persist a fresh `operationID` before dispatch; reuse only with identical input on lost replies).
- **Identity & limits**: resume preserves SID, token, guest PIDs, RAM, and disk on the same node. Sandboxes past their retention deadline cannot resume.
- **Management `connect` & `autoPause` traffic wake-up**: `POST /v2/sandboxes/{id}/connect` resumes suspended states (`201`); an explicit `timeout` can extend `endAt`. Sandboxes created with `autoPause: true` (`cellglen sandbox create --auto-pause`) automatically hibernate at lease expiry (falling back to resident `paused` if `maxSnapshots` is full) for `autoPauseRetentionSeconds` (default 30 days). Authenticated data-plane requests share one same-identity resume. After automatic pause, wake-up grants a fresh active lease using the original creation `timeout` (`defaultTimeoutSeconds` if omitted). After manual suspension with `autoPause` enabled, resume keeps the later of the existing `endAt` and `now + original timeout`. Traffic never wakes sandboxes without `autoPause`.
- **Retention & pins**: captures can hold guest secrets. Active `remote-hibernated` sandboxes write an S3 pin (`v1/pins/<checkpointID>/<sandboxID>.json`) that blocks `DELETE /v1/checkpoints/{id}` (`409 Conflict`) and protects the checkpoint from GC until the sandbox is resumed, deleted, or expired. Once unpinned, S3 archives remain until tombstoned with `cellglen checkpoint delete` and reclaimed via `cellglen checkpoint gc` ([checkpoint retention](../guides/checkpoints.md#retention-and-cleanup)).

## Disconnect, abort, kill, and delete are different

| Action | Effect | Remaining responsibility |
| --- | --- | --- |
| Stream `disconnect()` / `AbortSignal` | Ends the client subscription | The process can keep running until it exits, is killed, or reaches its Start deadline |
| `commands.kill(pid)` / `pty.kill(pid)` | Signals the tracked guest process | Check its exit if you need confirmation that it has stopped |
| `sandbox.kill()` / `DELETE /sandboxes/{id}` | Revokes active streams and removes the sandbox through its execution node | `204` confirms completion |
| `cellglen node drain ID` | Stops new placement on the node | Does not migrate or delete existing sandboxes |

## Lost replies and outcome uncertainty

Standard management errors return a numeric `code` and a `message`. Create intents and `202` checkpoint responses have separate result formats.

| HTTP status | Meaning | Safe action |
| --- | --- | --- |
| `400` / `401` / `403` | Invalid input, authentication failure, or refused access | Correct the request before trying again |
| `409` | Operation or state conflict, or required runtime metadata unavailable | Inspect the original sandbox; do not create a replacement |
| `502` with `outcome unknown` | The operation may have reached the execution node | Keep the original sandbox and operation IDs if known; do not repeat ordinary create |
| `503` | Service or capacity unavailable | Check the service and node admission before trying again |
| `202` | Work is accepted or unresolved; this is not a ready sandbox | Save the returned descriptor and follow that operation's recovery instructions |

If an ordinary create reply is lost without a returned ID, inspect the node with `cellglen diagnostics operations --node <id>` and `cellglen diagnostics backlog --node <id>` (`local` on single-host; [node diagnostics](../reference/api.md#diagnostics)). You can also filter live sandboxes by your correlation metadata via `GET /v2/sandboxes`, though a missing list entry may simply mean the sandbox is still pending, unresolved, or on an unreachable worker.

<a id="management-outage-vs-data-continuity"></a>

## Data access during a management outage

An existing handle contains the sandbox ID, access token, and data origin. A standalone data gateway can still forward requests if the controller or PostgreSQL is down, as long as the gateway and owning node are reachable and the sandbox remains running and unexpired. Management calls such as create, connect, list, and delete still require the controller.

## What capture and restore preserve

- **New identity on restore**: snapshot capture (`cellglen snapshot create SID` or `POST /v1/sandboxes/{id}/snapshots`) freezes the guest, saves live RAM + private disk, and thaws the source. Restoring starts captured processes under a **new SID, token, and lease** (unlike [same-node suspension](#explicit-same-node-suspension)).
- **Uncertainty & exclusions**: never test an uncertain restore by creating a replacement ([checkpoints](../guides/checkpoints.md)). External `/dataset` objects, controller databases, and node metadata are excluded from VM snapshots ([backup and recovery](../operations/backup-and-recovery.md)).

## Related references

- [HTTP API reference](../reference/api.md)
- [E2B SDK compatibility](../reference/compatibility.md)
- [Troubleshooting and recovery](../operations/troubleshooting.md)
- [Upgrades](../operations/upgrades.md)
