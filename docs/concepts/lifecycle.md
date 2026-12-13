<a id="sandbox-lifecycle-and-authority"></a>

# Sandbox lifecycle

A sandbox is a Firecracker microVM with its own ID, access token, private ext4 disk, and execution node. Its lease ends at `endAt` unless you extend it or delete the sandbox sooner.

For exact per-method JS and Python E2B SDK coverage, see [compatibility](../reference/compatibility.md).

## Create once, then use the returned identity

Your application submits a template ID and can specify a lifetime, storage selection, and egress policy. The controller selects an eligible execution node. On success, the response includes the `sandboxID` and its secret `envdAccessToken`.

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/lifecycle-outcomes-light.svg#gh-light-mode-only" alt="Creation can succeed, be refused, or leave the result uncertain. An unusable response does not prove the sandbox was never started. Inspect the original request instead of creating a replacement." />
  <img src="../diagrams/lifecycle-outcomes-dark.svg#gh-dark-mode-only" alt="Creation can succeed, be refused, or leave the result uncertain. An unusable response does not prove the sandbox was never started. Inspect the original request instead of creating a replacement." />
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

Create, connect, restore, and resume responses include `envdAccessToken`. Keep tokens out of logs, URLs, and bug reports. The CLI redacts them from output and saves them in private `0600` handle files. Details and list responses do not contain tokens. A sandbox ID helps route calls to the owning node; it is not a credential.

<a id="four-different-clocks"></a>

## Timeouts and deadlines

A transport timeout is not a cancellation guarantee. The same SDK option name, `timeoutMs` (`timeout` in Python), means different things on sandbox, process start, and process attach calls.

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/timeout-scopes-light.svg#gh-light-mode-only" alt="Ending a client wait, terminating a guest process, and removing a sandbox are separate actions." />
  <img src="../diagrams/timeout-scopes-dark.svg#gh-dark-mode-only" alt="Ending a client wait, terminating a guest process, and removing a sandbox are separate actions." />
</p>

| Deadline | Where it is set | Effect |
| --- | --- | --- |
| Sandbox lease | Management SDK `timeoutMs` / `timeout` or REST `timeout` in seconds | Sets or extends `endAt`; expiry prevents data access and starts sandbox removal |
| HTTP request | SDK `requestTimeoutMs` / `request_timeout` or client abort | Bounds client waiting, such as the initial stream handshake in JavaScript; does not prove the server stopped or never started work |
| Process start | `commands.run()` or `pty.create()` | Sets a deadline for the initial stream and the guest process. The SDK default is 60 seconds; `0` omits that deadline, not the sandbox lease |
| Process attach | `commands.connect()` or `pty.connect()` | Bounds the attachment only. It does not change the original process deadline or kill the process |
| Execution-node operation | Operator `operationTimeoutSeconds` | Bounds a VM operation; the result can remain uncertain after timeout |

In Python 2.55.0, `timeout` bounds command and PTY streams. Synchronous `run`, `create`, and `connect` also use `timeout` for opening the stream and do not apply `request_timeout` to these calls. The async equivalents use `request_timeout` only while waiting for the first event; it does not bound the running stream.

### Lease extension rules

- `GET /sandboxes/{id}` reports `startedAt` and `endAt` without waking the sandbox. A management connect without a timeout preserves `endAt` but can resume the sandbox.
- `POST /sandboxes/{id}/timeout` (`setTimeout`) and management connect with a timeout never shorten the lease: `endAt = max(endAt, now + timeout)`. Neither revives an expired sandbox. `setTimeout` does not resume it; management connect resumes first if needed, then applies a requested extension.
- Confirmed extensions update the deadlines of open data streams. Expiry, deletion, capture, suspension, storage refresh, an uncertain lease extension, or a network integrity failure can revoke those streams. Losing a stream does not prove that the guest process or VM has stopped. See [lease extension and operation identity](../reference/api.md#lease-extension-and-operation-identity).

<a id="explicit-same-node-suspension"></a>

## Pause, hibernate, and resume

Suspension keeps the sandbox on its owning node. Choose a level based on where to retain the VM state:

| Level | Completed state | Retained state |
| --- | --- | --- |
| `resident` | `paused` | Paused VM in host memory |
| `hibernate` | `hibernated` | Snapshot of guest memory and private disk on the node |
| `remote` | `remote-hibernated` | Checkpoint archive in the configured S3 `checkpointStore` |

Choose one suspension command for a running sandbox:

```sh
cellglen sandbox pause "$SID"                         # Resident
cellglen sandbox hibernate "$SID"                    # Node-local
cellglen sandbox hibernate "$SID" --level remote      # Requires checkpointStore
```

Then run `cellglen sandbox resume "$SID"` to resume without extending the lease. The CLI saves a private operation receipt before dispatch. For the native API use `POST /v1/sandboxes/{id}/suspend` with `level` and `operationID`, and `POST /v1/sandboxes/{id}/resume` with `operationID`. Both require `X-API-KEY` and return `200` on success. Save the operation ID before sending, use a fresh one for each new operation, and reuse it with the exact same request when recovering a lost reply.

Resume preserves the sandbox ID, token, guest PIDs, memory, disk, and `endAt`. An expired suspended sandbox cannot be resumed, and no other node can take over the same ID.

Management connect also resumes any of the three suspended states. The only registered connect route is `POST /v2/sandboxes/{id}/connect`; there is no unversioned or `/v1` alias. It returns `200` when already running and `201` after resume, with a handle for the same sandbox. With no timeout the lease is unchanged; a supplied timeout can extend it after resume. `memory: false` returns `400`; omit `memory` or send `true`. Data requests never wake a suspended sandbox.

Local hibernation snapshots and remote-hibernation archives can contain guest secrets. Remote archives are not automatically removed on resume, deletion, or expiry. See [checkpoint retention](../guides/checkpoints.md#retention-and-cleanup).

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

If an ordinary create reply is lost without a returned ID, keep the metadata you sent and use [node diagnostics](../reference/api.md#diagnostics) to investigate. A missing list entry does not show that creation failed.

<a id="management-outage-vs-data-continuity"></a>

## Data access during a management outage

An existing handle contains the sandbox ID, access token, and data origin. A standalone data gateway can still forward requests if the controller or PostgreSQL is down, as long as the gateway and owning node are reachable and the sandbox remains running and unexpired. Management calls such as create, connect, list, and delete still require the controller.

## What capture and restore preserve

Snapshot capture (`cellglen snapshot create SID` or `POST /v1/sandboxes/{id}/snapshots`) freezes the guest, captures memory and private disk, and resumes the source before reporting success. Restoring a snapshot or published checkpoint resumes captured guest processes under a **new sandbox ID**, with a new access token and its own lease. This is different from [resuming a suspended sandbox](#explicit-same-node-suspension).

A failed or lost restore reply does not prove that the restored workload never ran. If the outcome is uncertain, retain the returned identity or correlation details for inspection; do not create a replacement to test the result. See [checkpoint recovery](../guides/checkpoints.md).

External `/dataset` objects, controller databases, and node metadata are not part of VM snapshots. See [backup and recovery](../operations/backup-and-recovery.md).

## Related references

- [HTTP API reference](../reference/api.md)
- [E2B SDK compatibility](../reference/compatibility.md)
- [Troubleshooting and recovery](../operations/troubleshooting.md)
- [Upgrades](../operations/upgrades.md)
