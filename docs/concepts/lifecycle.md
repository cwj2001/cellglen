# Sandbox lifecycle and authority

Every sandbox is a finite-lived Firecracker microVM with its own ID, access token, private ext4 disk, and owning execution node. This page covers creation, credentials, timeouts, explicit same-node suspension, stream revocation, and how to handle lost replies safely.

For exact per-method JS and Python E2B SDK coverage, see [compatibility](../reference/compatibility.md).

## Create once, then use the returned identity

Your application submits a `templateID`, lifetime, storage selection, and optional egress policy. The controller routes creation to an eligible execution node, which journals custody and returns `sandboxID` and a secret `envdAccessToken`.

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/lifecycle-outcomes-light.svg#gh-light-mode-only" alt="An ordinary create request can return an SDK-ready response with a usable descriptor, a confirmed refusal, or an unresolved outcome. Descriptor refusal after acceptance does not undo execution acceptance. Unresolved work requires original-identity inspection; a ready sandbox is removed explicitly or at effective expiry." />
  <img src="../diagrams/lifecycle-outcomes-dark.svg#gh-dark-mode-only" alt="An ordinary create request can return an SDK-ready response with a usable descriptor, a confirmed refusal, or an unresolved outcome. Descriptor refusal after acceptance does not undo execution acceptance. Unresolved work requires original-identity inspection; a ready sandbox is removed explicitly or at effective expiry." />
</p>

*Conceptual outcomes, not a public state enum.* Details and list endpoints return currently completed `running`, `paused`, `hibernated`, and `remote-hibernated` sandboxes; they omit pending, unknown, and terminal work. The owning node journal retains those records for diagnostics.

For ordinary SDK creation:

1. Select an operator-configured template and storage mode.
2. Disable automatic create retries: pass `retries: 0` (and in Python, set `E2B_CONNECTION_RETRIES=0` before importing `e2b`).
3. Submit `Sandbox.create(...)` once and save the returned `sandboxId` alongside your application correlation metadata.
4. Use that handle for commands and files; call `Sandbox.connect` only when a fresh handle is needed.
5. Delete the exact owned sandbox when finished—do not rely on client process exit.

Ordinary `POST /v2/sandboxes` is **not idempotent**: repeating it starts a second sandbox even with identical metadata. If you need durable lost-reply recovery before submission, use [create intents](../guides/create-intents.md).

## The three authorities

| Authority | What it permits | What it does not permit |
| --- | --- | --- |
| Management API key (`X-API-KEY`) | Create, inspect/list, connect, extend lease, suspend/resume, snapshots/checkpoints, egress audit, diagnostics, delete | Bypassing node ownership, storage policy, or sandbox expiry; internal node policy admin |
| Sandbox ID + access token (`X-Access-Token`) | Allowlisted `envd` commands/files/PTY/watch and declared guest HTTP ports while unexpired | Creating, discovering, extending, restoring, or deleting sandboxes; accessing other sandboxes |
| Role-mTLS certificate | Internal controller, node, or data-gateway role RPCs and node drain/ready policy | Replacing a management API key or sandbox token |

Treat create, connect, restore, and resume responses as secrets—they carry `envdAccessToken`. Keep tokens out of logs, URLs, and bug reports (`cellglen` CLI redacts tokens and writes them only to private `0600` handle files). Details and list responses omit tokens.

The execution owner is `(nodeId, incarnation, generation)`. A route tag embedded in a sandbox ID locates that owner but is never a credential.

## Four different clocks

A client request timeout or command stream timeout bounds **caller waiting**, never guest execution or sandbox lifetime:

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/timeout-scopes-light.svg#gh-light-mode-only" alt="A caller wait can end while its original guest process continues inside the sandbox. Process termination is a separate request; sandbox removal follows explicit deletion or effective expiry and has its own cleanup." />
  <img src="../diagrams/timeout-scopes-dark.svg#gh-dark-mode-only" alt="A caller wait can end while its original guest process continues inside the sandbox. Process termination is a separate request; sandbox removal follows explicit deletion or effective expiry and has its own cleanup." />
</p>

| Clock | Input | Meaning |
| --- | --- | --- |
| **Sandbox lifetime** | SDK `timeoutMs` / `timeout`; REST `timeout` (seconds) | Committed node-journal `endAt`; `setTimeout` and explicit-timeout `connect` are extend-only |
| **HTTP request timeout** | SDK `requestTimeoutMs` / `request_timeout` or `AbortSignal` | Bounds client transport wait; not proof of server-side nonexecution or cancellation |
| **Command stream timeout** | Command `timeoutMs` / `timeout` | Bounds waiting on the stream; the guest process may keep running |
| **Worker operation timeout** | Operator `operationTimeoutSeconds` | Bounds one VMM management operation; timeout can leave a durable UNKNOWN outcome |

### Lease extension rules

- `GET /sandboxes/{id}` returns canonical `startedAt` and effective `endAt`.
- `connect` with **no timeout** is read-only and preserves `endAt`.
- `POST /sandboxes/{id}/timeout` (`setTimeout`) and `connect` with an explicit timeout are both **extend-only**: `endAt = max(endAt, now + timeout)`. A shorter value leaves `endAt` unchanged. Neither revives an expired sandbox nor wakes a suspended sandbox.
- Confirmed lease extensions re-arm active HTTP/Connect streams to the new `endAt`. At effective expiry—or on accepted delete, capture, suspension, storage refresh, or integrity fence—the owning node revokes active HTTP/Connect streams within milliseconds (**3–15 ms** observed) and schedules normal VM cleanup. See [lease extension and operation identity](../reference/api.md#lease-extension-and-operation-identity).

## Explicit same-node suspension

To pause and resume the **same sandbox identity, token, guest PIDs, memory, and effective lease** on its owning node, use CellGlen's explicit management suspension API or `cellglen sandbox suspend` / `pause` / `hibernate` / `resume`:

| Level | Completed state | Retained state |
| --- | --- | --- |
| `resident` | `paused` | Live paused Firecracker VM in host RAM (~19–24 ms pause/resume observed) |
| `hibernate` | `hibernated` | Verified node-local snapshot (`snapshot.mem` + private disk) |
| `remote` | `remote-hibernated` | Committed immutable sparse zstd checkpoint archive in S3 `checkpointStore` |

```sh
# CLI (automatically generates & records a private operation receipt)
cellglen sandbox pause "$SID"
cellglen sandbox hibernate "$SID" --level remote
cellglen sandbox resume "$SID"
```

Via REST (`X-API-KEY`), send `POST /v1/sandboxes/{id}/suspend` with `{"level":"resident|hibernate|remote","operationID":"<unique-id>"}` and `POST /v1/sandboxes/{id}/resume` with `{"operationID":"<unique-id>"}`. Persist each `operationID` before dispatch and use a fresh ID for each cycle.

Key invariants:
- **Same identity & lease**: resume restores the exact SID, `envdAccessToken`, guest PIDs/RAM/disk, and original `endAt`. It never creates a replacement sandbox or extends the lease; a sandbox whose lease expires while suspended is cleaned up normally.
- **Explicit resume only**: `connect` returns `409` while suspended; data traffic never wakes a suspended sandbox, and there is no cross-node same-SID takeover.
- **Sensitive RAM & retention**: local captures (`worker.home/snapshots/<id>/snapshot.mem`) and S3 remote-hibernate archives contain guest memory and can hold tokens or secrets. S3 archives remain after resume, deletion, or expiry (no shared GC in v0.1.0); file removal is not secure erasure.
- **Journal compatibility**: node execution journals are versioned with no automatic migration from older pre-v0.1.0 formats; see [upgrades](../operations/upgrades.md).

## Disconnect, abort, kill, and delete are different

| Action | Effect | Remaining responsibility |
| --- | --- | --- |
| Stream `disconnect()` / `AbortSignal` | Ends client stream subscription | Guest process may still be running; retain PID and SID |
| `commands.kill(pid)` / `pty.kill(pid)` | Signals the tracked guest process | Check exit/PID + start ticks when settlement matters; does not guarantee cleanup of escaped descendants |
| `sandbox.kill()` / `DELETE /sandboxes/{id}` | Revokes active streams and removes the sandbox via its owning node | API `204` is normal client completion; physical host zero is a separate node/operator check |
| `cellglen node drain` | Stops new placement on the node | Existing sandboxes and accepted/UNKNOWN custody stay owned on that node |

Firecracker termination monitors the full original thread group via `pidfd`—slot and jail custody are not released until whole-group exit is observed.

## Lost replies and outcome uncertainty

Standard management errors return `{"code": <http-status>, "message": "..."}`. Create intents and `202` checkpoint descriptors use their own outcome envelopes.

| HTTP status | Meaning | Safe action |
| --- | --- | --- |
| `400` / `401` / `403` | Invalid request or credentials | Fix input or authority before retrying |
| `409` | Operation in flight, suspended state, or identity/policy conflict | Inspect the existing identity; do not create a substitute |
| `502` ("outcome unknown") | Request may have reached execution | Retain original SID/operation ID; never replay ordinary create |
| `503` | Service/capacity/evidence unavailable | Check diagnostics/admission; avoid blind create loops |
| `202` | Accepted or unknown continuation descriptor (not `ready`) | Persist the full returned descriptor before polling/continuing |

If an ordinary create reply is lost without a returned SID, retain your correlation metadata and inspect via `cellglen diagnostics`—an absent row in `sandbox list` does not rule out pending or uncertain acceptance.

## Management outage vs. data continuity

An existing SDK handle already knows its `sandboxID`, `envdAccessToken`, and `sandboxUrl`. Through a standalone `data-gateway`, that handle keeps working during a controller or PostgreSQL outage until the node-journal `endAt` expires. New creates, `Sandbox.connect`, listing, and deletion still require the controller.

## What capture and restore preserve

Explicit snapshot capture (`cellglen snapshot create` / `POST /v1/sandboxes/{id}/snapshots`) freezes the VM, captures RAM + private disk, and thaws the source. Restoring that snapshot—locally or via a published shared checkpoint—creates a **new `sandboxID`**, rotates `envdAccessToken`, applies a new requested lifetime, and resumes captured guest processes. (By contrast, [explicit suspension](#explicit-same-node-suspension) keeps the same SID, token, and lease.)

For Firecracker restores, automatic rollback ends immediately before `/unfreeze`. A lost thaw reply or post-thaw failure retains the guest, binding, and admission as UNKNOWN (`cleanupComplete=false`) until explicitly deleted by exact SID—reconciliation never replays restore or invents a new lifetime.

External `/dataset` objects, policy databases, and node metadata are outside VM captures; back them up separately per [backup and recovery](../operations/backup-and-recovery.md).

## Related references

- [HTTP API reference](../reference/api.md)
- [E2B SDK compatibility](../reference/compatibility.md)
- [Troubleshooting and recovery](../operations/troubleshooting.md)
