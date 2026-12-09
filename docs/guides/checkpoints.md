# Full snapshots and shared checkpoints

Capture a running sandbox's live RAM and private ext4 disk as a **Full snapshot**, then restore it later—either on the same node or on another compatible node via S3 `checkpointStore`—as a **new sandbox identity** with a rotated access token.

> [!NOTE]
> Need to pause and resume the **same** `sandboxID`, token, and lease on the same node instead of forking a new sandbox? Use [explicit same-node suspension](../concepts/lifecycle.md#explicit-same-node-suspension) (`cellglen sandbox pause` / `hibernate` / `resume`).

## Quick CLI workflow

```sh
# 1. Capture a node-local Full snapshot (freezes, saves RAM + private disk, thaws source)
cellglen -o json snapshot create "$SID"
cellglen -o json snapshot get "$SNAP_ID"

# 2. Restore locally into a fresh sandbox identity (new SID + rotated token)
cellglen -o json snapshot restore "$SNAP_ID"

# 3. Publish to shared S3 checkpointStore for cross-node recovery
cellglen -o json checkpoint publish "$SNAP_ID"
# Save the returned committed receipt: { id, manifestSHA256 }

# 4. Inspect metadata on a compatible receiver node and restore
cellglen -o json checkpoint get "$CKPT_ID" --manifest-sha256 "$MANIFEST_SHA256" --node node-b
cellglen -o json checkpoint restore "$CKPT_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" \
  --node node-b \
  --timeout 300
```

`cellglen` automatically saves private operation receipts before dispatch, writes restored `envdAccessToken` credentials only to private `0600` handle files, and returns typed exit `7` if `checkpointStore` is not configured (`501`).

## How capture and restore work

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/full-checkpoint-restore-light.svg#gh-light-mode-only" alt="An owned sandbox is quiesced and captured as a retained Full capture while the source thaws. That capture can restore locally or be committed to a shared store for receiver restore, producing a new SID and token. External dataset objects are outside the capture and require a separate backup." />
  <img src="../diagrams/full-checkpoint-restore-dark.svg#gh-dark-mode-only" alt="An owned sandbox is quiesced and captured as a retained Full capture while the source thaws. That capture can restore locally or be committed to a shared store for receiver restore, producing a new SID and token. External dataset objects are outside the capture and require a separate backup." />
</p>

<p class="docs-diagram docs-diagram-compact" tabindex="0">
  <img src="../diagrams/capture-restore-timeline-light.svg#gh-light-mode-only" alt="Capture saves source A, then the source advances to B. A compatible restore forks captured A into a new sandbox identity while external data remains independent." />
  <img src="../diagrams/capture-restore-timeline-dark.svg#gh-dark-mode-only" alt="Capture saves source A, then the source advances to B. A compatible restore forks captured A into a new sandbox identity while external data remains independent." />
</p>

*External `/dataset` objects are never inside a VM capture—back them up separately per [backup and recovery](../operations/backup-and-recovery.md).*

| Workflow | Prerequisites | Result & Dependency |
| --- | --- | --- |
| **Node-local snapshot restore** | Ready local snapshot (`snapshot create`) + available slot/RAM/disk capacity | New `sandboxID` + rotated token on the original node; source VM may already be deleted. |
| **Shared S3 checkpoint restore** | `201` committed receipt (`{id, manifestSHA256}`), `checkpointStore`, compatible receiver | New `sandboxID` + rotated token on the receiver with zero source-node contact. |
| **Explicit same-node suspension** | `resident`, `hibernate`, or `remote` suspend with persisted `operationID` | Resumes the **same** `sandboxID`, token, and original lease on the original node. |

**Capacity for live-source forks**: restoring while the source sandbox stays running requires capacity for **two** concurrent sandboxes (memory, disk, and disjoint complete host-port sets). On a single-slot node, delete the owned source and confirm slot release before restoring into the freed slot.

## Security, consistency, and compatibility rules

- **Secrets in captures**: snapshots and shared sparse zstd checkpoint archives contain guest RAM, private disk, environment variables, and private metadata—protect them like credentials. Only the public receipt `{version: 1, id, manifestSHA256}` is safe to share.
- **Runtime and host CPU matching**: a receiver must match the captured architecture, checkpoint archive format, Firecracker binary, guest kernel, `cellglen-envd` SHA-256, and CPU/RAM/disk geometry. Because CellGlen v0.1.x does not apply a cross-generation Firecracker `cpu_template`, cross-node Firecracker checkpoint restore also requires matching host CPU microarchitecture/CPUID generation across source and receiver nodes (restoring across different CPU generations fails cleanly during `vmm_restore` and automatically releases the temporary imported artifact).
- **Disk cache headroom**: when disk quotas are enabled (`--enable-disk-quota`), size `--disk-cache-gb` (default `8`) to hold active template caches plus concurrent local snapshots and checkpoint export/download staging (for a 1 GiB disk + 512 MiB RAM template, allow at least 5–8 GiB of cache budget so template + snapshot + archive staging fit simultaneously).
- **Forked side effects**: both the thawed source and restored fork resume captured processes independently. Fence external side effects at the application layer, and reconnect command/PTY streams separately (open streams do not survive capture/restore).
- **Storage inheritance**: restore inherits the captured `storageMode` and `storageBindingID` (conflicting overrides are rejected). Binding-backed restores refresh trusted S3 credentials while frozen and verify readiness before exposing the new sandbox; `storageMode: "none"` snapshots stay private-disk-only.

## Captured HTTP declarations and receiver policy

Snapshots and checkpoints capture the guest's **declared application port set**, never source host-port numbers. Restore allocates a fresh complete set of private loopback host mappings on the receiver:

- The receiver's `httpPorts` policy must permit **every** captured guest port (plus `envd` `49983`), or restore fails before native effects.
- A broader receiver policy never adds extra ports to the restored sandbox, and genuine envd-only captures restore as envd-only.
- Probe restored HTTP applications with the **new `sandboxID` and rotated `envdAccessToken`** (the old source token returns `401`). See [Declared application HTTP](application-http.md).

## Captured egress and receiver ceilings

ForkSpecs (version 4) embed the source sandbox's immutable captured egress policy and digest:

- Local forks, shared restores, and hibernate resumes preserve that exact captured policy.
- The receiver's root ceiling (`/etc/cellglen/vmm-helper.json`) must authorize every captured grant, DNS exception, and trusted storage pin; otherwise restore fails closed with `egress_restore_incompatible` without starting a VM or silently narrowing the policy.
- A broader receiver ceiling never widens a captured policy. Historical ForkSpecs without captured egress default to storage-only / deny-all workload egress.
- Resident pause/resume keeps its existing slot and re-proves its installed nftables projection rather than re-evaluating against a new ceiling.
- **Credential broker routes are never inherited silently**: capture strips `credentialRoutes` so default restore inherits zero broker grants and purges the source sandbox's ephemeral CA and placeholder env vars. Pass `--credential <name>` (or `{"credentialRoutes": [...]}`) on `snapshot restore` / `checkpoint restore` to explicitly grant routes on a receiver with matching `egressBroker` configuration and root ceiling; restore mints a fresh ephemeral CA and fresh `cg_ph_...` placeholders. See [Secretless credential brokering](credentials.md).

## HTTP / SDK walkthrough

Use the management REST API (or wrap it in a helper with `X-API-KEY` and no automatic POST retries) when integrating directly from application code:

### 1. Capture and restore locally

```js
// Capture once and verify ready
const cap = await management('POST', `/v1/sandboxes/${encodeURIComponent(sandbox.sandboxId)}/snapshots`, {});
if (cap.status !== 201) throw new Error(`Capture status ${cap.status}`);
const snap = cap.data;

const info = await management('GET', `/v1/snapshots/${encodeURIComponent(snap.id)}`);
if (info.status !== 200 || info.data.state !== 'ready') throw new Error('Snapshot not ready');

// Local restore -> new sandboxID + rotated token
const res = await management('POST', `/v1/snapshots/${encodeURIComponent(snap.id)}/restore`, { timeout: 300 });
if (res.status !== 201) throw new Error(`Restore status ${res.status}`);
const fork = await sdk.Sandbox.connect(res.data.sandboxID);
```

To verify real **RAM + process continuity** (not just private disk bytes), run a background counter process before capture, write a new file to the source after capture, then assert on `fork` that:
1. `fork.sandboxId !== sandbox.sandboxId` and the old source token returns `401`.
2. Private files reflect capture-time state (not post-capture source edits).
3. The original guest PID and `/proc/<pid>/stat` start ticks survived and the counter continues advancing (reattach via `fork.commands.connect(pid)`).

See [`validation/sdk/acceptance.mjs`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/acceptance.mjs) and the source-deleted cross-node consumer [`validation/sdk/shared-checkpoint.mjs`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/shared-checkpoint.mjs) for complete automated verification harnesses.

### 2. Publish and restore on a pinned receiver

```js
// Publish to shared S3 checkpointStore
const pub = await management('POST', `/v1/snapshots/${encodeURIComponent(snap.id)}/publish`, {});
// 201 -> committed receipt { version: 1, id, manifestSHA256 }
// 202 -> unknown/pending descriptor; save and resend unchanged to the same publish route

// Read-only metadata inspection on receiver (does not contact source VM or start a guest)
const q = new URLSearchParams({ manifestSHA256: pub.data.manifestSHA256, nodeID: receiverNodeID });
const meta = await management('GET', `/v1/checkpoints/${encodeURIComponent(pub.data.id)}?${q}`);

// Restore on the pinned receiver with a stable operationID
const restored = await management('POST', `/v1/checkpoints/${encodeURIComponent(pub.data.id)}/restore`, {
  manifestSHA256: pub.data.manifestSHA256,
  timeout: 300,
  nodeID: receiverNodeID,
  operationID: 'restore-example-001',
});
// 201 -> new sandbox creation response
// 202 -> save EVERY returned descriptor field and resend unchanged to the same restore path
```

| Step | What it checks |
| --- | --- |
| **Inspect (`GET`)** | Validates receipt digest, canonical manifest, bounded ForkSpec, and archive existence/length. Does **not** download/hash archive bytes, prove receiver compatibility, or start a VM. |
| **Restore (`POST`)** | Checks receiver runtime/template/storage/ports/egress compatibility, streams and SHA-256 verifies the sparse zstd archive, restores RAM+disk, refreshes storage credentials, rotates `envd` token, and verifies old-token rejection. |

### Error meanings

| HTTP status | Meaning |
| --- | --- |
| `400` | Malformed receipt/request, missing `manifestSHA256`, or invalid `operationID` |
| `401` | Invalid management API key |
| `404` | Snapshot/receiver absent or checkpoint not published |
| `409` | Owner/profile/binding/port/egress conflict, missing runtime evidence, or corrupt artifact |
| `501` | Shared `checkpointStore` not configured |
| `502` | Operation outcome unknown—retain original identities and inspect; never replay blindly |
| `503` | Operation or observation temporarily unavailable |

## Retention and cleanup

Delete finished forks and local snapshots by exact owned ID:

```sh
cellglen sandbox delete "$FORK_SID"
cellglen snapshot delete "$SNAP_ID"
```

- Deleting a local snapshot does **not** delete an already-committed shared S3 checkpoint.
- There is **no public shared-checkpoint DELETE or automatic GC API** in v0.1.0—operators manage S3 retention carefully without sweeping prefixes referenced by active or UNKNOWN operations.
- API deletion confirms management absence, not physical zero; for uncertain release, use [owned-resource release](../operations/troubleshooting.md#owned-resource-release-after-an-uncertain-operation).

## Source contract

- [Local snapshot handlers](https://github.com/cwj2001/cellglen/blob/main/internal/server/server.go) and [shared checkpoint routes](https://github.com/cwj2001/cellglen/blob/main/internal/server/checkpoints.go)
- [Archive format & receipt schema](https://github.com/cwj2001/cellglen/blob/main/internal/checkpointstore/types.go) and [Firecracker sparse zstd export/import](https://github.com/cwj2001/cellglen/blob/main/internal/worker/fc_checkpoint.go)
- [ForkSpec port/egress compatibility](https://github.com/cwj2001/cellglen/blob/main/internal/nodeagent/checkpoint_import.go) and [credential refresh & token rotation](https://github.com/cwj2001/cellglen/blob/main/internal/worker/lifecycle.go)
