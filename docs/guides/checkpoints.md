# Full snapshots and shared checkpoints

A full snapshot saves a running sandbox's RAM, VM state, and private ext4 disk. Restore it on the owning node, or publish it to an S3 `checkpointStore` and restore it on a compatible receiver. Either path creates a **new** sandbox ID and access token.

> [!NOTE]
> To resume the **same** sandbox ID, token, and lease on its owning node, use [explicit same-node suspension](../concepts/lifecycle.md#explicit-same-node-suspension) instead.

## Quick CLI workflow

Requires a **running, unexpired** sandbox, `cellglen`, and `jq`. The CLI automatically saves private operation receipts and writes access tokens to `0600` handle files rather than stdout.

1. **Capture a local full snapshot** (returns `201` with `state: "ready"`):

```sh
SNAP_ID=$(cellglen -o json snapshot create "$SID" |
  jq -er 'select(.httpStatus == 201 and .data.state == "ready") | .data.id')
```

2. **Restore locally** on the owning node (creates a new sandbox ID):

```sh
cellglen -o json snapshot restore "$SNAP_ID"
```

3. **Or publish and restore via shared S3 `checkpointStore`** (unconfigured nodes return `501` / CLI exit `7`). Set `RECEIVER_NODE` to `local` on a single-host deployment or a compatible cluster worker ID such as `node-b`:

```sh
umask 077 && RUN_DIR=$(mktemp -d)
cellglen -o json checkpoint publish "$SNAP_ID" > "$RUN_DIR/publish.json"
```

Wait for HTTP **`201`** (if `.httpStatus == 202`, follow the continuation steps below before continuing), then inspect metadata and restore on the same receiver:

```sh
RECEIVER_NODE=local   # or e.g. node-b on a multi-node cluster
RESTORE_OP=$(cat /proc/sys/kernel/random/uuid)
CKPT_ID=$(jq -er 'select(.httpStatus == 201) | .data.id' "$RUN_DIR/publish.json")
MANIFEST_SHA256=$(jq -er 'select(.httpStatus == 201) | .data.manifestSHA256' "$RUN_DIR/publish.json")

cellglen -o json checkpoint get "$CKPT_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" --node "$RECEIVER_NODE" &&
cellglen -o json checkpoint restore "$CKPT_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" --node "$RECEIVER_NODE" \
  --operation-id "$RESTORE_OP" --timeout 300 > "$RUN_DIR/restore.json"
```

<details>
<summary>Continuing an HTTP 202 publish or restore response</summary>

- **Publish `202`**: save `.data` verbatim (`jq -e 'select(.httpStatus == 202) | .data' "$RUN_DIR/publish.json" > "$RUN_DIR/publish-continuation.json"`) and continue with `cellglen -o json checkpoint publish "$SNAP_ID" --request-file "$RUN_DIR/publish-continuation.json"` (keep each response in a separate file until `201`; never alter descriptor fields).
- **Restore `202`**: save `.data` verbatim to `"$RUN_DIR/restore-continuation.json"` and continue with `cellglen -o json checkpoint restore "$CKPT_ID" --request-file "$RUN_DIR/restore-continuation.json"` (no overrides). Use `.data.sandboxID` only after `201`.

</details>

## How capture and restore work

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/full-checkpoint-restore-light.svg#gh-light-mode-only" alt="CellGlen saves a full snapshot and then continues the source sandbox. Restoring locally or from the shared store creates a new sandbox ID and token. External datasets require separate backups." />
  <img src="../public/diagrams/full-checkpoint-restore-dark.svg#gh-dark-mode-only" alt="CellGlen saves a full snapshot and then continues the source sandbox. Restoring locally or from the shared store creates a new sandbox ID and token. External datasets require separate backups." />
</p>

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/capture-restore-timeline-light.svg#gh-light-mode-only" alt="The source changes after capture. A restore starts from the captured state in a new sandbox, while external data remains separate." />
  <img src="../public/diagrams/capture-restore-timeline-dark.svg#gh-dark-mode-only" alt="The source changes after capture. A restore starts from the captured state in a new sandbox, while external data remains separate." />
</p>

Capture freezes the guest, copies the private disk and saves RAM/VM state, then resumes the source. External `/dataset` objects are **not** included ([backup and recovery](../operations/backup-and-recovery.md)).

| Workflow | Prerequisites | Result |
| --- | --- | --- |
| **Node-local snapshot restore** | Ready snapshot + capacity on owning node | New sandbox on same node (source may already be deleted). |
| **Shared S3 checkpoint restore** | Committed receipt, `checkpointStore`, compatible receiver | New sandbox on receiver without contacting source node. |
| **Same-node suspension** | `resident`, `hibernate`, or `remote` suspension | Same sandbox ID, token, and lease on owning node. |

Same-node restore alongside a live source requires capacity and slots for **two** sandboxes; if you have only one slot, delete the source first.

## Diff hibernation and incremental S3 checkpoints

- **Local sparse compressed diff hibernation (`firecracker.hibernation/1`)**: Local hibernation (`level: "hibernate"`) uses Firecracker dirty-page tracking (`snapshot_type: "Diff"`), Linux `FS_IOC_FIEMAP` rootfs diffing (skipping shared reflink extents), and zstd-compressed `FCSDF1` sparse streams with a stat-keyed base SHA-256 cache. When `nodeResources.disk` is enrolled, cache reservations immediately shrink (`Shrink`) to the actual compressed diff size and release to zero on cleanup. Uncompressed `v0.1.0` local hibernation snapshots remain readable on restore.
- **Incremental S3 checkpoints (`manifest v2` / `FCSDF2`)**: Remote hibernation (`level: "remote"`) auto-publishes the shared verified template base `template-<sha256>` (`manifest v1`, `FCSPRS2`) once per template identity and uploads each sandbox's diff as `manifest v2` (`FCSDF2`). On resume or restore of a `v2` checkpoint, a node that already holds the verified local template base coalesces locally (`CoalesceFromBaseDir`) with zero S3 base `GET`s; other compatible nodes download and verify the base archive from S3. Explicit `POST /v1/snapshots/{id}/publish` emits self-contained `manifest v1` checkpoints.
- **Active remote-hibernation pins**: Remote hibernation writes `v1/pins/<checkpointID>/<sandboxID>.json` before releasing local VM state and removes it on resume, deletion, or expiry cleanup. While any pin exists, `DELETE /v1/checkpoints/{id}` returns `409 Conflict` and `checkpoint gc` retains the checkpoint and its base.

## Compatibility, ports, and egress rules

- **Sensitive data**: Captures contain guest RAM and disk (potentially echoed secrets — treat as secrets; receipts contain no guest credentials).
- **Compatible runtime & CPU**: Receiver needs the same template, arch, Firecracker, kernel, `envd`, CPU/RAM/disk geometry, and compatible host CPU generation (manifest checks do not verify host CPU feature parity). With disk quotas, size `--disk-cache-gb` (default `8` GiB) for template caches, snapshots, and transfer staging.
- **Process continuity, metadata & storage**: Both source and fork can continue captured processes — coordinate external writes in your app and reconnect streams on the fork. Snapshot-based `POST /v2/sandboxes` restores inherit the source's captured `metadata` and `envVars` (newly supplied values are validated but ignored). Restore inherits captured `storageMode`/`storageBindingID` (rejecting conflicts) and verifies S3 dataset readiness before unfreezing.

<a id="captured-http-declarations-and-receiver-policy"></a>

### Captured HTTP declarations and receiver ceilings

- **HTTP ports**: Captures record declared guest `httpPorts` (never host port numbers). The receiving node exposes those ports on the restored sandbox's private peer. Receiver `httpPorts` must cover every captured port (broader policy does not add ports); probe with the **new** ID/token (`401` for source token — [Declared application HTTP](application-http.md)).
- **Egress & broker grants**: Receiver `/etc/cellglen/vmm-helper.json` must permit captured workload/DNS/storage grants or restore refuses before VM boot (`egress_restore_incompatible`; broader ceiling does not widen grants; older captures without egress permit storage only). Restored sandboxes do **not** inherit broker routes — pass `--credential <name>` / `credentialRoutes` or reapply dynamic rules ([credential brokering](credentials.md)).

## HTTP / SDK walkthrough

<details>
<summary>Complete JavaScript management-API capture, local restore, and S3 publish/restore example</summary>

Reuses the client (`apiUrl`, `apiKey`, `sdk`, `sandbox`, `randomUUID`) from [Commands and files](commands-and-files.md#initialize-a-reusable-client) with `CELLGLEN_RUN_DIR` set to a `0700` dir (and `CELLGLEN_RECEIVER_NODE` for shared restore). Send `202` bodies unchanged to the **same** POST path (`snapshotID` for publish, `checkpointID` for restore); never retry lost replies under new inputs.

```js
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const { CELLGLEN_RUN_DIR } = process.env;
if (!CELLGLEN_RUN_DIR) throw new Error('Set CELLGLEN_RUN_DIR');

async function management(method, path, body) {
  const response = await fetch(new URL(path, apiUrl), {
    method, redirect: 'error',
    headers: { 'X-API-KEY': apiKey, 'Content-Type': 'application/json' },
    body, signal: AbortSignal.timeout(120_000),
  });
  return { status: response.status, body: await response.text() };
}
const save = (name, body) => writeFile(join(CELLGLEN_RUN_DIR, name), body, { mode: 0o600, flag: 'wx' });

// 1. Capture
const cap = await management('POST', `/v1/sandboxes/${encodeURIComponent(sandbox.sandboxId)}/snapshots`, '{}');
if (cap.status !== 201) throw new Error(`Capture status ${cap.status}`);
const snap = JSON.parse(cap.body);
await save('snapshot.json', cap.body);

const snapshotPath = `/v1/snapshots/${encodeURIComponent(snap.id)}`;
const snapshotInfo = await management('GET', snapshotPath);
if (snapshotInfo.status !== 200 || JSON.parse(snapshotInfo.body).state !== 'ready') throw new Error('Not ready');

// 2. Choose ONE mutually exclusive restore path:
//    set CELLGLEN_RECEIVER_NODE for shared S3 publish + restore, or leave it unset for local restore.
async function restoreLocally(snapshotPath) {
  const res = await management('POST', `${snapshotPath}/restore`, JSON.stringify({ timeout: 300 }));
  await save('local-restore.json', res.body);
  if (res.status !== 201) throw new Error(`Restore status ${res.status}; inspect local-restore.json before retrying`);
  return sdk.Sandbox.connect(JSON.parse(res.body).sandboxID);
}

async function publishAndRestore(snapshotID, receiverNodeID) {
  const published = await management('POST', `/v1/snapshots/${encodeURIComponent(snapshotID)}/publish`, '{}');
  if (published.status === 202) { await save('publish-continuation.json', published.body); return; }
  if (published.status !== 201) throw new Error(`Publish status ${published.status}`);
  await save('checkpoint-receipt.json', published.body);
  const { version, id, manifestSHA256 } = JSON.parse(published.body);
  if (version !== 1 || !id || !/^[a-f0-9]{64}$/.test(manifestSHA256)) throw new Error('Invalid receipt');

  const ckptPath = `/v1/checkpoints/${encodeURIComponent(id)}`;
  const meta = await management('GET', `${ckptPath}?${new URLSearchParams({ manifestSHA256, nodeID: receiverNodeID })}`);
  if (meta.status !== 200 || JSON.parse(meta.body).id !== id) throw new Error(`Metadata HTTP ${meta.status}`);

  const request = JSON.stringify({ manifestSHA256, timeout: 300, nodeID: receiverNodeID, operationID: randomUUID() });
  await save('restore-request.json', request);
  const restored = await management('POST', `${ckptPath}/restore`, request);
  if (restored.status === 202) { await save('restore-continuation.json', restored.body); return; }
  await save('restored-sandbox.json', restored.body);
  if (restored.status !== 201) throw new Error(`Restore status ${restored.status}; inspect restored-sandbox.json before retrying`);
  return sdk.Sandbox.connect(JSON.parse(restored.body).sandboxID);
}

const restored = process.env.CELLGLEN_RECEIVER_NODE
  ? await publishAndRestore(snap.id, process.env.CELLGLEN_RECEIVER_NODE)
  : await restoreLocally(snapshotPath);
```

See automated harnesses [`validation/sdk/acceptance.mjs`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/acceptance.mjs) and [`validation/sdk/shared-checkpoint.mjs`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/shared-checkpoint.mjs).

</details>

| HTTP status | Meaning |
| --- | --- |
| `200` (`GET` / `DELETE`) | `GET /v1/checkpoints` returns a paginated summary list; `GET /v1/checkpoints/{id}` checks receipt digest, manifest, metadata, and archive length (metadata only; does not download the archive or test restore compatibility); `DELETE /v1/checkpoints/{id}` tombstones an unpinned checkpoint. |
| `201` / `202` (`POST`) | `201` = committed/ready; `202` = pending or outcome **unknown** (save the raw HTTP JSON body — or CLI `.data` — verbatim and continue on the same path/receiver). |
| `400` / `401` / `404` | Invalid input or incompatible egress / invalid key / snapshot, receiver, or checkpoint not found. |
| `409` | Pinned checkpoint on `DELETE` (active remote-hibernated sandbox), target conflict, incompatible runtime/storage/ports, corrupt artifact — **or** post-acceptance `runtime_version_unavailable` (the restored sandbox may already exist; preserve the response body and inspect the returned SID before retrying). |
| `501` / `502` / `503` | `checkpointStore` unconfigured / outcome unknown (inspect, do not repeat) / operation unavailable. |

## Retention and cleanup

```sh
cellglen sandbox delete "${FORK_SID:?Set the sandbox ID from the successful restore}"
cellglen snapshot delete "${SNAP_ID:?Set the ID from the successful capture}"
```

Deleting a local snapshot does not delete published S3 checkpoints. To list, tombstone, and reclaim S3 checkpoints:

```sh
# 1. List published checkpoints (requires checkpointStore on the controller; up to 200/page)
cellglen checkpoint list --limit 50

# 2. Tombstone an unpinned checkpoint (returns 409 if pinned by an active remote-hibernated sandbox)
cellglen checkpoint delete "${CKPT_ID:?Set the checkpoint ID}"

# 3. Preview and sweep expired tombstones, unreferenced blobs, and stale multipart uploads directly in S3
cellglen checkpoint gc --config /srv/cellglen-controller/config/controller.json --dry-run
cellglen checkpoint gc --config /srv/cellglen-controller/config/controller.json --grace 24h
```

- `checkpoint gc` talks directly to S3 without a controller profile or PostgreSQL rows. A live run renews its conditional 5-minute lease (`v1/gc/lease.json`) during concurrent marking and sweeping. Losing the lease stops cleanup. A shared base remains live while a retained child references it.
- Inspect `skippedCorruptObjects` and `corruptManifests`. Malformed keys are left untouched. If a live manifest cannot be verified, `blobSweepSkipped` protects all blobs; independent expired checkpoints and stale multipart uploads can still be cleaned up.
- To schedule cleanup, enable `checkpointGC` on the controller. PostgreSQL replicas coordinate a single run per interval. The object-store lease also protects against concurrent CLI sweeps.
- If host release is uncertain, follow [owned-resource release](../operations/troubleshooting.md#owned-resource-release-after-an-uncertain-operation).
