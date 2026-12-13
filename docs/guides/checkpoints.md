# Full snapshots and shared checkpoints

A full snapshot saves a running sandbox's RAM, VM state, and private ext4 disk. Restore it on the original node, or publish it to an S3 `checkpointStore` and restore it on a compatible node. Either path creates a new sandbox ID and access token.

> [!NOTE]
> To resume the **same** sandbox ID, token, and lease on its owning node, use [explicit same-node suspension](../concepts/lifecycle.md#explicit-same-node-suspension) instead.

## Quick CLI workflow

You need a running sandbox you own, a configured `cellglen` CLI, and `jq`. When prompted, enter the `sandboxID` from your create result. Publish and restore continuation files must be caller-owned `0600` files in a caller-owned `0700` directory. Set `umask 077` before redirecting any output, and keep the working directory for inspection after an uncertain outcome.

```sh
printf 'Source sandbox ID: '
read -r SID
umask 077
RUN_DIR=$(mktemp -d)

cellglen -o json snapshot create "$SID" > "$RUN_DIR/snapshot.json" &&
SNAP_ID=$(jq -er 'select(.httpStatus == 201 and .data.state == "ready") |
  .data.id | select(type == "string" and length > 0)' "$RUN_DIR/snapshot.json") &&
cellglen -o json snapshot get "$SNAP_ID"
```

Continue only if the snapshot is `ready`. Choose **one** restore path:

- **Local:** `cellglen -o json snapshot restore "$SNAP_ID"` returns the new sandbox ID in `.data.sandboxID` on `201`.
- **Shared:** Configure [`checkpointStore`](../reference/configuration.md#host-artifacts-checkpointstore) on the source and receiver. On the following command, check `.httpStatus` before using `.data`:

  ```sh
  cellglen -o json checkpoint publish "$SNAP_ID" > "$RUN_DIR/publish.json"
  jq -er '.httpStatus' "$RUN_DIR/publish.json"
  ```

  If the response is `202`, stop before looking up the checkpoint. Save the entire descriptor with `jq -e 'select(.httpStatus == 202) | .data' "$RUN_DIR/publish.json" > "$RUN_DIR/publish-continuation.json"`. To continue the same publication, use `cellglen -o json checkpoint publish "$SNAP_ID" --request-file "$RUN_DIR/publish-continuation.json"`. Keep each new response in a separate file and use it for the next status check. Do not change or omit descriptor fields.

  Only a `201` gives you `id` and `manifestSHA256`. Set `PUBLISH_RESULT` to the file containing that response: use `"$RUN_DIR/publish.json"` only if the initial call returned `201`, or use the later response file if a continuation completed the publication. Substitute the ID of your compatible receiver for `node-b`, and choose a new operation ID for each distinct restore. The restore command runs only if the metadata lookup returns `200` for the checkpoint:

  ```sh
  : "${PUBLISH_RESULT:?Set to the response file containing HTTP 201}"
  RECEIVER_NODE=node-b
  RESTORE_OP=$(cat /proc/sys/kernel/random/uuid)

  CKPT_ID=$(jq -er 'select(.httpStatus == 201) | .data.id |
    select(type == "string" and length > 0)' "$PUBLISH_RESULT") &&
  MANIFEST_SHA256=$(jq -er 'select(.httpStatus == 201) | .data.manifestSHA256 |
    select(type == "string" and test("^[a-f0-9]{64}$"))' "$PUBLISH_RESULT") &&
  cellglen -o json checkpoint get "$CKPT_ID" \
    --manifest-sha256 "$MANIFEST_SHA256" --node "$RECEIVER_NODE" > "$RUN_DIR/metadata.json" &&
  jq -e --arg id "$CKPT_ID" 'select(.httpStatus == 200 and .data.id == $id)' \
    "$RUN_DIR/metadata.json" &&
  cellglen -o json checkpoint restore "$CKPT_ID" --manifest-sha256 "$MANIFEST_SHA256" \
    --node "$RECEIVER_NODE" --operation-id "$RESTORE_OP" --timeout 300 > "$RUN_DIR/restore.json"
  ```

  If restore returns `202`, save the entire `.data` descriptor with `jq -e 'select(.httpStatus == 202) | .data' "$RUN_DIR/restore.json" > "$RUN_DIR/restore-continuation.json"`. Continue with `cellglen -o json checkpoint restore "$CKPT_ID" --request-file "$RUN_DIR/restore-continuation.json"` using that file and no overrides. Use `.data.sandboxID` only after `201`; a sandbox ID in a `202` descriptor is not a ready sandbox.

For mutations, the CLI saves private operation receipts before dispatch and writes access tokens to private `0600` handle files rather than to standard output. Shared checkpoint commands return exit `7` for `501` when the node does not have a checkpoint store.

## How capture and restore work

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/full-checkpoint-restore-light.svg#gh-light-mode-only" alt="CellGlen saves a full snapshot and then continues the source sandbox. Restoring locally or from the shared store creates a new sandbox ID and token. External datasets require separate backups." />
  <img src="../diagrams/full-checkpoint-restore-dark.svg#gh-dark-mode-only" alt="CellGlen saves a full snapshot and then continues the source sandbox. Restoring locally or from the shared store creates a new sandbox ID and token. External datasets require separate backups." />
</p>

<p class="docs-diagram docs-diagram-compact" tabindex="0">
  <img src="../diagrams/capture-restore-timeline-light.svg#gh-light-mode-only" alt="The source changes after capture. A restore starts from the captured state in a new sandbox, while external data remains separate." />
  <img src="../diagrams/capture-restore-timeline-dark.svg#gh-dark-mode-only" alt="The source changes after capture. A restore starts from the captured state in a new sandbox, while external data remains separate." />
</p>

Capture freezes the workload, pauses the VM, copies the private disk and saves memory and VM state, then resumes the source. It does not back up external `/dataset` objects or roll back external side effects. See [backup and recovery](../operations/backup-and-recovery.md).

| Workflow | Prerequisites | Result |
| --- | --- | --- |
| **Node-local snapshot restore** | Ready snapshot and capacity on its owning node. | New sandbox on the same node. The source sandbox can already be deleted. |
| **Shared S3 checkpoint restore** | Committed publish receipt, `checkpointStore`, and a compatible receiver. | New sandbox on the receiver, without contacting the source node. |
| **Explicit same-node suspension** | `resident`, `hibernate`, or `remote` suspension. | Same sandbox ID, token, and original lease on the owning node. |

On the same node, leaving the source running during restore requires capacity for two sandboxes, including a complete host-port allocation for each. If you have only one slot, delete your source sandbox and confirm the slot is free before restoring.

## Security, consistency, and compatibility rules

- **Sensitive data:** The broker injects upstream credentials on the execution host and does not insert vault values into guest configuration or snapshot metadata. An upstream response can still return an injected value to the guest, where it may be captured in RAM, files, or snapshots. Protect all captures as sensitive material. The committed receipt (`version`, `id`, `manifestSHA256`) contains no guest credentials.
- **Compatible runtime:** Use a receiver with the captured template, matching architecture, Firecracker, guest kernel, `cellglen-envd`, and CPU, memory, and disk geometry. Use compatible host CPUs: the archive metadata checks do not prove CPU compatibility, and restore can fail on a different CPU generation.
- **Cache space:** When disk quotas are enabled, budget for template caches, retained snapshots, and concurrent checkpoint export and download staging. `cellglen init --disk-cache-gb` sets the cache budget when disk quotas are enrolled (default `8` GiB).
- **Process continuity:** The source and fork can both continue captured processes. Coordinate writes and other external effects in the application. Open SDK command and PTY streams do not carry over; reconnect to the relevant guest process on the restored sandbox.
- **Storage:** Restore inherits the captured `storageMode` and `storageBindingID` and rejects conflicting overrides. Binding-backed restores check current S3 credentials while the workload is frozen and verify dataset readiness; captures with `storageMode: "none"` stay without a dataset binding.

## Captured HTTP declarations and receiver policy

Snapshots and checkpoints capture the guest's **declared application port set**, never source host-port numbers. Restore allocates a fresh complete set of private loopback host mappings on the receiver:

- The receiver must allow every captured application port in `httpPorts`. The platform includes `envd` on port `49983` separately.
- A broader receiver policy does not add ports to a restored sandbox.
- Probe restored HTTP applications with the **new sandbox ID and token**. The source token used against the new ID returns `401`. See [Declared application HTTP](application-http.md).

## Captured egress and receiver ceilings

A restore preserves the captured workload egress grants, including required DNS and storage destinations, only if the receiver's root policy (`/etc/cellglen/vmm-helper.json`) allows them. An incompatible policy refuses restore before VM startup (`egress_restore_incompatible`); a broader policy does not widen the captured grants. Earlier artifacts without captured egress permit only configured storage access, not workload egress.

A new sandbox restored from a capture does not inherit the source's broker routes. To grant a configured route on the receiver, pass `--credential <name>` to `snapshot restore` or `checkpoint restore`, or supply `credentialRoutes` in the initial HTTP restore request. See [credential brokering](credentials.md). Same-node suspension and resume are a separate workflow that preserves the original identity.

## HTTP / SDK walkthrough

Use the management REST API with `X-API-KEY` and no automatic POST retries. Start with the reusable client and connected `sandbox` from [Commands and files](commands-and-files.md#initialize-a-reusable-client). The snippets reuse that client's validated `apiUrl`, `apiKey`, and `randomUUID` import. Set `CELLGLEN_RUN_DIR` to a fresh caller-owned directory with mode `0700`.

```js
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const { CELLGLEN_RUN_DIR } = process.env;
if (!CELLGLEN_RUN_DIR) throw new Error('Set CELLGLEN_RUN_DIR');

async function management(method, path, body) {
  const response = await fetch(new URL(path, apiUrl), {
    method,
    redirect: 'error',
    headers: { 'X-API-KEY': apiKey, 'Content-Type': 'application/json' },
    body,
    signal: AbortSignal.timeout(120_000),
  });
  return { status: response.status, body: await response.text() };
}

function save(name, body) {
  return writeFile(join(CELLGLEN_RUN_DIR, name), body, { mode: 0o600, flag: 'wx' });
}
```

### 1. Capture and restore locally

```js
const cap = await management('POST', `/v1/sandboxes/${encodeURIComponent(sandbox.sandboxId)}/snapshots`, '{}');
if (cap.status !== 201) throw new Error(`Capture status ${cap.status}`);
const snap = JSON.parse(cap.body);
if (typeof snap.id !== 'string' || !snap.id) throw new Error('Missing snapshot ID');
await save('snapshot.json', cap.body);

const snapshotPath = `/v1/snapshots/${encodeURIComponent(snap.id)}`;
const snapshotInfo = await management('GET', snapshotPath);
if (snapshotInfo.status !== 200 || JSON.parse(snapshotInfo.body).state !== 'ready') throw new Error('Snapshot not ready');

// Skip these lines if you will restore through the shared store instead.
const res = await management('POST', `${snapshotPath}/restore`, JSON.stringify({ timeout: 300 }));
if (res.status !== 201) throw new Error(`Restore status ${res.status}`);
await save('local-restore.json', res.body); // Contains the new access token.
const fork = await sdk.Sandbox.connect(JSON.parse(res.body).sandboxID);
```

To check process continuity, start a background counter before capture, then change a private file on the source after capture. On the restored sandbox check that:
1. The sandbox ID differs from the source and the source token returns `401` against the new ID.
2. The private file has the captured contents, not the later edit.
3. The original PID and `/proc/<pid>/stat` start ticks match and the counter still advances. Reconnect with `fork.commands.connect(pid)`.

See [`validation/sdk/acceptance.mjs`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/acceptance.mjs) and the source-deleted cross-node consumer [`validation/sdk/shared-checkpoint.mjs`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/shared-checkpoint.mjs) for complete automated verification harnesses.

### 2. Publish and restore on a pinned receiver

Use the snapshot ID from step 1 and set `CELLGLEN_RECEIVER_NODE` to the ID of a compatible receiver. This example saves any `202` body verbatim and stops. To continue, send the saved body unchanged to the **same** POST path. For publication, use the saved `snapshotID`; for restore, use the saved `checkpointID`. Do not turn a continuation into a new request or pick a different receiver. After publication continues to `201`, use the committed body for the metadata and restore steps; do not restart the workflow with an empty publish body.

```js
async function publishAndRestore(snapshotID, receiverNodeID) {
  if (!receiverNodeID) throw new Error('Set CELLGLEN_RECEIVER_NODE first');

  const publishPath = `/v1/snapshots/${encodeURIComponent(snapshotID)}/publish`;
  const published = await management('POST', publishPath, '{}');
  if (published.status === 202) {
    await save('publish-continuation.json', published.body);
    return;
  }
  if (published.status !== 201) throw new Error(`Publish status ${published.status}`);
  await save('checkpoint-receipt.json', published.body);
  const { version, id, manifestSHA256 } = JSON.parse(published.body);
  if (version !== 1 || typeof id !== 'string' || !id ||
      !/^[a-f0-9]{64}$/.test(manifestSHA256)) {
    throw new Error('Invalid committed receipt');
  }

  const checkpointPath = `/v1/checkpoints/${encodeURIComponent(id)}`;
  const query = new URLSearchParams({ manifestSHA256, nodeID: receiverNodeID });
  const meta = await management('GET', `${checkpointPath}?${query}`);
  if (meta.status !== 200 || JSON.parse(meta.body).id !== id) {
    throw new Error(`Metadata inspection failed (HTTP ${meta.status})`);
  }

  const request = JSON.stringify({
    manifestSHA256, timeout: 300, nodeID: receiverNodeID, operationID: randomUUID(),
  });
  await save('restore-request.json', request);
  const restored = await management('POST', `${checkpointPath}/restore`, request);
  if (restored.status === 202) {
    await save('restore-continuation.json', restored.body);
    return;
  }
  if (restored.status !== 201) throw new Error(`Restore status ${restored.status}`);
  await save('restored-sandbox.json', restored.body); // Contains the new access token.
  return sdk.Sandbox.connect(JSON.parse(restored.body).sandboxID);
}

const restored = await publishAndRestore(snap.id, process.env.CELLGLEN_RECEIVER_NODE);
```

If a reply is lost, retain the original path and inputs and inspect the operation before continuing. A stable restore `operationID` identifies one restore on the chosen receiver; it is not a reason to try another node.

| Step | What it checks |
| --- | --- |
| **Inspect (`GET`)** | Checks the receipt digest, manifest, captured metadata, and archive existence and length. Does not download or hash the archive, establish receiver compatibility, or start a VM. |
| **Restore (`POST`)** | Checks receiver runtime, template, storage, ports, and egress; downloads and verifies the sparse zstd archive; restores RAM and disk; checks storage readiness and rotates the `envd` token. |

### Error meanings

| HTTP status | Meaning |
| --- | --- |
| `400` | Invalid request, missing `manifestSHA256`, invalid `operationID`, or incompatible egress policy. |
| `401` | Invalid management API key. |
| `404` | Snapshot or receiver not found, or checkpoint not published. |
| `409` | Target or artifact conflict, incompatible runtime, storage or ports, missing runtime metadata, or corrupt artifact. |
| `501` | Shared `checkpointStore` not configured. |
| `502` | Outcome unknown. Keep the original IDs and inspect rather than repeating the operation with new inputs. |
| `503` | Operation or observation unavailable. |

## Retention and cleanup

After a successful restore, set `FORK_SID` to `.data.sandboxID` from the CLI's `201` result (or `sandboxID` in the HTTP response). Delete finished forks and local snapshots by exact owned ID:

```sh
cellglen sandbox delete "${FORK_SID:?Set the sandbox ID from the successful restore}"
cellglen snapshot delete "${SNAP_ID:?Set the ID from the successful capture}"
```

- Deleting a local snapshot does not delete a published shared checkpoint.
- v0.1.0 has no public API to delete shared checkpoints or collect unused artifacts. Operators manage S3 retention and must preserve objects needed by active or unresolved operations.
- A delete acknowledgement is not a separate check that all host resources were released. If release is uncertain, follow [owned-resource release](../operations/troubleshooting.md#owned-resource-release-after-an-uncertain-operation).

## Source contract

- [Local snapshot handlers](https://github.com/cwj2001/cellglen/blob/main/internal/server/server.go) and [shared checkpoint routes](https://github.com/cwj2001/cellglen/blob/main/internal/server/checkpoints.go)
- [Archive format & receipt schema](https://github.com/cwj2001/cellglen/blob/main/internal/checkpointstore/types.go) and [Firecracker sparse zstd export/import](https://github.com/cwj2001/cellglen/blob/main/internal/worker/fc_checkpoint.go)
- [ForkSpec port/egress compatibility](https://github.com/cwj2001/cellglen/blob/main/internal/nodeagent/checkpoint_import.go) and [credential refresh & token rotation](https://github.com/cwj2001/cellglen/blob/main/internal/worker/lifecycle.go)
