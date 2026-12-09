# Storage: read-only S3 or explicit none

CellGlen separates **private per-sandbox guest disk** (ephemeral ext4 copy-on-write rootfs, e.g., `/tmp` and `/home/user`) from optional **operator-configured read-only S3 dataset bindings** mounted at `/dataset`. Applications select either a logical binding ID or explicit `storageMode: "none"`—they never pass S3 credentials, host paths, or arbitrary network destinations.

> [!NOTE]
> **Zero-MinIO out of the box**: `cellglen init` and `cellglen cluster init` set `"defaultStorageMode": "none"` automatically—so unmodified official JS & Python E2B `Sandbox.create()` and `cellglen sandbox create` work immediately with zero S3/MinIO setup. Writable remote workspaces (S3 RW, JuiceFS, POSIX/NFS) are planned as ST1 in `v0.2.0` (see [ROADMAP.md](https://github.com/cwj2001/cellglen/blob/main/ROADMAP.md)).

## Data boundaries

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/storage-boundaries-light.svg#gh-light-mode-only" alt="The application selects a configured binding or explicit none. A binding supplies trusted TLS and credentials to a read-only guest dataset mount backed by external S3. Private guest disk remains a separate working area; none provides no business S3 mount or credentials." />
  <img src="../diagrams/storage-boundaries-dark.svg#gh-dark-mode-only" alt="The application selects a configured binding or explicit none. A binding supplies trusted TLS and credentials to a read-only guest dataset mount backed by external S3. Private guest disk remains a separate working area; none provides no business S3 mount or credentials." />
</p>

- **Private guest disk**: lives only for the sandbox's lifetime (or until captured in a snapshot). Export useful results to your application host before deleting the sandbox.
- **Read-only `/dataset` mount**: backed by strict-TLS `fuse.s3fs` (`ro,nosuid,nodev,noexec,default_permissions`). Writes to `/dataset` are refused, and neither VM snapshots nor deletion back up external S3 buckets.
- **Credential boundary**: a sandbox token grants root-capable `envd` Files access, so treat binding-backed guest credentials and Full snapshots as secret-bearing material.

## Storage choices

| Request fields | Behavior |
| --- | --- |
| Omit `storageMode` and `storageBindingID` | Uses `defaultStorageBindingID` if set, else `"none"` when `defaultStorageMode: "none"` (default on `cellglen init` / `cluster init`), else returns `400` |
| `storageBindingID: "dataset-a"` | Selects that configured binding |
| `storageMode: "binding", storageBindingID: "dataset-a"` | Explicitly selects that binding |
| `storageMode: "none"` (no `storageBindingID`) | Private disk only—no `/dataset` mount, no S3 credentials, no storage egress grant |
| `storageMode: "none"` + `storageBindingID`, or unknown mode | Rejected (`400`) |

Storage selection fails closed: a missing default binding or failed mount never silently falls back to `none`.

## Select storage explicitly

### First run: private disk only, without an existing SID

With `cellglen` CLI:

```sh
cellglen -o json sandbox create --template base --storage-mode none
```

With the guarded JavaScript quickstart client ([`docs/examples/first-sandbox.mjs`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.mjs)), follow [Your first sandbox](../getting-started/quickstart.md) and keep `"storageMode": "none"` in your private `0600` `private/client.json`:

```json
{"storageMode": "none"}
```

Run `node first-sandbox.mjs`. The client records local intent in `private/run.json` before calling `POST /v2/sandboxes` with `storageMode: "none"`, attaches the official `e2b` SDK to the returned SID, verifies the command and file round trip, saves `private/result.txt`, and deletes that exact owned ID. On failure or interruption, keep `private/run.json` and run `node first-sandbox.mjs --cleanup` for exact-ID cleanup (never replay create).

### Default and named bindings

- Setting tutorial `storageMode: "default"` (or calling unmodified `Sandbox.create()` directly) uses the controller's `defaultStorageBindingID`.
- To select a non-default named binding, send `POST /v2/sandboxes` with `{"storageMode": "binding", "storageBindingID": "<id>", ...}` (or `cellglen sandbox create --template base --storage-mode binding --storage-binding <id>`) and attach with `Sandbox.connect(sandboxID)`.
- [Create intents](create-intents.md) always require an explicit `spec.storageBindingID` (they do not accept `storageMode: "none"`).

## Operator setup for read-only S3 bindings

Configure matching entries in `storageBindings[]` on the controller and owning execution nodes, build the target template with `cellglen template build ... --with-s3fs` (since `s3fs-fuse` is opt-in on fast presets), and add an explicit root infrastructure egress grant in `/etc/cellglen/vmm-helper.json` (`egress.infrastructure`) for the exact S3 IP:port:

| Field | Requirement |
| --- | --- |
| `endpoint` | Plain HTTPS origin (`https://host[:port]`, no credentials, path, query, or fragment) |
| `bucket`, `region` | Fixed bucket name and region |
| `addresses` | `1..16` pinned IPv4 addresses (`"host"` allowed only for `host.cellglen.internal`) |
| `credentialsFile` | Absolute `0600` JSON file: `{"accessKey":"...","secretKey":"..."}` (read-only principal) |
| `caFile` | Optional absolute path to CA PEM for the S3 endpoint (verified via `CURL_CA_BUNDLE`) |
| `readinessSha256` | Required 64-hex SHA-256 of the preinstalled 1–4096 byte `/dataset/.cellglen-readiness` object |

At startup, the worker mounts `/dataset` with `ro,nosuid,nodev,noexec,default_permissions`, verifies TLS peer certificates and hostnames, and checks the exact digest of `/dataset/.cellglen-readiness`. Wrong credentials, CA, or readiness bytes fail startup cleanly.

## Reading datasets and exporting results

Inside a binding-backed sandbox, read from `/dataset/...` and write working output to private disk (`/tmp/...`), then export back to your application host (see [saving guest readback](commands-and-files.md#save-the-guest-readback-on-the-application-host)):

```js
const bytes = await sandbox.files.read('/dataset/example-input.bin', {
  format: 'bytes',
  requestTimeoutMs: 30_000,
});
await sandbox.files.write('/tmp/derived-result.txt', 'derived output\n', {
  requestTimeoutMs: 15_000,
});
```

## Rotating dataset credentials on a running sandbox

Editing the host `credentialsFile` updates future creates and binding-backed restores, but a running `s3fs` process caches its initial static key. To refresh a running binding-backed sandbox:

1. Rotate the read-only key in your S3 provider and atomically update the node's private `0600` `credentialsFile`.
2. Close any open file descriptors or working directories referencing `/dataset` inside the guest (refresh refuses busy mounts rather than force-unmounting).
3. Send `POST /v1/sandboxes/{id}/storage/refresh` with `X-API-KEY` and body `{}`:
   - `204`: refresh succeeded (worker froze workload, remounted `/dataset`, verified `.cellglen-readiness`, and thawed).
   - `409`: mount busy (open handles) or not applicable (`storageMode: "none"`).
   - `502` / lost reply: thaw or refresh outcome uncertain—inspect the original sandbox/owner via `cellglen diagnostics`.
4. Read a previously unread `/dataset/...` object and verify its digest to confirm the refreshed credential path.

## Restore behavior

- Local and shared checkpoint restores inherit the captured `storageMode` and `storageBindingID` (conflicting overrides are rejected).
- Binding-backed restores refresh current trusted `credentialsFile` keys while frozen and verify `.cellglen-readiness` before exposing the new sandbox.
- `storageMode: "none"` captures remain private-disk-only across restore even if a default binding is added later.

## Source contract

- [Storage selection and refresh routes](https://github.com/cwj2001/cellglen/blob/main/internal/server/server.go)
- [Storage schema and marker bounds](https://github.com/cwj2001/cellglen/blob/main/internal/core/model.go)
- [Strict TLS validation and normal-remount refresh](https://github.com/cwj2001/cellglen/blob/main/internal/worker/storage.go)
- [Explicit-none verification consumer](https://github.com/cwj2001/cellglen/blob/main/validation/storage-modes/none.mjs)
