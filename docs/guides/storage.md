<a id="storage-read-only-s3-or-explicit-none"></a>

# Storage: private disk and read-only datasets

CellGlen gives each sandbox a private ext4 root filesystem. The stock templates put `/home/user` on that disk and mount `/tmp` as memory-backed tmpfs. Use `/home/user` for working files that should not consume guest memory as tmpfs files.

Operators can also configure a read-only S3 dataset at `/dataset`. Applications select a configured binding ID or explicitly request `storageMode: "none"`; they do not supply S3 credentials, host paths, or endpoint URLs. `cellglen init` and `cellglen cluster init` set `defaultStorageMode: "none"`, so the default create path requires no S3 service. See the [roadmap](https://github.com/cwj2001/cellglen/blob/main/ROADMAP.md) for planned writable remote volumes.

## Data boundaries

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/storage-boundaries-light.svg#gh-light-mode-only" alt="The application selects a configured binding or explicit none. A binding supplies trusted TLS and credentials to a read-only guest dataset mount backed by external S3. Private guest disk remains a separate working area; none provides no business S3 mount or credentials." />
  <img src="../diagrams/storage-boundaries-dark.svg#gh-dark-mode-only" alt="The application selects a configured binding or explicit none. A binding supplies trusted TLS and credentials to a read-only guest dataset mount backed by external S3. Private guest disk remains a separate working area; none provides no business S3 mount or credentials." />
</p>

- **Private guest files:** Export results to your application host before deleting the sandbox. A [full snapshot](checkpoints.md) can retain the VM's private disk and RAM, but neither the private disk nor `/tmp` is a durable workspace on its own.
- **Read-only `/dataset`:** The worker mounts S3 over HTTPS using `fuse.s3fs` with `ro,nosuid,nodev,noexec,default_permissions`. VM snapshots do not back up the external objects.
- **Dataset credentials:** The worker supplies the configured credentials to the guest mount. A sandbox token permits root-capable `envd` access, so use a read-only S3 principal and treat binding-backed sandboxes and snapshots as sensitive.

## Storage choices

| Request fields | Behavior |
| --- | --- |
| Omit `storageMode` and `storageBindingID` | Uses `defaultStorageBindingID` if set, else `"none"` when `defaultStorageMode: "none"` (default on `cellglen init` / `cluster init`), else returns `400` |
| `storageBindingID: "dataset-a"` | Selects that configured binding |
| `storageMode: "binding", storageBindingID: "dataset-a"` | Explicitly selects that binding |
| `storageMode: "none"` (no `storageBindingID`) | No S3 mount, dataset credentials, or dataset egress grant. The stock guest still has an empty `/dataset` directory. |
| `storageMode: "binding"` without an ID, `storageMode: "none"` with an ID, or an unknown mode or binding | Rejected (`400`) |

Storage selection fails closed: a missing default binding or failed mount never silently falls back to `none`.

## Select storage explicitly

<a id="first-run-private-disk-only-without-an-existing-sid"></a>

### First run: no dataset mount

Use the `python` template from the single-host quickstart. If your cluster was set up with the `base` example, substitute `base`. With `jq` installed:

```sh
if SID=$(cellglen -o json sandbox create --template python --storage-mode none |
  jq -er 'select(.httpStatus == 201) | .data.sandboxID | select(type == "string" and length > 0)'); then
  cellglen exec run "$SID" -- sh -c 'test -d /home/user && printf "Private workspace is available\n"'
  cellglen sandbox delete "$SID"
fi
```

For the guarded [JavaScript quickstart client](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.mjs), follow [Your first sandbox](../getting-started/quickstart.md) and set `"storageMode": "none"` alongside the other fields in your private `private/client.json` (mode `0600`). Run `node first-sandbox.mjs`. The client saves `private/run.json` before sending `POST /v2/sandboxes`, attaches the SDK to the returned sandbox ID, checks commands and files, exports `private/result.txt`, and deletes the sandbox. After an interruption, keep `private/run.json`. If it contains the sandbox ID, use `node first-sandbox.mjs --cleanup` to check ownership and delete that ID. If the create reply was lost before the ID was saved, follow the quickstart's recovery instructions instead of submitting another create.

### Default and named bindings

- Setting the quickstart client's `storageMode: "default"` uses `Sandbox.create()` without a storage selector and follows the controller default in the table above. `default` is a tutorial setting, not an API `storageMode` value.
- To select a named binding, add `storageMode: "binding"` and `storageBindingID` to `POST /v2/sandboxes`, then attach with `Sandbox.connect(sandboxID)`. With the CLI, use `cellglen sandbox create --template python --storage-mode binding --storage-binding <id>` with your configured template and binding IDs.
- Raw HTTP also accepts `volumeMounts: [{"name": "<binding ID>", "path": "/dataset"}]` instead of `storageMode` and `storageBindingID`.
- [Create intents](create-intents.md) require an explicit `spec.storageBindingID`; they do not accept `storageMode: "none"`.

## Operator setup for read-only S3 bindings

Configure matching [storage bindings](../reference/configuration.md#guest-dataset-bindings-storagebindings) on the controller and the execution nodes that will use them. A binding is an `id` and a `storage` object. Build and register the target [template](templates.md#build-a-template) with `--with-s3fs`, and allow the configured S3 destination IPs and TCP port in `egress.infrastructure` in `/etc/cellglen/vmm-helper.json` on those hosts.

| Field in `storage` | Requirement |
| --- | --- |
| `endpoint` | HTTPS origin with a hostname or specific IPv4 address and optional port. No user credentials, query, fragment, or non-root path. |
| `bucket`, `region` | Fixed S3 bucket and region. |
| `addresses` | `1..16` pinned IPv4 addresses. An IPv4 endpoint must appear in the set. Use the single value `"host"` only for `host.cellglen.internal`. |
| `credentialsFile` | Absolute path to a private `0600` JSON file with `accessKey` and `secretKey` fields for a read-only S3 principal. |
| `caFile` | Optional absolute path to a CA PEM for the S3 endpoint. The mount uses it via `CURL_CA_BUNDLE`. |
| `readinessSha256` | Required 64-hex SHA-256 digest of the 1–4096 byte object `.cellglen-readiness` installed at the bucket root. |

To become ready, the sandbox must mount the dataset with TLS certificate and hostname verification and read `/dataset/.cellglen-readiness` with the expected digest. If any of those checks fails, creation does not report a ready sandbox.

## Reading datasets and exporting results

With a connected JavaScript SDK handle for a binding-backed sandbox, read an object that exists in your dataset and write working output under `/home/user`. Then [export the result to the application host](commands-and-files.md#save-the-guest-readback-on-the-application-host):

```js
const bytes = await sandbox.files.read('/dataset/example-input.bin', {
  format: 'bytes',
  requestTimeoutMs: 30_000,
});
await sandbox.files.write('/home/user/derived-result.txt', `Input bytes: ${bytes.byteLength}\n`, {
  requestTimeoutMs: 15_000,
});
```

## Rotating dataset credentials on a running sandbox

Replacing the host `credentialsFile` updates future creates and restores. The `s3fs` process in a running sandbox still uses the key from when it mounted the dataset.

1. Rotate the read-only key in your S3 provider and atomically replace the private `0600` file on the owning node.
2. Close guest file handles under `/dataset` and change any working directories that still point there. The worker uses a normal unmount, not a forced or lazy one.
3. Send `POST /v1/sandboxes/{id}/storage/refresh` with `X-API-KEY` and body `{}`:
   - `204`: refresh completed. The worker freezes the workload, remounts if the credentials changed, checks readiness, and thaws the workload.
   - `409`: see the error message. A busy mount requires closing handles; a sandbox without a binding cannot be refreshed.
   - `502` or a lost reply: the outcome is uncertain. Inspect the original sandbox with `cellglen diagnostics sandbox <id>` before taking further action.
4. Read a dataset object not previously read by that sandbox and verify its digest to check that the mount can fetch new data.

## Restore behavior

- Local and shared checkpoint restores inherit the captured `storageMode` and `storageBindingID` (conflicting overrides are rejected).
- Binding-backed restores refresh current trusted `credentialsFile` keys while frozen and verify `.cellglen-readiness` before exposing the new sandbox.
- `storageMode: "none"` captures remain private-disk-only across restore even if a default binding is added later.

## Source contract

- [Storage selection and refresh routes](https://github.com/cwj2001/cellglen/blob/main/internal/server/server.go)
- [Storage schema and marker bounds](https://github.com/cwj2001/cellglen/blob/main/internal/core/model.go)
- [Strict TLS validation and normal-remount refresh](https://github.com/cwj2001/cellglen/blob/main/internal/worker/storage.go)
- [Explicit-none verification consumer](https://github.com/cwj2001/cellglen/blob/main/validation/storage-modes/none.mjs)
