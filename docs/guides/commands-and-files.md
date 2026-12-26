# Commands and files

Run commands and exchange files with an existing sandbox using `cellglen` or the official E2B JavaScript and Python SDKs (`2.55.0`). For creating a first sandbox from scratch, start with [Your first sandbox](../getting-started/quickstart.md).

## Quick CLI commands

Set `SID` to the sandbox ID returned by `cellglen sandbox create`. The CLI reads your cached `0600` handle unless `--handle FILE` is passed, and `exec run` streams raw output by default:

```sh
cellglen exec run "$SID" -- /bin/sh -c 'printf "ok\n"; id -u'
cellglen file put "$SID" /tmp/input.bin --input /private/input.bin
cellglen file get "$SID" /tmp/input.bin --out /private/output.bin
cellglen file info "$SID" /tmp/input.bin -o json
```

- **Local file rules & limits**: `file put` streams a regular file without following symlinks. Ordinary uploads need no private parent and are not subject to the 1 MiB limit for private `exec` inputs. `file get` writes a new `0600` file, up to 64 MiB, and may leave partial output.
- **Directories**: `cellglen file push "$SID" ./src /workspace/src` and `cellglen file pull "$SID" /workspace/results ./results` stream bounded tar archives. A failed transfer can leave completed entries. Use an empty destination.
- **Interactive terminal**: `cellglen sandbox shell "$SID"` attaches to an HTTP PTY with terminal resizing. `--detach` starts the shell and prints its ID without attaching.
- See [CLI reference](../reference/cli.md#exec-and-files) for `exec attach`, `exec stdin`, `exec kill`, and `file list`/`mkdir`/`remove`.

## Directory downloads with the CellGlen Python SDK

With a running `box` from the [CellGlen Python SDK](https://github.com/cwj2001/cellglen/blob/main/sdk/python/README.md), stream a directory directly from envd. No `tar` program is needed in the image.

```python
with box.pull("/workspace/results", gzip=True) as chunks, open("results.tar", "xb") as output:
    for chunk in chunks:
        output.write(chunk)
```

The archive contains the directory's contents. `gzip=True` compresses the HTTP transfer, not the saved tar file. Use `async with` and `async for` with `AsyncSandbox`. Read to EOF and discard incomplete output on error or early exit. The examples below use the separate E2B SDKs.

## Initialize a reusable client

Requires **Node.js 22+** (`npm install e2b@2.55.0`) or **Python 3.11+** (`pip install e2b==2.55.0`). Trust your deployment CA via `NODE_EXTRA_CA_CERTS` (Node.js) or `SSL_CERT_FILE` + `SSL_CERT_DIR=""` (Python), and disable automatic create retries (`retries: 0`; in Python also set `E2B_CONNECTION_RETRIES=0` before importing `e2b`):

```js
import { randomUUID } from 'node:crypto'
import { E2B, CommandExitError } from 'e2b'

const apiUrl = process.env.CELLGLEN_API_URL
const sandboxUrl = process.env.CELLGLEN_SANDBOX_URL || apiUrl
const apiKey = process.env.CELLGLEN_API_KEY

const sdk = new E2B({
  apiUrl,
  sandboxUrl,
  apiKey,
  retries: 0,
  requestTimeoutMs: 30_000,
})
```

<details>
<summary>Loading connection settings from a private 0600 JSON file</summary>

```js
import { constants } from 'node:fs'
import { open } from 'node:fs/promises'

const file = await open(
  process.env.CELLGLEN_CONNECTION_FILE,
  constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
)
let connection
try {
  const st = await file.stat()
  if (!st.isFile() || st.uid !== process.geteuid() ||
      (st.mode & 0o777) !== 0o600 || st.nlink !== 1 || st.size > 1 << 20) {
    throw new Error('A private owned 0600 connection file is required')
  }
  connection = JSON.parse(await file.readFile('utf8'))
} finally {
  await file.close()
}
```

</details>

## Foreground commands and exit codes

In the stock templates, commands run as `user` (UID `1000`) by default. The result separates stdout, stderr, and the exit code:

```js
const result = await sandbox.commands.run(
  "printf 'stdout-only\\n'; printf 'stderr-only\\n' >&2",
  { cwd: '/tmp', timeoutMs: 10_000, requestTimeoutMs: 15_000 },
)
// result.exitCode === 0, result.stdout === 'stdout-only\n', result.stderr === 'stderr-only\n'
```

Nonzero exits throw JavaScript `CommandExitError` (`exitCode`) or Python `CommandExitException` (`exit_code`), both carrying `stdout` and `stderr`:

```js
try {
  await sandbox.commands.run("printf 'tail-λ'; printf 'error-π' >&2; exit 37", {
    timeoutMs: 10_000,
    requestTimeoutMs: 15_000,
  })
} catch (error) {
  if (!(error instanceof CommandExitError)) throw error
  // error.exitCode === 37, error.stdout === 'tail-λ', error.stderr === 'error-π'
}
```

> [!NOTE]
> A sandbox token also authorizes `user: 'root'` and root-capable Files API calls—do not share one sandbox token across mutually untrusted tenants.

## Binary files, metadata, and host export

### Write and read binary bytes

Use `format: 'bytes'` for arbitrary binary payloads rather than UTF-8 decoding:

```js
const path = '/tmp/cellglen-example.bin'
const supplied = Uint8Array.from([0, 1, 10, 127, 128, 255])
await sandbox.files.write(path, supplied, { requestTimeoutMs: 15_000 })
const received = await sandbox.files.read(path, {
  format: 'bytes',
  requestTimeoutMs: 15_000,
})
```

### Inspect file metadata (`getInfo` / `get_info`)

```js
const info = await sandbox.files.getInfo(path, { user: 'user', requestTimeoutMs: 15_000 })
// Includes name, path, type, size, mode, permissions, owner, group, and modifiedTime.
```

```python
# Python sync
info = sandbox.files.get_info("/tmp/cellglen-example.bin", user="user", request_timeout=15)
assert info.type.value == "file" and info.size == 6

# Python async
info = await async_sandbox.files.get_info("/tmp/cellglen-example.bin", user="user", request_timeout=15)
```

See [compatibility](../reference/compatibility.md) for directory operations (`makeDir`, `list`, `rename`, `remove`).

### Save the guest readback on the application host

Export outputs you need to keep before deleting the sandbox or letting its lease expire (`/tmp` is memory-backed tmpfs on stock templates; `/home/user` lives on the ephemeral private ext4 disk):

```js
import { writeFile } from 'node:fs/promises'

await writeFile('private/result.bin', received, { mode: 0o600, flag: 'wx' })
```

### Streaming file writes and partial visibility

With v0.8.0 `envd`, `sandbox.files.write(path, readableStream, { useOctetStream: true })` stages regular files in the destination directory. Readers see the old file until the replacement is complete. Allow space for both copies during upload. If the connection drops before you receive a response, check the destination before retrying. Earlier guest images can expose partial writes.

## Streaming output, background processes, and stdin/EOF

### Incremental callbacks

`onStdout` and `onStderr` stream chunks as they arrive (note the SDK still buffers full stdout/stderr on the final result object):

```js
await sandbox.commands.run("printf 'finite output\\n'", {
  timeoutMs: 10_000,
  requestTimeoutMs: 15_000,
  async onStdout(chunk) { /* write to bounded sink */ },
  onStderr(chunk) { /* handle stderr */ },
})
```

### Background processes, stdin, and process attach

```js
const handle = await sandbox.commands.run('cat', {
  background: true,
  stdin: true,
  timeoutMs: 30_000,
  requestTimeoutMs: 15_000,
})
await handle.sendStdin('finite stdin\n', { requestTimeoutMs: 15_000 })
await handle.closeStdin({ requestTimeoutMs: 15_000 })
const backgroundResult = await handle.wait()
```

Reattach to a live process by PID (start a new background process before disconnecting):

```js
const running = await sandbox.commands.run('cat', {
  background: true, stdin: true, timeoutMs: 30_000, requestTimeoutMs: 15_000,
})
let attached
try {
  await running.disconnect()
  attached = await sandbox.commands.connect(running.pid, {
    timeoutMs: 15_000, requestTimeoutMs: 15_000,
  })
  await attached.sendStdin('sent after reattachment\n', { requestTimeoutMs: 15_000 })
  await attached.closeStdin({ requestTimeoutMs: 15_000 })
  const final = await attached.wait()
} finally {
  await attached?.disconnect()
}
```

- **Attachment queues**: a new attachment starts with its own output queue (no replay of prior output) and returns `not_found` once `envd` removes the exited PID.
- **Timeout boundaries**: `timeoutMs` on `commands.run()` sets both the guest process deadline and initial stream limit (SDK default 60 s; pass `0` to omit). `timeoutMs` on `commands.connect()` limits only that attachment's wait. `disconnect()` / client aborts do not kill the guest process — call `sandbox.commands.kill(pid)` explicitly ([timeout scopes](../concepts/lifecycle.md#four-different-clocks)).

## Connect to an existing sandbox

Use management `connect()` to get a handle for an existing sandbox (`200` if already running, `201` after resuming a paused or hibernated sandbox; omitting `timeoutMs` keeps the existing lease; use `GET /sandboxes/{id}` to inspect without waking):

```js
const opId = randomUUID()
const sandbox = await sdk.Sandbox.connect(process.env.CELLGLEN_SANDBOX_ID, {
  retries: 0,
  requestTimeoutMs: 15_000,
  apiHeaders: { 'X-CellGlen-Operation-ID': opId },
})
```

### Extend a running sandbox's lifetime

`setTimeout` and explicit-timeout `connect` are extend-only (`endAt = max(endAt, now + timeout)`) and cannot revive expired sandboxes. Pass a persisted `X-CellGlen-Operation-ID` UUID so you can safely replay the exact same request after a `502` or lost reply ([lease operation identity](../reference/api.md#lease-extension-and-operation-identity)):

```js
const extendOp = randomUUID() // persist { sandboxId, timeoutMs, extendOp } before sending
await sdk.Sandbox.setTimeout(sandbox.sandboxId, 120_000, {
  retries: 0,
  requestTimeoutMs: 15_000,
  apiHeaders: { 'X-CellGlen-Operation-ID': extendOp },
})
```

If create or connect returns `409 runtime_version_unavailable`, the sandbox may already be running — inspect the original ID rather than creating a replacement.

## Cleanup

Delete the sandbox once you have exported its outputs:

```js
await sandbox.kill() // Deletes this sandbox and revokes its active data streams.
```

Continue with [PTY and local file watch](pty-and-watch.md), [Egress policy and DNS proxy](egress.md), [Storage bindings](storage.md), or [Checkpoints and restore](checkpoints.md).
