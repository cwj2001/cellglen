# Commands and files

Run commands and exchange files with an existing sandbox using `cellglen` or the official E2B JavaScript and Python SDKs at version `2.55.0`. For a new sandbox, start with the [quickstart](../getting-started/quickstart.md) or the runnable [JavaScript](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.mjs), [Python](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.py), and [async Python](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox-async.py) clients.

## Quick CLI commands

Set `SID` to the sandbox ID returned by `cellglen sandbox create`. The CLI uses the cached private `0600` handle unless you supply `--handle FILE`. `exec run` streams raw output by default. Use a new local path for `file get --out`; it does not overwrite a file.

```sh
cellglen exec run "$SID" -- /bin/sh -c 'printf "ok\n"; id -u'
cellglen file put "$SID" /tmp/input.bin --input /private/input.bin
cellglen file get "$SID" /tmp/input.bin --out /private/output.bin
cellglen file info "$SID" /tmp/input.bin -o json
```

See [CLI reference](../reference/cli.md#exec-and-files) for `exec attach`, `exec stdin`, `exec kill`, and `file list`/`mkdir`/`remove`.

## Initialize a reusable client

Use Node.js 22+ with `npm install e2b@2.55.0`. For the Python examples use Python 3.11+ with `pip install e2b==2.55.0`.

Set `CELLGLEN_CONNECTION_FILE` to a private `0600` JSON file containing your deployment's trusted HTTPS `apiUrl` and issued `apiKey`. Include `sandboxUrl` only if the data gateway has a separate trusted HTTPS origin. If the deployment uses a private CA, set `NODE_EXTRA_CA_CERTS` before starting Node.js. For Python, set `SSL_CERT_FILE` and `SSL_CERT_DIR=""`. Keep TLS verification enabled.

<details>
<summary>Private connection file validation and reusable E2B client</summary>

```js
import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { E2B, CommandExitError } from 'e2b';

const file = await open(
  process.env.CELLGLEN_CONNECTION_FILE,
  constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
);
let connection;
try {
  const st = await file.stat();
  if (!st.isFile() || st.uid !== process.geteuid() ||
      (st.mode & 0o777) !== 0o600 || st.nlink !== 1 || st.size > 1 << 20) {
    throw new Error('A private owned 0600 connection file is required');
  }
  connection = JSON.parse(await file.readFile('utf8'));
} finally {
  await file.close();
}
function httpsOrigin(value) {
  if (typeof value !== 'string' || !/^https:\/\/[^\s/?#@\\]+\/?$/.test(value)) {
    throw new Error('A trusted CellGlen HTTPS origin is required');
  }
  return new URL(value).origin;
}

const { apiKey } = connection;
if (typeof apiKey !== 'string' || !apiKey.trim()) {
  throw new Error('Set apiKey in the connection file');
}
const apiUrl = httpsOrigin(connection.apiUrl);
const dataOrigin = connection.sandboxUrl ?? '';
const sandboxUrl = typeof dataOrigin === 'string' && !dataOrigin.trim()
  ? apiUrl : httpsOrigin(dataOrigin);
const sdk = new E2B({
  apiUrl,
  sandboxUrl,
  apiKey,
  debug: false,
  retries: 0,
  requestTimeoutMs: 30_000,
});
```

</details>

Disable SDK retries with `retries: 0`. In Python also set `E2B_CONNECTION_RETRIES=0` before importing `e2b`. Do not repeat a create request after a lost reply.

## Connect to an existing sandbox

Use management connect to obtain a handle for a sandbox you own. If you only want to inspect its state without waking it, use `GET /sandboxes/{id}` or `cellglen sandbox get ID` instead.

`POST /v2/sandboxes/{id}/connect` returns `200` for an already-running sandbox or `201` after resuming a paused, hibernated, or remote-hibernated sandbox. Omitting `timeoutMs` preserves the existing `endAt` in both cases. A request with `memory: false` (JavaScript `onResume: 'reboot'`) returns `400`; `memory: true` or omission is accepted. Ordinary commands, files, and application HTTP never wake a sandbox.

Since connect can resume a sandbox, save the operation UUID, exact sandbox ID, and requested timeout (or its omission) before dispatch. Use an application-owned private directory for `private/`. Keep the connection settings, sandbox handles, and unredacted SDK errors out of logs.

```js
async function saveRequest(method, sandboxId, timeoutMs) {
  const operationID = randomUUID();
  const record = await open(`private/${operationID}.json`, 'wx', 0o600);
  try {
    await record.writeFile(JSON.stringify({
      apiUrl, operationID, method, sandboxId, timeoutMs,
    }));
  } finally {
    await record.close();
  }
  return { operationID, sandboxId, timeoutMs };
}

const saved = await saveRequest('connect', process.env.CELLGLEN_SANDBOX_ID, null);
const sandbox = await sdk.Sandbox.connect(saved.sandboxId, {
  retries: 0,
  requestTimeoutMs: 15_000,
  apiHeaders: { 'X-CellGlen-Operation-ID': saved.operationID },
});
```

The local record uses `null` for an omitted timeout; do not send it to the SDK. An already-running connect without a timeout does not record a server-side operation.

### Extend a running sandbox's lifetime

`setTimeout` and management connect with a timeout can only extend the lease: `endAt = max(endAt, now + timeout)`. Neither revives an expired sandbox. `setTimeout` changes the lease without resuming the VM; connect can resume the VM and then extend its lease in a separate step.

```js
const lease = await saveRequest('setTimeout', sandbox.sandboxId, 120_000);
await sdk.Sandbox.setTimeout(lease.sandboxId, lease.timeoutMs, {
  retries: 0,
  requestTimeoutMs: 15_000,
  apiHeaders: { 'X-CellGlen-Operation-ID': lease.operationID },
});
```

If you need a new handle and an extension, save a separate operation before calling:

```js
const connect = await saveRequest('connect', sandbox.sandboxId, 180_000);
const same = await sdk.Sandbox.connect(connect.sandboxId, {
  timeoutMs: connect.timeoutMs,
  retries: 0,
  requestTimeoutMs: 15_000,
  apiHeaders: { 'X-CellGlen-Operation-ID': connect.operationID },
});
```

- After a `502` or lost reply to `setTimeout` or a lease-only connect, retry using the saved origin, method, `sandboxId`, `X-CellGlen-Operation-ID`, and timeout. A different timeout under the same lease operation ID returns `409`. Connect can fail to return a handle even if the lease update succeeded.
- If connect may have resumed the sandbox, inspect the original ID and `endAt` before sending another request. The resume and its optional lease extension are separate; a new connect against a now-running sandbox takes the running path, not a replay of the original resume. A UUID fits both operation-ID formats. See [lease extension and operation identity](../reference/api.md#lease-extension-and-operation-identity).

## Foreground commands and exit codes

In the stock templates, commands run as `user` (UID `1000`) by default. The result separates stdout, stderr, and the exit code:

```js
const result = await sandbox.commands.run(
  "printf 'stdout-only\\n'; printf 'stderr-only\\n' >&2",
  { cwd: '/tmp', timeoutMs: 10_000, requestTimeoutMs: 15_000 },
);
// result.exitCode === 0, result.stdout === 'stdout-only\n', result.stderr === 'stderr-only\n'
```

Nonzero exits throw JavaScript `CommandExitError` with `exitCode` or Python `CommandExitException` with `exit_code`. Both carry `stdout` and `stderr`, including final bytes without a trailing newline:

```js
try {
  await sandbox.commands.run("printf 'tail-λ'; printf 'error-π' >&2; exit 37", {
    timeoutMs: 10_000,
    requestTimeoutMs: 15_000,
  });
} catch (error) {
  if (!(error instanceof CommandExitError)) throw error;
  // error.exitCode === 37, error.stdout === 'tail-λ', error.stderr === 'error-π'
}
```

> [!NOTE]
> A sandbox token also authorizes `user: 'root'` and root-capable Files API calls—do not share a single sandbox token across mutually untrusted tenants.

## Binary files, metadata, and host export

### Write and read binary bytes

Use `format: 'bytes'` for arbitrary binary payloads rather than UTF-8 decoding:

```js
const path = '/tmp/cellglen-example.bin';
const supplied = Uint8Array.from([0, 1, 10, 127, 128, 255]);
await sandbox.files.write(path, supplied, { requestTimeoutMs: 15_000 });
const received = await sandbox.files.read(path, {
  format: 'bytes',
  requestTimeoutMs: 15_000,
});
```

### Inspect file metadata (`getInfo` / `get_info`)

```js
const info = await sandbox.files.getInfo(path, { user: 'user', requestTimeoutMs: 15_000 });
// Includes name, path, type, size, mode, permissions, owner, group, and modifiedTime.
```

```python
# Python sync
info = sandbox.files.get_info("/tmp/cellglen-example.bin", user="user", request_timeout=15)
assert info.type.value == "file" and info.size == 6

# Python async
info = await async_sandbox.files.get_info("/tmp/cellglen-example.bin", user="user", request_timeout=15)
```

Call `getInfo()` or `get_info()` again after writing or changing a file to read its current metadata. See [compatibility](../reference/compatibility.md) for directory operations.

### Save the guest readback on the application host

Export results you need to keep before deleting the sandbox or letting its lease expire. The `/tmp` used here is memory-backed on the stock templates. The example below saves the small binary result in a private local directory and compares it to the original input.

```js
import { readFile } from 'node:fs/promises';

const output = 'private/result.bin';
const hostResult = await open(output, 'wx', 0o600);
try {
  await hostResult.writeFile(received);
} finally {
  await hostResult.close();
}
if (!(await readFile(output)).equals(supplied)) {
  throw new Error('Exported bytes differ from the input');
}
```

If export fails, inspect or recover the output while the original sandbox is still available.

## Streaming output, background processes, and stdin/EOF

### Incremental callbacks

Use `onStdout` and `onStderr` to process chunks as they arrive. The SDK awaits the callbacks and still accumulates stdout and stderr for the result, so callbacks do not put a memory bound on command output.

```js
await sandbox.commands.run("printf 'finite output\\n'", {
  timeoutMs: 10_000,
  requestTimeoutMs: 15_000,
  async onStdout(chunk) { /* write to bounded sink */ },
  onStderr(chunk) { /* handle stderr */ },
});
```

### Background processes, stdin, and process attach

```js
const handle = await sandbox.commands.run('cat', {
  background: true,
  stdin: true,
  timeoutMs: 30_000,
  requestTimeoutMs: 15_000,
});
await handle.sendStdin('finite stdin\n', { requestTimeoutMs: 15_000 });
await handle.closeStdin({ requestTimeoutMs: 15_000 });
const backgroundResult = await handle.wait();
```

For reattachment, start a **new** process and leave its stdin open while switching streams. The `cat` above has already exited.

```js
const running = await sandbox.commands.run('cat', {
  background: true, stdin: true, timeoutMs: 30_000, requestTimeoutMs: 15_000,
});
let attached;
try {
  await running.disconnect();
  attached = await sandbox.commands.connect(running.pid, {
    timeoutMs: 15_000, requestTimeoutMs: 15_000,
  });
  await attached.sendStdin('sent after reattachment\n', { requestTimeoutMs: 15_000 });
  await attached.closeStdin({ requestTimeoutMs: 15_000 });
  const final = await attached.wait();
} finally {
  await attached?.disconnect();
}
```

A new attachment has its own output queue; it does not replay bytes already delivered to the original stream or read by `envd` between attachments. An existing subscriber can still receive queued output and the final exit event after the guest process exits. A new attachment that finds the process while its pipes are still draining can receive data emitted after subscribing. If lookup just precedes removal and the process finishes before subscription, the attachment receives the final exit event without past output. Once the PID is removed from the process table, attach returns `not_found`.

For `commands.run()` (foreground or background), `timeoutMs` sets a guest process deadline as well as a limit on the initial stream. The SDK defaults to 60 seconds; use `timeoutMs: 0` (Python `timeout=0`) to omit that process deadline. For `commands.connect()`, `timeoutMs` limits only that attachment's wait. `disconnect()` and client-side abort stop receiving events; they do not reset the Start deadline or kill the guest process. To signal a tracked process explicitly, use `await sandbox.commands.kill(pid)`. The [sandbox lease](../concepts/lifecycle.md#four-different-clocks) still applies.

## Streaming file writes and partial visibility

With the current guest agent, `sandbox.files.write(path, readableStream, { useOctetStream: true })` streams bytes into the guest path in place. The SDK uses the reported `envdVersion` to determine whether octet-stream uploads are available.

Readers can see an empty or partially written file while an upload is in progress. An interrupted upload does not restore the previous contents; inspect the path before retrying. If management create or connect returns `409` with a message beginning `runtime_version_unavailable`, the sandbox operation may already have taken effect. Keep the original ID for inspection rather than creating a replacement.

## Cleanup

Remove synthetic guest files or delete the sandbox only once your application owns the full lifecycle and has exported its outputs:

```js
await sandbox.commands.run('rm -f /tmp/cellglen-example.bin', { timeoutMs: 10_000 });
await sandbox.kill(); // Deletes this sandbox and revokes its data streams.
```

Continue with [PTY and local file watch](pty-and-watch.md), [Egress policy and DNS proxy](egress.md), [Storage bindings](storage.md), or [Checkpoints and restore](checkpoints.md).
