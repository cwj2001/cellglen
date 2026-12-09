# Commands and files

Run finite commands, stream stdin/stdout, exchange binary files, inspect metadata, and export verified results from a Firecracker sandbox using the official **E2B JavaScript SDK (v2, Node.js 20+)**, **E2B Python SDK (v2, Python 3.11+, sync & async)**, or the built-in **`cellglen` CLI**.

> [!TIP]
> Need to spin up a brand-new sandbox from scratch? Start with [Your first sandbox](../getting-started/quickstart.md) or the runnable examples in [`docs/examples/first-sandbox.mjs`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.mjs), [`first-sandbox.py`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.py), and [`first-sandbox-async.py`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox-async.py).

## Quick CLI commands

After creating a sandbox with `cellglen sandbox create`, `cellglen` caches its private `0600` handle automatically (`--handle FILE` still overrides if needed) and defaults `exec run` to raw streaming output:

```sh
cellglen exec run "$SID" -- /bin/sh -c 'printf "ok\n"; id -u'
cellglen file put "$SID" /tmp/input.bin --input /private/input.bin
cellglen file get "$SID" /tmp/input.bin --out /private/output.bin
cellglen file info "$SID" /tmp/input.bin -o json
```

See [CLI reference](../reference/cli.md#exec-and-files) for `exec attach`, `exec stdin`, `exec kill`, and `file list`/`mkdir`/`remove`.

## Initialize a reusable client

Install the official E2B SDK in your application project:

```sh
npm install e2b
```

Read `apiUrl`, `sandboxUrl`, and `apiKey` from an operator-provided private `0600` JSON file (trusting your CA via `NODE_EXTRA_CA_CERTS` or `SSL_CERT_FILE`—never disabling TLS verification):

<details>
<summary>Private connection file validation and reusable E2B client</summary>

```js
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
for (const value of [connection.apiUrl, connection.sandboxUrl]) {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password ||
      url.pathname !== '/' || url.search || url.hash) {
    throw new Error('A trusted HTTPS origin is required');
  }
}
const sdk = new E2B({
  apiUrl: connection.apiUrl,
  sandboxUrl: connection.sandboxUrl,
  apiKey: connection.apiKey,
  debug: false,
  retries: 0,
  requestTimeoutMs: 30_000,
});
```

</details>

Always set `retries: 0` (and `E2B_CONNECTION_RETRIES=0` in Python before importing `e2b`) so non-idempotent create calls are never silently replayed.

## Connect to an existing sandbox

Attach to an already-owned running sandbox ID without modifying its lease:

```js
const sandbox = await sdk.Sandbox.connect(process.env.CELLGLEN_SANDBOX_ID);
```

- Omitting `timeoutMs` makes `connect` read-only (`endAt` stays unchanged).
- Keep `connection`, `sandbox`, and raw SDK error objects out of logs because they contain `apiKey` or `envdAccessToken`.

### Extend a running sandbox's lifetime

Both `setTimeout` and explicit-timeout `connect` are **extend-only** node-journal commits (`endAt = max(endAt, now + timeout)`). They never shorten a lease, revive an expired sandbox, or wake a suspended sandbox. Confirmed extensions automatically re-arm active HTTP/Connect streams to the new `endAt`:

```js
import { randomUUID } from 'node:crypto';

// Persist operationID with SID and timeout before sending if recovery matters.
const operationID = randomUUID();
await sdk.Sandbox.setTimeout(sandbox.sandboxId, 120_000, {
  retries: 0,
  requestTimeoutMs: 15_000,
  apiHeaders: { 'X-CellGlen-Operation-ID': operationID },
});

const same = await sdk.Sandbox.connect(sandbox.sandboxId, {
  timeoutMs: 180_000,
  retries: 0,
  requestTimeoutMs: 15_000,
  apiHeaders: { 'X-CellGlen-Operation-ID': randomUUID() },
});
```

On `502` or lost reply, replay with the **exact same** `sandboxId`, `X-CellGlen-Operation-ID`, and timeout (changing the timeout under the same operation ID returns `409`). See [lease extension and operation identity](../reference/api.md#lease-extension-and-operation-identity).

## Foreground commands and exit codes

Commands run as `user` (UID `1000`) by default; stdout, stderr, and exit code are returned separately:

```js
const result = await sandbox.commands.run(
  "printf 'stdout-only\\n'; printf 'stderr-only\\n' >&2",
  { cwd: '/tmp', timeoutMs: 10_000, requestTimeoutMs: 15_000 },
);
// result.exitCode === 0, result.stdout === 'stdout-only\n', result.stderr === 'stderr-only\n'
```

Nonzero exits throw `CommandExitError` (Python: `CommandExitException`) carrying `exitCode`, `stdout`, and `stderr`, including final bytes without a trailing newline:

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

Both JavaScript (`files.getInfo`) and Python (`files.get_info`, sync and async) are live-verified on Firecracker KVM:

```js
const info = await sandbox.files.getInfo(path, { user: 'user', requestTimeoutMs: 15_000 });
// info: { name, path, type: 'file' | 'dir', size, mode, permissions, owner, group, modifiedTime }
```

```python
# Python sync (E2B SDK v2)
info = sandbox.files.get_info("/tmp/cellglen-example.bin", user="user", request_timeout=15)
assert info.type.value == "file" and info.size == 6

# Python async
info = await async_sandbox.files.get_info("/tmp/cellglen-example.bin", user="user", request_timeout=15)
```

Call `getInfo()` / `get_info()` again on the same handle after mutating a file to refresh size, mode, and mtime. Directory helpers (`makeDir`/`make_dir`, `list`, `rename`, `remove`) are also live-verified across JS and Python sync/async; see [compatibility](../reference/compatibility.md).

### Save the guest readback on the application host

Guest writes stay on ephemeral private disk—always export and byte-compare useful outputs on your application host **before** deleting the sandbox:

```js
const hostResult = await open('private/result.txt', 'wx+', 0o600);
try {
  await hostResult.writeFile(received);
  const saved = Buffer.alloc(received.length + 1);
  const { bytesRead } = await hostResult.read(saved, 0, saved.length, 0);
  if (bytesRead !== received.length ||
      !saved.subarray(0, bytesRead).equals(Buffer.from(received))) {
    throw new Error('Application-host result mismatch');
  }
} finally {
  await hostResult.close();
}
```

On export failure, retain the sandbox within its original lifetime to recover the output instead of deleting it in a generic `catch` block.

## Streaming output, background processes, and stdin/EOF

### Incremental callbacks

Pass `onStdout` / `onStderr` to stream output (the SDK awaits async callbacks before resolving):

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
const result = await handle.wait();
```

To detach and reattach to a still-running guest process by PID (fresh output only, no historical replay):

```js
const pid = handle.pid;
await handle.disconnect();
const attached = await sandbox.commands.connect(pid, { timeoutMs: 15_000, requestTimeoutMs: 15_000 });
const final = await attached.wait();
```

Terminate a tracked process explicitly with `await sandbox.commands.kill(pid)`. Remember: **`disconnect()`, `AbortSignal`, and stream `timeoutMs` stop client waiting only—they do not kill the guest process** (see [four different clocks](../concepts/lifecycle.md#four-different-clocks)).

## Streaming file writes and partial visibility

`sandbox.files.write(path, readableStream, { useOctetStream: true })` opens the guest path in place with create/truncate/write:

- Readers can observe an empty or partially written file until the upload completes.
- An aborted upload does **not** roll back previous contents; inspect the target path before retrying.
- `envdVersion` (reported by the running guest agent) gates octet-stream uploads; if a request returns `409 runtime_version_unavailable`, keep the original SID for operator inspection rather than creating another sandbox.

## Cleanup

Remove synthetic guest files or delete the sandbox only once your application owns the full lifecycle and has exported its outputs:

```js
await sandbox.commands.run('rm -f /tmp/cellglen-example.bin', { timeoutMs: 10_000 });
await sandbox.kill(); // Exact-ID deletion; revokes active streams in milliseconds
```

Continue with [PTY and local file watch](pty-and-watch.md), [Egress policy and DNS proxy](egress.md), [Storage bindings](storage.md), or [Checkpoints and restore](checkpoints.md).
