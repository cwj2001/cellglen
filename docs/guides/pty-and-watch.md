# PTY and local file watch

Use a PTY for an interactive guest shell and a directory watch for local file-change notifications. Both use the sandbox's access token, stop working when its lease expires, and do not replay events missed while disconnected. The examples use E2B JavaScript `2.55.0` with Node.js 22+; see [compatibility](../reference/compatibility.md) for the Python SDK.

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/timeout-scopes-light.svg#gh-light-mode-only" alt="Disconnecting a stream does not kill the guest process. Process termination and sandbox deletion or expiry are separate." />
  <img src="../public/diagrams/timeout-scopes-dark.svg#gh-dark-mode-only" alt="Disconnecting a stream does not kill the guest process. Process termination and sandbox deletion or expiry are separate." />
</p>

## PTY: interactive guest shell

- Use `sandbox.pty.create()` to start a shell. In JavaScript, set `user`, `cwd`, `envs`, `cols`, and `rows` as needed. The stock templates use `user` (UID `1000`) by default.
- Send bytes with `pty.sendInput(pid, bytes)` in JavaScript or `pty.send_stdin(pid, bytes)` in Python. Terminal settings can echo or translate input.
- Resize a live terminal with `pty.resize(pid, { cols, rows })` in JavaScript. Use `pty.kill(pid)` to terminate it explicitly.
- `onData` receives byte chunks, not lines. Treat terminal escape sequences as untrusted guest output.

The JavaScript examples use the connected `sandbox` from [Commands and files](commands-and-files.md#connect-to-an-existing-sandbox).

`pty.create()` sets a deadline for the guest shell and its initial stream (60 seconds by default). Use `timeoutMs: 0` in JavaScript or `timeout=0` in Python to omit the Start deadline. Disconnecting or aborting a stream does not kill the shell. A `pty.connect()` timeout only ends that attachment; the original Start deadline and sandbox lease still apply.

```js
const pty = await sandbox.pty.create({
  cols: 80,
  rows: 24,
  cwd: '/tmp',
  user: 'user',
  timeoutMs: 30_000,
  onData(data) { process.stdout.write(data) },
})
try {
  await sandbox.pty.sendInput(pty.pid, new TextEncoder().encode("printf 'ready\\n'\n"))
  await sandbox.pty.resize(pty.pid, { cols: 113, rows: 39 })
} finally {
  await sandbox.pty.kill(pty.pid)
  await pty.disconnect()
}
```

<details>
<summary>Bounded output-cap and marker-synchronization PTY example</summary>

```js
const controller = new AbortController();
const chunks = [];
let bytes = 0;
let resolveMarker, rejectMarker, resolvePtyExit, markerFailure;
const marker = new Promise((res, rej) => { resolveMarker = res; rejectMarker = rej; });
const observedMarker = marker.catch(err => { markerFailure = err; });
const ptyExited = new Promise(res => { resolvePtyExit = res; });
const deadline = setTimeout(() => rejectMarker(new Error('PTY marker deadline')), 10_000);
let ptyHandle;
try {
  ptyHandle = await sandbox.pty.create({
    cols: 91,
    rows: 27,
    cwd: '/tmp',
    user: 'user',
    envs: { EXAMPLE_PTY: 'finite', PS1: '', PROMPT_COMMAND: '' },
    timeoutMs: 30_000,
    requestTimeoutMs: 15_000,
    signal: controller.signal,
    onData(data) {
      bytes += data.byteLength;
      if (bytes > 64 * 1024) {
        rejectMarker(new Error('PTY output bound exceeded'));
        controller.abort();
        return;
      }
      chunks.push(Buffer.from(data));
      if (Buffer.concat(chunks).includes(Buffer.from('CELLGLEN_PTY_READY'))) resolveMarker();
    },
  });
  ptyHandle.wait().then(resolvePtyExit, resolvePtyExit);
  if (markerFailure) throw markerFailure;
  // Split the marker so echoed input is not mistaken for command output
  await sandbox.pty.sendInput(
    ptyHandle.pid,
    new TextEncoder().encode("printf 'CELLGLEN_%s\\n' PTY_READY\n"),
    { requestTimeoutMs: 15_000 },
  );
  await observedMarker;
  if (markerFailure) throw markerFailure;
  await sandbox.pty.resize(ptyHandle.pid, { cols: 113, rows: 39 }, { requestTimeoutMs: 15_000 });
} finally {
  clearTimeout(deadline);
  if (ptyHandle) {
    try {
      await sandbox.pty.kill(ptyHandle.pid, { requestTimeoutMs: 15_000 });
      await ptyExited;
    } finally {
      await ptyHandle.disconnect();
      controller.abort();
    }
  } else {
    controller.abort();
  }
}
```

</details>

To disconnect and reattach to a live shell by PID:

```js
const shell = await sandbox.pty.create({
  cols: 80, rows: 24, cwd: '/tmp', user: 'user', timeoutMs: 30_000,
  requestTimeoutMs: 15_000,
});
let attachedPty;
try {
  await shell.disconnect();
  attachedPty = await sandbox.pty.connect(shell.pid, {
    onData(data) { /* consume newly delivered bytes */ },
    timeoutMs: 15_000,
    requestTimeoutMs: 15_000,
  });
  await sandbox.pty.sendInput(
    shell.pid, new TextEncoder().encode('pwd; exit\n'), { requestTimeoutMs: 15_000 },
  );
  await attachedPty.wait();
} finally {
  await attachedPty?.disconnect();
}
```

Attach before the shell exits if you need its output. Already subscribed streams can receive queued bytes and the exit event. A fresh attachment may catch the last bytes still being read from the PTY, or receive only the exit event if the shell finished between lookup and subscription. After `envd` removes the PID, attach returns `not_found`; there is no output replay.

## Watch: local directories

Watch a local guest directory (for example under `/tmp`) for `create`, `write`, `chmod`, `rename`, and `remove` notifications:

- JavaScript `files.watchDir()` and async Python `files.watch_dir()` stream events. Sync Python `files.watch_dir()` polls.
- Use local guest paths, including `/tmp`, which is tmpfs on the stock templates. Do not rely on watch for `/dataset` S3 mounts.
- Watch notifications can be dropped and are not a filesystem history. Read the file with `files.read()` to confirm its current contents.

<details>
<summary>Local watch example</summary>

```js
const root = `/tmp/cellglen-watch-${crypto.randomUUID()}`;
await sandbox.commands.run(`mkdir -m 700 '${root}'`, { timeoutMs: 10_000 });
let resolveChange, resolveExit;
const changed = new Promise(resolve => { resolveChange = resolve; });
const exited = new Promise(resolve => { resolveExit = resolve; });
let watcher;
try {
  watcher = await sandbox.files.watchDir(root, event => {
    if (event.name === 'example.txt' && event.type === 'create') resolveChange(true);
  }, {
    timeoutMs: 10_000,
    requestTimeoutMs: 5_000,
    onExit: resolveExit,
  });
  await sandbox.commands.run("printf 'first\\n' > example.txt", {
    cwd: root,
    timeoutMs: 5_000,
  });
  const sawCreate = await Promise.race([changed, exited.then(() => false)]);
  const contents = await sandbox.files.read(`${root}/example.txt`, { requestTimeoutMs: 5_000 });
  console.log({ sawCreate, contents });
} finally {
  try {
    if (watcher) {
      await watcher.stop();
      await exited;
    }
  } finally {
    await sandbox.commands.run(`rm -f '${root}/example.txt'; rmdir '${root}'`, { timeoutMs: 5_000 });
  }
}
```

</details>

### Stop, abort, timeout, and expiry scopes

| Event | Effect | Scope |
| --- | --- | --- |
| `watcher.stop()` | Stops this watch; `onExit` runs separately | Other commands and watches are unaffected |
| `AbortSignal` / watch `timeoutMs` | Ends this watch stream | Does not kill guest processes or delete the sandbox |
| Sandbox `endAt` expiry | Revokes open data streams and prevents further data access | The whole sandbox; management connect cannot revive an expired sandbox |

Data requests also do not wake a suspended sandbox. See [sandbox lifecycle](../concepts/lifecycle.md#explicit-same-node-suspension) for management resume.

## Related references

- [E2B SDK compatibility](../reference/compatibility.md)
- [Python sync/async watch verification](https://github.com/cwj2001/cellglen/blob/main/validation/sdk-python/README.md)
