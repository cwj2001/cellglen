# PTY and local file watch

Use a **PTY** when an agent or user needs an interactive shell session, and **file watch** when you need notifications for local changes inside a guest directory. Neither is an output-history replay service; both run over the sandbox's existing `envd` data plane (`X-Access-Token`) within the sandbox's effective lifetime (`endAt`).

Check [compatibility](../reference/compatibility.md) for current JS and Python verification status (directory watch and PTY sessions are live-verified on Firecracker KVM across JS and Python sync/async SDKs with native `cellglen-envd`).

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/timeout-scopes-light.svg#gh-light-mode-only" alt="Stopping an application's wait or stream does not terminate its original guest process or delete its sandbox. Process termination is separate from sandbox removal at explicit deletion or effective expiry." />
  <img src="../diagrams/timeout-scopes-dark.svg#gh-dark-mode-only" alt="Stopping an application's wait or stream does not terminate its original guest process or delete its sandbox. Process termination is separate from sandbox removal at explicit deletion or effective expiry." />
</p>

## PTY: interactive guest shell

Supported PTY operations (`sandbox.pty.*` in the official JS & Python E2B SDKs v2):
- Launch a shell with `user` (`user`/UID `1000`), `cwd`, `envs`, and initial `cols`/`rows`.
- Resize a live terminal (`pty.resize(pid, { cols, rows })`).
- Send bytes (`pty.sendInput(pid, bytes)` in JS / `pty.send_stdin(pid, bytes)` in Python) — enable raw mode before sending binary/control bytes if you do not want line-discipline echo or translation.
- Disconnect and reconnect to the same running shell (`pty.connect(pid, ...)`): delivers fresh output only, never historical gap replay.
- Terminate explicitly with `pty.kill(pid)`.

> [!NOTE]
> `onData` receives raw byte chunks, not whole lines. Matching upstream E2B, `pty.create()` defaults to a 60 s process timeout (`timeoutMs: 60_000` / `timeout=60`); pass `timeoutMs: 0` (JS) or `timeout=0` (Python) for long-lived sessions. Disconnecting a PTY stream leaves the guest shell running—call `pty.kill(pid)` when finished and treat terminal escape sequences as untrusted guest output.

<details>
<summary>Complete finite PTY client (E2B JavaScript SDK v2)</summary>

```js
const controller = new AbortController();
const chunks = [];
let bytes = 0;
let resolveMarker, rejectMarker, resolveExit, markerFailure;
const marker = new Promise((res, rej) => { resolveMarker = res; rejectMarker = rej; });
const observedMarker = marker.catch(err => { markerFailure = err; });
const exited = new Promise(res => { resolveExit = res; });
const deadline = setTimeout(() => rejectMarker(new Error('PTY marker deadline')), 10_000);
let handle;
try {
  handle = await sandbox.pty.create({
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
  handle.wait().then(resolveExit, resolveExit);
  if (markerFailure) throw markerFailure;
  // Split the marker so echoed input is not mistaken for command output
  await sandbox.pty.sendInput(
    handle.pid,
    new TextEncoder().encode("printf 'CELLGLEN_%s\\n' PTY_READY\n"),
    { requestTimeoutMs: 15_000 },
  );
  await observedMarker;
  if (markerFailure) throw markerFailure;
  await sandbox.pty.resize(handle.pid, { cols: 113, rows: 39 }, { requestTimeoutMs: 15_000 });
} finally {
  clearTimeout(deadline);
  if (handle) {
    try {
      await sandbox.pty.kill(handle.pid, { requestTimeoutMs: 15_000 });
      await exited;
    } finally {
      await handle.disconnect();
      controller.abort();
    }
  } else {
    controller.abort();
  }
}
```

</details>

To reconnect while the shell is alive:

```js
const pid = handle.pid;
await handle.disconnect();
const attached = await sandbox.pty.connect(pid, {
  onData(data) { /* consume fresh bytes */ },
  timeoutMs: 30_000,
  requestTimeoutMs: 15_000,
});
await sandbox.pty.sendInput(pid, new TextEncoder().encode('pwd\n'), { requestTimeoutMs: 15_000 });
```

## Watch: local directories

Watch a local guest directory (for example under `/tmp`) for `create`, `write`, `chmod`, `rename`, and `remove` notifications:

- **Live-verified across SDKs**: JS `files.watchDir()` (streaming), Python sync `files.watch_dir()` (polling), and Python async `files.watch_dir()` (streaming) are all verified on live Firecracker KVM (including kernel `inotify` cleanup verification on stop, `recursive`, and `includeEntry` on local paths).
- **Local ext4 paths only**: do not rely on watch for `/dataset` S3 mounts.
- **Advisory notifications**: watch is not a lossless, globally ordered filesystem journal—verify authoritative file contents with `files.read()`.

<details>
<summary>Complete local watch client (E2B JavaScript SDK v2)</summary>

```js
import { randomUUID } from 'node:crypto';

const root = `/tmp/cellglen-watch-${randomUUID()}`;
await sandbox.commands.run(`mkdir -m 700 '${root}'`, { timeoutMs: 10_000 });
const controller = new AbortController();
let resolveExit;
const exited = new Promise(res => { resolveExit = res; });
const events = [];
let watcher;
try {
  watcher = await sandbox.files.watchDir(root, async event => {
    events.push({ name: event.name, type: event.type });
    if (events.length > 256) events.shift();
  }, {
    timeoutMs: 10_000,
    requestTimeoutMs: 15_000,
    signal: controller.signal,
    onExit(error) {
      resolveExit(error === undefined ? 'clean' :
        error?.name === 'TimeoutError' ? 'timeout' : 'other');
    },
  });
  await sandbox.commands.run("printf 'first\\n' > example.txt; chmod 600 example.txt", {
    cwd: root,
    timeoutMs: 10_000,
  });
} finally {
  try {
    if (watcher) {
      await watcher.stop(); // Does not await onExit; wait separately
      await exited;
    }
  } finally {
    controller.abort();
    await sandbox.commands.run(`rm -f '${root}/example.txt'; rmdir '${root}'`, { timeoutMs: 10_000 });
  }
}
```

</details>

### Stop, abort, timeout, and expiry scopes

| Event | Effect | Scope |
| --- | --- | --- |
| `watcher.stop()` + `onExit` | Clean subscription exit | Stops callbacks for this watch only |
| `AbortSignal` / `timeoutMs` | Ends this watch stream | Does not stop other commands or delete the sandbox |
| Sandbox `endAt` expiry | Rejects further operations and revokes active streams in milliseconds | Entire sandbox; connect cannot revive it |

## Related references

- [E2B SDK compatibility](../reference/compatibility.md)
- [Python sync/async watch verification](https://github.com/cwj2001/cellglen/blob/main/validation/sdk-python/README.md)
