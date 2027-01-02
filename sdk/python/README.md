# CellGlen Python SDK

Install this checkout with `pip install ./sdk/python` from the repository root. Python 3.10+ is supported. Use your controller's HTTPS URL and API key. Pass `data_url=` if guest traffic uses a separate data gateway; otherwise both use the controller URL. For a private CA, set `SSL_CERT_FILE` to the trusted CA bundle.

## Quickstart

```python
import os
from cellglen import CellGlenClient

with CellGlenClient(os.environ["CELLGLEN_URL"], os.environ["CELLGLEN_API_KEY"]) as cg:
    box = cg.create("python", timeout=120, storageMode="none")
    try:
        result = box.exec(["python3", "-c", "print('hello from CellGlen')"])
        print(result.stdout.decode(), result.exit_code)
        box.put_file("/tmp/example", b"hello")
        assert box.get_file("/tmp/example") == b"hello"
    finally:
        box.delete()
```

```python
import asyncio
import os
from cellglen import AsyncCellGlenClient

async def main():
    async with AsyncCellGlenClient(os.environ["CELLGLEN_URL"], os.environ["CELLGLEN_API_KEY"]) as cg:
        box = await cg.create("python", timeout=120, storageMode="none")
        try:
            print((await box.exec(["uname", "-a"])).stdout.decode())
        finally:
            await box.delete()

asyncio.run(main())
```

Closing a client closes its HTTP connections; it does **not** delete sandboxes. Use `cg.connect(sandbox_id)` to obtain a guest-capable handle for an existing sandbox; connecting can wake a suspended sandbox. `cg.get()` and `cg.list()` return token-free descriptors. List results expose `.items` and `.next_token`; pass that token back as `next_token=` for sandboxes or `cursor=` for volumes and checkpoints. `SandboxInfo.state` retains the exact server value: servers with E2B state projection can report `paused` there and `hibernated` in `.cellglen_state`. Clients also accept servers that report the native state directly. Optional `.lifecycle` holds server lifecycle details when present.

## Asynchronous creation and readiness

`respond_async=True` requests admission without waiting for boot. This works with either client; using the async Python client alone does **not** change the server's creation mode.

```python
box = cg.create("python", respond_async=True, timeout=120)
try:
    info = box.wait_ready(timeout=60, poll_interval=0.5)
    print(info.state, info.envd_version)
finally:
    box.delete()
```

Use `await box.wait_ready()` with `AsyncSandbox`. The handle keeps its admission token across token-free polls and connects once if credentials are missing at readiness. `cg.wait_ready(sandbox_id)` only polls; it doesn't wake a suspended sandbox. Both methods wait through `queued` and `starting`, return `SandboxInfo` on `running`, and raise `CellGlenError` for other states or a missing sandbox. Inspect `.error_code` on a failed startup. The wait timeout raises `TimeoutError` without cancelling creation or changing the lease.

On servers supporting image creation, use `cg.create(image="registry.example.org/team/runtime:latest")` **instead of** passing `template_id`. Combining `image` with `template_id` or `templateID` raises `ValueError` before sending a request. Other create options still use the server's JSON names. On a distributed listing, check `page.partial` and `page.unreachable_nodes` before treating missing sandboxes as deleted. Older servers default to `False` and `()`.

## Delegated child sandboxes

Use `SpawnClient` or `AsyncSpawnClient` instead of giving an orchestrator the controller API key. A controller administrator can issue a spawn capability for a running parent through the [spawn capability endpoint](https://github.com/cwj2001/cellglen/blob/main/docs/reference/api.md#scoped-orchestrators), or request `spawnCapability` when creating the parent. The returned `box.info.spawn_capability` is a credential: deliver it privately to the orchestrator. It is hidden from `SandboxInfo`'s representation.

```python
import os
from cellglen import SpawnClient

with SpawnClient(os.environ["CELLGLEN_URL"], os.environ["CELLGLEN_SPAWN_TOKEN"]) as spawn:
    child = spawn.create("python", timeout=60, env_vars={"JOB_MODE": "worker"})
    try:
        children = spawn.list(limit=20)
        info = spawn.get(child.sandbox_id)
        spawn.set_timeout(info.sandbox_id, 30)
    finally:
        spawn.delete(child.sandbox_id)
```

Use `async with AsyncSpawnClient(...)` and `await` each operation in async code. Both clients use `X-CellGlen-Spawn-Token` on the controller only; they never send an API key or Bearer header, follow redirects, or make guest requests. `create` and `get` return `SandboxInfo`, not guest-operation handles. `list` returns direct children and supports `next_token=` for pagination. IDs outside the capability's scope return `404`.

Creation is synchronous on the server and only starts fresh sandboxes from allowed templates. It does not restore snapshots, create from images, or attach storage. Pass `sub_spawn={"depth": 1, "maxChildren": 2, "allowedTemplates": ["python"]}` only if the capability permits further delegation; the child capability is returned in `.spawn_capability`. The parent must stay running within its lease, and the server enforces limits on templates, child count, network access, and child lifetime. Closing the client does not delete children.

## CellGlen extensions

These examples use an open `cg` and a running `box`. Extensions must be enabled and supported by the deployment and selected template.

- **Volumes:** `volume = cg.create_volume("cache", 64)`; `box.attach_volume(volume.id, mount_path="/mnt/cache")`; `box.list_volumes()`; `box.detach_volume(volume.id)`; `cg.delete_volume(volume.id)`. `cg.list_volumes(labels={"project": "demo"})` filters by repeated `label` parameters. Use `expected_revision=` for conditional deletion.
- **Checkpoints:** `snapshot = box.snapshot()`; `receipt = cg.publish_checkpoint(snapshot["id"])`; `plan = cg.plan_checkpoint(receipt.id, receipt.manifest_sha256, manifest_version=receipt.version)`. Planning does not start a VM. Restore with `cg.restore_checkpoint(receipt.id, receipt.manifest_sha256, manifest_version=receipt.version)`; the server requires memory fidelity by default. Opt in explicitly with `allow_downgrade=True, min_fidelity="rootfs"` if a cold restore is acceptable. If publication or restore raises `PendingOperation`, save `exc.continuation` privately and replay the same method with the original URL ID and `**exc.continuation`; don't start a second operation. Call `cg.delete_snapshot()` or `cg.delete_checkpoint()` when the corresponding artifact is no longer needed.
- **Suspension and rewind:** `box.pause()` keeps a resident VM; `box.hibernate()` releases it; `box.resume()` refreshes the data token. Supply an `operation_id=` to reuse the same native suspension or resume identity after a lost reply. For rollout steps, use `box.step("before-change")`, `box.list_steps()` and `box.rewind("before-change")`. Writable attached volumes can prevent step capture and rewind.
- **HTTP app-port tokens:** `grant = box.port_token(8080, ttl_seconds=60)`; `response = box.connect_port(8080, "/health", token=grant)`. The app must be listening and the port must be permitted by the deployment. Don't log tokens or send the management key to the data gateway.
- **Batch:** `result = cg.batch([{"op": "create", "templateID": "python", "timeoutSeconds": 120}, {"op": "rewind", "sandboxID": box.id, "step": "before-change"}])`. Inspect each item's `.status`, `.error` and `.sandbox_id`; a successful HTTP response can contain failed items. Added sandboxes must be cleaned up by ID. Bulk writes are not automatically replayed.
- **Logs:** `box.logs()` or `cg.logs(box.id)` returns sandbox diagnostics: `sandboxID`, `state`, a list of redacted diagnostic messages in `serialTail`, and, when available, `exit` and `serialAt`. Use `box.logs(limit=10, since="2026-01-01T00:00:00Z")` to limit the serial tail and filter observations by time. `since` accepts an RFC 3339 timestamp or Unix seconds and applies to the serial snapshot as a whole, not individual lines. For command output, use `box.exec(...).stdout` and `.stderr`. Managed template build logs are available through `cg.template_build_status(template_id, build_id, logs_offset=0)` as `.logs`, `.log_entries` and `.logs_offset`.

- **Managed templates:** `cg.create_template(templateID="runtime", image="debian:stable", tags=["v1"])` queues a build. Poll `cg.template_build_status(template_id, build_id)` for status, logs, `.synced_nodes` and per-node `.sync_errors`. The build response and `cg.list_templates(managed=True)` expose tags when present. `trigger_template_build()` only acknowledges an existing build and is deprecated. `PolicyRevision` is also deprecated but remains importable for compatibility.

### Fork a named step

`result = box.fork_step("before-change", count=4, concurrency=2)` creates independent branches without rewinding the source. `cg.fork_step(box.id, "before-change", ...)` is equivalent. The count is 1–64; `timeout=` sets the HTTP timeout, not a branch lease. Optionally pass `deterministic={"seed": 1, "fixedClockUnix": 0}`.

Check `result.created`, `result.failed`, and each entry in `result.branches` even after HTTP success. Each branch has `.branch`, `.sandbox_id`, `.access_token`, `.error`, and `.rolled_back`. Clean up live children by ID. With `rollback_on_error=True`, complete rollback raises `ConflictError` (`409`). A validated partial rollback raises `PartialForkError` (`500`), a subclass of `HTTPError`. Use `exc.survivors` (a list of sandbox IDs) to clean up live children before retrying. The original `.response` and `.body` are available for diagnosis; keep them private because they can contain credentials. Other server failures and ordinary `fork()` retain their usual HTTP errors.

### Vault and running network policy

```python
secret = cg.create_secret("service", os.environ["SERVICE_VALUE"], metadata={"team": "demo"})
page = cg.list_secrets(limit=10)  # pass next_token=page.next_token for the next page
info = cg.get_secret(secret.secret_id)
cg.update_secret(info.name, os.environ["ROTATED_VALUE"])
box.update_network(
    allow_internet_access=False,
    allow_out=["api.example.org"],
    rules={"api.example.org": [{"transform": {"headers": {"X-Service": "${e2b.secrets.service}"}}}]},
)
```

The vault returns `Secret` metadata, including `.current_version`, never the value. Get, update, and `cg.delete_secret(secret.secret_id)` accept an ID or name. Updating requires a new value; omit `metadata` to keep it or pass `{}` to clear it.

`box.update_network(...)` or `cg.update_network(box.id, ...)` **replaces** the running policy. Omitted fields are cleared. Use `allow_internet_access`, `allow_out`, `deny_out` and `rules`, or a native `egress` object instead of the allow/deny selectors. Reapply the complete policy to activate a rotated value or remove a grant; deleting a vault entry alone does not revoke a live rule. All these calls have `await` equivalents on the async client and handle.

### Stream a tar archive

`push` takes raw tar bytes or an iterable of byte chunks (an async iterable for `AsyncSandbox`). Set `gzip=True` for gzip-compressed input. `pull` streams the **contents** of a directory directly from envd (`GET /files?format=tar`), without a guest `tar` binary or client-side extraction. On pull, `gzip=True` requests HTTP compression; the iterator still yields plain tar bytes in chunks of at most 64 KiB. For a single file use `get_file()`.

Read to EOF to verify completion. Streaming tar readers can stop at the first end marker: `pull` verifies the response, gzip footer (if compressed), and any reported trailer error before releasing that marker. Leaving the context mid-archive closes the download without draining it. Discard partial output after an error or early exit.

```python
with open("upload.tar", "rb") as src:
    box.push("/tmp/project", iter(lambda: src.read(64 * 1024), b""))

with box.pull("/tmp/project") as chunks, open("download.tar", "wb") as dst:
    for chunk in chunks:
        dst.write(chunk)
```

Use `async with box.pull(...) as chunks:` and `async for chunk in chunks:` in async code. File and exec calls accept `username=`; the image's envd default is used when omitted. For a positive `exec(timeout_ms=...)`, the SDK allows at least the command timeout plus five seconds for the HTTP read so envd can return `timed_out=True`. Longer or unlimited read timeouts are preserved.

When extracting guest-generated archives on the host, pass `filter="data"` to `tarfile.TarFile.extractall()`.

### HTTP errors and retries

Catch `CellGlenError` for SDK errors; HTTP failures expose `.status_code`, `.error_code`, `.hint` and `.body` (parsed JSON or raw bytes). Ordinary GETs, read-only checkpoint plans, and creates with an explicit `idempotency_key=` retry transport failures (including interrupted buffered reads), `429`, and `503` at most twice in total by default. A valid `Retry-After` is honored up to the configured delay budget; a longer one makes the call fail without retrying early. If the header is missing or invalid, the SDK uses bounded exponential backoff. Streaming transfers, commands, and other mutations are not automatically replayed. Set `max_retries=0` to disable retries.
