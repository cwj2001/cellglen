# CellGlen Python SDK

Install with `pip install cellglen==0.8.0` (or `pip install ./sdk/python` from this checkout). Python 3.10+ is supported. Use your controller's HTTPS URL and API key. Pass `data_url=` if guest traffic uses a separate data gateway; otherwise both use the controller URL. For a private CA, set `SSL_CERT_FILE` to the trusted CA bundle.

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

## CellGlen extensions

These examples use an open `cg` and a running `box`. Extensions must be enabled and supported by the deployment and selected template.

- **Volumes:** `volume = cg.create_volume("cache", 64)`; `box.attach_volume(volume.id, mount_path="/mnt/cache")`; `box.list_volumes()`; `box.detach_volume(volume.id)`; `cg.delete_volume(volume.id)`. `cg.list_volumes(labels={"project": "demo"})` filters by repeated `label` parameters. Use `expected_revision=` for conditional deletion.
- **Checkpoints:** `snapshot = box.snapshot()`; `receipt = cg.publish_checkpoint(snapshot["id"])`; `plan = cg.plan_checkpoint(receipt.id, receipt.manifest_sha256, manifest_version=receipt.version)`. Planning does not start a VM. Restore with `cg.restore_checkpoint(receipt.id, receipt.manifest_sha256, manifest_version=receipt.version)`; the server requires memory fidelity by default. Opt in explicitly with `allow_downgrade=True, min_fidelity="rootfs"` if a cold restore is acceptable. If publication or restore raises `PendingOperation`, save `exc.continuation` privately and replay the same method with the original URL ID and `**exc.continuation`; don't start a second operation. Call `cg.delete_snapshot()` or `cg.delete_checkpoint()` when the corresponding artifact is no longer needed.
- **Suspension and rewind:** `box.pause()` keeps a resident VM; `box.hibernate()` releases it; `box.resume()` refreshes the data token. Supply an `operation_id=` to reuse the same native suspension or resume identity after a lost reply. For rollout steps, use `box.step("before-change")`, `box.list_steps()` and `box.rewind("before-change")`. Writable attached volumes can prevent step capture and rewind.
- **HTTP app-port tokens:** `grant = box.port_token(8080, ttl_seconds=60)`; `response = box.connect_port(8080, "/health", token=grant)`. The app must be listening and the port must be permitted by the deployment. Don't log tokens or send the management key to the data gateway.
- **Batch:** `result = cg.batch([{"op": "create", "templateID": "python", "timeoutSeconds": 120}, {"op": "rewind", "sandboxID": box.id, "step": "before-change"}])`. Inspect each item's `.status`, `.error` and `.sandbox_id`; a successful HTTP response can contain failed items. Added sandboxes must be cleaned up by ID. Bulk writes are not automatically replayed.
- **Logs:** `box.logs()` calls the reserved sandbox log route. The server in this release returns `501` (`UnsupportedError`); use `box.exec(...).stdout` and `.stderr` for command output. Managed template build logs are available through `cg.template_build_status(template_id, build_id, logs_offset=0)` as `.logs`, `.log_entries` and `.logs_offset`.

### Stream a tar archive

`push` takes raw tar bytes or an iterable of byte chunks (an async iterable for `AsyncSandbox`). Set `gzip=True` for a gzip-compressed input. `pull` runs the guest's `tar` binary and streams the archive; it does not extract anything on the client. Treat a partial output as invalid if iteration fails. Consume the context to EOF to verify guest process completion.

```python
with open("upload.tar", "rb") as src:
    box.push("/tmp/project", iter(lambda: src.read(64 * 1024), b""))

with box.pull("/tmp/project") as chunks, open("download.tar", "wb") as dst:
    for chunk in chunks:
        dst.write(chunk)
```

Use `async with box.pull(...) as chunks:` and `async for chunk in chunks:` in async code. File and exec calls accept `username=`; the image's envd default is used when omitted.

When extracting guest-generated archives on the host, pass `filter="data"` to `tarfile.TarFile.extractall()`.

### HTTP errors and retries

Catch `CellGlenError` for SDK errors; errors from the server expose `.status_code`, `.error_code` and `.hint` where available. GETs, read-only checkpoint plans, and creates with an explicit `idempotency_key=` retry `429` and `503` at most twice by default. A valid `Retry-After` is honored up to the configured delay budget; a longer one makes the call fail without retrying early. If the header is missing or invalid, the SDK uses bounded exponential backoff. Streaming uploads, commands, and other mutations are not automatically replayed. Set `max_retries=0` to disable retries.
