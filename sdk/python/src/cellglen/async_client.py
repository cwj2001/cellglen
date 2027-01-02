from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import quote_plus, urlencode
from warnings import warn

import httpx

from ._http import AsyncHTTP, checkpoint_result, json_body, json_object
from .models import (
    JSON,
    BatchResult,
    Checkpoint,
    ForkStepResult,
    Page,
    PortToken,
    RestorePlan,
    SandboxInfo,
    Secret,
    TemplateInfo,
    Volume,
)
from .sandbox import (
    AsyncSandbox,
    create_body,
    ready_deadline,
    ready_delay,
    sandbox_page,
    segment,
)
from .sandbox import present as _present


class AsyncCellGlenClient:
    """Client for a CellGlen management origin and optional separate data origin."""

    def __init__(self, base_url: str, api_key: str, *, data_url: str | None = None,
                 timeout: float | httpx.Timeout = 60, max_retries: int = 2,
                 max_retry_delay: float = 5, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._http = AsyncHTTP(base_url, api_key, data_url=data_url, timeout=timeout,
                           max_retries=max_retries, max_retry_delay=max_retry_delay, transport=transport)

    async def __aenter__(self) -> AsyncCellGlenClient:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.client.aclose()

    async def create(self, template_id: str | None = None, *, image: str | None = None, timeout: int | None = None,
                idempotency_key: str | None = None, respond_async: bool = False,
                **options: Any) -> AsyncSandbox:
        """Create a sandbox. Extra options use the server's exact JSON keys."""
        body = create_body(template_id, image, timeout, options)
        headers = _present(**{"Idempotency-Key": idempotency_key,
                              "Prefer": "respond-async" if respond_async else None})
        r = await self._http.request("POST", "/v2/sandboxes", json=body, headers=headers,
                                     retry=bool(idempotency_key))
        return AsyncSandbox(self, SandboxInfo.from_dict(json_body(r)))

    async def list(self, *, limit: int | None = None, next_token: str | None = None,
                   state: str | None = None, metadata: dict[str, str] | None = None,
                   template: str | None = None, order: str | None = None,
                   started_after: str | None = None, include_terminal: bool = False) -> Page[SandboxInfo]:
        # The server unescapes each filter again after parsing the nested query.
        filters = urlencode([(quote_plus(k), quote_plus(v)) for k, v in metadata.items()]) if metadata else None
        params = _present(limit=limit, nextToken=next_token, state=state, metadata=filters,
                          template=template, order=order, startedAfter=started_after,
                          includeTerminal="true" if include_terminal else None)
        r = await self._http.request("GET", "/v2/sandboxes", params=params)
        return sandbox_page(r)

    async def get(self, sandbox_id: str) -> SandboxInfo:
        return await self._get(sandbox_id)

    async def _get(self, sandbox_id: str, deadline: float | None = None) -> SandboxInfo:
        r = await self._http.request("GET", f"/v2/sandboxes/{segment(sandbox_id)}", deadline=deadline)
        return SandboxInfo.from_dict(json_body(r))

    async def wait_ready(self, sandbox_id: str, *, timeout: float = 60.0,
                         poll_interval: float = 0.5) -> SandboxInfo:
        """Poll for running without waking a suspended sandbox or obtaining credentials."""
        return await self._wait_ready(sandbox_id, ready_deadline(timeout, poll_interval), poll_interval)

    async def _wait_ready(self, sandbox_id: str, deadline: float, poll_interval: float) -> SandboxInfo:
        while True:
            info = await self._get(sandbox_id, deadline)
            delay = ready_delay(info, deadline, poll_interval)
            if delay is None:
                return info
            await asyncio.sleep(delay)

    async def connect(self, sandbox_id: str, *, timeout: int | None = None) -> AsyncSandbox:
        return AsyncSandbox(self, await self._connect_info(sandbox_id, timeout=timeout))

    async def _connect_info(self, sandbox_id: str, *, timeout: int | None = None,
                            deadline: float | None = None) -> SandboxInfo:
        r = await self._http.request("POST", f"/v2/sandboxes/{segment(sandbox_id)}/connect",
                                     json=_present(timeout=timeout), deadline=deadline)
        return SandboxInfo.from_dict(json_body(r))

    async def update_network(self, sandbox_id: str, *, allow_internet_access: bool | None = None,
                             allow_out: list[str] | None = None, deny_out: list[str] | None = None,
                             rules: dict[str, list[JSON]] | None = None, egress: JSON | None = None,
                             operation_id: str | None = None) -> None:
        """Replace the live policy. Omitted selectors and rules are cleared."""
        body = _present(allow_internet_access=allow_internet_access, allowOut=allow_out,
                        denyOut=deny_out, rules=rules, egress=egress)
        headers = _present(**{"X-CellGlen-Operation-ID": operation_id})
        await self._http.request("PUT", f"/sandboxes/{segment(sandbox_id)}/network", json=body, headers=headers)

    async def delete(self, sandbox_id: str) -> None:
        await self._http.request("DELETE", f"/v2/sandboxes/{segment(sandbox_id)}")

    async def batch(self, items: list[JSON], *, deterministic: JSON | None = None,
               idempotency_key: str | None = None, respond_async: bool = False) -> BatchResult:
        headers = _present(**{"Idempotency-Key": idempotency_key,
                              "Prefer": "respond-async" if respond_async else None})
        # An idempotency key protects creates, not rewinds in a mixed batch.
        r = await self._http.request("POST", "/v2/sandboxes/batch", headers=headers,
                                     json=_present(items=items, deterministic=deterministic))
        return BatchResult.from_dict(json_body(r))

    async def fork(self, sandbox_id: str, *, count: int = 1, timeout: int | None = None) -> list[SandboxInfo | JSON]:
        """Return each child descriptor or its per-item error object, in order."""
        r = await self._http.request("POST", f"/sandboxes/{segment(sandbox_id)}/fork",
                                     json=_present(count=count, timeout=timeout))
        return [SandboxInfo.from_dict(item["sandbox"]) if "sandbox" in item else item["error"]
                for item in json_body(r)]

    async def fork_step(self, sandbox_id: str, step: str, *, count: int = 1, concurrency: int | None = None,
                        rollback_on_error: bool | None = None, deterministic: JSON | None = None,
                        timeout: float | None = None) -> ForkStepResult:
        """Fork a named step. timeout limits the HTTP request, not the branch leases."""
        path = f"/v2/sandboxes/{segment(sandbox_id)}/checkpoints/step/fork"
        body = _present(step=step, count=count, concurrency=concurrency,
                        rollbackOnError=rollback_on_error, deterministic=deterministic)
        r = await self._http.request("POST", path, json=body, **_present(timeout=timeout))
        return ForkStepResult.from_dict(json_body(r))

    async def create_secret(self, name: str, value: str, *, metadata: dict[str, str] | None = None) -> Secret:
        body = _present(name=name, value=value, metadata=metadata)
        r = await self._http.request("POST", "/secrets", json=body)
        return Secret.from_dict(json_body(r))

    async def list_secrets(self, *, limit: int | None = None, next_token: str | None = None) -> Page[Secret]:
        r = await self._http.request("GET", "/secrets", params=_present(limit=limit, nextToken=next_token))
        return Page([Secret.from_dict(item) for item in json_body(r)], r.headers.get("X-Next-Token"))

    async def get_secret(self, secret_id: str) -> Secret:
        r = await self._http.request("GET", f"/secrets/{segment(secret_id)}")
        return Secret.from_dict(json_body(r))

    async def update_secret(self, secret_id: str, value: str, *, metadata: dict[str, str] | None = None) -> Secret:
        """Rotate by ID or name. Omit metadata to preserve it or pass {} to clear it."""
        r = await self._http.request("POST", f"/secrets/{segment(secret_id)}",
                                     json=_present(value=value, metadata=metadata))
        return Secret.from_dict(json_body(r))

    async def delete_secret(self, secret_id: str) -> None:
        await self._http.request("DELETE", f"/secrets/{segment(secret_id)}")

    async def create_volume(self, name: str, size_mib: int, *, volume_id: str | None = None,
                       filesystem: str | None = None, labels: dict[str, str] | None = None,
                       mount_path: str | None = None) -> Volume:
        body = _present(id=volume_id, sizeMiB=size_mib, name=name, filesystem=filesystem,
                        labels=labels, mountPath=mount_path)
        r = await self._http.request("POST", "/v2/volumes", json=body)
        return Volume.from_dict(json_body(r))

    async def list_volumes(self, *, limit: int | None = None, cursor: str | None = None,
                      state: str | None = None, labels: dict[str, str] | None = None) -> Page[Volume]:
        params = list(_present(limit=limit, cursor=cursor, state=state).items())
        if labels:
            params.extend(("label", f"{k}={v}") for k, v in labels.items())
        r = await self._http.request("GET", "/v2/volumes", params=params)
        body = json_body(r)
        return Page([Volume.from_dict(item) for item in body["volumes"] or ()], body.get("next_cursor"))

    async def get_volume(self, volume_id: str) -> Volume:
        r = await self._http.request("GET", f"/v2/volumes/{segment(volume_id)}")
        return Volume.from_dict(json_body(r))

    async def delete_volume(self, volume_id: str, *, expected_revision: int | None = None) -> None:
        await self._http.request("DELETE", f"/v2/volumes/{segment(volume_id)}",
                                 params=_present(expectedRevision=expected_revision))

    async def get_snapshot(self, snapshot_id: str) -> JSON:
        r = await self._http.request("GET", f"/v1/snapshots/{segment(snapshot_id)}")
        return json_body(r)

    async def delete_snapshot(self, snapshot_id: str) -> None:
        await self._http.request("DELETE", f"/v1/snapshots/{segment(snapshot_id)}")

    async def restore_snapshot(self, snapshot_id: str, *, timeout: int | None = None, **options: Any) -> AsyncSandbox:
        body = {**options, **_present(timeout=timeout)}
        r = await self._http.request("POST", f"/v1/snapshots/{segment(snapshot_id)}/restore", json=body)
        return AsyncSandbox(self, SandboxInfo.from_dict(json_body(r)))

    async def list_checkpoints(self, *, limit: int | None = None, cursor: str | None = None) -> Page[Checkpoint]:
        r = await self._http.request("GET", "/v1/checkpoints", params=_present(limit=limit, cursor=cursor))
        body = json_body(r)
        return Page([Checkpoint.from_dict(item) for item in body["items"] or ()], body.get("nextCursor"))

    async def get_checkpoint(self, checkpoint_id: str, manifest_sha256: str, *,
                        manifest_version: int | None = None, node_id: str | None = None) -> Checkpoint:
        r = await self._http.request("GET", f"/v1/checkpoints/{segment(checkpoint_id)}",
                                     params=_present(manifestSHA256=manifest_sha256,
                                                     manifestVersion=manifest_version, nodeID=node_id))
        return Checkpoint.from_dict({"manifestSHA256": manifest_sha256, **json_object(r)})

    async def delete_checkpoint(self, checkpoint_id: str) -> Checkpoint:
        r = await self._http.request("DELETE", f"/v1/checkpoints/{segment(checkpoint_id)}")
        return Checkpoint.from_dict(json_body(r))

    async def publish_checkpoint(self, snapshot_id: str, *, operation_id: str | None = None,
                            **continuation: Any) -> Checkpoint:
        body = {**continuation, **_present(operationID=operation_id)}
        r = await self._http.request("POST", f"/v1/snapshots/{segment(snapshot_id)}/publish", json=body)
        return Checkpoint.from_dict(checkpoint_result(r))

    async def plan_checkpoint(self, checkpoint_id: str, manifest_sha256: str, *, manifest_version: int | None = None,
                         node_id: str | None = None, template_id: str | None = None,
                         template_manifest_sha256: str | None = None) -> RestorePlan:
        body = _present(manifestSHA256=manifest_sha256, manifestVersion=manifest_version,
                        nodeID=node_id, templateID=template_id, templateManifestSHA256=template_manifest_sha256)
        r = await self._http.request("POST", f"/v1/checkpoints/{segment(checkpoint_id)}/plan", json=body, retry=True)
        return RestorePlan.from_dict(json_body(r))

    async def restore_checkpoint(self, checkpoint_id: str, manifest_sha256: str | None = None, *,
                            manifest_version: int | None = None, timeout: int | None = None,
                            node_id: str | None = None, template_id: str | None = None,
                            operation_id: str | None = None, min_fidelity: str | None = None,
                            allow_downgrade: bool | None = None, **options: Any) -> AsyncSandbox:
        body = {**options, **_present(manifestSHA256=manifest_sha256, manifestVersion=manifest_version,
                                     timeout=timeout, nodeID=node_id, templateID=template_id,
                                     operationID=operation_id, minFidelity=min_fidelity,
                                     allowDowngrade=allow_downgrade)}
        r = await self._http.request("POST", f"/v1/checkpoints/{segment(checkpoint_id)}/restore", json=body)
        return AsyncSandbox(self, SandboxInfo.from_dict(checkpoint_result(r)))

    async def list_templates(self, *, managed: bool = False) -> list[TemplateInfo]:
        r = await self._http.request("GET", "/v3/templates" if managed else "/v2/templates")
        return [TemplateInfo.from_dict(item) for item in json_body(r)]

    async def get_template(self, alias: str, *, managed: bool = False) -> TemplateInfo:
        """Resolve an alias, or look up a template ID when managed=True."""
        if managed:
            return await self.inspect_template(alias)
        r = await self._http.request("GET", f"/templates/aliases/{segment(alias)}")
        return TemplateInfo.from_dict(json_body(r))

    async def inspect_template(self, template_id: str) -> TemplateInfo:
        """Get catalog details and any available build provenance by template ID."""
        r = await self._http.request("GET", f"/v3/templates/{segment(template_id)}")
        return TemplateInfo.from_dict(json_body(r))

    async def create_template(self, **spec: Any) -> TemplateInfo:
        r = await self._http.request("POST", "/v3/templates", json=spec)
        return TemplateInfo.from_dict(json_body(r))

    async def trigger_template_build(self, template_id: str, build_id: str) -> TemplateInfo:
        """Deprecated acknowledgement; create_template already queues the build."""
        warn("trigger_template_build is deprecated; create_template already queues the build",
             DeprecationWarning, stacklevel=2)
        path = f"/v3/templates/{segment(template_id)}/builds/{segment(build_id)}"
        r = await self._http.request("POST", path)
        return TemplateInfo.from_dict(json_body(r))

    async def template_build_status(self, template_id: str, build_id: str, *, logs_offset: int | None = None) -> TemplateInfo:
        path = f"/v3/templates/{segment(template_id)}/builds/{segment(build_id)}/status"
        r = await self._http.request("GET", path, params=_present(logsOffset=logs_offset))
        return TemplateInfo.from_dict(json_body(r))

    async def delete_template(self, template_id: str) -> None:
        await self._http.request("DELETE", f"/v3/templates/{segment(template_id)}")

    async def port_token(self, sandbox_id: str, port: int, *, ttl_seconds: int | None = None) -> PortToken:
        path = f"/v2/sandboxes/{segment(sandbox_id)}/ports/{port:d}/token"
        r = await self._http.request("POST", path, json=_present(ttlSeconds=ttl_seconds))
        return PortToken.from_dict(json_body(r))

    async def logs(self, sandbox_id: str, *, limit: int | None = None, since: str | int | None = None) -> JSON:
        r = await self._http.request("GET", f"/v2/sandboxes/{segment(sandbox_id)}/logs",
                                     params=_present(limit=limit, since=since))
        return json_object(r)
