from __future__ import annotations

import time
from typing import Any
from urllib.parse import quote_plus, urlencode
from warnings import warn

import httpx

from ._http import HTTP, checkpoint_result, json_body, json_object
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
    Sandbox,
    create_body,
    ready_deadline,
    ready_delay,
    sandbox_page,
    segment,
)
from .sandbox import present as _present


class CellGlenClient:
    """Client for a CellGlen management origin and optional separate data origin."""

    def __init__(self, base_url: str, api_key: str, *, data_url: str | None = None,
                 timeout: float | httpx.Timeout = 60, max_retries: int = 2,
                 max_retry_delay: float = 5, transport: httpx.BaseTransport | None = None) -> None:
        self._http = HTTP(base_url, api_key, data_url=data_url, timeout=timeout,
                           max_retries=max_retries, max_retry_delay=max_retry_delay, transport=transport)

    def __enter__(self) -> CellGlenClient:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        self._http.client.close()

    def create(self, template_id: str | None = None, *, image: str | None = None, timeout: int | None = None,
                idempotency_key: str | None = None, respond_async: bool = False,
                **options: Any) -> Sandbox:
        """Create a sandbox. Extra options use the server's exact JSON keys."""
        body = create_body(template_id, image, timeout, options)
        headers = _present(**{"Idempotency-Key": idempotency_key,
                              "Prefer": "respond-async" if respond_async else None})
        r = self._http.request("POST", "/v2/sandboxes", json=body, headers=headers,
                                     retry=bool(idempotency_key))
        return Sandbox(self, SandboxInfo.from_dict(json_body(r)))

    def list(self, *, limit: int | None = None, next_token: str | None = None,
             state: str | None = None, metadata: dict[str, str] | None = None,
             template: str | None = None, order: str | None = None,
             started_after: str | None = None, include_terminal: bool = False) -> Page[SandboxInfo]:
        # The server unescapes each filter again after parsing the nested query.
        filters = urlencode([(quote_plus(k), quote_plus(v)) for k, v in metadata.items()]) if metadata else None
        params = _present(limit=limit, nextToken=next_token, state=state, metadata=filters,
                          template=template, order=order, startedAfter=started_after,
                          includeTerminal="true" if include_terminal else None)
        r = self._http.request("GET", "/v2/sandboxes", params=params)
        return sandbox_page(r)

    def get(self, sandbox_id: str) -> SandboxInfo:
        return self._get(sandbox_id)

    def _get(self, sandbox_id: str, deadline: float | None = None) -> SandboxInfo:
        r = self._http.request("GET", f"/v2/sandboxes/{segment(sandbox_id)}", deadline=deadline)
        return SandboxInfo.from_dict(json_body(r))

    def wait_ready(self, sandbox_id: str, *, timeout: float = 60.0, poll_interval: float = 0.5) -> SandboxInfo:
        """Poll for running without waking a suspended sandbox or obtaining credentials."""
        return self._wait_ready(sandbox_id, ready_deadline(timeout, poll_interval), poll_interval)

    def _wait_ready(self, sandbox_id: str, deadline: float, poll_interval: float) -> SandboxInfo:
        while True:
            info = self._get(sandbox_id, deadline)
            delay = ready_delay(info, deadline, poll_interval)
            if delay is None:
                return info
            time.sleep(delay)

    def connect(self, sandbox_id: str, *, timeout: int | None = None) -> Sandbox:
        return Sandbox(self, self._connect_info(sandbox_id, timeout=timeout))

    def _connect_info(self, sandbox_id: str, *, timeout: int | None = None,
                      deadline: float | None = None) -> SandboxInfo:
        r = self._http.request("POST", f"/v2/sandboxes/{segment(sandbox_id)}/connect",
                               json=_present(timeout=timeout), deadline=deadline)
        return SandboxInfo.from_dict(json_body(r))

    def update_network(self, sandbox_id: str, *, allow_internet_access: bool | None = None,
                       allow_out: list[str] | None = None, deny_out: list[str] | None = None,
                       rules: dict[str, list[JSON]] | None = None, egress: JSON | None = None,
                       operation_id: str | None = None) -> None:
        """Replace the live policy. Omitted selectors and rules are cleared."""
        body = _present(allow_internet_access=allow_internet_access, allowOut=allow_out,
                        denyOut=deny_out, rules=rules, egress=egress)
        headers = _present(**{"X-CellGlen-Operation-ID": operation_id})
        self._http.request("PUT", f"/sandboxes/{segment(sandbox_id)}/network", json=body, headers=headers)

    def delete(self, sandbox_id: str) -> None:
        self._http.request("DELETE", f"/v2/sandboxes/{segment(sandbox_id)}")

    def batch(self, items: list[JSON], *, deterministic: JSON | None = None,
               idempotency_key: str | None = None, respond_async: bool = False) -> BatchResult:
        headers = _present(**{"Idempotency-Key": idempotency_key,
                              "Prefer": "respond-async" if respond_async else None})
        # An idempotency key protects creates, not rewinds in a mixed batch.
        r = self._http.request("POST", "/v2/sandboxes/batch", headers=headers,
                                     json=_present(items=items, deterministic=deterministic))
        return BatchResult.from_dict(json_body(r))

    def fork(self, sandbox_id: str, *, count: int = 1, timeout: int | None = None) -> list[SandboxInfo | JSON]:
        """Return each child descriptor or its per-item error object, in order."""
        r = self._http.request("POST", f"/sandboxes/{segment(sandbox_id)}/fork",
                                     json=_present(count=count, timeout=timeout))
        return [SandboxInfo.from_dict(item["sandbox"]) if "sandbox" in item else item["error"]
                for item in json_body(r)]

    def fork_step(self, sandbox_id: str, step: str, *, count: int = 1, concurrency: int | None = None,
                  rollback_on_error: bool | None = None, deterministic: JSON | None = None,
                  timeout: float | None = None) -> ForkStepResult:
        """Fork a named step. timeout limits the HTTP request, not the branch leases."""
        path = f"/v2/sandboxes/{segment(sandbox_id)}/checkpoints/step/fork"
        body = _present(step=step, count=count, concurrency=concurrency,
                        rollbackOnError=rollback_on_error, deterministic=deterministic)
        r = self._http.request("POST", path, json=body, **_present(timeout=timeout))
        return ForkStepResult.from_dict(json_body(r))

    def create_secret(self, name: str, value: str, *, metadata: dict[str, str] | None = None) -> Secret:
        body = _present(name=name, value=value, metadata=metadata)
        r = self._http.request("POST", "/secrets", json=body)
        return Secret.from_dict(json_body(r))

    def list_secrets(self, *, limit: int | None = None, next_token: str | None = None) -> Page[Secret]:
        r = self._http.request("GET", "/secrets", params=_present(limit=limit, nextToken=next_token))
        return Page([Secret.from_dict(item) for item in json_body(r)], r.headers.get("X-Next-Token"))

    def get_secret(self, secret_id: str) -> Secret:
        r = self._http.request("GET", f"/secrets/{segment(secret_id)}")
        return Secret.from_dict(json_body(r))

    def update_secret(self, secret_id: str, value: str, *, metadata: dict[str, str] | None = None) -> Secret:
        """Rotate by ID or name. Omit metadata to preserve it or pass {} to clear it."""
        r = self._http.request("POST", f"/secrets/{segment(secret_id)}",
                               json=_present(value=value, metadata=metadata))
        return Secret.from_dict(json_body(r))

    def delete_secret(self, secret_id: str) -> None:
        self._http.request("DELETE", f"/secrets/{segment(secret_id)}")

    def create_volume(self, name: str, size_mib: int, *, volume_id: str | None = None,
                       filesystem: str | None = None, labels: dict[str, str] | None = None,
                       mount_path: str | None = None) -> Volume:
        body = _present(id=volume_id, sizeMiB=size_mib, name=name, filesystem=filesystem,
                        labels=labels, mountPath=mount_path)
        r = self._http.request("POST", "/v2/volumes", json=body)
        return Volume.from_dict(json_body(r))

    def list_volumes(self, *, limit: int | None = None, cursor: str | None = None,
                      state: str | None = None, labels: dict[str, str] | None = None) -> Page[Volume]:
        params = list(_present(limit=limit, cursor=cursor, state=state).items())
        if labels:
            params.extend(("label", f"{k}={v}") for k, v in labels.items())
        r = self._http.request("GET", "/v2/volumes", params=params)
        body = json_body(r)
        return Page([Volume.from_dict(item) for item in body["volumes"] or ()], body.get("next_cursor"))

    def get_volume(self, volume_id: str) -> Volume:
        r = self._http.request("GET", f"/v2/volumes/{segment(volume_id)}")
        return Volume.from_dict(json_body(r))

    def delete_volume(self, volume_id: str, *, expected_revision: int | None = None) -> None:
        self._http.request("DELETE", f"/v2/volumes/{segment(volume_id)}",
                                 params=_present(expectedRevision=expected_revision))

    def get_snapshot(self, snapshot_id: str) -> JSON:
        r = self._http.request("GET", f"/v1/snapshots/{segment(snapshot_id)}")
        return json_body(r)

    def delete_snapshot(self, snapshot_id: str) -> None:
        self._http.request("DELETE", f"/v1/snapshots/{segment(snapshot_id)}")

    def restore_snapshot(self, snapshot_id: str, *, timeout: int | None = None, **options: Any) -> Sandbox:
        body = {**options, **_present(timeout=timeout)}
        r = self._http.request("POST", f"/v1/snapshots/{segment(snapshot_id)}/restore", json=body)
        return Sandbox(self, SandboxInfo.from_dict(json_body(r)))

    def list_checkpoints(self, *, limit: int | None = None, cursor: str | None = None) -> Page[Checkpoint]:
        r = self._http.request("GET", "/v1/checkpoints", params=_present(limit=limit, cursor=cursor))
        body = json_body(r)
        return Page([Checkpoint.from_dict(item) for item in body["items"] or ()], body.get("nextCursor"))

    def get_checkpoint(self, checkpoint_id: str, manifest_sha256: str, *,
                        manifest_version: int | None = None, node_id: str | None = None) -> Checkpoint:
        r = self._http.request("GET", f"/v1/checkpoints/{segment(checkpoint_id)}",
                                     params=_present(manifestSHA256=manifest_sha256,
                                                     manifestVersion=manifest_version, nodeID=node_id))
        return Checkpoint.from_dict({"manifestSHA256": manifest_sha256, **json_object(r)})

    def delete_checkpoint(self, checkpoint_id: str) -> Checkpoint:
        r = self._http.request("DELETE", f"/v1/checkpoints/{segment(checkpoint_id)}")
        return Checkpoint.from_dict(json_body(r))

    def publish_checkpoint(self, snapshot_id: str, *, operation_id: str | None = None,
                            **continuation: Any) -> Checkpoint:
        body = {**continuation, **_present(operationID=operation_id)}
        r = self._http.request("POST", f"/v1/snapshots/{segment(snapshot_id)}/publish", json=body)
        return Checkpoint.from_dict(checkpoint_result(r))

    def plan_checkpoint(self, checkpoint_id: str, manifest_sha256: str, *, manifest_version: int | None = None,
                         node_id: str | None = None, template_id: str | None = None,
                         template_manifest_sha256: str | None = None) -> RestorePlan:
        body = _present(manifestSHA256=manifest_sha256, manifestVersion=manifest_version,
                        nodeID=node_id, templateID=template_id, templateManifestSHA256=template_manifest_sha256)
        r = self._http.request("POST", f"/v1/checkpoints/{segment(checkpoint_id)}/plan", json=body, retry=True)
        return RestorePlan.from_dict(json_body(r))

    def restore_checkpoint(self, checkpoint_id: str, manifest_sha256: str | None = None, *,
                            manifest_version: int | None = None, timeout: int | None = None,
                            node_id: str | None = None, template_id: str | None = None,
                            operation_id: str | None = None, min_fidelity: str | None = None,
                            allow_downgrade: bool | None = None, **options: Any) -> Sandbox:
        body = {**options, **_present(manifestSHA256=manifest_sha256, manifestVersion=manifest_version,
                                     timeout=timeout, nodeID=node_id, templateID=template_id,
                                     operationID=operation_id, minFidelity=min_fidelity,
                                     allowDowngrade=allow_downgrade)}
        r = self._http.request("POST", f"/v1/checkpoints/{segment(checkpoint_id)}/restore", json=body)
        return Sandbox(self, SandboxInfo.from_dict(checkpoint_result(r)))

    def list_templates(self, *, managed: bool = False) -> list[TemplateInfo]:
        r = self._http.request("GET", "/v3/templates" if managed else "/v2/templates")
        return [TemplateInfo.from_dict(item) for item in json_body(r)]

    def get_template(self, alias: str, *, managed: bool = False) -> TemplateInfo:
        """Resolve an alias, or look up a template ID when managed=True."""
        if managed:
            return self.inspect_template(alias)
        r = self._http.request("GET", f"/templates/aliases/{segment(alias)}")
        return TemplateInfo.from_dict(json_body(r))

    def inspect_template(self, template_id: str) -> TemplateInfo:
        """Get catalog details and any available build provenance by template ID."""
        r = self._http.request("GET", f"/v3/templates/{segment(template_id)}")
        return TemplateInfo.from_dict(json_body(r))

    def create_template(self, **spec: Any) -> TemplateInfo:
        r = self._http.request("POST", "/v3/templates", json=spec)
        return TemplateInfo.from_dict(json_body(r))

    def trigger_template_build(self, template_id: str, build_id: str) -> TemplateInfo:
        """Deprecated acknowledgement; create_template already queues the build."""
        warn("trigger_template_build is deprecated; create_template already queues the build",
             DeprecationWarning, stacklevel=2)
        path = f"/v3/templates/{segment(template_id)}/builds/{segment(build_id)}"
        r = self._http.request("POST", path)
        return TemplateInfo.from_dict(json_body(r))

    def template_build_status(self, template_id: str, build_id: str, *, logs_offset: int | None = None) -> TemplateInfo:
        path = f"/v3/templates/{segment(template_id)}/builds/{segment(build_id)}/status"
        r = self._http.request("GET", path, params=_present(logsOffset=logs_offset))
        return TemplateInfo.from_dict(json_body(r))

    def delete_template(self, template_id: str) -> None:
        self._http.request("DELETE", f"/v3/templates/{segment(template_id)}")

    def port_token(self, sandbox_id: str, port: int, *, ttl_seconds: int | None = None) -> PortToken:
        path = f"/v2/sandboxes/{segment(sandbox_id)}/ports/{port:d}/token"
        r = self._http.request("POST", path, json=_present(ttlSeconds=ttl_seconds))
        return PortToken.from_dict(json_body(r))

    def logs(self, sandbox_id: str, *, limit: int | None = None, since: str | int | None = None) -> JSON:
        r = self._http.request("GET", f"/v2/sandboxes/{segment(sandbox_id)}/logs",
                               params=_present(limit=limit, since=since))
        return json_object(r)
