from __future__ import annotations

from typing import Any
from urllib.parse import quote_plus, urlencode

import httpx

from ._http import HTTP, checkpoint_result, json_body, json_object
from .models import BatchResult, Checkpoint, JSON, Page, PortToken, RestorePlan, SandboxInfo, TemplateInfo, Volume
from .sandbox import Sandbox, present as _present, segment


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

    def create(self, template_id: str | None = None, *, timeout: int | None = None,
                idempotency_key: str | None = None, respond_async: bool = False,
                **options: Any) -> Sandbox:
        """Create a sandbox. Extra options use the server's exact JSON keys."""
        body = {**options, **_present(templateID=template_id, timeout=timeout)}
        headers = _present(**{"Idempotency-Key": idempotency_key,
                              "Prefer": "respond-async" if respond_async else None})
        r = self._http.request("POST", "/v2/sandboxes", json=body, headers=headers,
                                     retry=bool(idempotency_key))
        return Sandbox(self, SandboxInfo.from_dict(json_body(r)))

    def list(self, *, limit: int | None = None, next_token: str | None = None,
              state: str | None = None, metadata: dict[str, str] | None = None,
              template: str | None = None, order: str | None = None,
              started_after: str | None = None) -> Page[SandboxInfo]:
        # The server unescapes each filter again after parsing the nested query.
        filters = urlencode([(quote_plus(k), quote_plus(v)) for k, v in metadata.items()]) if metadata else None
        params = _present(limit=limit, nextToken=next_token, state=state, metadata=filters,
                          template=template, order=order, startedAfter=started_after)
        r = self._http.request("GET", "/v2/sandboxes", params=params)
        return Page([SandboxInfo.from_dict(item) for item in json_body(r)], r.headers.get("X-Next-Token"))

    def get(self, sandbox_id: str) -> SandboxInfo:
        r = self._http.request("GET", f"/v2/sandboxes/{segment(sandbox_id)}")
        return SandboxInfo.from_dict(json_body(r))

    def connect(self, sandbox_id: str, *, timeout: int | None = None) -> Sandbox:
        r = self._http.request("POST", f"/v2/sandboxes/{segment(sandbox_id)}/connect",
                                     json=_present(timeout=timeout))
        return Sandbox(self, SandboxInfo.from_dict(json_body(r)))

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

    def get_template(self, alias: str) -> TemplateInfo:
        r = self._http.request("GET", f"/templates/aliases/{segment(alias)}")
        return TemplateInfo.from_dict(json_body(r))

    def create_template(self, **spec: Any) -> TemplateInfo:
        r = self._http.request("POST", "/v3/templates", json=spec)
        return TemplateInfo.from_dict(json_body(r))

    def trigger_template_build(self, template_id: str, build_id: str) -> TemplateInfo:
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

    def logs(self, sandbox_id: str) -> Any:
        r = self._http.request("GET", f"/v2/sandboxes/{segment(sandbox_id)}/logs")
        return json_body(r)
