"""Sandbox operations, including streaming tar through the native guest daemon."""

from __future__ import annotations

import math
import time
from collections.abc import AsyncIterable, AsyncIterator, Iterable, Iterator, Sequence
from contextlib import aclosing, asynccontextmanager, closing, contextmanager
from dataclasses import replace
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, quote_plus, urlencode
from uuid import uuid4

import httpx

from ._http import AsyncHTTP, CellGlenError, HTTP, ProtocolError, fork_step_errors, json_body, remaining
from ._tar import TarDownload
from .models import (
    JSON,
    ExecResult,
    ForkStepResult,
    Page,
    PortToken,
    SandboxInfo,
    VolumeAttachment,
)

if TYPE_CHECKING:
    from .async_client import AsyncCellGlenClient
    from .client import CellGlenClient


def segment(value: str) -> str:
    if not value or value in (".", ".."):
        raise ValueError("An API identifier must not be empty or a dot segment")
    return quote(value, safe="")


def present(**kwargs: Any) -> JSON:
    return {key: value for key, value in kwargs.items() if value is not None}


def create_body(template_id: str | None, image: str | None, timeout: int | None, options: JSON) -> JSON:
    body = {**options, **present(templateID=template_id, image=image, timeout=timeout)}
    if body.get("templateID") is not None and body.get("image") is not None:
        raise ValueError("template_id and image are mutually exclusive")
    return body


def _exec_timeout(configured: httpx.Timeout, timeout_ms: int | None) -> httpx.Timeout:
    if timeout_ms is not None and timeout_ms > 0 and configured.read is not None:
        # Give envd time to report a timed-out command before the HTTP read expires.
        read = timeout_ms / 1000.0 + 5.0
        if read > configured.read:
            return httpx.Timeout(connect=configured.connect, read=read, write=configured.write, pool=configured.pool)
    return configured


def _process(argv: Sequence[str], cwd: str | None = None, envs: dict[str, str] | None = None) -> JSON:
    if isinstance(argv, (str, bytes)) or not argv or not argv[0]:
        raise ValueError("Pass a nonempty argument vector, not a shell command string")
    return present(cmd=argv[0], args=list(argv[1:]), cwd=cwd, envs=envs)


def sandbox_list_params(*, limit: int | None, next_token: str | None, state: str | None,
                        metadata: dict[str, str] | None, template: str | None, order: str | None,
                        started_after: str | None, include_terminal: bool) -> JSON:
    # The server unescapes each filter again after parsing the nested query.
    filters = urlencode([(quote_plus(k), quote_plus(v)) for k, v in metadata.items()]) if metadata else None
    return present(limit=limit, nextToken=next_token, state=state, metadata=filters,
                   template=template, order=order, startedAfter=started_after,
                   includeTerminal="true" if include_terminal else None)


def sandbox_page(response: httpx.Response) -> Page[SandboxInfo]:
    headers = response.headers
    nodes = headers.get("X-CellGlen-Unreachable-Nodes", "").split(",")
    return Page([SandboxInfo.from_dict(item) for item in json_body(response)], headers.get("X-Next-Token"),
                partial=headers.get("X-CellGlen-Partial", "").strip().lower() in ("true", "1"),
                unreachable_nodes=tuple(node.strip() for node in nodes if node.strip()))


def fork_step(http: HTTP, sandbox_id: str, step: str, *, count: int, concurrency: int | None,
              rollback_on_error: bool | None, deterministic: JSON | None, timeout: float | None,
              source_access_token: str | None = None) -> ForkStepResult:
    path = f"/v2/sandboxes/{segment(sandbox_id)}/checkpoints/step/fork"
    body = present(step=step, count=count, concurrency=concurrency,
                   rollbackOnError=rollback_on_error, deterministic=deterministic)
    with fork_step_errors(sandbox_id, step, count, source_access_token, rollback_on_error=rollback_on_error):
        response = http.request("POST", path, json=body, **present(timeout=timeout))
    return ForkStepResult.from_dict(json_body(response))


async def async_fork_step(http: AsyncHTTP, sandbox_id: str, step: str, *, count: int, concurrency: int | None,
                          rollback_on_error: bool | None, deterministic: JSON | None, timeout: float | None,
                          source_access_token: str | None = None) -> ForkStepResult:
    path = f"/v2/sandboxes/{segment(sandbox_id)}/checkpoints/step/fork"
    body = present(step=step, count=count, concurrency=concurrency,
                   rollbackOnError=rollback_on_error, deterministic=deterministic)
    with fork_step_errors(sandbox_id, step, count, source_access_token, rollback_on_error=rollback_on_error):
        response = await http.request("POST", path, json=body, **present(timeout=timeout))
    return ForkStepResult.from_dict(json_body(response))


def ready_deadline(timeout: float, poll_interval: float) -> float:
    if not math.isfinite(timeout) or not math.isfinite(poll_interval) or poll_interval < 0:
        raise ValueError("Expected a finite timeout and a finite, non-negative poll interval")
    return time.monotonic() + timeout


def ready_delay(info: SandboxInfo, deadline: float, poll_interval: float) -> float | None:
    if info.state == "running":
        return None
    if info.state in ("queued", "starting"):
        return min(poll_interval, remaining(deadline))
    if not info.state:
        raise ProtocolError("Missing sandbox state while waiting for readiness")
    state = info.cellglen_state or info.state
    message = f"Sandbox {info.sandbox_id} is {state}"
    detail = info.failure_reason or info.error or info.error_code
    if detail:
        message += f": {detail}"
    raise CellGlenError(message, error_code=info.error_code)


class _Sandbox:
    def __init__(self, info: SandboxInfo) -> None:
        self.info = info
        self._access_token = info.envd_access_token
        self._traffic_access_token = info.traffic_access_token

    @property
    def id(self) -> str:
        return self.info.sandbox_id

    @property
    def _path(self) -> str:
        return f"/v2/sandboxes/{segment(self.id)}"

    def _update(self, info: SandboxInfo) -> SandboxInfo:
        self.info = info
        if info.envd_access_token is not None:
            self._access_token = info.envd_access_token
            self._traffic_access_token = info.traffic_access_token
        return info

    def _headers(self, port: int = 49983, token: str | None = None) -> dict[str, str]:
        if token is None:
            token = self._access_token
        if not token:
            raise CellGlenError("Sandbox has no guest access token; connect first")
        return {"E2b-Sandbox-Id": self.id, "E2b-Sandbox-Port": str(port), "X-Access-Token": token}

    def _pull_options(self, path: str, username: str | None, gzip: bool) -> JSON:
        if not path:
            raise ValueError("A remote path is required")
        headers = {**self._headers(), "Accept-Encoding": "gzip" if gzip else "identity"}
        return {"data": True, "headers": headers, "params": present(path=path, username=username, format="tar")}

    def _ready(self, info: SandboxInfo, connected: SandboxInfo | None) -> SandboxInfo:
        # Keep the ready observation's metadata, but restore the credentials
        # together so a rotated master never pairs with an old traffic token.
        if not info.envd_access_token:
            token = connected.envd_access_token if connected else self._access_token
            if not token:
                raise ProtocolError("Missing guest access token after connect")
            traffic = connected.traffic_access_token if connected else self._traffic_access_token
            info = replace(info, envd_access_token=token, traffic_access_token=traffic)
        return self._update(info)


class Sandbox(_Sandbox):
    """An existing sandbox, with guest and management calls on its client."""

    def __init__(self, client: CellGlenClient, info: SandboxInfo) -> None:
        super().__init__(info)
        self._client = client
        self._http = client._http

    def refresh(self) -> SandboxInfo:
        return self._update(self._client.get(self.id))

    def wait_ready(self, *, timeout: float = 60.0, poll_interval: float = 0.5) -> SandboxInfo:
        """Wait for startup and refresh this handle without losing its admission token."""
        deadline = ready_deadline(timeout, poll_interval)
        info = self._client._wait_ready(self.id, deadline, poll_interval)
        connected = None
        if not (info.envd_access_token or self._access_token):
            connected = self._client._connect_info(self.id, deadline=deadline)
        return self._ready(info, connected)

    def update_network(self, *, allow_internet_access: bool | None = None,
                       allow_out: list[str] | None = None, deny_out: list[str] | None = None,
                       rules: dict[str, list[JSON]] | None = None, egress: JSON | None = None,
                       operation_id: str | None = None) -> None:
        """Replace the live policy. Omitted selectors and rules are cleared."""
        self._client.update_network(self.id, allow_internet_access=allow_internet_access,
                                    allow_out=allow_out, deny_out=deny_out, rules=rules,
                                    egress=egress, operation_id=operation_id)

    def delete(self) -> None:
        self._client.delete(self.id)

    def pause(self, *, operation_id: str | None = None) -> None:
        headers = present(**{"X-CellGlen-Operation-ID": operation_id})
        self._http.request("POST", f"/sandboxes/{segment(self.id)}/pause", headers=headers)

    def hibernate(self, *, remote: bool = False, operation_id: str | None = None) -> SandboxInfo:
        body = {"level": "remote" if remote else "hibernate", "operationID": operation_id or uuid4().hex}
        r = self._http.request("POST", f"/v1/sandboxes/{segment(self.id)}/suspend", json=body)
        return self._update(SandboxInfo.from_dict(json_body(r)))

    def resume(self, *, operation_id: str | None = None) -> SandboxInfo:
        body = {"operationID": operation_id or uuid4().hex}
        r = self._http.request("POST", f"/v1/sandboxes/{segment(self.id)}/resume", json=body)
        return self._update(SandboxInfo.from_dict(json_body(r)))

    def snapshot(self) -> JSON:
        r = self._http.request("POST", f"/v1/sandboxes/{segment(self.id)}/snapshots")
        return json_body(r)

    def step(self, name: str, *, overwrite: bool = False) -> JSON:
        r = self._http.request("POST", f"{self._path}/checkpoints/step", json={"step": name, "overwrite": overwrite})
        return json_body(r)

    def fork_step(self, step: str, *, count: int = 1, concurrency: int | None = None,
                  rollback_on_error: bool | None = None, deterministic: JSON | None = None,
                  timeout: float | None = None) -> ForkStepResult:
        return fork_step(self._http, self.id, step, count=count, concurrency=concurrency,
                         rollback_on_error=rollback_on_error, deterministic=deterministic,
                         timeout=timeout, source_access_token=self._access_token)

    def list_steps(self) -> JSON:
        r = self._http.request("GET", f"{self._path}/checkpoints/steps")
        return json_body(r)

    def rewind(self, step: str) -> JSON:
        r = self._http.request("POST", f"{self._path}/rewind", json={"step": step})
        return json_body(r)

    def port_token(self, port: int, *, ttl_seconds: int | None = None) -> PortToken:
        return self._client.port_token(self.id, port, ttl_seconds=ttl_seconds)

    def connect_port(self, port: int, path: str = "/", *, method: str = "GET",
                      token: PortToken | None = None, content: bytes | None = None) -> httpx.Response:
        """Make an HTTP preview request via the data gateway using a scoped token."""
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("Expected an absolute path on the sandbox application port")
        if token is None:
            token = self.port_token(port)
        if token.port != port:
            raise ValueError("Preview token was issued for a different port")
        return self._http.request(method, path, data=True, headers=self._headers(port, token.token),
                                  content=content, retry=False, accept_redirects=True, follow_redirects=False)

    def logs(self, *, limit: int | None = None, since: str | int | None = None) -> JSON:
        return self._client.logs(self.id, limit=limit, since=since)

    def attach_volume(self, volume_id: str, *, mount_path: str | None = None,
                       read_only: bool = False) -> VolumeAttachment:
        body = present(volumeID=volume_id, mountPath=mount_path, readOnly=read_only)
        r = self._http.request("POST", f"{self._path}/volumes/attach", json=body)
        return VolumeAttachment.from_dict(json_body(r))

    def detach_volume(self, volume_id: str) -> None:
        self._http.request("POST", f"{self._path}/volumes/detach", json={"volumeID": volume_id})

    def list_volumes(self) -> list[VolumeAttachment]:
        r = self._http.request("GET", f"{self._path}/volumes")
        return [VolumeAttachment.from_dict(item) for item in json_body(r)["volumes"]]

    def exec(self, argv: Sequence[str], *, cwd: str | None = None, envs: dict[str, str] | None = None,
               username: str | None = None, timeout_ms: int | None = None,
               max_stdout_bytes: int | None = None, max_stderr_bytes: int | None = None) -> ExecResult:
        body = present(process=_process(argv, cwd, envs), timeoutMs=timeout_ms,
                       maxStdoutBytes=max_stdout_bytes, maxStderrBytes=max_stderr_bytes)
        r = self._http.request("POST", "/exec", data=True, headers=self._headers(),
                               params=present(username=username), json=body,
                               timeout=_exec_timeout(self._http.client.timeout, timeout_ms))
        return ExecResult.from_dict(json_body(r))

    def get_file(self, path: str, *, username: str | None = None) -> bytes:
        r = self._http.request("GET", "/files", data=True, headers=self._headers(),
                                     params=present(path=path, username=username))
        return r.content

    def put_file(self, path: str, content: bytes | Iterable[bytes], *, username: str | None = None) -> list[JSON]:
        headers = {**self._headers(), "Content-Type": "application/octet-stream"}
        r = self._http.request("POST", "/files", data=True, headers=headers, content=content,
                                     params=present(path=path, username=username))
        return json_body(r)

    def push(self, path: str, archive: bytes | Iterable[bytes], *, username: str | None = None,
               gzip: bool = False) -> list[JSON]:
        """Stream a tar archive to envd; envd extracts it at the remote path."""
        headers = {**self._headers(), "Content-Type": "application/x-tar"}
        if gzip:
            headers["Content-Encoding"] = "gzip"
        r = self._http.request("POST", "/files", data=True, headers=headers, content=archive,
                                     params=present(path=path, username=username, extract="tar"))
        return json_body(r)

    @contextmanager
    def pull(self, path: str, *, username: str | None = None, gzip: bool = False) -> Iterator[Iterator[bytes]]:
        """Stream the directory's contents as tar. gzip compresses only the HTTP transfer."""
        with (
            self._http.stream("GET", "/files", **self._pull_options(path, username, gzip)) as response,
            closing(TarDownload(response).chunks()) as chunks,
        ):
            yield chunks


class AsyncSandbox(_Sandbox):
    """An existing sandbox, with guest and management calls on its client."""

    def __init__(self, client: AsyncCellGlenClient, info: SandboxInfo) -> None:
        super().__init__(info)
        self._client = client
        self._http = client._http

    async def refresh(self) -> SandboxInfo:
        return self._update(await self._client.get(self.id))

    async def wait_ready(self, *, timeout: float = 60.0, poll_interval: float = 0.5) -> SandboxInfo:
        """Wait for startup and refresh this handle without losing its admission token."""
        deadline = ready_deadline(timeout, poll_interval)
        info = await self._client._wait_ready(self.id, deadline, poll_interval)
        connected = None
        if not (info.envd_access_token or self._access_token):
            connected = await self._client._connect_info(self.id, deadline=deadline)
        return self._ready(info, connected)

    async def update_network(self, *, allow_internet_access: bool | None = None,
                             allow_out: list[str] | None = None, deny_out: list[str] | None = None,
                             rules: dict[str, list[JSON]] | None = None, egress: JSON | None = None,
                             operation_id: str | None = None) -> None:
        """Replace the live policy. Omitted selectors and rules are cleared."""
        await self._client.update_network(self.id, allow_internet_access=allow_internet_access,
                                          allow_out=allow_out, deny_out=deny_out, rules=rules,
                                          egress=egress, operation_id=operation_id)

    async def delete(self) -> None:
        await self._client.delete(self.id)

    async def pause(self, *, operation_id: str | None = None) -> None:
        headers = present(**{"X-CellGlen-Operation-ID": operation_id})
        await self._http.request("POST", f"/sandboxes/{segment(self.id)}/pause", headers=headers)

    async def hibernate(self, *, remote: bool = False, operation_id: str | None = None) -> SandboxInfo:
        body = {"level": "remote" if remote else "hibernate", "operationID": operation_id or uuid4().hex}
        r = await self._http.request("POST", f"/v1/sandboxes/{segment(self.id)}/suspend", json=body)
        return self._update(SandboxInfo.from_dict(json_body(r)))

    async def resume(self, *, operation_id: str | None = None) -> SandboxInfo:
        body = {"operationID": operation_id or uuid4().hex}
        r = await self._http.request("POST", f"/v1/sandboxes/{segment(self.id)}/resume", json=body)
        return self._update(SandboxInfo.from_dict(json_body(r)))

    async def snapshot(self) -> JSON:
        r = await self._http.request("POST", f"/v1/sandboxes/{segment(self.id)}/snapshots")
        return json_body(r)

    async def step(self, name: str, *, overwrite: bool = False) -> JSON:
        r = await self._http.request("POST", f"{self._path}/checkpoints/step", json={"step": name, "overwrite": overwrite})
        return json_body(r)

    async def fork_step(self, step: str, *, count: int = 1, concurrency: int | None = None,
                        rollback_on_error: bool | None = None, deterministic: JSON | None = None,
                        timeout: float | None = None) -> ForkStepResult:
        return await async_fork_step(self._http, self.id, step, count=count, concurrency=concurrency,
                                     rollback_on_error=rollback_on_error, deterministic=deterministic,
                                     timeout=timeout, source_access_token=self._access_token)

    async def list_steps(self) -> JSON:
        r = await self._http.request("GET", f"{self._path}/checkpoints/steps")
        return json_body(r)

    async def rewind(self, step: str) -> JSON:
        r = await self._http.request("POST", f"{self._path}/rewind", json={"step": step})
        return json_body(r)

    async def port_token(self, port: int, *, ttl_seconds: int | None = None) -> PortToken:
        return await self._client.port_token(self.id, port, ttl_seconds=ttl_seconds)

    async def connect_port(self, port: int, path: str = "/", *, method: str = "GET",
                      token: PortToken | None = None, content: bytes | None = None) -> httpx.Response:
        """Make an HTTP preview request via the data gateway using a scoped token."""
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("Expected an absolute path on the sandbox application port")
        if token is None:
            token = await self.port_token(port)
        if token.port != port:
            raise ValueError("Preview token was issued for a different port")
        return await self._http.request(method, path, data=True, headers=self._headers(port, token.token),
                                        content=content, retry=False, accept_redirects=True, follow_redirects=False)

    async def logs(self, *, limit: int | None = None, since: str | int | None = None) -> JSON:
        return await self._client.logs(self.id, limit=limit, since=since)

    async def attach_volume(self, volume_id: str, *, mount_path: str | None = None,
                       read_only: bool = False) -> VolumeAttachment:
        body = present(volumeID=volume_id, mountPath=mount_path, readOnly=read_only)
        r = await self._http.request("POST", f"{self._path}/volumes/attach", json=body)
        return VolumeAttachment.from_dict(json_body(r))

    async def detach_volume(self, volume_id: str) -> None:
        await self._http.request("POST", f"{self._path}/volumes/detach", json={"volumeID": volume_id})

    async def list_volumes(self) -> list[VolumeAttachment]:
        r = await self._http.request("GET", f"{self._path}/volumes")
        return [VolumeAttachment.from_dict(item) for item in json_body(r)["volumes"]]

    async def exec(self, argv: Sequence[str], *, cwd: str | None = None, envs: dict[str, str] | None = None,
               username: str | None = None, timeout_ms: int | None = None,
               max_stdout_bytes: int | None = None, max_stderr_bytes: int | None = None) -> ExecResult:
        body = present(process=_process(argv, cwd, envs), timeoutMs=timeout_ms,
                       maxStdoutBytes=max_stdout_bytes, maxStderrBytes=max_stderr_bytes)
        r = await self._http.request("POST", "/exec", data=True, headers=self._headers(),
                                     params=present(username=username), json=body,
                                     timeout=_exec_timeout(self._http.client.timeout, timeout_ms))
        return ExecResult.from_dict(json_body(r))

    async def get_file(self, path: str, *, username: str | None = None) -> bytes:
        r = await self._http.request("GET", "/files", data=True, headers=self._headers(),
                                     params=present(path=path, username=username))
        return r.content

    async def put_file(self, path: str, content: bytes | AsyncIterable[bytes], *, username: str | None = None) -> list[JSON]:
        headers = {**self._headers(), "Content-Type": "application/octet-stream"}
        r = await self._http.request("POST", "/files", data=True, headers=headers, content=content,
                                     params=present(path=path, username=username))
        return json_body(r)

    async def push(self, path: str, archive: bytes | AsyncIterable[bytes], *, username: str | None = None,
               gzip: bool = False) -> list[JSON]:
        """Stream a tar archive to envd; envd extracts it at the remote path."""
        headers = {**self._headers(), "Content-Type": "application/x-tar"}
        if gzip:
            headers["Content-Encoding"] = "gzip"
        r = await self._http.request("POST", "/files", data=True, headers=headers, content=archive,
                                     params=present(path=path, username=username, extract="tar"))
        return json_body(r)

    @asynccontextmanager
    async def pull(self, path: str, *, username: str | None = None,
                   gzip: bool = False) -> AsyncIterator[AsyncIterator[bytes]]:
        """Stream the directory's contents as tar. gzip compresses only the HTTP transfer."""
        async with (
            self._http.stream("GET", "/files", **self._pull_options(path, username, gzip)) as response,
            aclosing(TarDownload(response).achunks()) as chunks,
        ):
            yield chunks
