"""Sandbox operations, including streaming tar through the native guest daemon."""

from __future__ import annotations

import json
import posixpath
import struct
from base64 import b64decode
from collections.abc import AsyncIterable, AsyncIterator, Iterable, Iterator, Sequence
from contextlib import asynccontextmanager, contextmanager, suppress
from typing import TYPE_CHECKING, Any
from urllib.parse import quote
from uuid import uuid4

import httpx

from ._http import CellGlenError, ProtocolError, json_body
from .models import ExecResult, JSON, PortToken, SandboxInfo, VolumeAttachment

if TYPE_CHECKING:
    from .async_client import AsyncCellGlenClient
    from .client import CellGlenClient


def segment(value: str) -> str:
    if not value or value in (".", ".."):
        raise ValueError("An API identifier must not be empty or a dot segment")
    return quote(value, safe="")


def present(**kwargs: Any) -> JSON:
    return {key: value for key, value in kwargs.items() if value is not None}


def _process(argv: Sequence[str], cwd: str | None = None, envs: dict[str, str] | None = None) -> JSON:
    if isinstance(argv, (str, bytes)) or not argv or not argv[0]:
        raise ValueError("Pass a nonempty argument vector, not a shell command string")
    return present(cmd=argv[0], args=list(argv[1:]), cwd=cwd, envs=envs)


def _tar_request(path: str, tag: str) -> bytes:
    if not path:
        raise ValueError("A remote path is required")
    if path == "~" or path.startswith("~/"):
        raise ValueError("pull() does not expand '~'; use a guest-relative or absolute path")
    parent, name = posixpath.split(path.rstrip("/") or "/")
    argv = ("tar", "-cf", "-", "-C", parent or ".", "--", name or ".")
    body = json.dumps({"process": _process(argv), "stdin": False, "tag": tag}).encode()
    return struct.pack("!BI", 0, len(body)) + body


class _TarStream:
    """Decode bounded Connect envelopes; never retain the full guest archive."""

    def __init__(self) -> None:
        self.buffer = bytearray()
        self.process_ended = False
        self.stream_ended = False

    def feed(self, chunk: bytes) -> Iterator[bytes]:
        self.buffer.extend(chunk)
        offset = 0
        while len(self.buffer) - offset >= 5:
            flags, size = struct.unpack_from("!BI", self.buffer, offset)
            if flags not in (0, 2) or size > 4 * 1024 * 1024 or self.stream_ended:
                raise ProtocolError("Invalid tar command Connect envelope")
            end = offset + 5 + size
            if end > len(self.buffer):
                break
            try:
                frame = json.loads(self.buffer[offset + 5:end])
                offset = end
                if flags == 2:
                    self.stream_ended = True
                    if error := frame.get("error"):
                        message, code = error.get("message"), error.get("code")
                        raise CellGlenError(
                            message if isinstance(message, str) else "Tar command failed",
                            error_code=code if isinstance(code, str) else None,
                        )
                    continue
                event = frame["event"]
                if data := event.get("data"):
                    if self.process_ended:
                        raise ProtocolError("Received tar output after process exit")
                    if stdout := data.get("stdout"):
                        yield b64decode(stdout, validate=True)
                if result := event.get("end"):
                    exited, code, error = result.get("exited"), result.get("exitCode", 0), result.get("error")
                    self.process_ended = True
                    if not exited or code != 0 or error:
                        raise CellGlenError(f"Guest tar command failed ({code})")
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise ProtocolError("Invalid tar command Connect payload") from exc
        del self.buffer[:offset]

    def finish(self) -> None:
        if self.buffer or not self.process_ended or not self.stream_ended:
            raise ProtocolError("Tar command stream ended without successful completion")


class _Sandbox:
    def __init__(self, info: SandboxInfo) -> None:
        self.info = info
        self._access_token = info.envd_access_token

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
        return info

    def _headers(self, port: int = 49983, token: str | None = None) -> dict[str, str]:
        if token is None:
            token = self._access_token
        if not token:
            raise CellGlenError("Sandbox has no guest access token; connect first")
        return {"E2b-Sandbox-Id": self.id, "E2b-Sandbox-Port": str(port), "X-Access-Token": token}

    def _tar_options(self, path: str, username: str | None, tag: str) -> JSON:
        return dict(data=True, content=_tar_request(path, tag), auth=_auth(username), headers={
            **self._headers(), "Content-Type": "application/connect+json", "Connect-Protocol-Version": "1",
        })

    def _tar_cancel_options(self, username: str | None, tag: str) -> JSON:
        return dict(data=True, auth=_auth(username), headers=self._headers(),
                    json={"process": {"tag": tag}, "signal": "SIGNAL_SIGKILL"})


def _auth(username: str | None) -> httpx.BasicAuth | None:
    return None if username is None else httpx.BasicAuth(username, "")


class Sandbox(_Sandbox):
    """An existing sandbox, with guest and management calls on its client."""

    def __init__(self, client: CellGlenClient, info: SandboxInfo) -> None:
        super().__init__(info)
        self._client = client
        self._http = client._http

    def refresh(self) -> SandboxInfo:
        return self._update(self._client.get(self.id))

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

    def logs(self) -> Any:
        return self._client.logs(self.id)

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
                                     params=present(username=username), json=body)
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
    def pull(self, path: str, *, username: str | None = None) -> Iterator[Iterator[bytes]]:
        """Stream a tar archive from guest tar stdout; consume it inside the context."""
        tag = f"cellglen-pull-{uuid4().hex}"
        options = self._tar_options(path, username, tag)
        decoder = _TarStream()
        try:
            with self._http.stream("POST", "/process.Process/Start", **options) as r:
                yield _tar_chunks(r, decoder)
        finally:
            if not decoder.process_ended:
                with suppress(CellGlenError):
                    self._http.request("POST", "/process.Process/SendSignal", **self._tar_cancel_options(username, tag))


class AsyncSandbox(_Sandbox):
    """An existing sandbox, with guest and management calls on its client."""

    def __init__(self, client: AsyncCellGlenClient, info: SandboxInfo) -> None:
        super().__init__(info)
        self._client = client
        self._http = client._http

    async def refresh(self) -> SandboxInfo:
        return self._update(await self._client.get(self.id))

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

    async def logs(self) -> Any:
        return await self._client.logs(self.id)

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
                                     params=present(username=username), json=body)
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
    async def pull(self, path: str, *, username: str | None = None) -> AsyncIterator[AsyncIterator[bytes]]:
        """Stream a tar archive from guest tar stdout; consume it inside the context."""
        tag = f"cellglen-pull-{uuid4().hex}"
        options = self._tar_options(path, username, tag)
        decoder = _TarStream()
        try:
            async with self._http.stream("POST", "/process.Process/Start", **options) as r:
                yield _atar_chunks(r, decoder)
        finally:
            if not decoder.process_ended:
                with suppress(CellGlenError):
                    await self._http.request("POST", "/process.Process/SendSignal", **self._tar_cancel_options(username, tag))


def _tar_chunks(response: httpx.Response, decoder: _TarStream) -> Iterator[bytes]:
    for chunk in response.iter_bytes():
        yield from decoder.feed(chunk)
    decoder.finish()


async def _atar_chunks(response: httpx.Response, decoder: _TarStream) -> AsyncIterator[bytes]:
    async for chunk in response.aiter_bytes():
        for payload in decoder.feed(chunk):
            yield payload
    decoder.finish()
