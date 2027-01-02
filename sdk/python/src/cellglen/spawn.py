"""Management operations scoped to the direct children of a spawn capability."""

from __future__ import annotations

import re
from typing import Any

import httpx

from ._http import AsyncHTTP, HTTP, json_body
from .models import JSON, Page, SandboxInfo
from .sandbox import present, sandbox_list_params, sandbox_page, segment

_SANDBOXES = "/v2/sandboxes"
# A snapshot execution ID has a seven-character route tag and a 128-bit base32 suffix.
_SNAPSHOT_ID = re.compile(r"p[a-z2-7]{7}-[a-z2-7]{25}[aeimquy4]")
_FRESH_OPTIONS = frozenset({
    "allowInternetAccess", "allow_internet_access", "cpuCount", "diskSizeMB", "egress", "envVars",
    "httpPorts", "memoryMB", "network", "nodeSelector", "qos", "storageMode", "subSpawn",
    "tcpPorts", "tolerations",
})


def _fresh_body(template_id: str | None, timeout: int | None, metadata: dict[str, str] | None,
                env_vars: dict[str, str] | None, sub_spawn: JSON | None, options: JSON) -> JSON:
    if template_id is not None and (not template_id or _SNAPSHOT_ID.fullmatch(template_id)):
        raise ValueError("Spawn create requires a fresh template, not a snapshot")
    if not _FRESH_OPTIONS.issuperset(options) or options.get("storageMode", "none") != "none":
        raise ValueError("Unsupported options for delegated fresh creation")
    network = options.get("network")
    if isinstance(network, dict) and "rules" in network:
        raise ValueError("Delegated fresh creation does not support network transforms")
    if (env_vars is not None and "envVars" in options) or (sub_spawn is not None and "subSpawn" in options):
        raise ValueError("Specify each delegated create option only once")
    options.update(present(templateID=template_id, timeout=timeout, metadata=metadata,
                           envVars=env_vars, subSpawn=sub_spawn))
    return options


class SpawnClient:
    """Create fresh children and manage only those owned by this capability."""

    def __init__(self, base_url: str, spawn_token: str, *, timeout: float | httpx.Timeout = 60,
                 max_retries: int = 2, max_retry_delay: float = 5,
                 transport: httpx.BaseTransport | None = None) -> None:
        self._http = HTTP(base_url, spawn_token=spawn_token, timeout=timeout, max_retries=max_retries,
                          max_retry_delay=max_retry_delay, transport=transport)

    def __enter__(self) -> SpawnClient:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        self._http.client.close()

    def create(self, template_id: str | None = None, *, timeout: int | None = None,
               metadata: dict[str, str] | None = None, env_vars: dict[str, str] | None = None,
               sub_spawn: JSON | None = None, idempotency_key: str | None = None, **options: Any) -> SandboxInfo:
        """Create synchronously from a permitted template; extra options use server JSON keys."""
        body = _fresh_body(template_id, timeout, metadata, env_vars, sub_spawn, options)
        response = self._http.request("POST", _SANDBOXES, json=body, retry=bool(idempotency_key),
                                      headers=present(**{"Idempotency-Key": idempotency_key}))
        return SandboxInfo.from_dict(json_body(response))

    def list(self, *, limit: int | None = None, next_token: str | None = None,
             state: str | None = None, metadata: dict[str, str] | None = None,
             template: str | None = None, order: str | None = None,
             started_after: str | None = None, include_terminal: bool = False) -> Page[SandboxInfo]:
        params = sandbox_list_params(limit=limit, next_token=next_token, state=state, metadata=metadata,
                                     template=template, order=order, started_after=started_after,
                                     include_terminal=include_terminal)
        return sandbox_page(self._http.request("GET", _SANDBOXES, params=params))

    def get(self, sandbox_id: str) -> SandboxInfo:
        response = self._http.request("GET", f"{_SANDBOXES}/{segment(sandbox_id)}")
        return SandboxInfo.from_dict(json_body(response))

    def delete(self, sandbox_id: str) -> None:
        self._http.request("DELETE", f"{_SANDBOXES}/{segment(sandbox_id)}")

    def set_timeout(self, sandbox_id: str, timeout: int, *, operation_id: str | None = None) -> None:
        """Set the child lease in seconds, subject to the parent's deadline."""
        self._http.request("POST", f"{_SANDBOXES}/{segment(sandbox_id)}/timeout", json={"timeout": timeout},
                           headers=present(**{"X-CellGlen-Operation-ID": operation_id}))


class AsyncSpawnClient:
    """Asynchronous client for the same delegated operations as SpawnClient."""

    def __init__(self, base_url: str, spawn_token: str, *, timeout: float | httpx.Timeout = 60,
                 max_retries: int = 2, max_retry_delay: float = 5,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._http = AsyncHTTP(base_url, spawn_token=spawn_token, timeout=timeout, max_retries=max_retries,
                               max_retry_delay=max_retry_delay, transport=transport)

    async def __aenter__(self) -> AsyncSpawnClient:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.client.aclose()

    async def create(self, template_id: str | None = None, *, timeout: int | None = None,
                     metadata: dict[str, str] | None = None, env_vars: dict[str, str] | None = None,
                     sub_spawn: JSON | None = None, idempotency_key: str | None = None,
                     **options: Any) -> SandboxInfo:
        """Create from a permitted template; awaiting the call still waits for server creation."""
        body = _fresh_body(template_id, timeout, metadata, env_vars, sub_spawn, options)
        response = await self._http.request("POST", _SANDBOXES, json=body, retry=bool(idempotency_key),
                                            headers=present(**{"Idempotency-Key": idempotency_key}))
        return SandboxInfo.from_dict(json_body(response))

    async def list(self, *, limit: int | None = None, next_token: str | None = None,
                   state: str | None = None, metadata: dict[str, str] | None = None,
                   template: str | None = None, order: str | None = None,
                   started_after: str | None = None, include_terminal: bool = False) -> Page[SandboxInfo]:
        params = sandbox_list_params(limit=limit, next_token=next_token, state=state, metadata=metadata,
                                     template=template, order=order, started_after=started_after,
                                     include_terminal=include_terminal)
        return sandbox_page(await self._http.request("GET", _SANDBOXES, params=params))

    async def get(self, sandbox_id: str) -> SandboxInfo:
        response = await self._http.request("GET", f"{_SANDBOXES}/{segment(sandbox_id)}")
        return SandboxInfo.from_dict(json_body(response))

    async def delete(self, sandbox_id: str) -> None:
        await self._http.request("DELETE", f"{_SANDBOXES}/{segment(sandbox_id)}")

    async def set_timeout(self, sandbox_id: str, timeout: int, *, operation_id: str | None = None) -> None:
        """Set the child lease in seconds, subject to the parent's deadline."""
        await self._http.request("POST", f"{_SANDBOXES}/{segment(sandbox_id)}/timeout", json={"timeout": timeout},
                                 headers=present(**{"X-CellGlen-Operation-ID": operation_id}))
