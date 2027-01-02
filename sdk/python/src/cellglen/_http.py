"""HTTP lifetime, bounded retries, and error translation for both clients."""

from __future__ import annotations

import asyncio
import math
import re
import time
from contextlib import AsyncExitStack, ExitStack, asynccontextmanager, contextmanager
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Iterator
from urllib.parse import unquote

import httpx


class CellGlenError(Exception):
    """HTTP failures retain the response body separately from the printable message."""

    def __init__(self, message: str, *, status_code: int | None = None,
                 error_code: str | None = None, hint: str | None = None, body: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.hint = hint
        self.body = body


class TransportError(CellGlenError):
    pass


class ProtocolError(CellGlenError):
    pass


class HTTPError(CellGlenError):
    """An HTTP failure with the original response, when available."""

    def __init__(self, message: str, *, status_code: int | None = None,
                 error_code: str | None = None, hint: str | None = None,
                 response: httpx.Response | None = None, body: Any = None) -> None:
        super().__init__(message, status_code=status_code, error_code=error_code, hint=hint, body=body)
        self.response = response


class PartialForkError(HTTPError):
    """A step fork could not roll back every branch; these sandboxes remain live."""

    def __init__(self, error: HTTPError, survivors: list[str]) -> None:
        super().__init__("Step fork rollback left live sandboxes", status_code=error.status_code,
                         error_code=error.error_code, hint=error.hint, response=error.response, body=error.body)
        self.survivors: list[str] = survivors


class BadRequestError(HTTPError):
    pass


class AuthenticationError(HTTPError):
    pass


class NotFoundError(HTTPError):
    pass


class ConflictError(HTTPError):
    pass


class GoneError(HTTPError):
    pass


class RateLimitError(HTTPError):
    pass


class UnsupportedError(HTTPError):
    pass


class UnavailableError(HTTPError):
    pass


class PendingOperation(CellGlenError):
    """Checkpoint operation was accepted; its outcome is not yet known."""

    def __init__(self, continuation: dict[str, Any]) -> None:
        super().__init__("Checkpoint operation accepted; retry with its saved continuation", status_code=202)
        self.continuation = continuation


_ERRORS = {
    400: BadRequestError, 401: AuthenticationError, 403: AuthenticationError,
    404: NotFoundError, 409: ConflictError, 410: GoneError, 429: RateLimitError,
    501: UnsupportedError, 503: UnavailableError,
}


def _http_error(response: httpx.Response) -> HTTPError:
    try:
        body = response.json()
    except ValueError:
        body = response.content
    data = body if isinstance(body, dict) else {}
    status = response.status_code
    code = data.get("error_code", data.get("code"))
    hint = data.get("hint")
    message = data.get("message")
    return _ERRORS.get(status, HTTPError)(
        message if isinstance(message, str) else f"HTTP {status} {response.reason_phrase}",
        status_code=status, error_code=code if isinstance(code, str) else None,
        hint=hint if isinstance(hint, str) else None, response=response, body=body,
    )


_FORK_SPAWN_ERRORS = ("spawn_failed", "cancelled", "rewind_volumes_attached", "identity_mismatch")


def _fork_survivors(error: HTTPError, sandbox_id: str, step: str, count: int,
                    source_access_token: str | None) -> list[str] | None:
    body = error.body
    if error.status_code != 500 or not isinstance(body, dict) or body.get("sourceSandboxID") != sandbox_id:
        return None
    branches = body.get("branches")
    created, failed = body.get("created"), body.get("failed")
    if (body.get("step", "") not in ("", step) or not isinstance(body.get("artifactRef", ""), str)
            or type(created) is not int or created <= 0 or type(failed) is not int or failed <= 0
            or not isinstance(branches, list) or len(branches) != count):
        return None
    survivors: dict[str, None] = {}
    indexes: set[int] = set()
    failed_spawns = 0
    rollback_failed = False
    for branch in branches:
        if not isinstance(branch, dict):
            return None
        index = branch.get("branch")
        if type(index) is not int or not 0 <= index < count or index in indexes:
            return None
        indexes.add(index)
        rolled_back = branch.get("rolledBack", False)
        child, token = branch.get("sandboxID", ""), branch.get("accessToken", "")
        outcome = branch.get("error", "")
        if (type(rolled_back) is not bool or not isinstance(child, str) or not isinstance(token, str)
                or not isinstance(outcome, str)):
            return None
        if rolled_back:
            if child or token or outcome:
                return None
            continue
        if not child:
            if token or outcome not in _FORK_SPAWN_ERRORS:
                return None
            # The server counts failed and skipped spawns, not failed rollbacks.
            failed_spawns += 1
            continue
        if (outcome not in ("", "rollback_failed") or child == sandbox_id or child in survivors
                or any(char.isspace() for char in child) or (source_access_token and token == source_access_token)):
            return None
        survivors[child] = None
        rollback_failed |= outcome == "rollback_failed"
    if rollback_failed and len(survivors) == created and failed_spawns == failed:
        return list(survivors)
    return None


@contextmanager
def fork_step_errors(sandbox_id: str, step: str, count: int, source_access_token: str | None, *,
                     rollback_on_error: bool | None) -> Iterator[None]:
    try:
        yield
    except HTTPError as error:
        if rollback_on_error is not True:
            raise
        survivors = _fork_survivors(error, sandbox_id, step, count, source_access_token)
        if survivors is None:
            raise
        raise PartialForkError(error, survivors) from None


def json_body(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError as exc:
        raise ProtocolError("Expected a JSON response", status_code=response.status_code) from exc


def json_object(response: httpx.Response) -> dict[str, Any]:
    body = json_body(response)
    if not isinstance(body, dict):
        raise ProtocolError("Malformed API response payload")
    return body


def checkpoint_result(response: httpx.Response) -> dict[str, Any]:
    body = json_object(response)
    if response.status_code == 202:
        raise PendingOperation(body)
    return body


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isascii() and value.isdecimal():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("Timed out waiting for sandbox readiness")
    return seconds


def _bounded_timeout(configured: httpx.Timeout, deadline: float) -> httpx.Timeout:
    limit = remaining(deadline)
    return httpx.Timeout(**{key: min(value, limit) if value is not None else limit
                            for key, value in configured.as_dict().items()})


def _transport_error(exc: httpx.RequestError, deadline: float | None) -> Exception:
    if deadline is not None and isinstance(exc, httpx.TimeoutException) and time.monotonic() >= deadline:
        return TimeoutError("Timed out waiting for sandbox readiness")
    return TransportError("CellGlen HTTP transport failed")


_SPAWN_HEADER = "X-CellGlen-Spawn-Token"
_AUTH_HEADERS = frozenset(("x-api-key", "authorization", _SPAWN_HEADER.lower()))
_SPAWN_ROUTE = re.compile(r"(/(?:v2/)?sandboxes)(?:/((?:[a-zA-Z0-9._~-]|%[a-fA-F0-9]{2})+)(/timeout)?)?")
_AMBIGUOUS_SPAWN_ID = re.compile(r"[\x00-\x1f\x7f\\]|(?:^|/)\.{1,2}(?:/|$)")


def _spawn_route_allowed(method: str, path: str) -> bool:
    # Match the raw path before HTTPX can normalize it. Decode only to check
    # for ambiguous identifiers and reserved names, and send the original path.
    match = _SPAWN_ROUTE.fullmatch(path)
    if match is None:
        return False
    collection, sandbox_id, timeout = match.groups()
    method = method.upper()
    if sandbox_id is None:
        return method in ("GET", "POST")
    try:
        sandbox_id = unquote(sandbox_id, errors="strict")
    except UnicodeDecodeError:
        return False
    if _AMBIGUOUS_SPAWN_ID.search(sandbox_id):
        return False
    if timeout:
        return method == "POST"
    if method == "GET":
        # The unversioned batch metrics route takes precedence over {id}.
        return collection != "/sandboxes" or sandbox_id != "metrics"
    return method == "DELETE"


class _HTTPBase:
    def __init__(self, base_url: str, api_key: str | None, *, spawn_token: str | None, data_url: str | None,
                 max_retries: int, max_retry_delay: float) -> None:
        if max_retries < 0 or max_retry_delay < 0 or not math.isfinite(max_retry_delay):
            raise ValueError("Retry limits must be finite and non-negative")
        self.base_url = base_url.rstrip("/")
        self.data_url = self.base_url if data_url is None else data_url.rstrip("/")
        self._delegated = spawn_token is not None
        if api_key is not None and spawn_token is None:
            self._auth_headers = {"X-API-KEY": api_key}
        elif spawn_token is not None and api_key is None:
            if not spawn_token or data_url is not None:
                raise ValueError("Spawn authentication requires a nonempty token and no data URL")
            url = httpx.URL(self.base_url)
            # A path prefix would change the actual route covered by the allowlist.
            authority = self.base_url.partition("://")[2]
            if (url.scheme not in ("http", "https") or not url.host or url.username or url.password
                    or any(char in authority for char in "@/?#")):
                raise ValueError("Spawn authentication requires a controller HTTP(S) origin without credentials")
            self._auth_headers = {_SPAWN_HEADER: spawn_token}
        else:
            raise ValueError("Specify exactly one of api_key or spawn_token")
        self.max_retries = max_retries
        self.max_retry_delay = max_retry_delay

    def _target(self, method: str, path: str, data: bool, headers: dict[str, str] | None,
                options: dict[str, Any]) -> tuple[str, dict[str, str]]:
        if headers and any(name.lower() in _AUTH_HEADERS for name in headers):
            raise ValueError("Authentication headers are managed by the client")
        if self._delegated:
            if data:
                raise ValueError("Spawn capabilities cannot authenticate data requests")
            if not _spawn_route_allowed(method, path):
                raise ValueError("Spawn capabilities cannot authenticate this method and path")
            options["follow_redirects"] = False
            options["auth"] = None
        if data:
            return self.data_url + path, headers or {}
        return self.base_url + path, {**self._auth_headers, **headers} if headers else self._auth_headers

    def _accept(self, response: httpx.Response, accept_redirects: bool) -> bool:
        if self._delegated and response.is_redirect:
            # HTTPX can prepare a redirect request carrying custom headers even
            # when it doesn't follow it. Don't expose a credential-bearing replay.
            response.next_request = None
            return False
        return response.is_success or (accept_redirects and response.is_redirect)

    def _delay(self, response: httpx.Response | None, attempt: int, retry: bool,
               deadline: float | None) -> float | None:
        if not retry or attempt >= self.max_retries:
            return None
        if response is not None and response.status_code not in (429, 503):
            return None
        delay = _retry_after(response.headers.get("Retry-After")) if response is not None else None
        if delay is not None:
            if delay > self.max_retry_delay:
                return None  # Do not retry earlier than the server allows.
        else:
            delay = min(self.max_retry_delay, 0.25 * 2 ** min(attempt, 16))
        return delay if deadline is None else min(delay, remaining(deadline))


class HTTP(_HTTPBase):
    def __init__(self, base_url: str, api_key: str | None = None, *, spawn_token: str | None = None,
                 data_url: str | None = None, timeout: float | httpx.Timeout = 60, max_retries: int = 2,
                 max_retry_delay: float = 5, transport: httpx.BaseTransport | None = None) -> None:
        super().__init__(base_url, api_key, spawn_token=spawn_token, data_url=data_url,
                         max_retries=max_retries, max_retry_delay=max_retry_delay)
        self.client = httpx.Client(timeout=timeout, transport=transport)

    @contextmanager
    def stream(self, method: str, path: str, *, data: bool = False, retry: bool = False,
               accept_redirects: bool = False, headers: dict[str, str] | None = None,
               deadline: float | None = None, buffered: bool = False, **kwargs: Any):
        url, headers = self._target(method, path, data, headers, kwargs)
        # Keep the successful response open, but never retry once handed to the caller.
        with ExitStack() as stack:
            attempt = 0
            while True:
                if deadline is not None:
                    kwargs["timeout"] = _bounded_timeout(self.client.timeout, deadline)
                try:
                    response = stack.enter_context(self.client.stream(method, url, headers=headers, **kwargs))
                    if self._accept(response, accept_redirects):
                        if buffered:
                            response.read()
                        break
                    delay = self._delay(response, attempt, retry, deadline)
                    if delay is None:
                        retry = False  # A failed error-body read must not bypass Retry-After.
                        response.read()
                        raise _http_error(response)
                except httpx.RequestError as exc:
                    delay = self._delay(None, attempt, retry, deadline)
                    if delay is None:
                        raise _transport_error(exc, deadline) from exc
                stack.close()
                attempt += 1
                time.sleep(delay)
            yield response

    def request(self, method: str, path: str, *, retry: bool | None = None,
                **kwargs: Any) -> httpx.Response:
        retry = method == "GET" if retry is None else retry
        with self.stream(method, path, retry=retry, buffered=True, **kwargs) as response:
            return response


class AsyncHTTP(_HTTPBase):
    def __init__(self, base_url: str, api_key: str | None = None, *, spawn_token: str | None = None,
                 data_url: str | None = None, timeout: float | httpx.Timeout = 60, max_retries: int = 2,
                 max_retry_delay: float = 5, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(base_url, api_key, spawn_token=spawn_token, data_url=data_url,
                         max_retries=max_retries, max_retry_delay=max_retry_delay)
        self.client = httpx.AsyncClient(timeout=timeout, transport=transport)

    @asynccontextmanager
    async def stream(self, method: str, path: str, *, data: bool = False, retry: bool = False,
                     accept_redirects: bool = False, headers: dict[str, str] | None = None,
                     deadline: float | None = None, buffered: bool = False, **kwargs: Any):
        url, headers = self._target(method, path, data, headers, kwargs)
        async with AsyncExitStack() as stack:
            attempt = 0
            while True:
                if deadline is not None:
                    kwargs["timeout"] = _bounded_timeout(self.client.timeout, deadline)
                try:
                    response = await stack.enter_async_context(self.client.stream(method, url, headers=headers, **kwargs))
                    if self._accept(response, accept_redirects):
                        if buffered:
                            await response.aread()
                        break
                    delay = self._delay(response, attempt, retry, deadline)
                    if delay is None:
                        retry = False
                        await response.aread()
                        raise _http_error(response)
                except httpx.RequestError as exc:
                    delay = self._delay(None, attempt, retry, deadline)
                    if delay is None:
                        raise _transport_error(exc, deadline) from exc
                await stack.aclose()
                attempt += 1
                await asyncio.sleep(delay)
            yield response

    async def request(self, method: str, path: str, *, retry: bool | None = None,
                      **kwargs: Any) -> httpx.Response:
        retry = method == "GET" if retry is None else retry
        async with self.stream(method, path, retry=retry, buffered=True, **kwargs) as response:
            return response
