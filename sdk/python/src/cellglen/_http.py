"""HTTP lifetime, bounded retries, and error translation for both clients."""

from __future__ import annotations

import asyncio
import math
import time
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import httpx


class CellGlenError(Exception):
    """Base SDK error. HTTP failures include the status, stable code and hint."""

    def __init__(self, message: str, *, status_code: int | None = None,
                 error_code: str | None = None, hint: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.hint = hint


class TransportError(CellGlenError):
    pass


class ProtocolError(CellGlenError):
    pass


class HTTPError(CellGlenError):
    """An HTTP failure with the original response, when available."""

    def __init__(self, message: str, *, status_code: int | None = None,
                 error_code: str | None = None, hint: str | None = None,
                 response: httpx.Response | None = None) -> None:
        super().__init__(message, status_code=status_code, error_code=error_code, hint=hint)
        self.response = response


class BadRequestError(HTTPError):
    pass


class AuthenticationError(HTTPError):
    pass


class NotFoundError(HTTPError):
    pass


class ConflictError(HTTPError):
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
    404: NotFoundError, 409: ConflictError, 429: RateLimitError,
    501: UnsupportedError, 503: UnavailableError,
}


def _http_error(response: httpx.Response) -> HTTPError:
    try:
        data = response.json()
    except ValueError:
        data = None
    if not isinstance(data, dict):
        data = {}
    status = response.status_code
    code = data.get("error_code", data.get("code"))
    hint = data.get("hint")
    message = data.get("message")
    return _ERRORS.get(status, HTTPError)(
        message if isinstance(message, str) else f"HTTP {status} {response.reason_phrase}",
        status_code=status, error_code=code if isinstance(code, str) else None,
        hint=hint if isinstance(hint, str) else None, response=response,
    )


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


class _HTTPBase:
    def __init__(self, base_url: str, api_key: str, *, data_url: str | None,
                 max_retries: int, max_retry_delay: float) -> None:
        if max_retries < 0 or max_retry_delay < 0 or not math.isfinite(max_retry_delay):
            raise ValueError("Retry limits must be finite and non-negative")
        self.base_url = base_url.rstrip("/")
        self.data_url = self.base_url if data_url is None else data_url.rstrip("/")
        self.api_key = api_key
        self.max_retries = max_retries
        self.max_retry_delay = max_retry_delay

    def _target(self, path: str, data: bool, headers: dict[str, str] | None) -> tuple[str, dict[str, str]]:
        if data:
            return self.data_url + path, headers or {}
        return self.base_url + path, {"X-API-KEY": self.api_key, **(headers or {})}

    def _delay(self, response: httpx.Response, attempt: int, retry: bool) -> float | None:
        if not retry or attempt >= self.max_retries or response.status_code not in (429, 503):
            return None
        delay = _retry_after(response.headers.get("Retry-After"))
        if delay is not None:
            if delay > self.max_retry_delay:
                return None  # Do not retry earlier than the server allows.
            return delay
        return min(self.max_retry_delay, 0.25 * 2 ** min(attempt, 16))


class HTTP(_HTTPBase):
    def __init__(self, base_url: str, api_key: str, *, data_url: str | None = None,
                 timeout: float | httpx.Timeout = 60, max_retries: int = 2,
                 max_retry_delay: float = 5, transport: httpx.BaseTransport | None = None) -> None:
        super().__init__(base_url, api_key, data_url=data_url, max_retries=max_retries,
                         max_retry_delay=max_retry_delay)
        self.client = httpx.Client(timeout=timeout, transport=transport)

    @contextmanager
    def stream(self, method: str, path: str, *, data: bool = False, retry: bool = False,
               accept_redirects: bool = False, headers: dict[str, str] | None = None, **kwargs: Any):
        url, headers = self._target(path, data, headers)
        try:
            for attempt in range(self.max_retries + 1):
                with self.client.stream(method, url, headers=headers, **kwargs) as response:
                    if response.is_success or (accept_redirects and response.is_redirect):
                        yield response
                        return
                    delay = self._delay(response, attempt, retry)
                    if delay is None:
                        response.read()
                        raise _http_error(response)
                time.sleep(delay)
        except httpx.RequestError as exc:
            raise TransportError("CellGlen HTTP transport failed") from exc

    def request(self, method: str, path: str, *, retry: bool | None = None,
                **kwargs: Any) -> httpx.Response:
        with self.stream(method, path, retry=method == "GET" if retry is None else retry, **kwargs) as response:
            response.read()
            return response


class AsyncHTTP(_HTTPBase):
    def __init__(self, base_url: str, api_key: str, *, data_url: str | None = None,
                 timeout: float | httpx.Timeout = 60, max_retries: int = 2,
                 max_retry_delay: float = 5, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(base_url, api_key, data_url=data_url, max_retries=max_retries,
                         max_retry_delay=max_retry_delay)
        self.client = httpx.AsyncClient(timeout=timeout, transport=transport)

    @asynccontextmanager
    async def stream(self, method: str, path: str, *, data: bool = False, retry: bool = False,
                     accept_redirects: bool = False, headers: dict[str, str] | None = None, **kwargs: Any):
        url, headers = self._target(path, data, headers)
        try:
            for attempt in range(self.max_retries + 1):
                async with self.client.stream(method, url, headers=headers, **kwargs) as response:
                    if response.is_success or (accept_redirects and response.is_redirect):
                        yield response
                        return
                    delay = self._delay(response, attempt, retry)
                    if delay is None:
                        await response.aread()
                        raise _http_error(response)
                await asyncio.sleep(delay)
        except httpx.RequestError as exc:
            raise TransportError("CellGlen HTTP transport failed") from exc

    async def request(self, method: str, path: str, *, retry: bool | None = None,
                      **kwargs: Any) -> httpx.Response:
        async with self.stream(method, path, retry=method == "GET" if retry is None else retry, **kwargs) as response:
            await response.aread()
            return response
