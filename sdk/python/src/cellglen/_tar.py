"""Bounded, non-extracting reader for envd directory downloads."""

from __future__ import annotations

import tarfile
import zlib
from collections.abc import AsyncGenerator, Generator, Iterator

import httpx

from ._http import ProtocolError, TransportError

_CHUNK = 64 * 1024
_MAX_TAIL = _CHUNK + tarfile.RECORDSIZE
_ZERO_BLOCK = bytes(tarfile.BLOCKSIZE)
_ERROR = "X-Cellglen-Tar-Error"


class TarDownload:
    def __init__(self, response: httpx.Response) -> None:
        media_type = response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
        if media_type != "application/x-tar":
            raise ProtocolError("Expected an application/x-tar directory download")
        encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
        if encoding not in ("identity", "gzip"):
            raise ProtocolError("Unsupported tar download encoding")
        self._response = response
        # HTTPX's automatic gzip decoder doesn't require a complete gzip footer.
        # Buffered responses from custom transports have already been decoded.
        compressed = encoding == "gzip" and not response.is_stream_consumed
        self._gzip = zlib.decompressobj(16 + zlib.MAX_WBITS) if compressed else None
        self._header = bytearray()
        self._skip = 0
        self._zero_blocks = 0
        self._tail = 0

    def _check(self, chunk: bytes) -> Iterator[bytes]:
        # envd only finalizes a successful archive. HTTPX may discard trailers,
        # so recognize the two end blocks at a header boundary, not in file data.
        offset = self._skip
        while offset < len(chunk):
            end = min(offset + tarfile.BLOCKSIZE - len(self._header), len(chunk))
            self._header.extend(chunk[offset:end])
            offset = end
            if len(self._header) < tarfile.BLOCKSIZE:
                break
            if self._header == _ZERO_BLOCK:
                self._zero_blocks += 1
            elif self._zero_blocks:
                raise ProtocolError("Unexpected data after tar end marker")
            else:
                try:
                    entry = tarfile.TarInfo.frombuf(bytes(self._header), "utf-8", "surrogateescape")
                except tarfile.HeaderError as exc:
                    raise ProtocolError("Invalid tar header") from exc
                if entry.size < 0:
                    raise ProtocolError("Negative tar entry size")
                offset += tarfile.BLOCKSIZE * -(-entry.size // tarfile.BLOCKSIZE)
            self._header.clear()
        self._skip = offset - len(chunk)

        if self._zero_blocks:
            # Streaming readers stop at the first complete zero block. Hold its
            # completion and all padding until EOF, even if it straddles reads.
            # A valid tail is all zeros, so only its length needs buffering.
            trailing = self._zero_blocks * tarfile.BLOCKSIZE + len(self._header)
            if trailing > _MAX_TAIL:
                raise ProtocolError("Excessive tar end padding")
            self._tail += min(trailing, len(chunk))
            chunk = chunk[:-trailing]
        if chunk:
            yield chunk

    def _decode(self, chunk: bytes) -> Iterator[bytes]:
        for offset in range(0, len(chunk), _CHUNK):
            data = chunk[offset:offset + _CHUNK]
            if self._gzip is None:
                yield from self._check(data)
                continue
            while data:
                try:
                    block = self._gzip.decompress(data, _CHUNK)
                except zlib.error as exc:
                    raise ProtocolError("Invalid gzip download") from exc
                if self._gzip.unused_data:
                    raise ProtocolError("Unexpected data after gzip download")
                if block:
                    yield from self._check(block)
                data = self._gzip.unconsumed_tail

    def _finish(self) -> Iterator[bytes]:
        trailers = httpx.Headers(self._response.extensions.get("trailers"))
        error = trailers.get(_ERROR) or self._response.headers.get(_ERROR)
        if error:
            raise ProtocolError(f"Tar download failed: {error}")
        if self._gzip is not None and not self._gzip.eof:
            raise ProtocolError("Incomplete gzip download")
        if self._zero_blocks < 2 or self._header:
            raise ProtocolError("Incomplete tar download")
        for offset in range(0, self._tail, _CHUNK):
            yield bytes(min(_CHUNK, self._tail - offset))

    def chunks(self) -> Generator[bytes, None, None]:
        source = self._response.iter_raw() if self._gzip else self._response.iter_bytes()
        try:
            for chunk in source:
                yield from self._decode(chunk)
        except httpx.RequestError as exc:
            raise TransportError("Tar download interrupted") from exc
        yield from self._finish()

    async def achunks(self) -> AsyncGenerator[bytes, None]:
        source = self._response.aiter_raw() if self._gzip else self._response.aiter_bytes()
        try:
            async for chunk in source:
                for block in self._decode(chunk):
                    yield block
        except httpx.RequestError as exc:
            raise TransportError("Tar download interrupted") from exc
        for block in self._finish():
            yield block
