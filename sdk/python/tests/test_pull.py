import asyncio
import gzip
import io
import tarfile

import httpx
import pytest
from test_async import client as async_client
from test_contract import DATA, DESCRIPTOR, SID, V2, client

from cellglen import (
    AuthenticationError,
    BadRequestError,
    CellGlenError,
    HTTPError,
    NotFoundError,
    ProtocolError,
    TransportError,
)

TAR = {"Content-Type": "application/x-tar; charset=binary", "Trailer": "X-Cellglen-Tar-Error"}
END = bytes(1024)


def header(size):
    entry = tarfile.TarInfo("item")
    entry.size = size
    return entry.tobuf(format=tarfile.GNU_FORMAT)


ARCHIVE = header(3) + b"abc" + bytes(509) + END


class Body(httpx.SyncByteStream, httpx.AsyncByteStream):
    def __init__(self, *parts):
        self.parts = parts
        self.delivered = 0
        self.closed = False

    def __iter__(self):
        for part in self.parts:
            if isinstance(part, Exception):
                raise part
            self.delivered += 1
            yield part

    async def __aiter__(self):
        for part in self:
            yield part

    def close(self):
        self.closed = True

    async def aclose(self):
        self.close()


def extract_tar(read_chunk):
    # Read on demand: tarfile must be free to stop after the first zero block.
    class Reader(io.RawIOBase):
        pending = memoryview(b"")

        def readable(self):
            return True

        def readinto(self, buffer):
            if not self.pending:
                self.pending = memoryview(read_chunk())
            target = memoryview(buffer)
            size = min(len(target), len(self.pending))
            target[:size] = self.pending[:size]
            self.pending = self.pending[size:]
            return size

    files = {}
    with (
        io.BufferedReader(Reader(), buffer_size=tarfile.BLOCKSIZE) as stream,
        tarfile.open(fileobj=stream, mode="r|", bufsize=tarfile.BLOCKSIZE) as archive,
    ):
        for member in archive:
            src = archive.extractfile(member)
            assert src is not None
            with src:
                files[member.name] = src.read()
    return files


@pytest.fixture(params=["sync", "async"])
def download(request):
    def run(response, *, path="~/a+b", username=None, compress=False, early=False, extract=False):
        def handler(req):
            if req.url.path == V2 + "/connect":
                return httpx.Response(200, json=DESCRIPTOR)
            # No process launch, signal, or fallback requests are allowed.
            assert (req.method, str(req.url.copy_with(query=None))) == ("GET", DATA + "/files")
            params = {"format": "tar", "path": path}
            if username is not None:
                params["username"] = username
            assert sorted(req.url.params.multi_items()) == sorted(params.items())
            assert req.headers["Accept-Encoding"] == ("gzip" if compress else "identity")
            assert req.headers["E2b-Sandbox-Id"] == SID
            assert req.headers["E2b-Sandbox-Port"] == "49983"
            assert req.headers["X-Access-Token"] == DESCRIPTOR["envdAccessToken"]
            assert "X-API-KEY" not in req.headers and "Connect-Protocol-Version" not in req.headers
            assert not req.content
            return response

        chunks = []

        async def read_async():
            async with async_client(handler) as cg:
                box = await cg.connect(SID)
                async with box.pull(path, username=username, gzip=compress) as stream:
                    if extract:
                        loop = asyncio.get_running_loop()

                        async def read_chunk():
                            return await anext(stream, b"")

                        def read():
                            return asyncio.run_coroutine_threadsafe(read_chunk(), loop).result()

                        return await asyncio.to_thread(extract_tar, read)
                    async for chunk in stream:
                        chunks.append(chunk)
                        if early:
                            break
                assert response.is_closed
                assert await anext(stream, None) is None
                return chunks

        if request.param == "async":
            return asyncio.run(read_async())
        with client(handler) as cg:
            box = cg.connect(SID)
            with box.pull(path, username=username, gzip=compress) as stream:
                if extract:
                    return extract_tar(lambda: next(stream, b""))
                for chunk in stream:
                    chunks.append(chunk)
                    if early:
                        break
            assert response.is_closed
            assert next(stream, None) is None
        return chunks

    return run


@pytest.mark.parametrize("compress", [False, True])
def test_streams_bounded_plain_tar(download, compress):
    data = header(256 * 1024) + bytes(256 * 1024) + END
    wire = gzip.compress(data) if compress else data
    headers = {**TAR, "Content-Encoding": "gzip" if compress else "identity"}
    body = Body(wire[:3], wire[3:-11], wire[-11:])
    chunks = download(httpx.Response(200, headers=headers, stream=body), username="guest", compress=compress)
    assert body.closed and all(0 < len(chunk) <= 64 * 1024 for chunk in chunks)
    assert b"".join(chunks) == data


@pytest.mark.parametrize("compress", [False, True])
def test_streaming_tar_reader_verifies_end_before_stopping(download, compress):
    wire = gzip.compress(ARCHIVE) if compress else ARCHIVE
    split = -8 if compress else -tarfile.BLOCKSIZE
    body = Body(wire[:split], wire[split:])
    headers = {**TAR, "Content-Encoding": "gzip" if compress else "identity"}
    response = httpx.Response(200, headers=headers, stream=body)
    assert download(response, compress=compress, extract=True) == {"item": b"abc"}
    assert body.closed and body.delivered == 2


@pytest.mark.parametrize("interrupted", [False, True])
def test_streaming_tar_reader_rejects_single_end_block(download, interrupted):
    errors = (httpx.ReadError("connection reset"),) if interrupted else ()
    body = Body(ARCHIVE[:-tarfile.BLOCKSIZE], *errors)
    with pytest.raises(TransportError if interrupted else ProtocolError):
        download(httpx.Response(200, headers=TAR, stream=body), extract=True)
    assert body.closed


@pytest.mark.parametrize("corrupt", [False, True])
def test_streaming_tar_reader_requires_valid_gzip_footer(download, corrupt):
    wire = gzip.compress(ARCHIVE)
    footer = bytes([wire[-8] ^ 1]) + wire[-7:] if corrupt else b""
    body = Body(wire[:-8], footer)
    response = httpx.Response(200, headers={**TAR, "Content-Encoding": "gzip"}, stream=body)
    with pytest.raises(ProtocolError, match="Invalid gzip" if corrupt else "Incomplete gzip"):
        download(response, compress=True, extract=True)
    assert body.closed


def test_streaming_tar_reader_observes_trailer_at_http_eof(download):
    class WithTrailer(Body):
        def __iter__(self):
            yield from super().__iter__()
            response.extensions["trailers"] = {"X-Cellglen-Tar-Error": "archive limit exceeded"}

    body = WithTrailer(ARCHIVE)
    response = httpx.Response(200, headers=TAR, stream=body)
    with pytest.raises(CellGlenError, match="archive limit exceeded"):
        download(response, extract=True)
    assert body.closed


def test_split_end_marker_and_padding_preserve_archive_bytes(download):
    data = ARCHIVE + bytes(64 * 1024)
    body = Body(data[:1535], data[1535:1537], data[1537:])
    chunks = download(httpx.Response(200, headers=TAR, stream=body))
    assert b"".join(chunks) == data
    assert all(0 < len(chunk) <= 64 * 1024 for chunk in chunks)


def test_excessive_padding_is_rejected_without_draining(download):
    body = Body(ARCHIVE, bytes(128 * 1024), httpx.ReadError("unread"))
    with pytest.raises(ProtocolError, match="padding"):
        download(httpx.Response(200, headers=TAR, stream=body), extract=True)
    assert body.closed


def test_empty_directory_and_buffered_transport(download):
    assert b"".join(download(httpx.Response(200, headers=TAR, content=END), path="~")) == END


def test_early_exit_does_not_drain_or_require_end_marker(download):
    body = Body(ARCHIVE[:17], ARCHIVE[17:])
    assert download(httpx.Response(200, headers=TAR, stream=body), early=True) == [ARCHIVE[:17]]
    assert body.closed and body.delivered == 1


def test_async_cancellation_closes_response():
    body = Body(ARCHIVE[:512], ARCHIVE[512:])

    def handler(req):
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        assert (req.method, req.url.path) == ("GET", "/files")
        return httpx.Response(200, headers=TAR, stream=body)

    async def run():
        async with async_client(handler) as cg:
            box = await cg.connect(SID)
            with pytest.raises(asyncio.CancelledError):
                async with box.pull("/dir") as chunks:
                    assert await anext(chunks) == ARCHIVE[:512]
                    task = asyncio.current_task()
                    assert task is not None
                    task.cancel()
                    await asyncio.sleep(0)
            assert body.closed and body.delivered == 1

    asyncio.run(run())


@pytest.mark.parametrize("status,error", [(400, BadRequestError), (401, AuthenticationError), (403, AuthenticationError),
                                          (404, NotFoundError), (406, HTTPError), (413, HTTPError), (500, HTTPError)])
def test_http_failure(download, status, error):
    body = Body(b'{"message":"cannot archive directory"}')
    with pytest.raises(error, match="cannot archive directory") as exc:
        download(httpx.Response(status, stream=body))
    assert exc.value.status_code == status and body.closed


@pytest.mark.parametrize("parts,reason", [
    ((), "Incomplete tar"),
    ((ARCHIVE[:-1],), "Incomplete tar"),
    ((ARCHIVE[:-512],), "Incomplete tar"),
    ((ARCHIVE, b"x"), "Incomplete tar"),
    ((header(2048), bytes(2048)), "Incomplete tar"),  # zero-valued file, not an end marker
    ((header(4096), END), "Incomplete tar"),
    ((END, header(0)), "Unexpected data"),
    ((b"x" * 512, END), "Invalid tar header"),
    ((header(-1), END), "Negative tar entry size"),
], ids=["empty", "short-block", "one-zero-block", "partial-tail", "no-marker", "partial-file",
        "after-end", "bad-header", "negative-size"])
def test_incomplete_or_corrupt_archive(download, parts, reason):
    body = Body(*parts)
    with pytest.raises(ProtocolError, match=reason):
        download(httpx.Response(200, headers=TAR, stream=body))
    assert body.closed


@pytest.mark.parametrize("content,reason", [(gzip.compress(ARCHIVE)[:-1], "Incomplete gzip"),
                                           (gzip.compress(ARCHIVE) + b"trailing", "Unexpected data"),
                                           (b"corrupt", "Invalid gzip")], ids=["short-footer", "trailing", "corrupt"])
def test_invalid_compression(download, content, reason):
    body = Body(content)
    with pytest.raises(ProtocolError, match=reason):
        download(httpx.Response(200, headers={**TAR, "Content-Encoding": "gzip"}, stream=body), compress=True)
    assert body.closed


@pytest.mark.parametrize("headers", [{"Content-Type": "application/octet-stream"}, {**TAR, "Content-Encoding": "br"}])
def test_wrong_response_format_rejected_before_reading(download, headers):
    body = Body(ARCHIVE)
    with pytest.raises(ProtocolError):
        download(httpx.Response(200, headers=headers, stream=body))
    assert body.closed and body.delivered == 0


@pytest.mark.parametrize("in_trailers", [False, True])
def test_error_trailer_or_forwarded_header_invalidates_output(download, in_trailers):
    error = {"X-Cellglen-Tar-Error": "tar download exceeds archive limits"}
    headers = TAR if in_trailers else {**TAR, **error}
    extensions = {"trailers": error} if in_trailers else {}
    body = Body(ARCHIVE)
    with pytest.raises(ProtocolError, match="exceeds archive limits"):
        download(httpx.Response(200, headers=headers, extensions=extensions, stream=body))
    assert body.closed


def test_transport_failure_does_not_replay(download):
    body = Body(ARCHIVE[:512], httpx.ReadTimeout("stalled"))
    with pytest.raises(TransportError) as exc:
        download(httpx.Response(200, headers=TAR, stream=body))
    assert isinstance(exc.value.__cause__, httpx.ReadTimeout)
    assert body.closed and body.delivered == 1


def test_empty_path(download):
    with pytest.raises(ValueError, match="remote path"):
        download(httpx.Response(200, headers=TAR), path="")
