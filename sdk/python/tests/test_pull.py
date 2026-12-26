import asyncio
import gzip
import tarfile

import httpx
import pytest
from test_async import client as async_client
from test_contract import DATA, DESCRIPTOR, SID, V2, client

from cellglen import (
    AuthenticationError,
    BadRequestError,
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


@pytest.fixture(params=["sync", "async"])
def download(request):
    def run(response, *, path="~/a+b", username=None, compress=False, early=False):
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
                    async for chunk in stream:
                        chunks.append(chunk)
                        if early:
                            break
                assert response.is_closed
                assert await anext(stream, None) is None

        if request.param == "async":
            asyncio.run(read_async())
        else:
            with client(handler) as cg:
                box = cg.connect(SID)
                with box.pull(path, username=username, gzip=compress) as stream:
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
                    asyncio.current_task().cancel()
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
