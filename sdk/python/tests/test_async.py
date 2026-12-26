import asyncio
from contextlib import nullcontext

import httpx
import pytest

from cellglen import AsyncCellGlenClient, ConflictError, HTTPError, PendingOperation, ProtocolError, TransportError, UnsupportedError
from test_contract import (
    API, CASES, DATA, DESCRIPTOR, PAUSED, SID, TAR_FRAMES, V1, V2, assert_preview_response,
    assert_tar_cancel, assert_tar_request, contract_handler, preview_handler,
)


def client(handler, **kwargs):
    return AsyncCellGlenClient(API, "key", data_url=DATA, transport=httpx.MockTransport(handler), **kwargs)


@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
def test_async_contract(case):
    async def run():
        handler, remaining = contract_handler(case)
        name, args, kwargs, *_, select, expected = case
        async with client(handler) as cg:
            obj, method = (await cg.connect(SID), name[4:]) if name.startswith("box.") else (cg, name)
            assert select(await getattr(obj, method)(*args, **kwargs)) == expected
        assert not remaining

    asyncio.run(run())


def test_async_retry_and_error_details(monkeypatch):
    sleeps = []

    async def sleep(delay):
        sleeps.append(delay)

    async def run():
        replies = iter([httpx.Response(429, headers={"Retry-After": "1"}),
                        httpx.Response(503, headers={"Retry-After": "0"}),
                        httpx.Response(409, json={"code": 409, "error_code": "fenced", "hint": "inspect owner", "message": "conflict"})])
        async with client(lambda _: next(replies)) as cg:
            with pytest.raises(ConflictError, match="conflict") as exc:
                await cg.get(SID)
        assert (exc.value.status_code, exc.value.error_code, exc.value.hint) == (409, "fenced", "inspect owner")

    monkeypatch.setattr("cellglen._http.asyncio.sleep", sleep)
    asyncio.run(run())
    assert sleeps == [1, 0]


def test_async_resume_rotates_data_token_and_logs_report_501():
    def handler(req):
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        if req.url.path == V1 + "/suspend":
            return httpx.Response(200, json=PAUSED)
        if req.url.path == V1 + "/resume":
            return httpx.Response(200, json={**DESCRIPTOR, "envdAccessToken": "rotated"})
        if req.url.path == V2 + "/logs":
            return httpx.Response(501, json={"code": 501, "message": "endpoint is not implemented in this CellGlen version"})
        assert req.url.path == "/files"
        assert req.headers["X-Access-Token"] == "rotated"
        return httpx.Response(200, content=b"restored")

    async def run():
        async with client(handler) as cg:
            box = await cg.connect(SID)
            await box.hibernate()
            await box.resume()
            assert await box.get_file("/tmp/check") == b"restored"
            with pytest.raises(UnsupportedError):
                await box.logs()

    asyncio.run(run())


def test_async_checkpoint_publish_pending():
    saved = {"state": "unknown", "version": 1, "snapshotID": "snap", "operationID": "snap", "nodeID": "one", "generation": 2}

    async def run():
        async with client(lambda _: httpx.Response(202, json=saved)) as cg:
            with pytest.raises(PendingOperation) as exc:
                await cg.publish_checkpoint("snap")
        assert exc.value.continuation == saved

    asyncio.run(run())


@pytest.mark.parametrize("status", [302, 304, 418])
def test_async_connect_port_preserves_app_responses(status):
    async def run():
        async with client(preview_handler(status)) as cg:
            box = await cg.connect(SID)
            if status == 418:
                with pytest.raises(HTTPError) as exc:
                    await box.connect_port(8080, "/app")
                assert_preview_response(exc.value.response, status)
            else:
                assert_preview_response(await box.connect_port(8080, "/app"), status)

    asyncio.run(run())


def test_async_malformed_model_raises_protocol_error():
    async def run():
        async with client(lambda _: httpx.Response(200, json=[])) as cg:
            with pytest.raises(ProtocolError, match="Malformed API response payload"):
                await cg.get(SID)

    asyncio.run(run())


@pytest.mark.parametrize("path", ["~", "~/project"])
def test_async_tar_pull_rejects_home_expansion_without_guest_requests(path):
    async def handler(req):
        assert req.url.path == V2 + "/connect"
        return httpx.Response(200, json=DESCRIPTOR)

    async def run():
        async with client(handler) as cg:
            box = await cg.connect(SID)
            with pytest.raises(ValueError, match="does not expand"):
                async with box.pull(path):
                    pytest.fail("invalid path started a guest tar")

    asyncio.run(run())


class Chunks(httpx.AsyncByteStream):
    def __init__(self, mode):
        self.mode = mode
        self.delivered = 0
        self.closed = False

    async def __aiter__(self):
        for chunk in (TAR_FRAMES[0][:3], TAR_FRAMES[0][3:] + TAR_FRAMES[1], *TAR_FRAMES[2:]):
            if self.delivered == 2 and self.mode == "timeout":
                raise httpx.ReadTimeout("tar stream stalled")
            self.delivered += 1
            yield chunk

    async def aclose(self):
        self.closed = True


@pytest.mark.parametrize("mode", ["complete", "early", "timeout", "cancelled"])
def test_async_tar_streaming_and_early_close(mode):
    reply = Chunks(mode)
    tag = None
    signals = []

    async def upload():
        yield b"\0\xff"
        yield b"tar"

    async def handler(req):
        nonlocal tag
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        if req.url.path == "/process.Process/SendSignal":
            assert reply.closed
            assert_tar_cancel(req, tag)
            signals.append(tag)
            return httpx.Response(404)
        if req.url.path == "/files":
            assert req.content == b"\0\xfftar"
            assert req.headers["Transfer-Encoding"] == "chunked"
            assert req.headers["Content-Type"] == "application/x-tar"
            assert req.url.params["extract"] == "tar" and req.url.params["path"] == "/tmp/project"
            return httpx.Response(200, json=[{"path": "/tmp/project"}])
        tag = assert_tar_request(req)
        return httpx.Response(200, stream=reply)

    async def run():
        async with client(handler) as cg:
            box = await cg.connect(SID)
            assert (await box.push("/tmp/project", upload()))[0]["path"] == "/tmp/project"
            error = {"timeout": TransportError, "cancelled": asyncio.CancelledError}.get(mode)
            with (pytest.raises(error) if error else nullcontext()):
                async with box.pull("/tmp/-project", username="guest") as chunks:
                    assert reply.delivered == 0
                    assert await anext(chunks) == b"\0\xff" and reply.delivered == 2
                    if mode == "complete":
                        assert [chunk async for chunk in chunks] == [b"tar"]
                    elif mode == "timeout":
                        await anext(chunks)
                    elif mode == "cancelled":
                        asyncio.current_task().cancel()
                        await asyncio.sleep(0)
            assert reply.closed
        assert reply.delivered == (5 if mode == "complete" else 2)
        assert signals == ([] if mode == "complete" else [tag])

    asyncio.run(run())
