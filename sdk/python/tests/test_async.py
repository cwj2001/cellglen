import asyncio

import httpx
import pytest

from cellglen import AsyncCellGlenClient, ConflictError, PendingOperation, UnsupportedError
from test_contract import API, CASES, DATA, DESCRIPTOR, PAUSED, SID, TAR_FRAMES, V1, V2, assert_tar_request, contract_handler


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


class Chunks(httpx.AsyncByteStream):
    def __init__(self):
        self.delivered = 0
        self.closed = False

    async def __aiter__(self):
        for chunk in (TAR_FRAMES[0][:3], TAR_FRAMES[0][3:] + TAR_FRAMES[1], *TAR_FRAMES[2:]):
            self.delivered += 1
            yield chunk

    async def aclose(self):
        self.closed = True


@pytest.mark.parametrize("consume_all", [True, False])
def test_async_tar_streaming_and_early_close(consume_all):
    reply = Chunks()

    async def upload():
        yield b"\0\xff"
        yield b"tar"

    async def handler(req):
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        if req.url.path == "/files":
            assert req.content == b"\0\xfftar"
            assert req.headers["Transfer-Encoding"] == "chunked"
            assert req.headers["Content-Type"] == "application/x-tar"
            assert req.url.params["extract"] == "tar" and req.url.params["path"] == "/tmp/project"
            return httpx.Response(200, json=[{"path": "/tmp/project"}])
        assert_tar_request(req)
        return httpx.Response(200, stream=reply)

    async def run():
        async with client(handler) as cg:
            box = await cg.connect(SID)
            assert (await box.push("/tmp/project", upload()))[0]["path"] == "/tmp/project"
            async with box.pull("/tmp/-project", username="guest") as chunks:
                assert reply.delivered == 0
                assert await anext(chunks) == b"\0\xff" and reply.delivered == 2
                if consume_all:
                    assert [chunk async for chunk in chunks] == [b"tar"]
            assert reply.closed
        assert reply.delivered == (5 if consume_all else 2)

    asyncio.run(run())
