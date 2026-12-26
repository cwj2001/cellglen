import asyncio

import httpx
import pytest
from test_contract import (
    API,
    CASES,
    DATA,
    DESCRIPTOR,
    LOGS,
    PAUSED,
    SID,
    V1,
    V2,
    assert_preview_response,
    contract_handler,
    preview_handler,
)

from cellglen import (
    AsyncCellGlenClient,
    ConflictError,
    HTTPError,
    PendingOperation,
    ProtocolError,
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


@pytest.mark.parametrize("options", [{"template_id": "base"}, {"templateID": "base"}])
def test_async_create_rejects_template_and_image_before_sending(options):
    async def run():
        async with client(lambda _: pytest.fail("invalid create reached the server")) as cg:
            with pytest.raises(ValueError, match="template_id and image are mutually exclusive"):
                await cg.create(image="example.org/base:v2", **options)

    asyncio.run(run())


def test_async_resume_rotates_data_token_and_exposes_diagnostics():
    def handler(req):
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        if req.url.path == V1 + "/suspend":
            return httpx.Response(200, json=PAUSED)
        if req.url.path == V1 + "/resume":
            return httpx.Response(200, json={**DESCRIPTOR, "envdAccessToken": "rotated"})
        if req.url.path == V2 + "/logs":
            assert req.url.query == b"limit=1"
            return httpx.Response(200, json=LOGS)
        assert req.url.path == "/files"
        assert req.headers["X-Access-Token"] == "rotated"
        return httpx.Response(200, content=b"restored")

    async def run():
        async with client(handler) as cg:
            box = await cg.connect(SID)
            await box.hibernate()
            await box.resume()
            assert await box.get_file("/tmp/check") == b"restored"
            assert (await box.logs(limit=1))["serialTail"] == ["ready"]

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


@pytest.mark.parametrize("compressed", [False, True])
def test_async_tar_push_stream(compressed):
    async def upload():
        yield b"\0\xff"
        yield b"tar"

    async def handler(req):
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        assert (req.method, req.url.path) == ("POST", "/files")
        assert req.content == b"\0\xfftar"
        assert req.headers["Transfer-Encoding"] == "chunked"
        assert req.headers["Content-Type"] == "application/x-tar"
        assert req.headers.get("Content-Encoding") == ("gzip" if compressed else None)
        assert dict(req.url.params) == {"extract": "tar", "path": "/tmp/project"}
        return httpx.Response(200, json=[{"path": "/tmp/project"}])

    async def run():
        async with client(handler) as cg:
            box = await cg.connect(SID)
            assert (await box.push("/tmp/project", upload(), gzip=compressed))[0]["path"] == "/tmp/project"

    asyncio.run(run())
