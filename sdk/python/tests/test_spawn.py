import asyncio
import json

import httpx
import pytest
from test_contract import API, DATA, DESCRIPTOR, EXEC

import cellglen
from cellglen import (
    AsyncCellGlenClient,
    AsyncSpawnClient,
    AuthenticationError,
    CellGlenClient,
    HTTPError,
    NotFoundError,
    RateLimitError,
    SandboxInfo,
    SpawnClient,
)
from cellglen._http import AsyncHTTP, HTTP

_SPAWN_HEADER = "X-CellGlen-Spawn-Token"
_TOKEN = "scoped-parent-credential"
_CHILD = "child"
_PATH = "/v2/sandboxes"
_CHILD_PATH = f"{_PATH}/{_CHILD}"
_CHILD_INFO = {"sandboxID": _CHILD, "templateID": "base", "state": "running"}
_SUB_SPAWN = {"depth": 1, "maxChildren": 2, "allowedTemplates": ["base"]}


@pytest.fixture(params=[SpawnClient, AsyncSpawnClient], ids=["sync", "async"])
def invoke(request):
    client_type = request.param

    def call(handler, action, **options):
        def check_auth(req):
            assert req.url.host == httpx.URL(API).host
            assert req.headers.get_list(_SPAWN_HEADER) == [_TOKEN]
            assert "Authorization" not in req.headers and "X-API-KEY" not in req.headers
            assert _TOKEN.encode() not in req.content and _TOKEN not in str(req.url)
            return handler(req)

        transport = httpx.MockTransport(check_auth)

        async def run():
            async with client_type(API, _TOKEN, transport=transport, **options) as spawn:
                return await action(spawn)

        if client_type is AsyncSpawnClient:
            return asyncio.run(run())
        with client_type(API, _TOKEN, transport=transport, **options) as spawn:
            return action(spawn)

    return call


def test_spawn_create_is_a_fresh_template_request_and_returns_a_descriptor(invoke):
    def handler(req):
        assert (req.method, req.url.path) == ("POST", _PATH)
        assert not req.url.query and "Prefer" not in req.headers
        assert req.headers["Idempotency-Key"] == "create-1"
        assert json.loads(req.content) == {
            "templateID": "base", "timeout": 60, "metadata": {"team": "demo"},
            "envVars": {"MODE": "test"}, "subSpawn": _SUB_SPAWN, "cpuCount": 2,
            "egress": {"mode": "deny"}, "storageMode": "none",
        }
        return httpx.Response(201, json={**_CHILD_INFO, "spawnCapability": "child-credential"})

    child = invoke(handler, lambda cg: cg.create("base", timeout=60, metadata={"team": "demo"},
                                                env_vars={"MODE": "test"}, sub_spawn=_SUB_SPAWN,
                                                idempotency_key="create-1", cpuCount=2, storageMode="none",
                                                egress={"mode": "deny"}))
    assert isinstance(child, SandboxInfo) and child.sandbox_id == _CHILD
    assert child.spawn_capability == "child-credential" and "child-credential" not in repr(child)


@pytest.mark.parametrize("options", [
    {"template_id": "paaaaaaa-" + "a" * 26}, {"templateID": "base"}, {"image": "python:latest"},
    {"respond_async": True}, {"spawnCapability": _SUB_SPAWN}, {"storageMode": "binding"},
    {"storageBindingID": "bound"}, {"volumeMounts": []}, {"volumes": []}, {"sharedDirs": []},
    {"deterministic": {}}, {"autoPause": True}, {"network": {"rules": {}}}, {"iam": {}}, {"mcp": {}},
    {"env_vars": {}, "envVars": {}}, {"sub_spawn": _SUB_SPAWN, "subSpawn": _SUB_SPAWN},
])
def test_spawn_create_rejects_non_fresh_or_ambiguous_options_before_dispatch(invoke, options):
    with pytest.raises(ValueError):
        invoke(lambda _: pytest.fail("forbidden create reached the controller"), lambda cg: cg.create(**options))


def test_spawn_list_encodes_owned_list_filters_and_reads_pagination(invoke):
    def handler(req):
        assert (req.method, req.url.path, req.content) == ("GET", _PATH, b"")
        assert dict(req.url.params) == {"limit": "2", "nextToken": "cursor", "state": "running",
                                         "metadata": "a%252Bb=x%2By", "template": "base", "order": "asc",
                                         "startedAfter": "2026-01-01T00:00:00Z", "includeTerminal": "true"}
        return httpx.Response(200, json=[_CHILD_INFO], headers={"X-Next-Token": "next", "X-CellGlen-Partial": "true"})

    result = invoke(handler, lambda cg: cg.list(limit=2, next_token="cursor", state="running",
                                               metadata={"a+b": "x y"}, template="base", order="asc",
                                               started_after="2026-01-01T00:00:00Z", include_terminal=True))
    assert [info.sandbox_id for info in result.items] == [_CHILD]
    assert result.next_token == "next" and result.partial


def test_spawn_get_escapes_the_id_as_one_segment(invoke):
    def handler(req):
        assert (req.method, req.url.raw_path, req.content) == ("GET", b"/v2/sandboxes/a%2Fb%3Fx", b"")
        return httpx.Response(200, json={"sandboxID": "a/b?x"})

    assert invoke(handler, lambda cg: cg.get("a/b?x")).sandbox_id == "a/b?x"


def test_spawn_delete(invoke):
    def handler(req):
        assert (req.method, req.url.path, req.content) == ("DELETE", _CHILD_PATH, b"")
        return httpx.Response(204)

    assert invoke(handler, lambda cg: cg.delete(_CHILD)) is None


def test_spawn_set_timeout(invoke):
    def handler(req):
        assert (req.method, req.url.path) == ("POST", _CHILD_PATH + "/timeout")
        assert json.loads(req.content) == {"timeout": 45}
        assert req.headers["X-CellGlen-Operation-ID"] == "lease-1"
        return httpx.Response(204)

    assert invoke(handler, lambda cg: cg.set_timeout(_CHILD, 45, operation_id="lease-1")) is None


@pytest.mark.parametrize("location", [f"{DATA}/guest", "/same-origin"])
@pytest.mark.parametrize("status", [302, 307, 308])
def test_spawn_redirect_cannot_replay_the_capability(invoke, location, status):
    def handler(req):
        assert req.url.path == _CHILD_PATH
        assert req.headers[_SPAWN_HEADER] == _TOKEN and "Authorization" not in req.headers
        return httpx.Response(status, headers={"Location": location})

    with pytest.raises(HTTPError) as exc:
        invoke(handler, lambda cg: cg._http.request("GET", _CHILD_PATH, follow_redirects=True,
                                                  auth=("user", "password"), accept_redirects=True))
    assert exc.value.status_code == status and exc.value.response.next_request is None


@pytest.mark.parametrize("options", [{"data": True}, {"headers": {"aUtHoRiZaTiOn": "bearer"}},
                                      {"headers": {"x-Api-keY": "admin"}},
                                      {"headers": {"x-ceLLglen-spawn-token": "other"}}])
def test_spawn_transport_rejects_data_requests_and_auth_header_overrides(invoke, options):
    with pytest.raises(ValueError):
        invoke(lambda _: pytest.fail("unsafe request reached the transport"),
               lambda cg: cg._http.request("GET", _CHILD_PATH, **options))


@pytest.fixture(params=[HTTP, AsyncHTTP], ids=["sync", "async"])
def request_with_spawn_token(request):
    def call(handler, method, path, **options):
        http = request.param(API + "/", spawn_token=_TOKEN, transport=httpx.MockTransport(handler))
        if request.param is HTTP:
            with http.client:
                return http.request(method, path, **options)

        async def run():
            async with http.client:
                return await http.request(method, path, **options)

        return asyncio.run(run())

    return call


@pytest.mark.parametrize("prefix", ["", "/v2"])
@pytest.mark.parametrize("method,suffix", [
    ("GET", ""), ("POST", ""), ("GET", "/child"), ("DELETE", "/child"),
    ("POST", "/child/timeout"), ("GET", "/a%2Fb%3Fx"),
])
def test_spawn_transport_allows_child_management_routes(request_with_spawn_token, prefix, method, suffix):
    path = f"{prefix}/sandboxes{suffix}"

    def handler(req):
        assert (req.method, req.url.raw_path) == (method, f"{path}?filter=a%2Fb".encode())
        assert req.headers[_SPAWN_HEADER] == _TOKEN
        assert "Authorization" not in req.headers and "X-API-KEY" not in req.headers
        return httpx.Response(204)

    assert request_with_spawn_token(handler, method, path, params={"filter": "a/b"}).status_code == 204


@pytest.mark.parametrize("method,path", [
    ("HEAD", "/v2/sandboxes"), ("DELETE", "/sandboxes"), ("POST", "/v2/sandboxes/child"),
    ("PUT", "/sandboxes/child"), ("GET", "/sandboxes/child/timeout"),
    ("DELETE", "/v2/sandboxes/child/timeout"), ("POST", "/v2/sandboxes/batch"),
    ("GET", "/sandboxes/metrics"), ("GET", "/sandboxes/m%65trics"),
    ("GET", "/sandboxes/child/metrics"), ("POST", "/v2/sandboxes/child/connect"),
    ("POST", "/v2/sandboxes/child/spawn-capability"), ("GET", "/secrets"), ("GET", "/v1/sandboxes"),
    ("GET", "/v2/sandboxes/"), ("GET", "/v2//sandboxes"), ("GET", "/v2/sandboxes//child"),
    ("GET", "v2/sandboxes"), ("GET", "//v2/sandboxes"), ("GET", "https://elsewhere.test/v2/sandboxes"),
    ("GET", "/v2/sandboxes/."), ("GET", "/v2/sandboxes/.."), ("POST", "/sandboxes/../timeout"),
    ("GET", "/v2/sandboxes/.%2e"), ("GET", "/v2/sandboxes/%2E"), ("GET", "/v2/sandboxes/..%2Fchild"),
    ("GET", "/v2/sandboxes/%"), ("GET", "/v2/sandboxes/%zz"), ("GET", "/v2/sandboxes/%FF"),
    ("GET", "/v2/sandboxes/%00"), ("GET", "/v2/sandboxes/child%5Cother"),
    ("GET", "/v2/sandboxes\\child"), ("GET", "/v2/sandboxes/child\n"),
    ("GET", "/v2/sandboxes?state=running"), ("GET", "/v2/sandboxes/child#fragment"),
])
def test_spawn_transport_rejects_disallowed_or_ambiguous_routes(request_with_spawn_token, method, path):
    with pytest.raises(ValueError, match="method and path"):
        request_with_spawn_token(lambda _: pytest.fail("forbidden route reached the transport"), method, path)


@pytest.mark.parametrize("http_type", [HTTP, AsyncHTTP])
@pytest.mark.parametrize("options", [{}, {"api_key": "admin", "spawn_token": _TOKEN},
                                      {"spawn_token": ""}, {"spawn_token": _TOKEN, "data_url": DATA}])
def test_http_auth_mode_cannot_be_missing_mixed_or_bound_to_data(http_type, options):
    with pytest.raises(ValueError):
        http_type(API, **options)


@pytest.mark.parametrize("client_type", [SpawnClient, AsyncSpawnClient])
@pytest.mark.parametrize("url", [f"{API}/proxy", f"{API}/proxy/..", f"{API}?", f"{API}#",
                                 f"{API}?redirect=other", f"{API}#fragment",
                                 "https://user:password@api.example.test", "/relative"])
def test_spawn_rejects_invalid_controller_origins(client_type, url):
    with pytest.raises(ValueError, match="controller HTTP") as exc:
        client_type(url, _TOKEN)
    assert "password" not in str(exc.value) and _TOKEN not in repr(exc.value)


@pytest.mark.parametrize("status,expected,action", [
    (401, AuthenticationError, lambda cg: cg.list()),
    (403, AuthenticationError, lambda cg: cg.set_timeout(_CHILD, 60)),
    (404, NotFoundError, lambda cg: cg.get(_CHILD)),
    (404, NotFoundError, lambda cg: cg.delete(_CHILD)),
    (429, RateLimitError, lambda cg: cg.create("base")),
])
def test_spawn_preserves_http_errors_without_falling_back_to_another_auth_mode(invoke, status, expected, action):
    body = {"code": "delegated_failure", "message": "request rejected"}
    calls = []

    def handler(req):
        calls.append(req)
        return httpx.Response(status, json=body, headers={"Retry-After": "0"})

    with pytest.raises(expected, match="request rejected") as exc:
        invoke(handler, action)
    assert exc.value.status_code == status and exc.value.body == body and exc.value.error_code == "delegated_failure"
    assert len(calls) == 1


def test_spawn_retries_keyed_create_with_the_same_authority_and_identity(invoke):
    calls = []

    def handler(req):
        calls.append(req)
        assert req.headers["Idempotency-Key"] == "create-1"
        assert json.loads(req.content) == {"templateID": "base"}
        if len(calls) == 1:
            return httpx.Response(503, headers={"Retry-After": "0"})
        return httpx.Response(201, json=_CHILD_INFO)

    child = invoke(handler, lambda cg: cg.create("base", idempotency_key="create-1"))
    assert child.sandbox_id == _CHILD and len(calls) == 2


@pytest.mark.parametrize("mode", ["sync", "async"])
def test_admin_and_guest_requests_do_not_inherit_spawn_credentials(mode, monkeypatch):
    monkeypatch.setenv("CELLGLEN_SPAWN_TOKEN", _TOKEN)
    monkeypatch.setenv("CELLGLEN_API_KEY", "unused-admin-credential")

    def handler(req):
        assert _SPAWN_HEADER not in req.headers and "Authorization" not in req.headers
        if req.url.host == httpx.URL(API).host:
            assert req.headers["X-API-KEY"] == "admin"
            return httpx.Response(200, json=DESCRIPTOR)
        assert req.url.host == httpx.URL(DATA).host
        assert "X-API-KEY" not in req.headers and req.headers["X-Access-Token"] == DESCRIPTOR["envdAccessToken"]
        return httpx.Response(200, json=EXEC)

    async def run():
        async with AsyncCellGlenClient(API, "admin", data_url=DATA, transport=httpx.MockTransport(handler)) as cg:
            return await (await cg.connect(DESCRIPTOR["sandboxID"])).exec(["printf", "hi"])

    if mode == "async":
        result = asyncio.run(run())
    else:
        with CellGlenClient(API, "admin", data_url=DATA, transport=httpx.MockTransport(handler)) as cg:
            result = cg.connect(DESCRIPTOR["sandboxID"]).exec(["printf", "hi"])
    assert result.stdout == b"hi\x00"
