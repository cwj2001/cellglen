import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from test_async import client as async_client
from test_contract import API, DATA, DESCRIPTOR, EXEC, SID, V2, client
from test_pull import Body

import cellglen
from cellglen import (
    CellGlenError,
    ConflictError,
    ForkStepResult,
    GoneError,
    HTTPError,
    NotFoundError,
    PartialForkError,
    PolicyRevision,
    PortToken,
    ProtocolError,
    TransportError,
)


@pytest.fixture(params=["sync", "async"])
def invoke(request):
    def call(handler, action, **options):
        async def run():
            async with async_client(handler, **options) as cg:
                return await action(cg)

        if request.param == "async":
            return asyncio.run(run())
        with client(handler, **options) as cg:
            return action(cg)

    return call


@pytest.fixture
def clock(monkeypatch):
    sleeps = []

    async def sleep(delay):
        sleeps.append(delay)

    # Leave the event loop's own monotonic clock alone.
    timer = SimpleNamespace(monotonic=lambda: 100 + sum(sleeps), sleep=sleeps.append)
    for module in ("_http", "sandbox", "client"):
        monkeypatch.setattr(f"cellglen.{module}.time", timer)
    for module in ("_http", "async_client"):
        monkeypatch.setattr(f"cellglen.{module}.asyncio", SimpleNamespace(sleep=sleep))
    return sleeps


@pytest.mark.parametrize("partial,expected", [("true", True), ("1", True), ("false", False)])
def test_partial_sandbox_pages(invoke, partial, expected):
    headers = [("x-cellglen-partial", partial), ("X-CellGlen-Unreachable-Nodes", "a, b, "),
               ("X-CellGlen-Unreachable-Nodes", "c"), ("X-Next-Token", "after")]
    page = invoke(lambda _: httpx.Response(200, headers=headers, json=[{"sandboxID": SID}]), lambda cg: cg.list())
    assert page.items[0].sandbox_id == SID and page.next_token == "after"
    assert page.partial is expected and page.unreachable_nodes == ("a", "b", "c")


def test_secret_pages_ignore_sandbox_headers(invoke):
    headers = {"X-CellGlen-Partial": "true", "X-CellGlen-Unreachable-Nodes": "missing"}
    page = invoke(lambda _: httpx.Response(200, headers=headers, json=[]), lambda cg: cg.list_secrets())
    assert (page.items, page.next_token, page.partial, page.unreachable_nodes) == ([], None, False, ())


@pytest.mark.parametrize("capability", [None, "private-spawn-capability"])
def test_spawn_capability_is_optional_and_hidden_in_create_info(invoke, capability):
    payload = DESCRIPTOR if capability is None else {**DESCRIPTOR, "spawnCapability": capability}

    def handler(req):
        assert (req.method, req.url.path) == ("POST", "/v2/sandboxes")
        return httpx.Response(201, json=payload)

    box = invoke(handler, lambda cg: cg.create("base"))
    assert box.info.spawn_capability == capability
    assert "spawn_capability" not in repr(box.info)
    if capability is not None:
        assert capability not in repr(box.info)


def test_trigger_template_build_warns_but_still_acknowledges(invoke):
    def handler(req):
        assert (req.method, req.url.path, req.content) == ("POST", "/v3/templates/base/builds/b", b"")
        return httpx.Response(202, json={"templateID": "base", "buildID": "b", "status": "ready", "tags": ["v1"]})

    with pytest.warns(DeprecationWarning, match="create_template already queues the build"):
        status = invoke(handler, lambda cg: cg.trigger_template_build("base", "b"))
    assert (status.build_id, status.status, status.tags) == ("b", "ready", ["v1"])


def test_policy_revision_remains_importable_and_constructible():
    with pytest.warns(DeprecationWarning, match="PolicyRevision is deprecated"):
        revision = PolicyRevision("pol", "inc", 7, "active", 4, 8)
    assert (revision.revision, revision.state, revision.max_instances) == (7, "active", 4)


_LIVE_BRANCH = {"branch": 0, "sandboxID": "survivor", "accessToken": "private-token", "error": "rollback_failed"}
_ROLLED_BACK_BRANCH = {"branch": 1, "rolledBack": True}
_FAILED_BRANCH = {"branch": 2, "error": "spawn_failed"}
_PARTIAL_FORK = {"sourceSandboxID": SID, "created": 1, "failed": 1,
                 "branches": [_LIVE_BRANCH, _ROLLED_BACK_BRANCH, _FAILED_BRANCH]}


@pytest.mark.parametrize("step", [{}, {"step": ""}, {"step": "one"}], ids=["omitted", "empty", "exact"])
def test_rollback_preserves_survivors_without_printing_credentials(invoke, step):
    partial = {**_PARTIAL_FORK, **step, "message": "contains private-token"}

    def handler(req):
        assert (req.method, req.url.path) == ("POST", V2 + "/checkpoints/step/fork")
        assert json.loads(req.content) == {"step": "one", "count": 3, "rollbackOnError": True}
        return httpx.Response(500, json=partial)

    with pytest.raises(PartialForkError) as exc:
        invoke(handler, lambda cg: cg.fork_step(SID, "one", count=3, rollback_on_error=True))
    error = exc.value
    assert error.response is not None and error.response.is_closed
    assert error.status_code == 500 and error.body == partial == error.response.json()
    assert error.survivors == ["survivor"]
    result = ForkStepResult.from_dict(error.body)
    assert result.branches[0].sandbox_id == "survivor" and result.branches[0].access_token == "private-token"
    assert result.branches[1].rolled_back and result.branches[1].access_token is None
    for printed in (repr(result), str(error), repr(error)):
        assert "private-token" not in printed


def test_partial_fork_reports_each_live_id_in_response_order(invoke):
    another = {"branch": 1, "sandboxID": "another"}
    skipped = {**_FAILED_BRANCH, "error": "cancelled"}
    partial = {**_PARTIAL_FORK, "created": 2, "branches": [another, skipped, _LIVE_BRANCH]}
    with pytest.raises(PartialForkError) as exc:
        invoke(lambda _: httpx.Response(500, json=partial),
               lambda cg: cg.fork_step(SID, "one", count=3, rollback_on_error=True))
    assert exc.value.survivors == ["another", "survivor"]


@pytest.mark.parametrize("options,sent", [
    ({}, {}),
    ({"rollback_on_error": False}, {"rollbackOnError": False}),
], ids=["omitted", "false"])
def test_partial_fork_requires_requested_rollback(invoke, options, sent):
    def handler(req):
        assert json.loads(req.content) == {"step": "one", "count": 3, **sent}
        return httpx.Response(500, json=_PARTIAL_FORK)

    with pytest.raises(HTTPError) as exc:
        invoke(handler, lambda cg: cg.fork_step(SID, "one", count=3, **options))
    assert type(exc.value) is HTTPError and exc.value.body == _PARTIAL_FORK


@pytest.mark.parametrize("patch", [
    {"sourceSandboxID": "other"},
    {"step": "other"},
    {"step": None},
    {"created": True},
    {"created": 0},
    {"created": 2},
    {"failed": -1},
    {"failed": 0},
    {"failed": 2},
    {"failed": True},
    {"failed": "1"},
    {"artifactRef": 123},
    {"branches": [_LIVE_BRANCH]},
    {"branches": [_LIVE_BRANCH, None, _FAILED_BRANCH]},
    {"branches": [_LIVE_BRANCH, {"rolledBack": True}, _FAILED_BRANCH]},
    {"branches": [_LIVE_BRANCH, _ROLLED_BACK_BRANCH, {**_FAILED_BRANCH, "branch": 0}]},
    {"branches": [_LIVE_BRANCH, _ROLLED_BACK_BRANCH, {**_FAILED_BRANCH, "branch": 3}]},
    {"branches": [_LIVE_BRANCH, _ROLLED_BACK_BRANCH, {**_FAILED_BRANCH, "branch": -1}]},
    {"branches": [_LIVE_BRANCH, _ROLLED_BACK_BRANCH, {**_FAILED_BRANCH, "branch": True}]},
    {"branches": [{**_LIVE_BRANCH, "sandboxID": SID}, _ROLLED_BACK_BRANCH, _FAILED_BRANCH]},
    {"branches": [{**_LIVE_BRANCH, "sandboxID": ""}, _ROLLED_BACK_BRANCH, _FAILED_BRANCH]},
    {"branches": [{**_LIVE_BRANCH, "sandboxID": "  "}, _ROLLED_BACK_BRANCH, _FAILED_BRANCH]},
    {"created": 2, "branches": [_LIVE_BRANCH, {**_LIVE_BRANCH, "branch": 1}, _FAILED_BRANCH]},
    {"branches": [{**_LIVE_BRANCH, "rolledBack": "false"}, _ROLLED_BACK_BRANCH, _FAILED_BRANCH]},
    {"branches": [_LIVE_BRANCH, {**_ROLLED_BACK_BRANCH, "accessToken": "stale"}, _FAILED_BRANCH]},
    {"branches": [{"branch": 0}, _ROLLED_BACK_BRANCH, _FAILED_BRANCH]},
    {"branches": [{**_LIVE_BRANCH, "error": ""}, _ROLLED_BACK_BRANCH, _FAILED_BRANCH]},
    {"branches": [_LIVE_BRANCH, {**_ROLLED_BACK_BRANCH, "error": "cancelled"}, _FAILED_BRANCH]},
    {"branches": [_LIVE_BRANCH, _ROLLED_BACK_BRANCH, {"branch": 2}]},
    {"branches": [_LIVE_BRANCH, _ROLLED_BACK_BRANCH, {**_FAILED_BRANCH, "error": "rollback_failed"}]},
    {"branches": [_LIVE_BRANCH, _ROLLED_BACK_BRANCH, {**_FAILED_BRANCH, "error": ["cancelled"]}]},
    {"created": 2, "branches": [_LIVE_BRANCH, {"branch": 1, "sandboxID": "another", "error": "spawn_failed"},
                                _FAILED_BRANCH]},
])
def test_malformed_partial_fork_stays_generic(invoke, patch):
    body = {**_PARTIAL_FORK, **patch}
    with pytest.raises(HTTPError) as exc:
        invoke(lambda _: httpx.Response(500, json=body),
               lambda cg: cg.fork_step(SID, "one", count=3, rollback_on_error=True))
    assert type(exc.value) is HTTPError and exc.value.body == body


@pytest.mark.parametrize("body", [b"text failure", b'{"branches": []}{}', b'["error"]'])
def test_non_result_step_fork_errors_stay_generic(invoke, body):
    with pytest.raises(HTTPError) as exc:
        invoke(lambda _: httpx.Response(500, content=body),
               lambda cg: cg.fork_step(SID, "one", count=3, rollback_on_error=True))
    assert type(exc.value) is HTTPError and exc.value.response.content == body


def test_e2b_fork_never_classifies_a_partial_step_reply(invoke):
    with pytest.raises(HTTPError) as exc:
        invoke(lambda _: httpx.Response(500, json=_PARTIAL_FORK), lambda cg: cg.fork(SID, count=3))
    assert type(exc.value) is HTTPError and exc.value.body == _PARTIAL_FORK


@pytest.mark.parametrize("access_token", ["live-child-token", DESCRIPTOR["envdAccessToken"]])
def test_handle_step_fork_validates_source_token(invoke, access_token):
    def handler(req):
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        assert (req.method, req.url.path) == ("POST", V2 + "/checkpoints/step/fork")
        branches = [{**_LIVE_BRANCH, "accessToken": access_token}, _ROLLED_BACK_BRANCH, _FAILED_BRANCH]
        return httpx.Response(500, json={**_PARTIAL_FORK, "branches": branches})

    async def action_async(cg):
        box = await cg.connect(SID)
        return await box.fork_step("one", count=3, rollback_on_error=True)

    def action(cg):
        box = cg.connect(SID)
        return box.fork_step("one", count=3, rollback_on_error=True)

    expected = HTTPError if access_token == DESCRIPTOR["envdAccessToken"] else PartialForkError
    with pytest.raises(expected) as exc:
        invoke(handler, lambda cg: action(cg) if isinstance(cg, cellglen.CellGlenClient) else action_async(cg))
    assert type(exc.value) is expected


@pytest.mark.parametrize("action,message", [
    (lambda cg: cg.fork_step(SID, "one", rollback_on_error=True), "step fork rolled back"),
    (lambda cg: cg.update_network(SID, allow_out=[]), "immutable_network_mode"),
    (lambda cg: cg.create_secret("demo", "sample"), "secret name already exists"),
])
def test_management_conflict(invoke, action, message):
    with pytest.raises(ConflictError, match=message) as exc:
        invoke(lambda _: httpx.Response(409, json={"message": message}), action)
    assert exc.value.status_code == 409


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize("source", ["admission", "get", "connect"])
def test_wait_refreshes_handle_and_guest_credentials(mode, source, clock):
    states = iter(["queued", "starting", "running"])
    connects = []

    def handler(req):
        if req.url.path == "/v2/sandboxes":
            assert req.method == "POST" and req.headers["Prefer"] == "respond-async"
            accepted = {"sandboxID": SID, "state": "queued"}
            if source == "admission":
                accepted.update(envdAccessToken="retained", trafficAccessToken="retained-app")
            return httpx.Response(202, json=accepted)
        if req.url.path == V2:
            assert req.method == "GET" and req.headers["X-API-KEY"] == "key"
            state = next(states)
            info: dict[str, object] = {"sandboxID": SID, "state": state}
            if state == "running":
                info.update(envdVersion="ready", metadata={"stage": "test"})
                if source == "get":
                    info["envdAccessToken"] = "refreshed"
            return httpx.Response(200, json=info)
        if req.url.path == V2 + "/connect":
            connects.append(req.method)
            assert json.loads(req.content) == {}  # no lease extension
            return httpx.Response(200, json={**DESCRIPTOR, "trafficAccessToken": "connected-app"})
        assert str(req.url) == DATA + "/files?path=log"
        assert req.headers["X-Access-Token"] == {"admission": "retained", "get": "refreshed",
                                                 "connect": "guest-token"}[source]
        return httpx.Response(200, content=b"up")

    async def run():
        async with async_client(handler) as cg:
            box = await cg.create("base", respond_async=True)
            observed = await box.refresh()
            assert observed.envd_access_token is None and observed.traffic_access_token is None
            info = await box.wait_ready(poll_interval=0.25)
            assert info is box.info and await box.get_file("log") == b"up"
            return info

    if mode == "async":
        info = asyncio.run(run())
    else:
        with client(handler) as cg:
            box = cg.create("base", respond_async=True)
            observed = box.refresh()
            assert observed.envd_access_token is None and observed.traffic_access_token is None
            info = box.wait_ready(poll_interval=0.25)
            assert info is box.info and box.get_file("log") == b"up"
    assert info.state == "running" and info.envd_version == "ready" and info.metadata == {"stage": "test"}
    assert info.traffic_access_token == {"admission": "retained-app", "connect": "connected-app", "get": None}[source]
    assert clock == [0.25] and connects == (["POST"] if source == "connect" else [])


@pytest.mark.parametrize("details,message", [
    ({"state": "failed", "errorCode": "boot_failed"}, "failed: boot_failed"),
    ({"state": "failed", "failureReason": "out of memory"}, "out of memory"),
    ({"state": "failed", "error": "startup refused"}, "startup refused"),
    ({"state": "stopped"}, "stopped"), ({"state": "terminated"}, "terminated"),
    ({"state": "paused"}, "paused"), ({"state": "hibernated"}, "hibernated"),
    ({"state": "paused", "cellglenState": "remote-hibernated"}, "remote-hibernated"),
    ({"state": "remote-hibernated"}, "remote-hibernated"),
])
def test_wait_rejects_terminal_or_suspended_states_immediately(invoke, clock, details, message):
    def handler(req):
        assert (req.method, str(req.url)) == ("GET", API + V2)
        return httpx.Response(200, json={"sandboxID": SID, **details})

    with pytest.raises(CellGlenError, match=message) as exc:
        invoke(handler, lambda cg: cg.wait_ready(SID))
    assert exc.value.error_code == details.get("errorCode") and not clock


def test_gone_error_is_exported():
    assert "GoneError" in cellglen.__all__


@pytest.mark.parametrize("status,error,code,message,hint", [
    (410, GoneError, "sandbox_oom_killed", "Sandbox ran out of memory", "Inspect the sandbox or dismiss it"),
    (410, GoneError, "sandbox_failed", "Sandbox terminated", "Inspect the sandbox or dismiss it"),
    (404, NotFoundError, None, "Sandbox not found", None),
])
def test_connect_distinguishes_gone_from_not_found(invoke, status, error, code, message, hint):
    body = {"code": status, "message": message}
    if code is not None:
        body.update(error_code=code, hint=hint)

    def handler(req):
        assert (req.method, str(req.url)) == ("POST", API + V2 + "/connect")
        return httpx.Response(status, json=body)

    with pytest.raises(error, match=message) as exc:
        invoke(handler, lambda cg: cg.connect(SID))
    assert isinstance(exc.value, HTTPError)
    assert (exc.value.status_code, exc.value.error_code, exc.value.hint) == (status, code, hint)
    assert exc.value.body == body
    assert exc.value.response is not None and exc.value.response.status_code == status


def test_deleted_during_startup(invoke, clock):
    replies = iter([httpx.Response(200, json={"sandboxID": SID, "state": "starting"}),
                    httpx.Response(404, json={"message": "sandbox deleted"})])
    with pytest.raises(NotFoundError, match="sandbox deleted"):
        invoke(lambda _: next(replies), lambda cg: cg.wait_ready(SID))
    assert clock == [0.5]


@pytest.mark.parametrize("state", ["running", "failed", "queued", "starting"])
def test_wait_response_at_deadline(invoke, clock, state):
    def handler(req):
        clock.append(req.extensions["timeout"]["read"])
        return httpx.Response(200, json={"sandboxID": SID, "state": state})

    def wait():
        return invoke(handler, lambda cg: cg.wait_ready(SID, timeout=1))

    if state == "running":
        assert wait().state == "running"
    elif state == "failed":
        with pytest.raises(CellGlenError, match="failed"):
            wait()
    else:
        with pytest.raises(TimeoutError):
            wait()
    assert clock == [1]


@pytest.mark.parametrize("status", [200, 503, None])
def test_wait_limits_poll_and_retry_sleep_to_remaining_deadline(invoke, clock, status):
    calls = []

    def handler(req):
        calls.append(req.extensions["timeout"]["read"])
        if status is None:
            raise httpx.ConnectError("unreachable")
        return httpx.Response(status, headers={"Retry-After": "1"}, json={"sandboxID": SID, "state": "queued"})

    with pytest.raises(TimeoutError):
        invoke(handler, lambda cg: cg.wait_ready(SID, timeout=0.125))
    assert clock == [0.125] and calls == [0.125]


@pytest.mark.parametrize("max_retries", [0, 2])
def test_wait_deadline_during_request(invoke, clock, max_retries):
    def handler(req):
        clock.append(req.extensions["timeout"]["read"])
        raise httpx.ReadTimeout("slow owner")

    with pytest.raises(TimeoutError):
        invoke(handler, lambda cg: cg.wait_ready(SID, timeout=1), max_retries=max_retries)
    assert clock == [1]


def test_wait_invalid_state_and_interval(invoke):
    with pytest.raises(ProtocolError, match="Missing sandbox state"):
        invoke(lambda _: httpx.Response(200, json={"sandboxID": SID}), lambda cg: cg.wait_ready(SID))
    with pytest.raises(ValueError, match="poll interval"):
        invoke(lambda _: pytest.fail("invalid poll"), lambda cg: cg.wait_ready(SID, poll_interval=-1))


def test_wait_requires_credentials_after_connect():
    def handler(req):
        if req.url.path == "/v2/sandboxes":
            return httpx.Response(202, json={"sandboxID": SID, "state": "starting"})
        return httpx.Response(200, json={"sandboxID": SID, "state": "running"})

    with client(handler) as cg, pytest.raises(ProtocolError, match="Missing guest access token"):
        cg.create(respond_async=True).wait_ready()


def test_non_json_success_and_error(invoke):
    with pytest.raises(ProtocolError, match="Expected a JSON response"):
        invoke(lambda _: httpx.Response(200, content=b"invalid"), lambda cg: cg.list_secrets())
    with pytest.raises(HTTPError) as exc:
        invoke(lambda _: httpx.Response(500, content=b"unavailable"), lambda cg: cg.get_secret("demo"))
    assert exc.value.body == b"unavailable"


@pytest.mark.parametrize("retry", [False, True])
@pytest.mark.parametrize("error,reading", [(httpx.ConnectError, False), (httpx.RemoteProtocolError, False),
                                           (httpx.RemoteProtocolError, True)])
def test_transport_retries_require_replayable_request(invoke, clock, retry, error, reading):
    requests = []
    key = "stable" if retry else None
    body = Body(b'{"sandboxID":', error("connection lost"))

    def handler(req):
        requests.append((req.headers.get("Idempotency-Key"), json.loads(req.content)))
        if len(requests) == 1:
            if reading:
                return httpx.Response(201, stream=body)
            raise error("connection lost")
        return httpx.Response(201, json=DESCRIPTOR)

    def create(cg):
        return cg.create("base", idempotency_key=key)

    if retry:
        assert invoke(handler, create).id == SID
        assert clock == [0.25]
    else:
        with pytest.raises(TransportError) as exc:
            invoke(handler, create)
        assert isinstance(exc.value.__cause__, error) and not clock
    assert requests == [(key, {"templateID": "base"})] * (2 if retry else 1)
    if reading:
        assert body.closed


@pytest.mark.parametrize("mode", ["sync", "async"])
def test_stream_retries_only_before_handoff(mode, clock):
    calls = []
    body = Body(b"partial", httpx.RemoteProtocolError("lost body"))

    def handler(req):
        calls.append(req.url.path)
        if len(calls) == 1:
            raise httpx.ConnectError("unreachable")
        return httpx.Response(200, stream=body)

    async def run():
        async with async_client(handler) as cg, cg._http.stream("GET", V2, retry=True) as response:
            await response.aread()

    with pytest.raises(httpx.RemoteProtocolError, match="lost body"):
        if mode == "async":
            asyncio.run(run())
        else:
            with client(handler) as cg, cg._http.stream("GET", V2, retry=True) as response:
                response.read()
    assert calls == [V2, V2] and clock == [0.25] and body.closed


def test_request_transport_error(invoke, clock):
    def handler(_):
        raise httpx.ConnectError("unreachable")

    with pytest.raises(TransportError) as exc:
        invoke(handler, lambda cg: cg.list())
    assert isinstance(exc.value.__cause__, httpx.ConnectError)
    assert clock == [0.25, 0.5]


def test_transport_and_status_failures_share_retry_budget(invoke, clock):
    replies = iter([httpx.Response(503), httpx.ConnectError("lost"), httpx.Response(200, json=DESCRIPTOR)])

    def handler(_):
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply

    with pytest.raises(TransportError):
        invoke(handler, lambda cg: cg.get(SID), max_retries=1, max_retry_delay=0.1)
    assert clock == [0.1]


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize("read,timeout_ms,expected", [
    (60, 60_000, 65), (60, 120_000, 125), (180, 120_000, 180), (None, 120_000, None), (1, 0, 1),
])
def test_exec_extends_only_its_own_read_timeout(mode, read, timeout_ms, expected):
    configured = httpx.Timeout(connect=2, read=read, write=3, pool=4)
    timeouts = []

    def handler(req):
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        assert req.url.path == "/exec"
        timeouts.append(req.extensions["timeout"])
        return httpx.Response(200, json={**EXEC, "timedOut": True})

    async def run():
        async with async_client(handler, timeout=configured) as cg:
            box = await cg.connect(SID)
            assert (await box.exec(["sleep", "180"], timeout_ms=timeout_ms)).timed_out
            await box.exec(["true"])

    if mode == "async":
        asyncio.run(run())
    else:
        with client(handler, timeout=configured) as cg:
            box = cg.connect(SID)
            assert box.exec(["sleep", "180"], timeout_ms=timeout_ms).timed_out
            box.exec(["true"])
    assert timeouts == [{**configured.as_dict(), "read": expected}, configured.as_dict()]


def test_invalid_identifiers_and_retry_limits(invoke):
    with pytest.raises(ValueError, match="dot segment"):
        invoke(lambda _: pytest.fail("invalid ID"), lambda cg: cg.delete_secret(".."))
    with pytest.raises(ValueError, match="Retry limits"):
        client(lambda _: pytest.fail("invalid retries"), max_retries=-1)


@pytest.mark.parametrize("mode", ["sync", "async"])
def test_invalid_guest_requests_do_not_reach_gateway(mode):
    def handler(req):
        assert req.url.path == "/v2/sandboxes"
        return httpx.Response(202, json={"sandboxID": SID, "state": "starting"})

    token = PortToken("scoped", 8090, "later")

    async def run():
        async with async_client(handler) as cg:
            box = await cg.create(respond_async=True)
            with pytest.raises(ValueError, match="absolute path"):
                await box.connect_port(8080, "//invalid")
            with pytest.raises(ValueError, match="different port"):
                await box.connect_port(8080, token=token)
            with pytest.raises(ValueError, match="argument vector"):
                await box.exec("echo")
            with pytest.raises(CellGlenError, match="no guest access token"):
                await box.get_file("file")

    if mode == "async":
        asyncio.run(run())
    else:
        with client(handler) as cg:
            box = cg.create(respond_async=True)
            with pytest.raises(ValueError, match="absolute path"):
                box.connect_port(8080, "//invalid")
            with pytest.raises(ValueError, match="different port"):
                box.connect_port(8080, token=token)
            with pytest.raises(ValueError, match="argument vector"):
                box.exec("echo")
            with pytest.raises(CellGlenError, match="no guest access token"):
                box.get_file("file")
