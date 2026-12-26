import json
import re
import struct
from collections import deque
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import httpx
import pytest

from cellglen import (
    AuthenticationError, CellGlenClient, CellGlenError, HTTPError, NotFoundError, PendingOperation,
    ProtocolError, RateLimitError, TransportError, UnavailableError, UnsupportedError,
)

API = "https://api.example.test"
DATA = "https://guest.example.test"
SID = "sbx-a"
V2 = f"/v2/sandboxes/{SID}"
V1 = f"/v1/sandboxes/{SID}"
DESCRIPTOR = {"sandboxID": SID, "templateID": "base", "envdAccessToken": "guest-token",
              "envdVersion": "0.10.0+cellglen.native1", "futureField": "ignored"}
PAUSED = {"sandboxID": SID, "state": "paused", "cellglenState": "hibernated",
          "lifecycle": {"level": "hibernate", "future": 42}}
VOLUME = {"id": "work", "name": "cache", "state": "available", "size_mib": 8,
          "filesystem": "ext4", "labels": None, "mount_path": "/mnt/cache",
          "created_at": "t", "updated_at": "t", "revision": 9, "fence_token": 0,
          "future": 10}
RECEIPT = {"id": "cp", "manifestSHA256": "digest", "version": 2, "future": 99}
TEMPLATE = {"templateID": "base", "readyNodes": 2, "unknown": True}
ATTACHMENT = {"volumeID": "work", "mountPath": "/mnt/cache", "readOnly": True, "slot": 1}
TOKEN = {"token": "scoped", "port": 8080, "expiresAt": "tomorrow", "future": "ignored"}
EXEC = {"stdout": "aGkA", "stderr": None, "exitCode": 7, "timedOut": False,
        "stdoutTruncated": True, "stderrTruncated": False, "stdoutDroppedBytes": 4, "stderrDroppedBytes": 0}


# Expected requests and replies are declared independently of the implementation.
# Both public clients run against this matrix. A tuple whose path is a full URL
# addresses the data gateway and must never carry the controller API key.
CASES = [
    ("create", ("base",), {"timeout": 17, "storageMode": "none", "respond_async": True, "idempotency_key": "id"},
     "POST", "/v2/sandboxes", {"templateID": "base", "timeout": 17, "storageMode": "none"}, 202,
     DESCRIPTOR, lambda r: r.info.envd_version, DESCRIPTOR["envdVersion"]),
    ("list", (), {"next_token": "ct", "metadata": {"a+b": "a &%"}, "state": "paused", "limit": 1,
                  "started_after": "2026-01-01T00:00:00Z", "order": "asc", "template": "base"},
     "GET", "/v2/sandboxes?limit=1&nextToken=ct&state=paused&metadata=a%25252Bb%3Da%252B%252526%252525&template=base&order=asc&startedAfter=2026-01-01T00%3A00%3A00Z",
     None, 200, [PAUSED], lambda r: (r.items[0].state, r.items[0].cellglen_state, r.items[0].lifecycle, r.next_token),
     ("paused", "hibernated", PAUSED["lifecycle"], "next")),
    ("get", (SID,), {}, "GET", V2, None, 200, {"sandboxID": SID, "state": "remote-hibernated"},
     lambda r: r.state, "remote-hibernated"),
    ("get", ("odd/name?+",), {}, "GET", "/v2/sandboxes/odd%2Fname%3F%2B", None, 200, PAUSED,
     lambda r: r.envd_access_token, None),
    ("connect", (SID,), {"timeout": 10}, "POST", V2 + "/connect", {"timeout": 10}, 201, DESCRIPTOR,
     lambda r: r.id, SID),
    ("delete", (SID,), {}, "DELETE", V2, None, 204, None, lambda r: r, None),
    ("batch", ([{"op": "create", "templateID": "base", "timeoutSeconds": 20},
                {"op": "rewind", "sandboxID": SID, "step": "one"}, {"op": "delete", "sandboxID": "other"}],),
     {"deterministic": {"seed": 7}, "respond_async": True, "idempotency_key": "id"}, "POST", "/v2/sandboxes/batch",
     {"items": [{"op": "create", "templateID": "base", "timeoutSeconds": 20},
                {"op": "rewind", "sandboxID": SID, "step": "one"}, {"op": "delete", "sandboxID": "other"}],
      "deterministic": {"seed": 7}}, 202,
     {"succeeded": 2, "failed": 1, "results": [
         {"index": 0, "op": "create", "status": 202, "state": "starting", "sandboxID": "new", "accessToken": "batch-token"},
         {"index": 1, "op": "rewind", "status": 200, "sandboxID": SID, "step": "one", "generation": 2},
         {"index": 2, "op": "delete", "status": 404, "error": "sandbox not found", "future": 42}]},
     lambda r: (r.succeeded, r.failed, r.results[0].access_token, r.results[1].generation, r.results[2].error),
     (2, 1, "batch-token", 2, "sandbox not found")),
    ("fork", (SID,), {"count": 2, "timeout": 30}, "POST", f"/sandboxes/{SID}/fork", {"count": 2, "timeout": 30}, 201,
     [{"sandbox": DESCRIPTOR}, {"error": {"code": 503, "message": "no capacity"}}],
     lambda r: (r[0].sandbox_id, r[1]["code"]), (SID, 503)),
    ("create_volume", ("cache", 8), {"volume_id": "work", "mount_path": "/mnt/cache"}, "POST", "/v2/volumes",
     {"name": "cache", "sizeMiB": 8, "id": "work", "mountPath": "/mnt/cache"}, 201, VOLUME, lambda r: r.size_mib, 8),
    ("list_volumes", (), {"limit": 1, "cursor": "ct", "state": "available", "labels": {"x": "1", "y": "2"}},
     "GET", "/v2/volumes?limit=1&cursor=ct&state=available&label=x%3D1&label=y%3D2", None, 200,
     {"volumes": [VOLUME], "next_cursor": "next"}, lambda r: (r.items[0].id, r.next_token), ("work", "next")),
    ("get_volume", ("work",), {}, "GET", "/v2/volumes/work", None, 200, VOLUME, lambda r: r.mount_path, "/mnt/cache"),
    ("delete_volume", ("work",), {"expected_revision": 9}, "DELETE", "/v2/volumes/work?expectedRevision=9",
     None, 204, None, lambda r: r, None),
    ("get_snapshot", ("snap",), {}, "GET", "/v1/snapshots/snap", None, 200,
     {"id": "snap", "sourceId": SID}, lambda r: r["sourceId"], SID),
    ("delete_snapshot", ("snap",), {}, "DELETE", "/v1/snapshots/snap", None, 204, None, lambda r: r, None),
    ("restore_snapshot", ("snap",), {"timeout": 30}, "POST", "/v1/snapshots/snap/restore", {"timeout": 30},
     201, DESCRIPTOR, lambda r: r.info.envd_access_token, "guest-token"),
    ("publish_checkpoint", ("snap",), {"operation_id": "op"}, "POST", "/v1/snapshots/snap/publish",
     {"operationID": "op"}, 201, RECEIPT, lambda r: r.manifest_sha256, "digest"),
    ("list_checkpoints", (), {"limit": 5, "cursor": "ct"}, "GET", "/v1/checkpoints?limit=5&cursor=ct", None, 200,
     {"items": [RECEIPT], "nextCursor": "next"}, lambda r: (r.items[0].version, r.next_token), (2, "next")),
    ("get_checkpoint", ("cp", "digest"), {"manifest_version": 2, "node_id": "one"}, "GET",
     "/v1/checkpoints/cp?manifestSHA256=digest&manifestVersion=2&nodeID=one", None, 200,
     {"id": "cp", "version": 2, "templateID": "base", "archiveSHA256": "blob", "runtime": {"version": "1"}},
     lambda r: (r.manifest_sha256, r.archive_sha256), ("digest", "blob")),
    ("delete_checkpoint", ("cp",), {}, "DELETE", "/v1/checkpoints/cp", None, 200,
     {"id": "cp", "manifestSHA256": "digest", "state": "tombstoned"}, lambda r: r.state, "tombstoned"),
    ("plan_checkpoint", ("cp", "digest"), {"manifest_version": 2, "node_id": "one", "template_id": "base",
                                           "template_manifest_sha256": "template-digest"}, "POST", "/v1/checkpoints/cp/plan",
     {"manifestSHA256": "digest", "manifestVersion": 2, "nodeID": "one", "templateID": "base",
      "templateManifestSHA256": "template-digest"}, 200,
     {"nodeID": "one", "templateID": "base", "fidelity": "rootfs", "reasons": ["missing_memory"], "downgradeReason": "missing_memory", "unknown": {}},
     lambda r: (r.fidelity, r.downgrade_reason), ("rootfs", "missing_memory")),
    ("restore_checkpoint", ("cp", "digest"), {"allow_downgrade": False, "min_fidelity": "memory", "node_id": "one", "operation_id": "stable"},
     "POST", "/v1/checkpoints/cp/restore", {"manifestSHA256": "digest", "allowDowngrade": False,
     "minFidelity": "memory", "nodeID": "one", "operationID": "stable"}, 201, {**DESCRIPTOR, "fidelity": "memory"},
     lambda r: r.info.fidelity, "memory"),
    ("list_templates", (), {}, "GET", "/v2/templates", None, 200, [TEMPLATE], lambda r: r[0].template_id, "base"),
    ("list_templates", (), {"managed": True}, "GET", "/v3/templates", None, 200, [TEMPLATE], lambda r: r[0].ready_nodes, 2),
    ("get_template", ("alias",), {}, "GET", "/templates/aliases/alias", None, 200, TEMPLATE, lambda r: r.template_id, "base"),
    ("create_template", (), {"templateID": "base", "baseImage": "debian:stable", "memoryMB": 512}, "POST", "/v3/templates",
     {"templateID": "base", "baseImage": "debian:stable", "memoryMB": 512}, 202, {**TEMPLATE, "buildID": "b"}, lambda r: r.build_id, "b"),
    ("trigger_template_build", ("base", "b"), {}, "POST", "/v3/templates/base/builds/b", None, 202,
     {**TEMPLATE, "status": "queued"}, lambda r: r.status, "queued"),
    ("template_build_status", ("base", "b"), {"logs_offset": 0}, "GET", "/v3/templates/base/builds/b/status?logsOffset=0", None,
     200, {**TEMPLATE, "logs": ["building"], "logsOffset": 1}, lambda r: (r.logs, r.logs_offset), (["building"], 1)),
    ("delete_template", ("base",), {}, "DELETE", "/v3/templates/base", None, 204, None, lambda r: r, None),
    ("port_token", (SID, 8080), {"ttl_seconds": 20}, "POST", V2 + "/ports/8080/token", {"ttlSeconds": 20}, 200,
     TOKEN, lambda r: (r.token, r.expires_at, "scoped" in repr(r)), ("scoped", "tomorrow", False)),
    ("box.refresh", (), {}, "GET", V2, None, 200, PAUSED, lambda r: r.cellglen_state, "hibernated"),
    ("box.delete", (), {}, "DELETE", V2, None, 204, None, lambda r: r, None),
    ("box.pause", (), {"operation_id": "op"}, "POST", f"/sandboxes/{SID}/pause", None, 204, None, lambda r: r, None),
    ("box.hibernate", (), {"operation_id": "op"}, "POST", V1 + "/suspend", {"level": "hibernate", "operationID": "op"},
     200, PAUSED, lambda r: r.cellglen_state, "hibernated"),
    ("box.hibernate", (), {"operation_id": "op", "remote": True}, "POST", V1 + "/suspend", {"level": "remote", "operationID": "op"},
     200, {"sandboxID": SID, "state": "remote-hibernated"}, lambda r: r.state, "remote-hibernated"),
    ("box.resume", (), {"operation_id": "op"}, "POST", V1 + "/resume", {"operationID": "op"}, 200,
     {**DESCRIPTOR, "state": "running"}, lambda r: r.state, "running"),
    ("box.snapshot", (), {}, "POST", V1 + "/snapshots", None, 201, {"id": "snap", "sourceId": SID}, lambda r: r["id"], "snap"),
    ("box.step", ("one",), {"overwrite": True}, "POST", V2 + "/checkpoints/step", {"step": "one", "overwrite": True},
     201, {"name": "one", "sequence": 1}, lambda r: r["sequence"], 1),
    ("box.list_steps", (), {}, "GET", V2 + "/checkpoints/steps", None, 200, {"generation": 2, "steps": [{"name": "one"}]},
     lambda r: r["steps"], [{"name": "one"}]),
    ("box.rewind", ("one",), {}, "POST", V2 + "/rewind", {"step": "one"}, 200, {"identityPreserved": True},
     lambda r: r["identityPreserved"], True),
    ("box.port_token", (8080,), {}, "POST", V2 + "/ports/8080/token", {}, 200, TOKEN, lambda r: r.port, 8080),
    ("box.connect_port", (8080, "/health?detail=1"), {}, "GET", DATA + "/health?detail=1", None, 200,
     b"healthy", lambda r: r.content, b"healthy"),
    ("box.attach_volume", ("work",), {"read_only": True, "mount_path": "/mnt/cache"}, "POST", V2 + "/volumes/attach",
     {"volumeID": "work", "mountPath": "/mnt/cache", "readOnly": True}, 201, ATTACHMENT, lambda r: r.slot, 1),
    ("box.detach_volume", ("work",), {}, "POST", V2 + "/volumes/detach", {"volumeID": "work"}, 200,
     {"detached": True}, lambda r: r, None),
    ("box.list_volumes", (), {}, "GET", V2 + "/volumes", None, 200, {"volumes": [ATTACHMENT]}, lambda r: r[0].read_only, True),
    ("box.exec", (["echo", "a b"],), {"cwd": "/tmp", "envs": {"X": "Y"}, "timeout_ms": 50, "max_stdout_bytes": 3,
                                      "max_stderr_bytes": 4, "username": "guest"}, "POST", DATA + "/exec?username=guest",
     {"process": {"cmd": "echo", "args": ["a b"], "cwd": "/tmp", "envs": {"X": "Y"}}, "timeoutMs": 50,
      "maxStdoutBytes": 3, "maxStderrBytes": 4}, 200, EXEC,
     lambda r: (r.stdout, r.stderr, r.exit_code, r.stdout_truncated, r.stdout_dropped_bytes), (b"hi\0", b"", 7, True, 4)),
    ("box.get_file", ("/tmp/a+b",), {"username": "guest"}, "GET", DATA + "/files?path=%2Ftmp%2Fa%2Bb&username=guest",
     None, 200, b"\x00\xff", lambda r: r, b"\x00\xff"),
    ("box.put_file", ("/tmp/a+b", b"\x00\xff"), {}, "POST", DATA + "/files?path=%2Ftmp%2Fa%2Bb",
     b"\x00\xff", 200, [{"path": "/tmp/a+b"}], lambda r: r[0]["path"], "/tmp/a+b"),
]


def contract_handler(case):
    name, _, options, method, path, body, status, reply, _, _ = case
    expected = deque()
    if name.startswith("box."):
        expected.append(("POST", API + V2 + "/connect", {}, 200, DESCRIPTOR))
    if name == "box.connect_port":
        expected.append(("POST", API + V2 + "/ports/8080/token", {}, 200, TOKEN))
    expected.append((method, path if path.startswith("https://") else API + path, body, status, reply))

    def handler(req):
        method, url, body, status, reply = expected.popleft()
        assert (req.method, str(req.url)) == (method, url)
        if url.startswith(DATA):
            assert "X-API-KEY" not in req.headers
            assert req.headers["E2b-Sandbox-Id"] == SID
            port = url.startswith(DATA + "/health")
            assert req.headers["E2b-Sandbox-Port"] == ("8080" if port else "49983")
            assert req.headers["X-Access-Token"] == ("scoped" if port else "guest-token")
        else:
            assert req.headers["X-API-KEY"] == "key"
            assert "X-Access-Token" not in req.headers
        if options.get("respond_async"):
            assert req.headers["Prefer"] == "respond-async"
            assert req.headers["Idempotency-Key"] == "id"
        if name == "box.pause" and not expected:
            assert req.headers["X-CellGlen-Operation-ID"] == "op"
        if isinstance(body, dict):
            assert req.headers["Content-Type"] == "application/json"
            assert json.loads(req.content) == body
        else:
            assert req.content == (body or b"")
            if isinstance(body, bytes):
                assert req.headers["Content-Type"] == "application/octet-stream"
        if isinstance(reply, bytes) or reply is None:
            return httpx.Response(status, content=reply)
        return httpx.Response(status, json=reply, headers={"X-Next-Token": "next"})

    return handler, expected


def client(handler, **options):
    return CellGlenClient(API, "key", data_url=DATA, transport=httpx.MockTransport(handler), **options)


@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
def test_contract(case):
    name, args, kwargs, *_, select, result = case
    handler, remaining = contract_handler(case)
    with client(handler) as cg:
        obj, method = (cg.connect(SID), name[4:]) if name.startswith("box.") else (cg, name)
        assert select(getattr(obj, method)(*args, **kwargs)) == result
    assert not remaining


@pytest.mark.parametrize("header, expected", [("2", 2), ("invalid", .25), (None, .25), ("0", 0)])
def test_retry_after_and_backoff(monkeypatch, header, expected):
    replies = iter([httpx.Response(503, headers={"Retry-After": header} if header else {}),
                    httpx.Response(200, json=PAUSED)])
    sleeps = []
    monkeypatch.setattr("cellglen._http.time.sleep", sleeps.append)
    with client(lambda _: next(replies)) as cg:
        assert cg.get(SID).cellglen_state == "hibernated"
    assert sleeps == [expected]


def test_retry_after_http_date(monkeypatch):
    date = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=4), usegmt=True)
    replies = iter([httpx.Response(429, headers={"Retry-After": date}), httpx.Response(200, json=PAUSED)])
    sleeps = []
    monkeypatch.setattr("cellglen._http.time.sleep", sleeps.append)
    with client(lambda _: next(replies)) as cg:
        assert cg.get(SID).state == "paused"
    assert len(sleeps) == 1 and 0 < sleeps[0] <= 4


@pytest.mark.parametrize("header, retries", [("99", 0), ("0", 2)])
def test_retry_limits(monkeypatch, header, retries):
    sleeps = []
    monkeypatch.setattr("cellglen._http.time.sleep", sleeps.append)
    with client(lambda _: httpx.Response(503, headers={"Retry-After": header})) as cg:
        with pytest.raises(UnavailableError):
            cg.get(SID)
    assert sleeps == [0] * retries


@pytest.mark.parametrize("key", [None, "safe-create-key"])
def test_create_only_retries_with_stable_key(key):
    requests = []

    def handler(req):
        requests.append((req.headers.get("Idempotency-Key"), json.loads(req.content)))
        if len(requests) == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(201, json=DESCRIPTOR)

    with client(handler) as cg:
        if key:
            assert cg.create("base", idempotency_key=key).id == SID
            assert requests == [(key, {"templateID": "base"})] * 2
        else:
            with pytest.raises(RateLimitError):
                cg.create("base")
            assert len(requests) == 1


@pytest.mark.parametrize("status, error", [(401, AuthenticationError), (404, NotFoundError), (501, UnsupportedError)])
def test_error_code_hint_and_logs_route(status, error):
    def handler(req):
        assert req.url.path == V2 + "/logs"
        return httpx.Response(status, json={"code": status, "message": "failure", "error_code": "stable", "hint": "try another way"})

    with client(handler) as cg, pytest.raises(error, match="failure") as exc:
        cg.logs(SID)
    assert (exc.value.status_code, exc.value.error_code, exc.value.hint) == (status, "stable", "try another way")


def preview_handler(status):
    def handler(req):
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        if req.url.path == V2 + "/ports/8080/token":
            return httpx.Response(200, json=TOKEN)
        assert str(req.url) == DATA + "/app"
        assert req.headers["X-Access-Token"] == "scoped"
        headers = {"ETag": '"app-version"'}
        if status == 302:
            headers["Location"] = "https://somewhere.example.test/redirect"
        return httpx.Response(status, headers=headers, content=b"app error" if status == 418 else b"")

    return handler


def assert_preview_response(response, status):
    assert response.status_code == status
    assert response.headers["ETag"] == '"app-version"'
    if status == 302:
        assert response.headers["Location"] == "https://somewhere.example.test/redirect"
    if status == 418:
        assert response.content == b"app error"


@pytest.mark.parametrize("status", [302, 304, 418])
def test_connect_port_preserves_app_responses(status):
    with client(preview_handler(status)) as cg:
        box = cg.connect(SID)
        if status == 418:
            with pytest.raises(HTTPError) as exc:
                box.connect_port(8080, "/app")
            assert_preview_response(exc.value.response, status)
        else:
            assert_preview_response(box.connect_port(8080, "/app"), status)


def test_management_redirect_remains_an_http_error():
    with client(lambda _: httpx.Response(307, headers={"Location": "/other"})) as cg:
        with pytest.raises(HTTPError) as exc:
            cg.get(SID)
    assert exc.value.response.headers["Location"] == "/other"


@pytest.mark.parametrize("method, args, payload", [
    ("get", (SID,), []),
    ("get", (SID,), {}),
    ("get_checkpoint", ("cp", "digest"), []),
    ("batch", ([],), {"results": None}),
    ("batch", ([],), {"results": [{}], "succeeded": 0, "failed": 1}),
    ("exec", (["true"],), {**EXEC, "stdout": "!invalid!"}),
    ("exec", (["true"],), {**EXEC, "stderr": 42}),
])
def test_malformed_models_raise_protocol_error(method, args, payload):
    def handler(req):
        body = DESCRIPTOR if req.url.path == V2 + "/connect" else payload
        return httpx.Response(200, json=body)

    with client(handler) as cg:
        target = cg.connect(SID) if method == "exec" else cg
        with pytest.raises(ProtocolError, match="Malformed API response payload"):
            getattr(target, method)(*args)


def test_checkpoint_restore_replays_pending_continuation():
    saved = {"state": "unknown", "version": 1, "manifestVersion": 2, "manifestSHA256": "digest", "nodeID": "one",
             "checkpointID": "cp", "sandboxID": SID, "operationID": "op", "timeout": 30, "allowDowngrade": False}
    requests = []

    def handler(req):
        assert req.url.path == "/v1/checkpoints/cp/restore"
        requests.append(json.loads(req.content))
        return httpx.Response(202, json=saved) if len(requests) == 1 else httpx.Response(201, json=DESCRIPTOR)

    with client(handler) as cg:
        with pytest.raises(PendingOperation) as exc:
            cg.restore_checkpoint("cp", "digest")
        assert cg.restore_checkpoint("cp", **exc.value.continuation).id == SID
    assert requests == [{"manifestSHA256": "digest"}, saved]


def frame(payload, flag=0):
    body = json.dumps(payload).encode()
    return struct.pack("!BI", flag, len(body)) + body


TAR_FRAMES = (frame({"event": {"start": {"pid": 11}}}),
              frame({"event": {"data": {"stdout": "AP8="}}}),
              frame({"event": {"data": {"stdout": "dGFy"}}}),
              frame({"event": {"end": {"exited": True}}}), frame({}, 2))


def assert_tar_request(req):
    assert str(req.url) == DATA + "/process.Process/Start"
    assert req.headers["Connect-Protocol-Version"] == "1"
    assert req.headers["Content-Type"] == "application/connect+json"
    assert req.headers["Authorization"] == "Basic Z3Vlc3Q6"
    assert req.headers["X-Access-Token"] == "guest-token"
    assert "X-API-KEY" not in req.headers
    flag, length = struct.unpack("!BI", req.content[:5])
    assert (flag, length) == (0, len(req.content) - 5)
    payload = json.loads(req.content[5:])
    tag = payload.pop("tag")
    assert re.fullmatch(r"cellglen-pull-[0-9a-f]{32}", tag)
    assert payload == {"process": {"cmd": "tar", "args": ["-cf", "-", "-C", "/tmp", "--", "-project"]},
                       "stdin": False}
    return tag


def assert_tar_cancel(req, tag):
    assert tag is not None
    assert (req.method, str(req.url)) == ("POST", DATA + "/process.Process/SendSignal")
    assert req.headers["Content-Type"] == "application/json"
    assert req.headers["Authorization"] == "Basic Z3Vlc3Q6"
    assert req.headers["X-Access-Token"] == "guest-token"
    assert req.headers["E2b-Sandbox-Id"] == SID
    assert req.headers["E2b-Sandbox-Port"] == "49983"
    assert "X-API-KEY" not in req.headers
    assert json.loads(req.content) == {"process": {"tag": tag}, "signal": "SIGNAL_SIGKILL"}


class Chunks(httpx.SyncByteStream):
    def __init__(self, chunks, *, timeout=False):
        self.chunks = chunks
        self.timeout = timeout
        self.delivered = 0
        self.closed = False

    def __iter__(self):
        for chunk in self.chunks:
            self.delivered += 1
            yield chunk
        if self.timeout:
            raise httpx.ReadTimeout("tar stream stalled")

    def close(self):
        self.closed = True


def test_tar_push_stream_and_pull_incremental():
    response_stream = Chunks((TAR_FRAMES[0][:3], TAR_FRAMES[0][3:] + TAR_FRAMES[1], *TAR_FRAMES[2:]))

    def handler(req):
        if req.url.path.endswith("/connect"):
            return httpx.Response(200, json=DESCRIPTOR)
        if req.url.path == "/files":
            assert req.method == "POST"
            assert dict(req.url.params) == {"path": "/tmp/project", "extract": "tar", "username": "guest"}
            assert req.headers["Content-Type"] == "application/x-tar"
            assert req.headers["Content-Encoding"] == "gzip"
            assert req.headers["Transfer-Encoding"] == "chunked"
            assert req.content == b"\0\xfftar"
            assert req.headers["X-Access-Token"] == "guest-token" and "X-API-KEY" not in req.headers
            return httpx.Response(200, json=[{"path": "/tmp/project", "type": "directory"}])
        assert_tar_request(req)
        return httpx.Response(200, stream=response_stream)

    with client(handler) as cg:
        box = cg.connect(SID)
        assert box.push("/tmp/project", iter([b"\0\xff", b"tar"]), username="guest", gzip=True)[0]["type"] == "directory"
        with box.pull("/tmp/-project", username="guest") as chunks:
            assert response_stream.delivered == 0
            assert next(chunks) == b"\0\xff" and response_stream.delivered == 2
            assert list(chunks) == [b"tar"]
    assert response_stream.closed


@pytest.mark.parametrize("ending, error, should_cancel", [
    ((), ProtocolError, True),
    ((frame({}, 2),), ProtocolError, True),
    ((frame({"error": {"code": "internal", "message": "broken"}}, 2),), CellGlenError, True),
    ((frame({"event": {"end": {"exited": True, "exitCode": 2}}}),), CellGlenError, False),
])
def test_pull_fails_on_truncated_or_failed_commands(ending, error, should_cancel):
    stream = Chunks(TAR_FRAMES[:2] + ending)
    tag, cancelled = None, False

    def handler(req):
        nonlocal tag, cancelled
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        if req.url.path == "/process.Process/SendSignal":
            assert_tar_cancel(req, tag)
            cancelled = True
            return httpx.Response(404)
        tag = assert_tar_request(req)
        return httpx.Response(200, stream=stream)

    with client(handler) as cg, pytest.raises(error):
        with cg.connect(SID).pull("/tmp/-project", username="guest") as chunks:
            assert next(chunks) == b"\0\xff"
            list(chunks)
    assert stream.closed
    assert cancelled == should_cancel


@pytest.mark.parametrize("timeout", [False, True])
def test_tar_pull_signals_on_early_close_or_timeout(timeout):
    stream = Chunks(TAR_FRAMES[:2], timeout=timeout)
    tag = None
    signals = []

    def handler(req):
        nonlocal tag
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        if req.url.path == "/process.Process/SendSignal":
            assert stream.closed
            assert_tar_cancel(req, tag)
            signals.append(tag)
            return httpx.Response(404)  # Already exited; do not replace the original outcome.
        tag = assert_tar_request(req)
        return httpx.Response(200, stream=stream)

    with client(handler) as cg:
        box = cg.connect(SID)
        with (pytest.raises(TransportError) if timeout else nullcontext()):
            with box.pull("/tmp/-project", username="guest") as chunks:
                assert next(chunks) == b"\0\xff"
                if timeout:
                    next(chunks)
    assert stream.closed and signals == [tag]


@pytest.mark.parametrize("path", ["~", "~/project"])
def test_tar_pull_rejects_home_expansion_without_guest_requests(path):
    def handler(req):
        assert req.url.path == V2 + "/connect"
        return httpx.Response(200, json=DESCRIPTOR)

    with client(handler) as cg:
        box = cg.connect(SID)
        with pytest.raises(ValueError, match="does not expand"), box.pull(path):
            pytest.fail("invalid path started a guest tar")


@pytest.mark.parametrize("details, message, code", [
    ({"message": {"internal": True}, "code": 9}, "Tar command failed", None),
    ({"message": "guest error", "code": "internal"}, "guest error", "internal"),
])
def test_tar_end_stream_error_only_exposes_string_fields(details, message, code):
    def handler(req):
        if req.url.path == V2 + "/connect":
            return httpx.Response(200, json=DESCRIPTOR)
        if req.url.path == "/process.Process/SendSignal":
            return httpx.Response(404)
        assert_tar_request(req)
        return httpx.Response(200, stream=Chunks([frame({"error": details}, 2)]))

    with client(handler) as cg, pytest.raises(CellGlenError, match=message) as exc:
        with cg.connect(SID).pull("/tmp/-project", username="guest") as chunks:
            list(chunks)
    assert exc.value.error_code == code
