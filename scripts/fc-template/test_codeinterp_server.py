import base64
import contextlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import codeinterp_server as server


@contextlib.contextmanager
def loopback():
    with server.make_server(("127.0.0.1", 0)) as httpd:
        thread = threading.Thread(
            target=httpd.serve_forever, kwargs={"poll_interval": 0.01}
        )
        thread.start()
        try:
            yield httpd.server_address
        finally:
            httpd.shutdown()
            thread.join()


class Client:
    def __init__(self, address):
        self.address = address

    @contextlib.contextmanager
    def request(self, method, path, body=None, *, headers=None):
        # A cold matplotlib import can last until the first keepalive.
        conn = http.client.HTTPConnection(*self.address, timeout=2 * server.KEEPALIVE_INTERVAL + 4)
        if isinstance(body, dict):
            body = json.dumps(body).encode()
            headers = {"Content-Type": "application/json", **(headers or {})}
        try:
            conn.request(method, path, body, headers or {})
            with conn.getresponse() as response:
                yield response
        finally:
            conn.close()

    def json(self, method, path, body=None):
        with self.request(method, path, body) as response:
            return response.status, json.load(response)

    def execute(self, code, **options):
        with self.request("POST", "/execute", {"code": code, **options}) as response:
            if response.status != 200:
                raise AssertionError((response.status, response.read()))
            return [json.loads(line) for line in response]

    def raw(self, request):
        with socket.create_connection(self.address, timeout=4) as conn:
            conn.sendall(request)
            with conn.makefile("rb") as wire:
                return int(wire.readline().split()[1])

    @contextlib.contextmanager
    def stream(self, code, **options):
        payload = json.dumps({"code": code, **options}).encode()
        with socket.create_connection(self.address, timeout=4) as conn:
            conn.sendall(
                b"POST /execute HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(payload)}\r\n\r\n".encode()
                + payload
            )
            with conn.makefile("rb") as wire:
                status = wire.readline()
                if not status.startswith(b"HTTP/1.1 200 "):
                    raise AssertionError(status)
                for line in wire:
                    if line == b"\r\n":
                        break
                else:
                    raise AssertionError("Incomplete response headers")
                try:
                    yield conn, (json.loads(line) for line in wire)
                finally:
                    try:
                        conn.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass


def events_of(events, kind):
    return [event for event in events if event["type"] == kind]


def text_of(events, kind):
    return "".join(event["text"] for event in events_of(events, kind))


class InterpreterTests(unittest.TestCase):
    def setUp(self):
        self.client = Client(self.enterContext(loopback()))

    def test_context_lifecycle_and_python_state(self):
        self.assertEqual(self.client.json("GET", "/health"), (200, "OK"))
        with tempfile.TemporaryDirectory() as cwd:
            status, context = self.client.json(
                "POST", "/contexts", {"language": " Python ", "cwd": cwd}
            )
            self.assertEqual(status, 200)
            self.assertEqual(
                context, {"id": context["id"], "language": "python", "cwd": cwd}
            )
            status, contexts = self.client.json("GET", "/contexts")
            self.assertEqual(status, 200)
            self.assertIn(context, contexts)
            self.assertEqual(
                sorted(c["language"] for c in contexts), ["bash", "python", "python"]
            )
            options = {"context_id": context["id"]}
            events = self.client.execute("import os\nx = 20\nos.getcwd()", **options)
            self.assertEqual(
                events[0], {"type": "number_of_executions", "execution_count": 1}
            )
            self.assertEqual(events[-1], {"type": "end_of_execution"})
            self.assertEqual(text_of(events, "result"), cwd)
            again = self.client.execute("x += 22\nx", **options)
            self.assertEqual(again[0]["execution_count"], 2)
            self.assertEqual(text_of(again, "result"), "42")
            self.assertEqual(
                events_of(self.client.execute("x"), "error")[0]["name"], "NameError"
            )

            path = f"/contexts/{context['id']}"
            self.assertEqual(self.client.json("POST", path + "/restart"), (200, None))
            restarted = self.client.execute("x", **options)
            self.assertEqual(restarted[0]["execution_count"], 1)
            self.assertEqual(events_of(restarted, "error")[0]["name"], "NameError")
            self.assertEqual(
                text_of(
                    self.client.execute("import os; os.getcwd()", **options), "result"
                ),
                cwd,
            )
            self.assertEqual(self.client.json("DELETE", path), (200, None))
            for method, url, body in (
                ("POST", path + "/restart", None),
                ("DELETE", path, None),
                ("POST", "/execute", {"code": "1", **options}),
            ):
                with self.client.request(method, url, body) as response:
                    self.assertEqual(response.status, 404)
            self.assertNotIn(context, self.client.json("GET", "/contexts")[1])

    def test_default_python_and_ast_error_semantics(self):
        events = self.client.execute("from __future__ import annotations\na = 17\na")
        self.assertEqual(text_of(events, "result"), "17")
        events = self.client.execute(
            "def f(x: NotDefined): pass\nf.__annotations__", language="python"
        )
        self.assertEqual(events[0]["execution_count"], 2)
        self.assertEqual(text_of(events, "result"), "{'x': 'NotDefined'}")
        error = events_of(self.client.execute("if bad syntax"), "error")[0]
        self.assertEqual(error["name"], "SyntaxError")
        self.assertIn("<cell>", error["traceback"])
        self.assertEqual(text_of(self.client.execute("a"), "result"), "17")
        self.assertFalse(events_of(self.client.execute("None"), "result"))

    def test_python_streams_and_nanosecond_timestamps(self):
        before = time.time_ns()
        events = self.client.execute(
            "import os, sys, time\n"
            "print('stdout')\nprint('stderr', file=sys.stderr)\n"
            "os.write(1, b'\\xe2')\ntime.sleep(0.03)\nos.write(1, b'\\x98\\x83')\n"
            "os.write(2, b'\\xff')\n10"
        )
        after = time.time_ns()
        self.assertEqual(text_of(events, "stdout"), "stdout\n☃")
        self.assertEqual(text_of(events, "stderr"), "stderr\n�")
        for event in events_of(events, "stdout") + events_of(events, "stderr"):
            self.assertIs(type(event["timestamp"]), int)
            self.assertLessEqual(before, event["timestamp"])
            self.assertLessEqual(event["timestamp"], after)
        self.assertEqual(text_of(events, "result"), "10")

    def test_python_environment_restored_after_exception(self):
        self.client.execute("import os; os.environ['CI_EXISTING'] = 'original'")
        original = os.environ.get("CI_EXISTING")
        patched = "sp ace\n'\"$(printf injected)"
        events = self.client.execute(
            "print(os.environ['CI_EXISTING']); print(os.environ['CI_TEMP']); raise ValueError('sentinel')",
            env_vars={"CI_EXISTING": patched, "CI_TEMP": "temporary"},
        )
        self.assertEqual(text_of(events, "stdout"), patched + "\ntemporary\n")
        error = events_of(events, "error")[0]
        self.assertEqual((error["name"], error["value"]), ("ValueError", "sentinel"))
        self.assertIn("ValueError: sentinel", error["traceback"])
        followup = self.client.execute(
            "print(os.environ['CI_EXISTING'], 'CI_TEMP' in os.environ)"
        )
        self.assertEqual(text_of(followup, "stdout"), "original False\n")
        self.assertEqual(os.environ.get("CI_EXISTING"), original)

    def test_bash_state_cwd_environment_and_nonzero_exit(self):
        with tempfile.TemporaryDirectory() as cwd:
            status, context = self.client.json(
                "POST", "/contexts", {"language": "bash", "cwd": cwd}
            )
            self.assertEqual(status, 200)
            options = {"context_id": context["id"]}
            self.client.execute(
                "V='private variable'; fn() { printf '%s\\n' \"$V\"; }; mkdir child; cd child",
                **options,
            )
            value = "sp ace\n\"'$(printf not-run)"
            events = self.client.execute(
                'fn; pwd; /bin/bash -c \'printf "%s\\n" "$TEMP_CI"\'; printf bad >&2; false',
                **options,
                env_vars={"V": value, "TEMP_CI": "exported"},
            )
            self.assertEqual(events[0]["execution_count"], 2)
            self.assertEqual(
                text_of(events, "stdout"), f"{value}\n{cwd}/child\nexported\n"
            )
            self.assertEqual(text_of(events, "stderr"), "bad")
            self.assertIn("status 1", events_of(events, "error")[0]["value"])
            followup = self.client.execute(
                'fn; printf \'%s\\n\' "${TEMP_CI-unset}"; /bin/bash -c \'printf "%s\\n" "${V-unexported}"\'',
                **options,
            )
            self.assertEqual(
                text_of(followup, "stdout"), "private variable\nunset\nunexported\n"
            )
            default = self.client.execute(
                "printf '%s\\n' \"${V-unset}\"", language="bash"
            )
            self.assertEqual(text_of(default, "stdout"), "unset\n")
            died = self.client.execute("exit 7", **options)
            self.assertEqual(
                events_of(died, "error")[0]["name"], "UnexpectedEndOfExecution"
            )
            new = self.client.execute("pwd", **options)
            self.assertEqual(new[0]["execution_count"], 1)
            self.assertEqual(text_of(new, "stdout"), cwd + "\n")

    def test_flat_rich_results_and_display(self):
        events = self.client.execute(
            "class Rich:\n"
            "    def __repr__(self): return 'rich plain'\n"
            "    def _repr_html_(self): return '<b>rich</b>'\n"
            "    def _repr_markdown_(self): return '**rich**'\n"
            "    def _repr_png_(self): return (b'png bytes', {'width': 42})\n"
            "    def _repr_mimebundle_(self):\n"
            "        return ({'application/json': {'answer': 42}, 'custom/type': 'extra'}, {})\n"
            "display(Rich(), 'another')\nRich()"
        )
        displayed, string, main = events_of(events, "result")
        self.assertEqual(
            displayed,
            {
                "type": "result",
                "text": "rich plain",
                "html": "<b>rich</b>",
                "markdown": "**rich**",
                "png": "cG5nIGJ5dGVz",
                "json": {"answer": 42},
                "extra": {"custom/type": "extra"},
                "is_main_result": False,
            },
        )
        self.assertEqual(
            string, {"type": "result", "text": "another", "is_main_result": False}
        )
        self.assertEqual(main, displayed | {"is_main_result": True})

    @unittest.skipUnless(
        importlib.util.find_spec("matplotlib"), "optional matplotlib is not installed"
    )
    def test_matplotlib_inlines_real_png_and_does_not_repeat_it(self):
        events = self.client.execute(
            "import matplotlib.pyplot as plt\nplt.plot([1, 2], [3, 5])\nplt.show()"
        )
        plots = [event for event in events_of(events, "result") if event.get("png")]
        self.assertEqual(len(plots), 1, events)
        self.assertFalse(plots[0]["is_main_result"])
        self.assertTrue(
            base64.b64decode(plots[0]["png"], validate=True).startswith(
                b"\x89PNG\r\n\x1a\n"
            )
        )
        self.assertFalse(
            any(
                "png" in result
                for result in events_of(self.client.execute("2"), "result")
            )
        )

    def test_request_validation_and_body_limit(self):
        for payload, status in (
            (b'{"code":"1","code":"2"}', 422),
            (b'{"code":NaN}', 422),
            (b'{"code":"\xff"}', 422),
            (b'{"code":"\\ud800"}', 422),
            (b"[]", 422),
            (b"{", 422),
            ({}, 422),
            ({"code": 1}, 422),
            ({"code": "1", "unexpected": True}, 422),
            ({"code": "1", "env_vars": []}, 422),
            ({"code": "1", "env_vars": {"KEY": 42}}, 422),
            ({"code": "1", "env_vars": {"=KEY": "x"}}, 422),
            ({"code": "1", "env_vars": {"KEY": "x\0"}}, 422),
            ({"code": "1", "language": "bash", "env_vars": {"x-y": "v"}}, 422),
            ({"code": "1", "context_id": "context", "language": "python"}, 400),
            ({"code": "1", "language": "javascript"}, 400),
        ):
            with (
                self.subTest(payload=payload),
                self.client.request("POST", "/execute", payload) as response,
            ):
                self.assertEqual(response.status, status)
        request = b"POST /execute HTTP/1.1\r\nHost: localhost\r\n"
        for framing, status in (
            (f"Content-Length: {server.MAX_BODY + 1}\r\n".encode(), 413),
            (b"Content-Length: -1\r\n", 400),
            (b"Content-Length: 1\r\nContent-Length: 1\r\n", 400),
            (b"Transfer-Encoding: chunked\r\nContent-Length: 1\r\n", 400),
        ):
            self.assertEqual(self.client.raw(request + framing + b"\r\n"), status)
        with self.client.request(
            "POST", "/execute", b"{}", headers={"Content-Type": "text/plain"}
        ) as response:
            self.assertEqual(response.status, 415)
        with self.client.request("POST", "/contexts", {"cwd": "a\0b"}) as response:
            self.assertEqual(response.status, 422)
        with tempfile.TemporaryDirectory() as parent:
            with self.client.request(
                "POST", "/contexts", {"cwd": parent + "/missing"}
            ) as response:
                self.assertEqual(response.status, 500)

        with patch.object(server, "MAX_BODY", 1024):
            prefix = b'{"code":"12 #'
            suffix = b'"}'
            payload = prefix + b"a" * (1024 - len(prefix) - len(suffix)) + suffix
            with self.client.request("POST", "/execute", payload) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(
                    text_of([json.loads(line) for line in response], "result"), "12"
                )

    def test_context_limit_counts_defaults_and_releases_deletion(self):
        for _ in range(server.MAX_CONTEXTS - len(server.LANGUAGES)):
            status, context = self.client.json("POST", "/contexts", {})
            self.assertEqual(status, 200)
        self.assertEqual(
            len(self.client.json("GET", "/contexts")[1]), server.MAX_CONTEXTS
        )
        with self.client.request("POST", "/contexts", {}) as response:
            self.assertEqual(response.status, 429)
        self.assertEqual(
            self.client.json("DELETE", f"/contexts/{context['id']}"), (200, None)
        )
        self.assertEqual(self.client.json("POST", "/contexts", {})[0], 200)

    def test_streams_output_and_keepalive_before_blocked_code_finishes(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(server, "EXECUTION_TIMEOUT", 4),
            patch.object(server, "KEEPALIVE_INTERVAL", 0.05),
        ):
            gate = Path(root) / "gate"
            code = (
                "import os, time\nprint('streamed')\n"
                f"while not os.path.exists({str(gate)!r}): time.sleep(0.01)\n"
                "19"
            )
            with self.client.stream(code) as (_, stream):
                self.assertEqual(next(stream)["type"], "number_of_executions")
                log = ""
                keepalive = False
                while not (keepalive and "streamed\n" in log):
                    event = next(stream)
                    if event["type"] == "keepalive":
                        keepalive = True
                    elif event["type"] == "stdout":
                        log += event["text"]
                    else:
                        self.fail(event)
                self.assertFalse(gate.exists())
                # Another context and registry access still work during execution.
                self.assertEqual(self.client.json("GET", "/contexts")[0], 200)
                self.assertEqual(
                    text_of(
                        self.client.execute("printf other", language="bash"), "stdout"
                    ),
                    "other",
                )
                gate.touch()
                tail = list(stream)
                self.assertEqual(text_of(tail, "result"), "19")
                self.assertEqual(tail[-1]["type"], "end_of_execution")

    def test_disconnecting_a_queued_run_does_not_cancel_the_active_run(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(server, "EXECUTION_TIMEOUT", 4),
            patch.object(server, "KEEPALIVE_INTERVAL", 0.05),
        ):
            gate = str(Path(root) / "gate")
            first = (
                "import os, time\nvalue = 42\n"
                f"while not os.path.exists({gate!r}): time.sleep(0.01)\n"
                "value"
            )
            with self.client.stream(first) as (_, active):
                self.assertEqual(next(active)["execution_count"], 1)
                with self.client.stream("value = 100") as (_, queued):
                    self.assertEqual(next(queued), {"type": "keepalive"})
                Path(gate).touch()
                self.assertEqual(text_of(list(active), "result"), "42")
            events = self.client.execute("value")
            self.assertEqual(events[0]["execution_count"], 2)
            self.assertEqual(text_of(events, "result"), "42")

    def test_disconnect_of_now_silent_run_escalates_for_descendants(self):
        with tempfile.TemporaryDirectory() as root:
            ready_path = str(Path(root) / "ready")
            signals_path = str(Path(root) / "signals")
            descendant = (
                "import os, signal\n"
                "def record(signum, frame):\n"
                f"    with open({signals_path!r}, 'a') as log: log.write(str(signum) + '\\n')\n"
                "signal.signal(signal.SIGINT, record)\n"
                "signal.signal(signal.SIGTERM, record)\n"
                f"open({ready_path!r}, 'w').close()\n"
                "while True: signal.pause()"
            )
            code = (
                "import os, signal, subprocess, sys, time\n"
                "signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                f"child = subprocess.Popen([sys.executable, '-c', {descendant!r}])\n"
                f"while not os.path.exists({ready_path!r}): time.sleep(0.01)\n"
                "print(child.pid)\nwhile True: signal.pause()"
            )
            with self.client.stream(code) as (_, stream):
                self.assertEqual(next(stream)["type"], "number_of_executions")
                pid_text = ""
                while "\n" not in pid_text:
                    event = next(stream)
                    self.assertEqual(event["type"], "stdout")
                    pid_text += event["text"]
                pid = int(pid_text)
            # The follow-up must acquire the same context after cancellation,
            # even though neither process exited from the first two signals.
            events = self.client.execute("6 * 7")
            self.assertEqual(events[0]["execution_count"], 1)
            self.assertEqual(text_of(events, "result"), "42")
            self.assertEqual(Path(signals_path).read_text().splitlines(), ["2", "15"])
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_timeout_cancels_silent_worker(self):
        with patch.object(server, "EXECUTION_TIMEOUT", 0.7):
            events = self.client.execute("state = 1\nwhile True: pass")
        self.assertEqual(events_of(events, "error")[0]["name"], "TimeoutError")
        self.assertEqual(events[-1]["type"], "end_of_execution")
        followup = self.client.execute("'state' in globals()")
        self.assertEqual(followup[0]["execution_count"], 1)
        self.assertEqual(text_of(followup, "result"), "False")

    def test_restart_cancels_running_context_without_waiting_for_timeout(self):
        status, context = self.client.json("POST", "/contexts", {})
        self.assertEqual(status, 200)
        options = {"context_id": context["id"]}
        with self.client.stream("while True: pass", **options) as (_, stream):
            self.assertEqual(next(stream)["type"], "number_of_executions")
            self.assertEqual(
                self.client.json("POST", f"/contexts/{context['id']}/restart"),
                (200, None),
            )
            events = list(stream)
        self.assertEqual(events_of(events, "error")[0]["name"], "ExecutionCancelled")
        self.assertEqual(events[-1]["type"], "end_of_execution")
        self.assertEqual(text_of(self.client.execute("9", **options), "result"), "9")

    def test_output_limit_and_frame_count_are_enforced(self):
        with patch.object(server, "MAX_OUTPUT", 2048):
            for code in (
                "print('a' * 8192)",
                "import sys; sys.stderr.write('b' * 8192)",
                "'c' * 8192",
            ):
                with self.subTest(code=code):
                    events = self.client.execute(code)
                    self.assertEqual(
                        events_of(events, "error")[0]["name"], "OutputLimitExceeded"
                    )
                    for kind in ("stdout", "stderr", "result"):
                        self.assertLessEqual(len(text_of(events, kind)), 2048)
                    self.assertEqual(events[-1]["type"], "end_of_execution")
        with patch.object(server, "MAX_FRAMES", 4):
            events = self.client.execute("for n in range(500): display(n)")
        self.assertEqual(len(events_of(events, "result")), 4)
        self.assertEqual(events_of(events, "error")[0]["name"], "OutputLimitExceeded")
        self.assertEqual(events[-1]["type"], "end_of_execution")
        self.assertEqual(text_of(self.client.execute("1"), "result"), "1")


class ConnectionTests(unittest.TestCase):
    def test_connection_limit_rejects_before_spawning_handler(self):
        with patch.object(server, "MAX_CONNECTIONS", 2), loopback() as address:
            client = Client(address)
            with (
                client.stream("while True: pass") as (_, python),
                client.stream("while :; do :; done", language="bash") as (_, bash),
            ):
                self.assertEqual(next(python)["type"], "number_of_executions")
                self.assertEqual(next(bash)["type"], "number_of_executions")
                self.assertEqual(
                    client.raw(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"), 503
                )


if __name__ == "__main__":
    unittest.main()
