import base64
import contextlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import shlex
import socket
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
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

    def test_ndjson_escapes_unicode_line_and_paragraph_separators(self):
        text = "next\u0085line\u2028paragraph\u2029end"
        code = f"print({text!r}); display({text!r}); raise ValueError({text!r})"
        with self.client.request("POST", "/execute", {"code": code}) as response:
            self.assertEqual(response.status, 200)
            payload = response.read().decode()
        self.assertIn(r"\u0085", payload)
        self.assertNotIn("\u0085", payload)
        events = [json.loads(line) for line in payload.splitlines()]
        self.assertEqual(text_of(events, "stdout"), text + "\n")
        self.assertEqual(text_of(events, "result"), text)
        self.assertEqual(events_of(events, "error")[0]["value"], text)
        self.assertEqual(events[-1]["type"], "end_of_execution")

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

    def test_bash_reads_its_script_from_procfs(self):
        events = self.client.execute(
            '[[ -p "$0" ]] && printf "%s\\n" "${0%/*}"', language="bash"
        )
        self.assertEqual(text_of(events, "stdout"), "/proc/self/fd\n")
        self.assertFalse(events_of(events, "error"))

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

    @unittest.skipUnless(
        importlib.util.find_spec("matplotlib"), "optional matplotlib is not installed"
    )
    def test_matplotlib_snapshots_figures_before_rendering(self):
        events = self.client.execute(
            "import matplotlib.pyplot as plt\n"
            "first = plt.figure(1); second = plt.figure(2)\n"
            "save_first = first.savefig\n"
            "def unexpected(*args, **kwargs):\n"
            "    raise AssertionError('rendered replacement figure')\n"
            "def change_registry(*args, **kwargs):\n"
            "    plt.close(second)\n"
            "    plt.figure(2).savefig = unexpected\n"
            "    save_first(*args, **kwargs)\n"
            "first.savefig = change_registry"
        )
        self.assertFalse(events_of(events, "error"))
        plots = [event for event in events_of(events, "result") if event.get("png")]
        self.assertEqual(len(plots), 2)
        followup = self.client.execute("plt.get_fignums()")
        self.assertEqual(text_of(followup, "result"), "[]")

    @unittest.skipUnless(
        importlib.util.find_spec("matplotlib"), "optional matplotlib is not installed"
    )
    def test_matplotlib_closes_unrendered_figures_after_a_save_error(self):
        events = self.client.execute(
            "import matplotlib.pyplot as plt\n"
            "first = plt.figure(1); second = plt.figure(2)\n"
            "def broken(*args, **kwargs):\n"
            "    raise RuntimeError('broken figure')\n"
            "first.savefig = broken"
        )
        self.assertEqual(events_of(events, "error")[0]["value"], "broken figure")
        followup = self.client.execute("plt.get_fignums()")
        self.assertEqual(followup[0]["execution_count"], 2)
        self.assertEqual(text_of(followup, "result"), "[]")
        self.assertFalse(any("png" in event for event in events_of(followup, "result")))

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

    def test_rejects_invalid_retirement_bodies_before_mutating_context(self):
        status, context = self.client.json("POST", "/contexts", {})
        self.assertEqual(status, 200)
        path = f"/contexts/{context['id']}"
        options = {"context_id": context["id"]}
        self.client.execute("preserved = 42", **options)
        for method, url in (("POST", path + "/restart"), ("DELETE", path)):
            for body in ({"unexpected": True}, b"{", b"[]", b"null", b" "):
                with (
                    self.subTest(method=method, body=body),
                    self.client.request(method, url, body) as response,
                ):
                    self.assertEqual(response.status, 400)
        events = self.client.execute("preserved", **options)
        self.assertEqual(events[0]["execution_count"], 2)
        self.assertEqual(text_of(events, "result"), "42")
        self.assertEqual(self.client.json("POST", path + "/restart", {}), (200, None))
        restarted = self.client.execute("'preserved' in globals()", **options)
        self.assertEqual(restarted[0]["execution_count"], 1)
        self.assertEqual(text_of(restarted, "result"), "False")
        self.assertEqual(self.client.json("DELETE", path, {}), (200, None))
        self.assertNotIn(context, self.client.json("GET", "/contexts")[1])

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

    def test_late_subprocess_output_cannot_reach_the_next_cell(self):
        child = (
            "from pathlib import Path\n"
            "import os, sys, time\n"
            "gate, done = map(Path, sys.argv[1:])\n"
            "while not gate.exists(): time.sleep(0.01)\n"
            "for fd in (1, 2):\n"
            "    try: os.write(fd, b'output from previous cell\\n')\n"
            "    except BrokenPipeError: pass\n"
            "done.touch()"
        )
        for language in server.LANGUAGES:
            with (
                self.subTest(language=language),
                tempfile.TemporaryDirectory() as root,
                patch.object(server, "EXECUTION_TIMEOUT", 4),
            ):
                gate, done = (str(Path(root) / name) for name in ("gate", "done"))
                argv = [sys.executable, "-c", child, gate, done]
                if language == "python":
                    first = (
                        "from pathlib import Path\nimport subprocess, time, sys\n"
                        f"saved = 42\nchild = subprocess.Popen({argv!r})\n"
                        "print('first')"
                    )
                    second = (
                        f"Path({gate!r}).touch()\n"
                        f"while not Path({done!r}).exists(): time.sleep(0.01)\n"
                        "child.wait()\nprint(saved)\nprint('current stderr', file=sys.stderr)"
                    )
                else:
                    first = f"saved=42\n{shlex.join(argv)} &\nprintf 'first\\n'"
                    second = (
                        f": > {shlex.quote(gate)}\n"
                        f"while [[ ! -e {shlex.quote(done)} ]]; do sleep 0.01; done\n"
                        "printf '%s\\n' \"$saved\"; printf 'current stderr\\n' >&2"
                    )
                initial_events = self.client.execute(first, language=language)
                self.assertEqual(text_of(initial_events, "stdout"), "first\n")
                self.assertFalse(events_of(initial_events, "error"))
                events = self.client.execute(second, language=language)
                self.assertFalse(events_of(events, "error"))
                self.assertEqual(events[0]["execution_count"], 2)
                self.assertEqual(text_of(events, "stdout"), "42\n")
                self.assertEqual(text_of(events, "stderr"), "current stderr\n")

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

    def test_split_utf8_counts_raw_and_rendered_bytes_independently(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(server, "MAX_OUTPUT", 64),
            patch.object(server, "EXECUTION_TIMEOUT", 4),
        ):
            gate = Path(root) / "gate"
            code = (
                "import os, time\n"
                "os.write(1, b'a' * 61 + b'\\xe2')\n"
                f"while not os.path.exists({str(gate)!r}): time.sleep(0.01)\n"
                "os.write(1, b'\\x98\\x83')\n"
                "os.write(2, b'\\xe2')\nNone"
            )
            with self.client.stream(code) as (_, stream):
                self.assertEqual(next(stream)["type"], "number_of_executions")
                self.assertEqual(next(stream)["text"], "a" * 61)
                gate.touch()
                events = list(stream)
            self.assertEqual(text_of(events, "stdout"), "☃")
            self.assertEqual(text_of(events, "stderr"), "�")
            self.assertFalse(events_of(events, "error"))
            self.assertEqual(events[-1]["type"], "end_of_execution")

    def test_raw_and_rendered_utf8_each_enforce_their_own_limit(self):
        with (
            patch.object(server, "MAX_OUTPUT", 64),
            patch.object(server, "EXECUTION_TIMEOUT", 2),
        ):
            for data in ("b'a' * 64 + b'\\xe2'", "b'\\xff' * 22"):
                with self.subTest(data=data):
                    # The incomplete byte exceeds the raw limit before it is
                    # decoded; invalid characters expand past the rendered limit.
                    events = self.client.execute(
                        f"import os, time\nos.write(1, {data})\ntime.sleep(10)"
                    )
                    self.assertEqual(
                        events_of(events, "error")[0]["name"], "OutputLimitExceeded"
                    )
                    self.assertEqual(events[-1]["type"], "end_of_execution")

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
    def test_home_uses_passwd_or_server_cwd_only_when_unset(self):
        passwd = SimpleNamespace(pw_dir="/passwd-home")
        for home, lookup, expected in (
            (None, {"return_value": passwd}, passwd.pw_dir),
            (None, {"side_effect": KeyError}, None),
            ("/explicit-home", {"side_effect": KeyError}, "/explicit-home"),
            ("", {"side_effect": KeyError}, ""),
        ):
            with (
                self.subTest(home=home, lookup=lookup),
                patch.dict(os.environ),
                patch.object(server.pwd, "getpwuid", **lookup),
            ):
                if home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = home
                with loopback() as address:
                    client = Client(address)
                    status, contexts = client.json("GET", "/contexts")
                    self.assertEqual(status, 200)
                    wanted = contexts[0]["cwd"] if expected is None else expected
                    python = client.execute("import os\nprint(os.environ['HOME'])")
                    bash = client.execute('printf "%s\\n" "$HOME"', language="bash")
                    self.assertEqual(text_of(python, "stdout"), wanted + "\n")
                    self.assertEqual(text_of(bash, "stdout"), wanted + "\n")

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
