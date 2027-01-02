"""Exercise fixed example cells locally. Never borrow a deployment or its key."""
import importlib.util
import json
import os
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "fc-template"))
from codeinterp_server import make_server


class Management(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if (self.path != "/v2/sandboxes" or self.headers.get("X-API-KEY") != "loopback-only"
                or body.get("templateID") != "code-interpreter-v1" or self.server.events):
            self.send_error(400)
            return
        self.server.events.append("create")
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({
            "sandboxID": "example-sandbox", "templateID": "code-interpreter", "clientID": "loopback",
            "envdVersion": "0.12.4", "envdAccessToken": "e" * 64, "trafficAccessToken": "t" * 64,
        }).encode())

    def do_DELETE(self):
        if self.path != "/sandboxes/example-sandbox" or self.headers.get("X-API-KEY") != "loopback-only":
            self.send_error(400)
            return
        self.server.events.append("delete")
        self.send_response(204)
        self.end_headers()


class LoopbackCase(unittest.TestCase):
    def serve(self, server):
        thread = threading.Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        return server.server_address

    def setUp(self):
        self.address = self.serve(make_server(("127.0.0.1", 0)))

    def cell(self, code):
        client = HTTPConnection(*self.address, timeout=10)
        try:
            client.request("POST", "/execute", json.dumps({"code": code, "language": "python"}),
                           {"Content-Type": "application/json"})
            response = client.getresponse()
            self.assertEqual(response.status, 200)
            events = [json.loads(line) for line in response]
        finally:
            client.close()
        self.assertEqual(events[-1]["type"], "end_of_execution")
        self.assertNotIn("error", [e["type"] for e in events])
        return events

    def run_sdk(self, script, expected, *args):
        api = ThreadingHTTPServer(("127.0.0.1", 0), Management)
        api.events = []
        host, port = self.serve(api)
        with tempfile.TemporaryDirectory() as home:
            env = {k: os.environ[k] for k in ("PATH", "PYTHONPATH", "TMPDIR") if k in os.environ}
            env.update(HOME=home, HF_HUB_OFFLINE="1", LANGSMITH_TRACING="false", E2B_API_KEY="loopback-only",
                       E2B_API_URL=f"http://{host}:{port}", E2B_SANDBOX_URL="http://%s:%d" % self.address)
            result = subprocess.run([sys.executable, "-B", script, *(args or ("--offline-model",))], cwd=home, env=env,
                                    timeout=30, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout.rstrip("\n").rsplit("\n", 1)[-1], expected)
        self.assertEqual(api.events, ["create", "delete"])


def requires_sdk(*modules):
    packages = ("e2b_code_interpreter", *modules)
    missing = [name for name in packages if importlib.util.find_spec(name) is None]
    message = "Missing example SDKs: " + ", ".join(missing)
    if missing and os.environ.get("CELLGLEN_REQUIRE_EXAMPLE_SDKS") == "1":
        raise ImportError(message)
    return unittest.skipIf(bool(missing), message)
