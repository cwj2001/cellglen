"""Suite S: opt-in two-node qualification, run on disposable KVM Node B only.

Set CELLGLEN_QUALIFY_SUITE_S=disposable-node-b, NODE2_CFG, NODE2_LABEL (key=value),
CLUSTER_CTRL_LB, CLUSTER_GW_LB, CELLGLEN_CA_FILE and CELLGLEN_API_KEY_FILE. The
controller must place the label on B only. Requires delegated cgroup v2 memory
control and permission to read the local node's private resource receipts.
"""

import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import tempfile
import time
import unittest
from urllib.parse import urlencode, urlsplit
from uuid import uuid4


PF_KTHREAD = 0x00200000


def is_kvm_worker(proc):
    proc_fd = os.open(proc, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        worker = Path(f"/proc/self/fd/{proc_fd}")
        # Field 9 (flags) is six fields past state; comm can contain spaces and ')'.
        flags = int((worker / "stat").read_text().rsplit(")", 1)[1].split()[6])
        return (flags & PF_KTHREAD != 0
                and (worker / "comm").read_text().startswith("kvm-")
                and not (worker / "cmdline").read_bytes()
                and not any(line.startswith("VmRSS:") for line in (worker / "status").read_text().splitlines()))
    finally:
        os.close(proc_fd)


class KVMWorkerTests(unittest.TestCase):
    def test_requires_kernel_flag_and_worker_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            proc = Path(directory)
            files = {"comm": b"kvm-a ) b\n", "cmdline": b"", "status": b"State:\tS\n",
                     "stat": b"42 (kvm-a ) b) S 1 2 3 0 -1 2097153 0\n"}
            for name, value in files.items():
                (proc / name).write_bytes(value)
            self.assertTrue(is_kvm_worker(proc))
            for name, value in (("stat", b"42 (kvm-a ) b) S 1 2 3 0 -1 1 2097152\n"),
                                ("comm", b"other\n"), ("cmdline", b"\0"), ("status", b"State:\tS\nVmRSS:\t0 kB\n")):
                with self.subTest(name=name):
                    (proc / name).write_bytes(value)
                    self.assertFalse(is_kvm_worker(proc))
                    (proc / name).write_bytes(files[name])


@unittest.skipUnless(os.getenv("CELLGLEN_QUALIFY_SUITE_S") == "disposable-node-b",
                     "requires a dedicated two-node KVM qualification cluster")
class TerminalFailure(unittest.TestCase):
    def request(self, method, path, expected, body=None, *, guest=False):
        target = self.gateway if guest else self.controller
        headers = dict(self.guest_headers if guest else self.management_headers)
        if body is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(body)
        conn = http.client.HTTPSConnection(target.hostname, target.port, context=self.tls, timeout=30)
        try:
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            data = response.read()
            self.assertIn(response.status, expected, f"{method} {path}: HTTP {response.status}")
            self.assertIsNone(response.getheader("X-CellGlen-Partial"))
            return json.loads(data) if data else None
        finally:
            conn.close()

    def database(self, path):
        db = sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True)
        self.addCleanup(db.close)
        return db

    def test_oom(self):
        cfg = json.loads(Path(os.environ["NODE2_CFG"]).read_text())
        resources = cfg["nodeResources"]
        root = Path(resources["runtimeCPU"]["root"]).resolve(strict=True)
        self.assertIn(Path("/sys/fs/cgroup"), root.parents)
        journal = self.database(Path(cfg["stateDir"]) / "agent.sqlite")
        pool = self.database(Path(resources["stateDir"]) / "resources.sqlite")
        self.controller = urlsplit(os.environ["CLUSTER_CTRL_LB"])
        self.gateway = urlsplit(os.environ["CLUSTER_GW_LB"])
        for target in (self.controller, self.gateway):
            self.assertEqual(target.scheme, "https")
        self.tls = ssl.create_default_context(cafile=os.environ["CELLGLEN_CA_FILE"])
        self.management_headers = {"X-API-Key": Path(os.environ["CELLGLEN_API_KEY_FILE"]).read_text().strip()}
        label, value = os.environ["NODE2_LABEL"].split("=", 1)
        metadata = {"suiteS": uuid4().hex}
        created = self.request("POST", "/v2/sandboxes", (201,), {
            "templateID": cfg["templateId"], "timeout": 180, "metadata": metadata,
            "nodeSelector": {"matchLabels": {label: value}},
        })
        sid = created["sandboxID"]
        self.assertRegex(sid, r"^s[a-z2-7]{7}-[a-z2-7]{26}$")
        path = "/v2/sandboxes/" + sid
        # Never enumerate or tear down other executions, even after an assertion.
        dismissed = False

        def cleanup():
            if not dismissed:
                self.request("DELETE", path, (204,))

        self.addCleanup(cleanup)
        token = created["envdAccessToken"]
        self.guest_headers = {"E2b-Sandbox-Id": sid, "E2b-Sandbox-Port": "49983", "X-Access-Token": token}
        payload, = journal.execute("SELECT payload FROM bindings WHERE id=? AND kind='instance' AND phase='ready'", (sid,)).fetchone()
        binding = json.loads(payload)
        self.assertEqual(binding["metadata"]["suiteS"], metadata["suiteS"])
        self.assertEqual(binding["owner"]["nodeId"], cfg["id"])
        self.assertTrue(token and binding["accessToken"] == token, "execution token mismatch")
        pid, ticks, operation, raw = pool.execute(
            "SELECT r.pid,r.start_ticks,c.operation,c.receipt FROM resident r JOIN runtime_cpu_run c ON c.sid=r.sid "
            "WHERE r.sid=? AND c.state='configured' AND r.owner=c.owner", (sid,)).fetchone()
        receipt = json.loads(raw)
        self.assertRegex(operation, r"^[0-9a-f]{32}$")
        self.assertEqual(receipt["RootPath"], str(root))
        self.assertEqual(receipt["Spec"]["Name"], "run-" + operation)
        self.assertEqual(receipt["Spec"]["Home"], cfg["worker"]["home"])
        self.assertEqual(receipt["BootID"], Path("/proc/sys/kernel/random/boot_id").read_text().strip())
        proc = Path("/proc") / str(pid)
        self.assertGreater(pid, 1)
        self.assertEqual(int((proc / "stat").read_text().rsplit(") ", 1)[1].split()[19]), ticks)
        self.assertEqual((proc / "comm").read_text().strip(), "firecracker")
        alias = pool.execute("SELECT value FROM metadata WHERE key=?", ("native_binding:" + sid,)).fetchone()
        native = json.loads(alias[0])["nativeID"] if alias else sid
        self.assertTrue(native == sid or re.fullmatch(r"sb-[0-9a-f]{32}", native))
        home = Path(cfg["worker"]["home"])
        slot = home / "networks" / (native + ".json")
        self.assertTrue(slot.is_file())
        # Pin the exact cgroup inode. A recycled path, sibling, or shared group
        # is not an eligible injection target. Never change a parent limit.
        group = root / ("run-" + operation)
        fd = os.open(group, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            st = os.fstat(fd)
            self.assertEqual((st.st_dev, st.st_ino), (receipt["Child"]["Device"], receipt["Child"]["Inode"]))
            pinned = Path(f"/proc/self/fd/{fd}")
            procs = (pinned / "cgroup.procs").read_text().split()
            self.assertIn(str(pid), procs)
            # KVM can place per-VM kernel workers in the VMM's leaf cgroup.
            for extra in procs:
                if extra == str(pid):
                    continue
                self.assertTrue(is_kvm_worker(Path("/proc") / extra), extra)
            self.assertFalse(any(child.is_dir() for child in pinned.iterdir()))
            (pinned / "memory.max").write_text("1\n")
        finally:
            os.close(fd)
        deadline = time.monotonic() + 60
        while True:
            details = self.request("GET", path, (200, 409, 502, 503))
            if details.get("state") == "failed":
                break
            self.assertLess(time.monotonic(), deadline, "OOM was not publicly settled")
            time.sleep(0.25)
        self.assertEqual(details["errorCode"], "oom_killed")
        self.assertTrue(details["failureReason"] and details["exit"]["oomKilled"])
        self.request("GET", "/sandboxes/" + sid, (404,))
        for route, body in [(path + "/connect", {}), (f"/sandboxes/{sid}/pause", {}),
                            (f"/v1/sandboxes/{sid}/resume", {"operationID": uuid4().hex}), ("/exec", {})]:
            result = self.request("POST", route, (410,), body, guest=route == "/exec")
            self.assertEqual(result["error_code"], "sandbox_oom_killed")
        for opts in ({}, {"state": "failed"}, {"includeTerminal": "true"}):
            query = urlencode({"metadata": urlencode(metadata), **opts})
            rows = self.request("GET", "/v2/sandboxes?" + query, (200,))
            self.assertEqual(rows, [details] if opts else [])
        # Settlement alone must relinquish all host custody before DELETE.
        self.assertFalse(proc.exists() or group.exists() or slot.exists() or (home / "vms" / native).exists())
        for db, table, key in [(pool, "resident", "sid"), (pool, "runtime_cpu_run", "sid"),
                               (journal, "binding_ports", "id"), (journal, "deadlines", "id")]:
            self.assertIsNone(db.execute(f"SELECT 1 FROM {table} WHERE {key}=?", (sid,)).fetchone(), table)
        self.request("DELETE", path, (204,))
        dismissed = True
        self.request("GET", path, (404,))
        self.assertTrue(self.request("GET", path + "/logs", (200,))["exit"]["oomKilled"])


if __name__ == "__main__":
    unittest.main()
