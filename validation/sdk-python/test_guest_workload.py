"""Execute the actual generated guest workload without a guest Python installation."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import sys
import unittest

SPEC = importlib.util.spec_from_file_location("sdk_python_guest_workload", Path(__file__).with_name("run.py"))
consumer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(consumer)


class GuestWorkload(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="sdk-guest-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.tools = self.directory / "tools"
        self.tools.mkdir()
        for name in ("bash", "cat", "chmod", "cut", "dd", "mkdir", "mv", "od", "rm", "rmdir",
                     "sha256sum", "sleep", "stat", "tr"):
            target = shutil.which(name)
            if target is None:
                self.fail("Existing Bash/BusyBox equivalent is required: " + name)
            (self.tools / name).symlink_to(target)
        self.environment = {"PATH": str(self.tools), "LANG": "C.UTF-8"}
        self.root = str(self.directory / "guest data's")

    def start(self):
        process = subprocess.Popen(["/bin/bash", "-c", consumer.setup_command(self.root, 8)],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, env=self.environment)
        def close():
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=3)
            for stream in (process.stdin, process.stdout, process.stderr):
                stream.close()
        self.addCleanup(close)
        return process

    def observe(self, command):
        result = subprocess.run(["/bin/bash", "-c", command], env=self.environment,
                                capture_output=True, text=True, timeout=4)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_binary_identity_and_stdin_state_work_without_guest_python(self):
        self.assertIsNone(shutil.which("python3", path=str(self.tools)))
        process = self.start()
        identity = self.observe(consumer.identity_command(self.root))
        self.assertEqual(identity["pid"], process.pid)
        current = Path("/proc/%s/stat" % process.pid).read_text().rsplit(")", 1)[1].split()
        self.assertEqual(identity["startTicks"], current[19])
        payload = (Path(self.root) / "bytes").read_bytes()
        self.assertEqual(len(payload), 768)
        self.assertEqual(payload[-256:], bytes(range(256)))
        self.assertEqual(self.observe(consumer.command_state_command(self.root, [])), [])
        expected = [identity["nonce"] + ":python-sync", identity["nonce"] + ':javascript"\\tag']
        for value in expected:
            process.stdin.write(value + "\n")
            process.stdin.flush()
        self.assertEqual(self.observe(consumer.command_state_command(self.root, expected)), expected)
        self.assertEqual(self.observe(consumer.identity_command(self.root)), identity)
        process.stdin.close()
        self.assertEqual(process.wait(timeout=3), 0)

    @unittest.skipUnless(shutil.which("node"), "Node is required for the JavaScript command-process regression")
    def test_javascript_create_state_check_needs_no_guest_python_and_rejects_stale_state(self):
        process = self.start()
        identity = self.observe(consumer.identity_command(self.root))
        process.stdin.write(identity["nonce"] + ":javascript-origin\n")
        process.stdin.flush()
        source = r'''
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
const { checkState } = await import(pathToFileURL(process.argv[1]));
const available = spawnSync('/bin/bash', ['--noprofile', '--norc', '-c', 'command -v python3'], {
  env: { ...process.env, BASH_ENV: '/dev/null', ENV: '/dev/null' }, encoding: 'utf8'
});
if (available.status === 0) throw new Error('fixture unexpectedly has guest Python');
const sandbox = { commands: { run: async command => {
  const result = spawnSync('/bin/bash', ['--noprofile', '--norc', '-c', command], {
    env: { ...process.env, BASH_ENV: '/dev/null', ENV: '/dev/null' }, encoding: 'utf8', timeout: 4000
  });
  if (result.status !== 0) throw new Error('guest command exit ' + result.status + ': ' + result.stderr);
  return { exitCode: result.status, stdout: result.stdout, stderr: result.stderr };
} } };
await checkState(sandbox, { root: process.argv[2] }, { nonce: process.argv[3] }, ['javascript-origin']);
let rejected = false;
try { await checkState(sandbox, { root: process.argv[2] }, { nonce: process.argv[3] }, ['not-yet-written']); }
catch { rejected = true; }
if (!rejected) throw new Error('stale guest state was accepted');
console.log(JSON.stringify({ correctStateAccepted: true, staleStateRejected: true }));
'''
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-e", source,
                                 str(Path(__file__).with_name("guest-state.mjs")), self.root, identity["nonce"]],
                                env=self.environment, capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"correctStateAccepted": True, "staleStateRejected": True})
        self.assertEqual(json.loads((Path(self.root) / "command-state").read_text()),
                         [identity["nonce"] + ":javascript-origin"])

    def test_wrong_process_nonce_cannot_advance_shared_state(self):
        process = self.start()
        self.observe(consumer.identity_command(self.root))
        process.stdin.write("not-the-original-nonce:mutation\n")
        process.stdin.flush()
        self.assertNotEqual(process.wait(timeout=3), 0)
        self.assertEqual(json.loads((Path(self.root) / "command-state").read_text()), [])

    def test_file_stat_observes_zero_fields_and_real_metadata_changes_without_python(self):
        self.assertIsNone(shutil.which("python3", path=str(self.tools)))
        path = self.directory / "metadata file's π.bin"
        path.touch()
        path.chmod(0)
        os.utime(path, (1700000000, 1700000000))

        def observed(target):
            result = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-c", consumer.file_stat_command(str(target))],
                env=self.environment, capture_output=True, text=True, timeout=4)
            self.assertEqual(result.returncode, 0, result.stderr)
            return consumer.file_stat_observation(result.stdout)

        empty = observed(path)
        self.assertEqual({key: empty[key] for key in
                          ("name", "path", "type", "size", "mode", "permissions", "modifiedSeconds")},
                         {"name": path.name, "path": str(path), "type": "file", "size": 0,
                          "mode": 0, "permissions": "----------", "modifiedSeconds": 1700000000})
        path.chmod(0o600)
        path.write_bytes(b"\x00a\xff")
        path.chmod(0o640)
        os.utime(path, (1700000060, 1700000060))
        changed = observed(path)
        self.assertEqual((changed["size"], changed["mode"], changed["permissions"],
                          changed["modifiedSeconds"]), (3, 0o640, "-rw-r-----", 1700000060))

        directory = self.directory / "metadata directory's π"
        directory.mkdir(mode=0o750)
        entry = observed(directory)
        self.assertEqual((entry["name"], entry["path"], entry["type"], entry["mode"]),
                         (directory.name, str(directory), "dir", 0o750))

    def test_file_stat_parser_rejects_incomplete_or_ambiguous_metadata(self):
        valid = "/tmp/empty's π\tregular empty file\t0\t0\t----------\tuser\tuser\t1700000000\n"
        for invalid in (valid + '\n', valid + valid,
                        valid.replace('\t0\t0\t', '\tunknown\t0\t'),
                        valid.replace('\t0\t0\t', '\t0\t8\t'),
                        valid.replace('\tuser\tuser\t', '\tuser\t'),
                        valid.replace('regular empty file', 'symbolic link')):
            with self.subTest(stdout=invalid), self.assertRaises(consumer.Failure):
                consumer.file_stat_observation(invalid)

    def test_lifecycle_snapshot_detects_real_content_and_membership_without_python(self):
        self.assertIsNone(shutil.which("python3", path=str(self.tools)))
        root = self.directory / "lifecycle data's π"

        def snapshot():
            result = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-c",
                 consumer.file_lifecycle_snapshot_command(str(root))],
                env=self.environment, capture_output=True, text=True, timeout=4)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout

        self.assertEqual(snapshot(), "missing\n")
        root.mkdir(mode=0o750)
        path = root / "bytes.bin"
        path.write_bytes(b"abc")
        path.chmod(0o640)
        expected = ("D\t.\t750\nF\tbytes.bin\t3\t640\t"
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n")
        self.assertEqual(snapshot(), expected)
        self.assertEqual(snapshot(), expected)
        moved = root / "moved.bin"
        path.rename(moved)
        self.assertEqual(snapshot(), expected.replace("bytes.bin", "moved.bin"))
        moved.unlink()
        self.assertEqual(snapshot(), "D\t.\t750\n")

    def test_lifecycle_snapshot_tracks_bytes_modes_and_nested_scope_not_timestamps(self):
        root = self.directory / "bounded tree's π"
        root.mkdir(mode=0o700)
        child = root / "child"
        child.mkdir(mode=0o750)
        payload = child / "payload"
        payload.write_bytes(b"abc")
        payload.chmod(0o600)
        sentinel = self.directory / "outside"
        sentinel.write_bytes(b"outside")

        def snapshot():
            return subprocess.run(
                ["/bin/bash", "-c", consumer.file_lifecycle_snapshot_command(str(root))],
                env=self.environment, capture_output=True, text=True, timeout=4)

        before = snapshot()
        self.assertEqual(before.returncode, 0, before.stderr)
        self.assertIn("D\tchild\t750\n", before.stdout)
        os.utime(payload, (1700000000, 1700000000))
        self.assertEqual(snapshot().stdout, before.stdout)
        payload.write_bytes(b"abd")
        changed = snapshot()
        self.assertEqual(changed.returncode, 0, changed.stderr)
        self.assertNotEqual(changed.stdout, before.stdout)
        self.assertIn("F\tchild/payload\t3\t600\t" + hashlib.sha256(b"abd").hexdigest() + "\n",
                      changed.stdout)
        payload.chmod(0o640)
        self.assertNotEqual(snapshot().stdout, changed.stdout)
        (root / "escape").symlink_to(sentinel)
        self.assertNotEqual(snapshot().returncode, 0)
        self.assertEqual(sentinel.read_bytes(), b"outside")
        (root / "escape").unlink()
        payload.write_bytes(b"x" * 65537)
        self.assertNotEqual(snapshot().returncode, 0)

    def watch_workload(self):
        # Import the real internal consumer module only in the host process;
        # generated guest commands retain the no-guest-Python prerequisite.
        source = ("import json,sys; sys.path.insert(0,sys.argv[1]); "
                  "from watch import workload; print(json.dumps(workload(sys.argv[2])))")
        result = subprocess.run([sys.executable, "-c", source, str(Path(__file__).parent), self.root],
                                capture_output=True, text=True, timeout=3)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_watch_actions_witness_actual_local_bytes_mode_and_rename_scope(self):
        Path(self.root).mkdir()
        fixture = self.watch_workload()
        directory = Path(fixture["directory"])
        outside = self.directory / "outside sentinel"
        outside.write_bytes(b"untouched")
        self.assertIsNone(shutil.which("python3", path=str(self.tools)))
        for action in ("setup", "create", "write", "chmod", "rename", "remove", "cleanup"):
            with self.subTest(action=action):
                result = subprocess.run(["/bin/bash", "-c", fixture["commands"][action]],
                                        env=self.environment, capture_output=True, text=True, timeout=3)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))
                if action in ("create", "write", "chmod", "rename", "remove"):
                    marker = directory / ("barrier-" + action)
                    for prefix in ("barrier-", "clear-"):
                        barrier = subprocess.run(
                            ["/bin/bash", "-c", fixture["commands"][prefix + action]],
                            env=self.environment, capture_output=True, text=True, timeout=3)
                        self.assertEqual((barrier.returncode, barrier.stdout, barrier.stderr), (0, "", ""))
                        if prefix == "barrier-":
                            self.assertEqual(marker.read_bytes(), b"barrier")
                    self.assertFalse(marker.exists())
                if action == "create":
                    self.assertEqual((directory / "old").read_bytes(), b"first")
                if action in ("write", "chmod"):
                    self.assertEqual((directory / "old").read_bytes(), b"firstsecond")
                if action == "rename":
                    self.assertFalse((directory / "old").exists())
                    self.assertEqual((directory / "new").read_bytes(), b"firstsecond")
                    self.assertEqual((directory / "new").stat().st_mode & 0o777, 0o640)
        self.assertFalse(directory.exists())
        self.assertEqual(outside.read_bytes(), b"untouched")

    def test_watch_rename_witness_rejects_changed_real_mode_and_cleanup_retains_unknown_files(self):
        Path(self.root).mkdir()
        fixture = self.watch_workload()
        directory = Path(fixture["directory"])
        def action(name):
            return subprocess.run(["/bin/bash", "-c", fixture["commands"][name]], env=self.environment,
                                  capture_output=True, text=True, timeout=3)
        for name in ("setup", "create", "write", "chmod"):
            self.assertEqual(action(name).returncode, 0)
        (directory / "old").chmod(0o600)
        self.assertNotEqual(action("rename").returncode, 0)
        self.assertEqual((directory / "new").read_bytes(), b"firstsecond")
        sentinel = directory / "unrecognized"
        sentinel.write_bytes(b"retain")
        self.assertEqual(action("remove").returncode, 0)
        self.assertNotEqual(action("cleanup").returncode, 0)
        self.assertTrue(directory.is_dir())
        self.assertEqual(sentinel.read_bytes(), b"retain")



if __name__ == "__main__":
    unittest.main()
