#!/usr/bin/env python3
"""Reject unbound private SDK state through the real core-controls Node CLI.

Run: python3 -m unittest discover -s validation -p 'test_storage_core_controls.py'
Success-path SDK and guest byte checks belong to the real retained-guest E2E.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CORE_CONTROLS = ROOT / "validation/storage-modes/core-controls.mjs"
EXPECTED = "SDK_CORE_PRIVATE:synthetic-run:synthetic-witness-π\n"


@unittest.skipUnless(shutil.which("node"), "requires the local Node executable")
class StorageCoreControls(unittest.TestCase):
    def state(self):
        private_file = {"path": "/sdk-core-private-synthetic-run", "content": EXPECTED}
        return {
            "runID": "synthetic-run",
            "apiUrl": "https://api.invalid",
            "sandboxUrl": "https://gateway.invalid",
            "instances": [
                {"id": "source-id", "storageBindingID": "binding-a", "live": False,
                 "privateFile": copy.deepcopy(private_file)},
                {"id": "peer-id", "storageBindingID": "binding-b", "live": True},
                {"id": "restored-id", "storageBindingID": "binding-a", "live": True,
                 "privateFile": copy.deepcopy(private_file)},
            ],
            "snapshots": [{"id": "snapshot-id", "storageBindingID": "binding-a"}],
        }

    def rejected(self, expected_check, *, state=None, raw=None, input_updates=None):
        with tempfile.TemporaryDirectory(prefix="storage-core-controls-") as temporary:
            directory = Path(temporary)
            state_path = directory / "sdk-state.json"
            if raw is None:
                raw = json.dumps(self.state() if state is None else state).encode("utf8")
            state_path.write_bytes(raw)
            state_path.chmod(0o600)
            marker = directory / "unexpected-sdk-import"
            trap = directory / "trap-sdk.mjs"
            trap.write_text(
                "import { writeFileSync } from 'node:fs';\n"
                f"writeFileSync({json.dumps(str(marker))}, 'SDK import reached');\n"
                "throw new Error('unexpected_authenticated_sdk_boundary');\n",
                encoding="utf8")
            config = {
                "sdkState": {"path": str(state_path),
                             "sha256": hashlib.sha256(raw).hexdigest()},
                "transportLifecycle": str(trap), "sdkModule": str(trap),
                "apiKey": "synthetic-not-a-credential", "apiUrl": "https://api.invalid",
                "sandboxUrl": "https://gateway.invalid", "runID": "synthetic-run",
                "sandboxID": "restored-id",
            }
            if input_updates:
                config.update(input_updates)
            input_path, output_path = directory / "input.json", directory / "output.json"
            input_path.write_text(json.dumps(config), encoding="utf8")
            environment = {name: os.environ[name] for name in
                           ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL") if name in os.environ}
            result = subprocess.run(
                [shutil.which("node"), str(CORE_CONTROLS), str(input_path), str(output_path)],
                cwd=directory, env=environment, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertFalse(marker.exists(), "rejected state crossed the SDK import boundary")
            report = json.loads(output_path.read_text(encoding="utf8"))
            self.assertIs(report["ok"], False)
            self.assertEqual(report["error"]["message"], expected_check)
            public = output_path.read_text(encoding="utf8") + result.stdout + result.stderr
            self.assertNotIn(EXPECTED.strip(), public)
            self.assertLess(len(public), 2048)

    def test_private_state_reference_is_mandatory_and_sha256_is_exact(self):
        for reference in (None, [], {}, {"path": 1, "sha256": "0" * 64},
                          {"path": "unused", "sha256": 1},
                          {"path": "unused", "sha256": "A" * 64},
                          {"path": "unused", "sha256": "0" * 63}):
            with self.subTest(reference=reference):
                self.rejected("sdk_state_reference", input_updates={"sdkState": reference})
        # A syntactically valid digest must still match the original file bytes.
        self.rejected("sdk_state_sha256", input_updates={
            "sdkState": {"path": "sdk-state.json", "sha256": "0" * 64}})

    def test_private_state_is_bounded_json_object(self):
        for raw, check in ((b"", "sdk_state_file_bound"),
                           (b" " * ((4 << 20) + 1), "sdk_state_file_bound"),
                           (b"{not-json", "sdk_state_json"),
                           (b"[]", "sdk_state_object"),
                           (b"null", "sdk_state_object")):
            with self.subTest(check=check, length=len(raw)):
                self.rejected(check, raw=raw)

    def test_run_endpoints_and_input_restored_id_must_match(self):
        for name, value, check in (
                ("runID", "foreign-run", "sdk_state_run"),
                ("runID", "", "sdk_state_run"),
                ("apiUrl", "https://foreign.invalid", "sdk_state_endpoints"),
                ("sandboxUrl", "https://foreign.invalid", "sdk_state_endpoints"),
                ("sandboxUrl", None, "sdk_state_endpoints"),
                ("sandboxID", "source-id", "sdk_state_restored_id"),
                ("sandboxID", "peer-id", "sdk_state_restored_id")):
            with self.subTest(field=name, value=value):
                self.rejected(check, input_updates={name: value})

    def test_original_three_rows_and_snapshot_binding_are_correlated(self):
        changes = [
            (("instances",), [], "sdk_state_rows"),
            (("instances", 0), None, "sdk_state_instance_ids"),
            (("instances", 0, "id"), "", "sdk_state_instance_ids"),
            (("instances", 2, "id"), "peer-id", "sdk_state_instance_ids"),
            (("instances", 0, "live"), True, "sdk_state_liveness"),
            (("instances", 1, "live"), False, "sdk_state_liveness"),
            (("instances", 2, "live"), 1, "sdk_state_liveness"),
            (("instances", 0, "storageBindingID"), "", "sdk_state_bindings"),
            (("instances", 1, "storageBindingID"), "binding-a", "sdk_state_bindings"),
            (("instances", 2, "storageBindingID"), "binding-b", "sdk_state_bindings"),
            (("snapshots",), [], "sdk_state_rows"),
            (("snapshots", 0, "id"), "", "sdk_state_bindings"),
            (("snapshots", 0, "storageBindingID"), "binding-b", "sdk_state_bindings"),
        ]
        for path, value, check in changes:
            with self.subTest(path=path, value=value):
                state = self.state()
                target = state
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                self.rejected(check, state=state)

    def test_source_and_restored_private_witnesses_must_be_identical(self):
        for field, value in (("path", "/different-private-path"),
                             ("content", "different-private-content\n")):
            with self.subTest(field=field):
                state = self.state()
                state["instances"][2]["privateFile"][field] = value
                self.rejected("sdk_state_private_file_correlation", state=state)

    def test_private_witness_requires_exact_path_and_nonempty_string_content(self):
        invalid_files = [
            None, [], {}, {"path": "/private"},
            {"path": "/private", "expectedBase64": "YQ=="},
            {"path": "/private", "content": EXPECTED, "expectedBase64": "YQ=="},
            {"path": "/private", "content": EXPECTED, "extra": True},
            {"content": EXPECTED},
        ]
        invalid_files.extend({"path": path, "content": EXPECTED}
                             for path in (None, False, 1, [], {}, "", "relative/private",
                                          "/private\u0000suffix"))
        invalid_files.extend({"path": "/private", "content": content}
                             for content in (None, False, 1, [], {}, ""))
        for private_file in invalid_files:
            for index in (0, 2):
                with self.subTest(private_file=private_file, instance=index):
                    state = self.state()
                    state["instances"][index]["privateFile"] = copy.deepcopy(private_file)
                    self.rejected("sdk_state_private_file", state=state)


if __name__ == "__main__":
    unittest.main()
