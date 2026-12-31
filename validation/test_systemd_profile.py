#!/usr/bin/env python3
"""Offline renderer CLI and real systemd parser regressions; never a manager test.

Run: python3 -m unittest discover -s validation -p 'test_systemd_profile.py'
Parser success is not node/native, readiness, or process-semantics qualification.
"""
import configparser
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RENDERER = ROOT / "operations/systemd/render.py"
ACCEPTANCE = ROOT / "validation/systemd/acceptance.py"
BINARY = "cellglen"
ROLES = {"controller": "controller", "node": "node-agent", "gateway": "gateway"}
SYSTEMD_ANALYZE = shutil.which("systemd-analyze")
SPEC = importlib.util.spec_from_file_location("systemd_process_acceptance", ACCEPTANCE)
PROCESS_ACCEPTANCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROCESS_ACCEPTANCE)


class SystemdProfile(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="cellglen-systemd-offline-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.output = self.root / "units"
        self.values = {
            "--uid": "12345", "--bin-dir": str(self.root / "unavailable-bin"),
            "--config-dir": str(self.root / "unavailable-config"),
            "--output-dir": str(self.output), "--stop-timeout-seconds": "31",
            "--restart-delay-seconds": "1", "--start-limit": "3",
        }

    def invoke(self, values=None, extra=()):
        arguments = []
        for key, value in (self.values if values is None else values).items():
            arguments.extend((key, value))
        return subprocess.run([sys.executable, str(RENDERER), *arguments, *extra],
                              capture_output=True, text=True, timeout=10)

    def rejected(self, result):
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        message = json.loads(result.stdout)
        self.assertEqual(message.get("version"), 1)
        self.assertIs(message.get("ok"), False)
        self.assertNotIn(str(self.root), result.stdout)
        self.assertNotIn("Traceback", result.stdout)
        self.assertFalse(self.output.exists())

    def test_every_required_option_is_required_before_output(self):
        for key in self.values:
            values = dict(self.values)
            del values[key]
            for extra in ((), ("--role", "builder")):
                with self.subTest(option=key, extra=extra):
                    self.rejected(self.invoke(values, extra=extra))

    def test_malformed_role_never_publishes(self):
        for extra, error in (
            (("--role",), "invalid_arguments"),
            (("--role", "--bad"), "invalid_arguments"),
            (("--role", "all", "--role=builder"), "invalid_arguments"),
            (("--role=",), "invalid_role"),
            (("--role=Builder",), "invalid_role"),
            (("--role", "private-value"), "invalid_role"),
        ):
            with self.subTest(extra=extra):
                result = self.invoke(extra=extra)
                self.rejected(result)
                self.assertEqual(json.loads(result.stdout)["error"], error)
                self.assertNotIn("private-value", result.stdout)

    def test_invalid_numeric_policy_never_publishes(self):
        cases = {
            "--uid": ("0", "65535", "00065535", "4294967295", "-1", "1.0", "١"),
            "--stop-timeout-seconds": ("0", "30", "2147483648", "infinity", "31\nExecStart=/bad"),
            "--restart-delay-seconds": ("0", "-1", "2147483648", "1s", " 1"),
            "--start-limit": ("-1", "2147483648", "+1", "1\n[Service]"),
        }
        for flag, inputs in cases.items():
            for value in inputs:
                with self.subTest(flag=flag, value=value):
                    self.rejected(self.invoke(dict(self.values, **{flag: value})))

    def test_paths_and_cli_injections_are_rejected_without_output(self):
        for flag in ("--bin-dir", "--config-dir", "--output-dir"):
            for value in ("relative", "/a/../b", "/a/./b", "/a\n[Service]", "/a\tb"):
                with self.subTest(flag=flag, value=value):
                    self.rejected(self.invoke(dict(self.values, **{flag: value})))
        for extra in (("--uid", "12345"), ("--unknown", "private-value"), ("positional",)):
            with self.subTest(extra=extra):
                self.rejected(self.invoke(extra=extra))

    def test_systemd_unsafe_executable_path_is_refused_without_publication(self):
        for suffix in ("single'quote", 'double"quote', "back\\slash"):
            with self.subTest(path=suffix):
                self.rejected(self.invoke(dict(self.values, **{
                    "--bin-dir": str(self.root / suffix)})))

    def test_complete_executable_path_limits_refuse_without_output(self):
        too_long_total = "/" + ("x" * 200 + "/") * 20 + "x" * 66
        for path in ("/" + "x" * 256, "/" + "é" * 128, too_long_total):
            with self.subTest(byte_count=len(os.fsencode(path))):
                self.rejected(self.invoke(dict(self.values, **{"--bin-dir": path})))

    def test_existing_directory_and_symlink_are_preserved(self):
        existing = self.root / "existing"
        existing.mkdir()
        marker = existing / "private"
        marker.write_bytes(b"do not replace\x00")
        for target in (existing, self.output):
            if target == self.output:
                target.symlink_to(existing, target_is_directory=True)
            with self.subTest(symlink=target.is_symlink()):
                result = self.invoke(dict(self.values, **{"--output-dir": str(target)}))
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(marker.read_bytes(), b"do not replace\x00")
                self.assertEqual(list(existing.iterdir()), [marker])
        self.assertTrue(self.output.is_symlink())

    def test_missing_material_is_not_required_and_publication_is_private(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '{"version":1,"ok":true,"units":3}\n')
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        self.assertEqual(sorted(p.name for p in self.output.iterdir()),
                         sorted("cellglen-" + role + ".service" for role in ROLES))
        for path in self.output.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_explicit_all_matches_default(self):
        default = self.invoke()
        explicit_output = self.root / "explicit-all"
        explicit = self.invoke(dict(self.values, **{"--output-dir": str(explicit_output)}),
                               extra=("--role", "all"))
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertEqual(explicit.returncode, 0, explicit.stderr)
        self.assertEqual(explicit.stdout, default.stdout)
        self.assertEqual({path.name: path.read_bytes() for path in explicit_output.iterdir()},
                         {path.name: path.read_bytes() for path in self.output.iterdir()})

    def test_builder_profile_publishes_only_the_standalone_builder(self):
        result = self.invoke(dict(self.values, **{
            "--bin-dir": "/offline bin$%", "--config-dir": "/offline config$%"}),
            extra=("--role=builder",))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '{"version":1,"ok":true,"units":1}\n')
        path = self.output / "cellglen-builder.service"
        self.assertEqual(list(self.output.iterdir()), [path])
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(path)
        self.assertEqual(unit["Unit"]["Wants"], "network-online.target cellglen-vmm-helper.service")
        self.assertEqual(unit["Unit"]["After"], "network-online.target cellglen-vmm-helper.service")
        self.assertNotIn("Requires", unit["Unit"])
        service = unit["Service"]
        self.assertEqual(service["Type"], "exec")
        self.assertEqual(service["User"], self.values["--uid"])
        self.assertEqual(service["ExecStart"],
                         ':"/offline bin$%%/cellglen" "builder" "serve" "-config" '
                         '"/offline config$%%/builder.json"')
        self.assertNotIn("ExecReload", service)
        self.assertEqual(service["OOMPolicy"], "continue")
        self.assertEqual(service["OOMScoreAdjust"], "-900")

    def test_restart_policy_for_all_roles(self):
        for limit, interval, burst, restart in (
            ("0", "0", None, "always"),
            ("000", "0", None, "always"),
            ("1", "300s", "1", "on-failure"),
            ("0003", "300s", "3", "on-failure"),
            ("2147483647", "300s", "2147483647", "on-failure"),
        ):
            for profile, roles in (("all", ROLES), ("builder", ("builder",))):
                output = self.root / f"policy-{profile}-{limit}"
                result = self.invoke(dict(self.values, **{
                    "--start-limit": limit, "--restart-delay-seconds": "0007",
                    "--output-dir": str(output)}), extra=("--role", profile))
                self.assertEqual(result.returncode, 0, result.stderr)
                for role in roles:
                    with self.subTest(limit=limit, role=role):
                        unit = configparser.ConfigParser(interpolation=None)
                        unit.read(output / ("cellglen-" + role + ".service"))
                        self.assertEqual(unit["Unit"]["StartLimitIntervalSec"], interval)
                        self.assertEqual(unit["Unit"].get("StartLimitBurst"), burst)
                        self.assertEqual(unit["Service"]["Restart"], restart)
                        self.assertEqual(unit["Service"]["RestartSec"], "7s")

    def test_every_published_product_unit_has_exec_elevation_restrictions(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        for role, subcommand in ROLES.items():
            unit = configparser.ConfigParser(interpolation=None)
            unit.read(self.output / ('cellglen-' + role + '.service'))
            service = unit['Service']
            self.assertEqual(service['LimitNOFILE'], '1048576')
            self.assertEqual(service['TasksMax'], 'infinity')
            self.assertEqual(service['OOMScoreAdjust'], '-900')
            self.assertIn(f'"serve" "{subcommand}" "-config"', service['ExecStart'])
            self.assertEqual(service['ExecReload'], '/bin/kill -HUP $MAINPID')
            self.assertEqual(service['AmbientCapabilities'], '')
            self.assertEqual(service['User'], self.values['--uid'])
            if role == 'node':
                continue
            self.assertEqual(service['NoNewPrivileges'], 'yes')
            self.assertEqual(service['CapabilityBoundingSet'], '')

    def test_node_and_builder_permit_exactly_the_vmm_helper_capabilities(self):
        # Both roles can run vmm-helper through `sudo -n`. NoNewPrivileges
        # would make sudo refuse, but nothing is ambient.
        for profile, role in (("all", "node"), ("builder", "builder")):
            with self.subTest(role=role):
                output = self.root / profile
                result = self.invoke(dict(self.values, **{"--output-dir": str(output)}),
                                     extra=("--role", profile))
                self.assertEqual(result.returncode, 0, result.stderr)
                unit = configparser.ConfigParser(interpolation=None)
                unit.read(output / f"cellglen-{role}.service")
                service = unit["Service"]
                self.assertEqual(service["NoNewPrivileges"], "no")
                self.assertCountEqual(service["CapabilityBoundingSet"].split(), [
                    "CAP_SETUID", "CAP_SETGID", "CAP_SYS_ADMIN", "CAP_NET_ADMIN",
                    "CAP_SYS_RESOURCE", "CAP_DAC_OVERRIDE", "CAP_CHOWN", "CAP_FOWNER",
                    "CAP_KILL", "CAP_AUDIT_WRITE"])
                self.assertEqual(service["AmbientCapabilities"], "")
                self.assertEqual(service["UMask"], "0077")
                self.assertEqual(service["KillMode"], "process")

    def test_configured_fifo_material_is_never_opened_or_executed(self):
        # Opening these paths would block, not merely fail a permissions check.
        binaries, configs = self.root / "bin", self.root / "config"
        binaries.mkdir()
        configs.mkdir()
        os.mkfifo(binaries / BINARY, 0o700)
        for role in ROLES:
            os.mkfifo(configs / (role + ".json"), 0o600)
        result = self.invoke(dict(self.values, **{
            "--bin-dir": str(binaries), "--config-dir": str(configs)}))
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("strace"), "strace unavailable: no syscall-access qualification")
    def test_no_configured_tree_probe_or_network_syscall(self):
        # Real syscall evidence, not monkeypatched file/socket collaborators.
        trace = self.root / "access.trace"
        arguments = [value for pair in self.values.items() for value in pair]
        result = subprocess.run([shutil.which("strace"), "-f", "-qq", "-e",
                                 "trace=%file,%network", "-o", str(trace),
                                 sys.executable, str(RENDERER), *arguments],
                                capture_output=True, text=True, timeout=10)
        if result.returncode and "ptrace" in result.stderr.lower():
            self.skipTest("ptrace unavailable: no syscall-access qualification")
        self.assertEqual(result.returncode, 0, result.stderr)
        evidence = trace.read_text()
        for flag in ("--bin-dir", "--config-dir"):
            # execve argv contains these strings, but is not access to the tree.
            accesses = [line for line in evidence.splitlines() if "execve(" not in line]
            self.assertFalse(any(self.values[flag] in line for line in accesses))
        for syscall in ("socket(", "connect(", "sendto(", "sendmsg(", "bind(", "listen("):
            self.assertNotIn(syscall, evidence)

    @unittest.skipUnless(SYSTEMD_ANALYZE,
                         "systemd-analyze unavailable: parser checks skipped, not qualification")
    def test_complete_units_pass_actual_systemd_parser_with_unusual_paths(self):
        for index, suffix in enumerate(("ordinary", "space dollar$ percent%")):
            binaries = self.root / ("bin " + suffix)
            configs = self.root / ("config quote\" slash\\ " + suffix)
            binaries.mkdir()
            configs.mkdir()
            executable = binaries / BINARY
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o700)
            for limit in ("0", "000", "3"):
                with self.subTest(path=suffix, limit=limit):
                    output = self.root / f"parser-{index}-{limit}"
                    builder_output = output.with_name(f"{output.name}-builder")
                    values = dict(self.values, **{
                        "--bin-dir": str(binaries), "--config-dir": str(configs),
                        "--start-limit": limit, "--output-dir": str(output)})
                    result = self.invoke(values)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    builder = self.invoke(dict(values, **{"--output-dir": str(builder_output)}),
                                          extra=("--role", "builder"))
                    self.assertEqual(builder.returncode, 0, builder.stderr)
                    verified = subprocess.run([
                        SYSTEMD_ANALYZE, "--generators=no", "--man=no", "verify",
                        *[str(path) for path in sorted(output.iterdir())],
                        str(builder_output / "cellglen-builder.service")],
                        capture_output=True, text=True, timeout=30,
                        env={**os.environ, "LC_ALL": "C", "SYSTEMD_LOG_COLOR": "0"})
                    self.assertEqual(verified.returncode, 0, verified.stderr)
                    # systemd often reports invalid directives while returning success.
                    for diagnostic in ("Unknown key", "Unknown lvalue", "Failed to parse", "ignoring:"):
                        self.assertNotIn(diagnostic, verified.stderr)

    @unittest.skipUnless(Path("/dev/full").is_char_device(), "/dev/full unavailable")
    def test_completion_stream_failure_retains_all_published_units(self):
        arguments = [value for pair in self.values.items() for value in pair]
        with open("/dev/full", "wb") as sink:
            result = subprocess.run([sys.executable, str(RENDERER), *arguments],
                                    stdout=sink, stderr=subprocess.PIPE, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIs(json.loads(result.stderr).get("ok"), False)
        self.assertNotIn(str(self.root), result.stderr)
        self.assertEqual(sorted(path.name for path in self.output.iterdir()),
                         sorted("cellglen-" + role + ".service" for role in ROLES))
        self.assertTrue(all(path.stat().st_size for path in self.output.iterdir()))

    @unittest.skipUnless(Path("/dev/full").is_char_device(), "/dev/full unavailable")
    def test_help_stream_failure_is_sanitized_and_has_no_publication(self):
        with open("/dev/full", "wb") as sink:
            result = subprocess.run([sys.executable, str(RENDERER), "--help"],
                                    stdout=sink, stderr=subprocess.PIPE, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIs(json.loads(result.stderr).get("ok"), False)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_optional_system_manager_cli_refuses_without_execution_flag(self):
        result = subprocess.run([
            sys.executable, str(ACCEPTANCE), "--run-dir", str(self.root),
            "--stop-timeout-seconds", "31", "--restart-delay-seconds", "1", "--start-limit", "2"],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(json.loads(result.stdout)["error"], "execution_not_authorized")
        self.assertEqual(list(self.root.iterdir()), [])


class OriginalFragmentIdentity(unittest.TestCase):
    """Real filesystem observations, no manager or fabricated command responses."""
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="cellglen-fragment-identity-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.runtime = self.root / "runtime"
        self.runtime.mkdir(mode=0o700)
        (self.runtime / "systemd").mkdir(mode=0o700)
        (self.runtime / "systemd/system").mkdir(mode=0o700)
        self.source = self.root / "owned.service"
        self.source.write_bytes(b"[Service]\nExecStart=/owned/fixture\n")
        self.source.chmod(0o600)
        self.guard = PROCESS_ACCEPTANCE.PinnedUnitFragment(
            self.source, self.runtime / "systemd/system", self.source.name,
            runtime_owner_uid=os.getuid(),
            trusted_parents=(self.runtime, self.runtime / "systemd", self.runtime / "systemd/system"))
        self.addCleanup(self.guard.close)
        self.link = self.runtime / "systemd/system" / self.source.name
        self.link.symlink_to(self.source)

    def test_exact_original_and_real_runtime_symlink_are_both_recognized(self):
        self.guard.validate(str(self.source))
        self.guard.validate(str(self.link))
        self.guard.verify_runtime_link()

    def test_equivalent_alias_or_dot_spelling_is_not_authority(self):
        alias = self.link.with_name("alias.service")
        alias.symlink_to(self.source)
        for spelling in (str(alias), str(self.source.parent) + "/./" + self.source.name):
            with self.subTest(spelling=spelling):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    self.guard.validate(spelling)

    def test_retargeted_runtime_symlink_is_refused(self):
        duplicate = self.root / "duplicate.service"
        duplicate.write_bytes(self.source.read_bytes())
        duplicate.chmod(0o600)
        self.link.unlink()
        self.link.symlink_to(duplicate)
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            self.guard.validate(str(self.link))

    def test_replaced_same_target_runtime_symlink_is_refused(self):
        self.guard.validate(str(self.link))
        replacement = self.link.with_name("replacement.service")
        replacement.symlink_to(self.source)
        replacement.replace(self.link)
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            self.guard.validate(str(self.link))

    def test_equal_bytes_in_replaced_source_inode_are_refused(self):
        replacement = self.root / "replacement.service"
        replacement.write_bytes(self.source.read_bytes())
        replacement.chmod(0o600)
        replacement.replace(self.source)
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            self.guard.validate(str(self.link))

    def test_in_place_source_tampering_is_refused(self):
        self.source.write_bytes(b"[Service]\nExecStart=/changed/fixture\n")
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            self.guard.validate(str(self.link))

    def test_writable_runtime_parent_is_refused(self):
        self.link.parent.chmod(0o777)
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            self.guard.validate(str(self.link))

    def test_replaced_runtime_parent_is_refused_despite_matching_link_target(self):
        user_directory = self.link.parent
        user_directory.rename(user_directory.with_name("old-user"))
        user_directory.mkdir(mode=0o700)
        self.link.symlink_to(self.source)
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            self.guard.validate(str(self.link))

    def test_collected_manager_cache_is_not_runtime_link_release(self):
        collected = {"LoadState": "not-found", "FragmentPath": "", "ActiveState": "inactive",
                     "Job": "", "MainPID": "0", "ControlGroup": ""}
        self.assertTrue(PROCESS_ACCEPTANCE.collected_unit_state(collected))
        self.guard.verify_runtime_link()
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            self.guard.verify_runtime_link_absent()
        self.link.unlink()
        self.guard.verify_runtime_link_absent()


class ManagerAdmissionState(unittest.TestCase):
    def state(self, **changes):
        return {"LoadState": "loaded", "ActiveState": "active", "Job": "",
                "RequiredBy": "", "RequisiteOf": "", "StopWhenUnneeded": "no", **changes}

    def test_pending_start_requires_stop_even_before_activation(self):
        state = self.state(ActiveState="inactive", Job="42")
        self.assertEqual(PROCESS_ACCEPTANCE.cleanup_action(True, False, state), "stop")
        self.assertEqual(PROCESS_ACCEPTANCE.cleanup_action(True, True, state), "wait")
        self.assertFalse(PROCESS_ACCEPTANCE.settled(state))
        self.assertEqual(PROCESS_ACCEPTANCE.cleanup_action(True, True, self.state(ActiveState="inactive")),
                         "settled")
        self.assertFalse(PROCESS_ACCEPTANCE.settled({"ActiveState": "inactive"}))
        self.assertTrue(PROCESS_ACCEPTANCE.settled(self.state(ActiveState="inactive", Job="0")))
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.cleanup_action(False, False, self.state())

    def test_selected_cases_are_explicit_unique_and_executed_in_canonical_order(self):
        expected = ("hung_main", "gateway_escalation", "startup_refusal")
        selected = PROCESS_ACCEPTANCE.select_cases("startup_refusal,hung_main,gateway_escalation")
        self.assertEqual(selected, expected)
        for invalid in ("", "hung_main,hung_main", "unknown", "hung_main,", " hung_main"):
            with self.subTest(selection=invalid):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    PROCESS_ACCEPTANCE.select_cases(invalid)
        result = PROCESS_ACCEPTANCE.selected_outcome(selected, selected, True)
        self.assertTrue(result["ok"])
        self.assertFalse(result["full_matrix"])
        self.assertEqual(result["selected_cases"], list(expected))
        self.assertEqual(result["cases_total"], 3)
        self.assertEqual(result["full_matrix_cases_total"], 6)
        self.assertFalse(PROCESS_ACCEPTANCE.selected_outcome(selected, selected[:2], True)["ok"])
        self.assertFalse(PROCESS_ACCEPTANCE.selected_outcome(selected, selected, False)["ok"])
        all_cases = PROCESS_ACCEPTANCE.select_cases(None)
        self.assertTrue(PROCESS_ACCEPTANCE.selected_outcome(all_cases, all_cases, True)["full_matrix"])

    def test_conditional_selected_plan_includes_one_observed_challenge_extra(self):
        remaining = PROCESS_ACCEPTANCE.select_cases("hung_main,gateway_escalation,startup_refusal")
        bounds = PROCESS_ACCEPTANCE.selected_birth_bounds(remaining, 3)
        self.assertEqual(bounds["max_main_births_healthy_path"] + bounds["max_child_births"], 7)
        self.assertEqual(bounds["max_total_fixture_births"], 12)
        self.assertEqual(PROCESS_ACCEPTANCE.selected_birth_bounds(
            PROCESS_ACCEPTANCE.select_cases(None), 3)["max_total_fixture_births"], 24)
        self.assertEqual(PROCESS_ACCEPTANCE.main_registration(2, 3, False, False), "ordinary")
        self.assertEqual(PROCESS_ACCEPTANCE.main_registration(3, 3, True, False), "challenge_extra")
        for existing, challenged, used in ((3, False, False), (3, True, True), (4, True, False)):
            with self.subTest(existing=existing, challenged=challenged, used=used):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    PROCESS_ACCEPTANCE.main_registration(existing, 3, challenged, used)

    def test_terminal_budget_observation_preserves_application_failure_not_internal_flag(self):
        for expected_exit in (23, 24):
            state = self.state(ActiveState="failed", SubState="failed", MainPID="0",
                               NRestarts="3", ExecMainPID="123", ExecMainCode="1",
                               ExecMainStatus=str(expected_exit), Result="exit-code",
                               CollectMode="inactive", Restart="on-failure", StartLimitBurst="3",
                               StartLimitIntervalUSec="5min", DropInPaths="")
            self.assertTrue(PROCESS_ACCEPTANCE.budget_terminal(state, 3, 123, expected_exit))
            self.assertTrue(PROCESS_ACCEPTANCE.budget_terminal(
                {**state, "StartLimitIntervalUSec": "300s"}, 3, 123, expected_exit))
            for changes in ({"Job": "42"}, {"MainPID": "124"}, {"NRestarts": "2"},
                            {"SubState": "auto-restart"}, {"ExecMainPID": "124"},
                            {"ExecMainCode": "2"}, {"ExecMainStatus": "9"},
                            {"CollectMode": "inactive-or-failed"}, {"Restart": "always"},
                            {"StartLimitBurst": "4"}, {"StartLimitIntervalUSec": "10s"},
                            {"StartLimitIntervalUSec": "infinity"},
                            {"DropInPaths": "/foreign/override.conf"}):
                with self.subTest(expected_exit=expected_exit, changes=changes):
                    self.assertFalse(PROCESS_ACCEPTANCE.budget_terminal(
                        {**state, **changes}, 3, 123, expected_exit))
            for required in ("CollectMode", "Restart", "StartLimitBurst", "StartLimitIntervalUSec", "DropInPaths"):
                missing = dict(state)
                del missing[required]
                self.assertFalse(PROCESS_ACCEPTANCE.budget_terminal(missing, 3, 123, expected_exit))

    def test_excess_start_needs_received_refusal_and_unchanged_original_custody(self):
        terminal = self.state(ActiveState="failed", SubState="failed", MainPID="0",
                              NRestarts="3", ExecMainPID="123", ExecMainCode="1",
                              ExecMainStatus="24", Result="exit-code", CollectMode="inactive",
                              Restart="on-failure", StartLimitBurst="3",
                              StartLimitIntervalUSec="5min", DropInPaths="")
        receipt = {"version": 1, "kind": "manager_job_removed", "unit": "owned.service",
                   "job": "/org/freedesktop/systemd1/job/9", "id": 9, "result": "failed"}
        PROCESS_ACCEPTANCE.assess_excess_start_refusal(
            terminal, dict(terminal), receipt, 3, 123, 24, 3, 3, False, "owned.service")
        # A sudo/client status, even positive, is not a manager receipt.
        invalid = (None, -9, 0, 1, {"kind": "unknown"},
                   {**receipt, "unit": "foreign.service"},
                   {**receipt, "job": "/org/freedesktop/systemd1/job/10"},
                   {**receipt, "id": True}, {**receipt, "result": "done"})
        for received in invalid:
            with self.subTest(receipt=received):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    PROCESS_ACCEPTANCE.assess_excess_start_refusal(
                        terminal, dict(terminal), received, 3, 123, 24, 3, 3, False, "owned.service")
        for changes in ({"Job": "42"}, {"MainPID": "124"}, {"ExecMainPID": "124"},
                        {"NRestarts": "4"}, {"ActiveState": "activating"}):
            with self.subTest(changes=changes):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    PROCESS_ACCEPTANCE.assess_excess_start_refusal(
                        terminal, {**terminal, **changes}, receipt, 3, 123, 24, 3, 3, False, "owned.service")
        for count, extra in ((4, False), (3, True)):
            with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                PROCESS_ACCEPTANCE.assess_excess_start_refusal(
                    terminal, dict(terminal), receipt, 3, 123, 24, 3, count, extra, "owned.service")

    def test_unit_name_array_permutations_preserve_membership_and_raw_receipts(self):
        fields = ("Wants", "Requires", "BindsTo", "Requisite", "Upholds", "Conflicts", "ConflictedBy",
                  "RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf", "PropagatesStopTo",
                  "OnSuccess", "OnFailure", "Triggers", "TriggeredBy")
        for field in fields:
            with self.subTest(field=field):
                before = {field: r'a.service "system-sshd\\x2dkeygen.slice" b.service', "Job": ""}
                after = {field: r'b.service a.service "system-sshd\\x2dkeygen.slice"', "Job": ""}
                before_raw, after_raw = json.dumps(before), json.dumps(after)
                self.assertTrue(PROCESS_ACCEPTANCE.same_effective_snapshot(before, after))
                self.assertEqual(json.dumps(before), before_raw)
                self.assertEqual(json.dumps(after), after_raw)
                changed = {**after, field: after[field] + " new.service"}
                self.assertFalse(PROCESS_ACCEPTANCE.same_effective_snapshot(before, changed))

    def test_quoted_literal_unit_names_feed_start_and_stop_graphs_without_hex_unescape(self):
        canonical = r"system-sshd\x2dkeygen.slice"
        wire = r'"system-sshd\\x2dkeygen.slice"'
        self.assertEqual(PROCESS_ACCEPTANCE.decode_unit_names("plain.service " + wire),
                         ("plain.service", canonical))
        proof = PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
            "owned.service": self.state(ActiveState="inactive", Requires=wire),
            canonical: self.state()})
        self.assertEqual(proof["redundant_active"], [canonical])
        worker, worker_wire = r"worker\x20name.service", r'"worker\\x20name.service"'
        proof = PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
            "owned.service": self.state(ActiveState="inactive", Conflicts=wire),
            canonical: self.state(ActiveState="inactive", RequiredBy=worker_wire),
            worker: self.state(ActiveState="inactive")})
        self.assertEqual(set(proof["redundant_inactive_stops"]), {canonical, worker})

    def test_ordered_paths_unknown_lists_and_scalar_fields_remain_exact(self):
        for before, after in (
                ({"DropInPaths": "/a /b"}, {"DropInPaths": "/b /a"}),
                ({"UnreviewedList": "a.service b.service"}, {"UnreviewedList": "b.service a.service"}),
                ({"Following": "a.device"}, {"Following": "b.device"}),
                ({"Job": ""}, {"Job": "42"}),
                ({"ActiveState": "inactive"}, {"ActiveState": "active"})):
            with self.subTest(before=before, after=after):
                self.assertFalse(PROCESS_ACCEPTANCE.same_effective_snapshot(before, after))

    def test_malformed_array_quoting_and_invalid_canonical_names_refuse(self):
        for value in ('"unterminated.service', '"bad/name.service"', '"bad name.service"',
                      "$(not-a-unit).service", "hash#name.service"):
            with self.subTest(value=value):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    PROCESS_ACCEPTANCE.decode_unit_names(value)

    def test_literal_root_slice_is_a_dependency_not_an_option(self):
        for name in ("-.slice", "-example.service", "escaped\\x20name.service"):
            self.assertEqual(PROCESS_ACCEPTANCE.validate_dependency_name(name), name)
        for name in ("bad/name.slice", "bad\nname.service", "x" * 256, "é" * 128):
            with self.subTest(name=name):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    PROCESS_ACCEPTANCE.validate_dependency_name(name)
        PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
            "owned.service": self.state(ActiveState="inactive", Requires="app.slice"),
            "app.slice": self.state(Requires="-.slice"), "-.slice": self.state()})

    def test_inactive_or_collected_units_do_not_need_failed_reset(self):
        inactive = self.state(ActiveState="inactive", MainPID="0")
        self.assertFalse(PROCESS_ACCEPTANCE.needs_failed_reset(inactive))
        collected = self.state(LoadState="not-found", ActiveState="inactive", FragmentPath="",
                               MainPID="0", ControlGroup="")
        self.assertTrue(PROCESS_ACCEPTANCE.collected_unit_state(collected))
        self.assertFalse(PROCESS_ACCEPTANCE.needs_failed_reset(collected))
        self.assertTrue(PROCESS_ACCEPTANCE.needs_failed_reset(self.state(ActiveState="failed", MainPID="0")))
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.needs_failed_reset(self.state(ActiveState="failed", MainPID="0", Job="42"))
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.needs_failed_reset(self.state(ActiveState="inactive", MainPID="42"))

    def test_active_redundancy_then_iterative_orphan_gc_proves_no_foreign_job(self):
        proof = PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
            "owned.service": self.state(ActiveState="inactive", Requires="basic.target"),
            "basic.target": self.state(Wants="boot.service"),
            "boot.service": self.state(ActiveState="inactive", Wants="tail.service"),
            "tail.service": self.state(ActiveState="inactive")})
        self.assertEqual(proof["redundant_active"], ["basic.target"])
        self.assertEqual(proof["garbage_collected"], ["boot.service", "tail.service"])

    def test_direct_inactive_want_remains_a_foreign_job_despite_condition(self):
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
                "owned.service": self.state(ActiveState="inactive", Wants="boot.service"),
                "boot.service": self.state(ActiveState="inactive", ConditionResult="no")})

    def test_orphan_inactive_cycle_survives_indegree_gc_and_refuses(self):
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
                "owned.service": self.state(ActiveState="inactive", Requires="basic.target"),
                "basic.target": self.state(Wants="a.service"),
                "a.service": self.state(ActiveState="inactive", Wants="b.service"),
                "b.service": self.state(ActiveState="inactive", Wants="a.service")})

    def test_second_anchor_path_keeps_inactive_job_after_active_node_removal(self):
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
                "owned.service": self.state(ActiveState="inactive", Requires="basic.target", Wants="boot.service"),
                "basic.target": self.state(Wants="boot.service"),
                "boot.service": self.state(ActiveState="inactive")})

    def test_pending_jobs_and_conflicting_start_stop_shapes_refuse(self):
        variants = (
            {"owned.service": self.state(ActiveState="inactive", Requires="basic.target"),
             "basic.target": self.state(Wants="boot.service"),
             "boot.service": self.state(ActiveState="inactive", Job="42")},
            {"owned.service": self.state(ActiveState="inactive", Conflicts="foreign.service"),
             "foreign.service": self.state()},
            {"owned.service": self.state(ActiveState="inactive", Wants="foreign.service",
                                        ConflictedBy="foreign.service"),
             "foreign.service": self.state(ActiveState="inactive")},
        )
        for observations in variants:
            with self.subTest(observations=observations):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    PROCESS_ACCEPTANCE.assess_start_safety("owned.service", observations)

    def test_absent_optional_want_is_not_a_job_but_required_absence_refuses(self):
        absent = self.state(LoadState="not-found", ActiveState="inactive")
        PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
            "owned.service": self.state(ActiveState="inactive", Wants="missing.target"),
            "missing.target": absent})
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
                "owned.service": self.state(ActiveState="inactive", Requires="missing.target"),
                "missing.target": absent})

    def test_unsupported_relationships_are_not_approximated_into_permission(self):
        for key in ("Requisite", "Upholds", "Triggers", "TriggeredBy", "Following"):
            with self.subTest(key=key):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
                        "owned.service": self.state(ActiveState="inactive", **{key: "foreign.service"})})

    def test_pruned_timer_trigger_relationship_does_not_create_a_start_job(self):
        PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
            "owned.service": self.state(ActiveState="inactive", Requires="active.timer"),
            "active.timer": self.state(Triggers="independent.service", Wants="orphan.service"),
            "orphan.service": self.state(ActiveState="inactive", StopWhenUnneeded="yes",
                                         TriggeredBy="independent.timer")})

    def test_direct_cleanup_dependency_must_explicitly_not_stop_when_unneeded(self):
        for value in ("yes", None):
            dependency = self.state()
            if value is None:
                del dependency["StopWhenUnneeded"]
            else:
                dependency["StopWhenUnneeded"] = value
            with self.subTest(value=value):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
                        "owned.service": self.state(ActiveState="inactive", Requires="basic.target"),
                        "basic.target": dependency})

    def test_inactive_conflict_stop_propagation_cannot_hide_an_active_cycle_member(self):
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
                "owned.service": self.state(ActiveState="inactive", Conflicts="a.target"),
                "a.target": self.state(ActiveState="inactive", RequiredBy="b.service"),
                "b.service": self.state(ActiveState="inactive", PropagatesStopTo="c.service"),
                "c.service": self.state(BoundBy="a.target")})

    def test_all_inactive_stop_chain_and_cycle_are_redundant_jobs(self):
        proof = PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
            "owned.service": self.state(ActiveState="inactive", Conflicts="a.target"),
            "a.target": self.state(ActiveState="inactive", RequiredBy="b.service"),
            "b.service": self.state(ActiveState="inactive", PropagatesStopTo="c.service"),
            "c.service": self.state(ActiveState="failed", BoundBy="a.target")})
        self.assertEqual(proof["redundant_inactive_stops"], ["a.target", "b.service", "c.service"])

    def test_conflicts_dropins_and_failure_hooks_refuse_before_start(self):
        root = self.state(ActiveState="inactive")
        for changes in ({"DropInPaths": "/private/global.conf"}, {"OnFailure": "foreign.service"},
                        {"OnSuccess": "foreign.service"}, {"Conflicts": "active.target"},
                        {"PropagatesStopTo": "foreign.service"}, {"RequiredBy": "foreign.service"},
                        {"RequisiteOf": "foreign.service"}, {"Job": "4"}):
            with self.subTest(changes=changes):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
                        "owned.service": {**root, **changes}, "active.target": self.state()})
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
                "owned.service": {**root, "Requires": "missing.target"}})


class DeviceFollowingAdmission(unittest.TestCase):
    def state(self, **changes):
        return {"LoadState": "loaded", "ActiveState": "active", "Job": "",
                "RequiredBy": "", "RequisiteOf": "", "StopWhenUnneeded": "no", **changes}

    def inventory(self):
        return {
            "dev-short.device": {"Id": "dev-short.device", "LoadState": "loaded", "ActiveState": "active",
                                 "SubState": "plugged", "Following": "sys-canonical.device", "Job": "0",
                                 "SysFSPath": "/sys/devices/owned"},
            "sys-canonical.device": {"Id": "sys-canonical.device", "LoadState": "loaded", "ActiveState": "active",
                                     "SubState": "plugged", "Following": "", "Job": "0",
                                     "SysFSPath": "/sys/devices/owned"},
        }

    def observations(self, inventory):
        return {"owned.service": self.state(ActiveState="inactive", Requires="dev-short.device"),
                **{name: self.state(**state) for name, state in inventory.items()}}

    def test_busctl_inventory_body_and_scalar_sysfs_have_distinct_wire_shapes(self):
        row = ["dev-short.device", "owned metadata", "loaded", "active", "plugged", "",
               "/org/freedesktop/systemd1/unit/dev_2dshort_2edevice", 0, "", "/"]
        parsed = PROCESS_ACCEPTANCE.parse_device_inventory(
            json.dumps({"type": "a(ssssssouso)", "data": [[row]]}).encode())
        self.assertEqual(set(parsed), {"dev-short.device"})
        self.assertEqual(parsed["dev-short.device"]["Job"], "0")
        self.assertEqual(PROCESS_ACCEPTANCE.parse_device_sysfs(
            b'{"type":"s","data":"/sys/devices/owned"}'), "/sys/devices/owned")
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.parse_device_sysfs(b'{"type":"s","data":["/sys/devices/owned"]}')

    def test_malformed_duplicate_pending_and_oversized_inventory_refuse(self):
        row = ["dev-short.device", "", "loaded", "active", "plugged", "",
               "/org/freedesktop/systemd1/unit/dev_2dshort_2edevice", 0, "", "/"]
        malformed = (
            {"type": "wrong", "data": [[row]]},
            {"type": "a(ssssssouso)", "data": [row]},
            {"type": "a(ssssssouso)", "data": [[row, row]]},
            {"type": "a(ssssssouso)", "data": [[row[:7] + [True, "", "/"]]]},
            {"type": "a(ssssssouso)", "data": [[row[:7] + [42, "start", "/job/42"]]]},
            {"type": "a(ssssssouso)", "data": [[row] * 129]},
        )
        for message in malformed:
            with self.subTest(message=message):
                with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                    PROCESS_ACCEPTANCE.parse_device_inventory(json.dumps(message).encode())
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.parse_device_inventory(b"x" * (1024 * 1024 + 1))

    def test_every_active_same_sysfs_member_participates_before_redundancy(self):
        inventory = self.inventory()
        observations = self.observations(inventory)
        observations["sys-canonical.device"]["Wants"] = "boot.service"
        observations["boot.service"] = self.state(ActiveState="inactive")
        proof = PROCESS_ACCEPTANCE.assess_start_safety("owned.service", observations, inventory)
        self.assertEqual(proof["redundant_active"], ["dev-short.device", "sys-canonical.device"])
        self.assertEqual(proof["garbage_collected"], ["boot.service"])

    def test_active_leader_does_not_prove_another_family_member_is_active(self):
        inventory = self.inventory()
        inventory["sys-canonical.device"]["ActiveState"] = "inactive"
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", self.observations(inventory), inventory)

    def test_incomplete_sysfs_or_unobserved_family_member_is_not_authority(self):
        inventory = self.inventory()
        observations = self.observations(inventory)
        del observations["sys-canonical.device"]
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", observations, inventory)
        for value in ("", None):
            inventory = self.inventory()
            if value is None:
                del inventory["dev-short.device"]["SysFSPath"]
            else:
                inventory["dev-short.device"]["SysFSPath"] = value
            with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
                PROCESS_ACCEPTANCE.device_family("dev-short.device", inventory)

    def test_following_pointer_cannot_substitute_for_exact_sysfs_group(self):
        inventory = self.inventory()
        inventory["sys-canonical.device"]["SysFSPath"] = "/sys/devices/different"
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.device_family("dev-short.device", inventory)

    def test_individual_family_member_dependency_cycle_is_not_discarded(self):
        inventory = self.inventory()
        observations = self.observations(inventory)
        observations["sys-canonical.device"]["Wants"] = "a.service"
        observations["a.service"] = self.state(ActiveState="inactive", Wants="b.service")
        observations["b.service"] = self.state(ActiveState="inactive", Wants="a.service")
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", observations, inventory)

    def test_unrelated_empty_sysfs_does_not_hide_the_exact_relevant_group(self):
        inventory = self.inventory()
        inventory["unrelated.device"] = {
            "Id": "unrelated.device", "LoadState": "loaded", "ActiveState": "inactive",
            "SubState": "dead", "Following": "", "Job": "0", "SysFSPath": ""}
        self.assertEqual(PROCESS_ACCEPTANCE.device_family("dev-short.device", inventory),
                         {"dev-short.device", "sys-canonical.device"})

    def test_devices_have_no_conflict_stop_exemption_and_swaps_are_unsupported(self):
        inventory = self.inventory()
        observations = self.observations(inventory)
        observations["dev-short.device"]["Conflicts"] = "sys-canonical.device"
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", observations, inventory)
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
                "owned.service": self.state(ActiveState="inactive", Requires="test.swap"),
                "test.swap": self.state()})
        with self.assertRaises(PROCESS_ACCEPTANCE.Failure):
            PROCESS_ACCEPTANCE.assess_start_safety("owned.service", {
                "owned.service": self.state(ActiveState="inactive", Conflicts="inactive.device"),
                "inactive.device": self.state(ActiveState="inactive", Following="")})


if __name__ == "__main__":
    unittest.main()
