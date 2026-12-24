"""Behavioral regressions for merge-gate rejection and evidence boundaries."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("merge_gate", Path(__file__).with_name("merge_gate.py"))
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


def event(action, package="example/package", test=None, **fields):
    return json.dumps(dict(Action=action, Package=package,
                           **({"Test": test} if test else {}), **fields))


def successful():
    return [event("start"), event("run", test="TestConsumer"),
            event("pass", test="TestConsumer"), event("pass")]


class GoEvidence(unittest.TestCase):
    def test_success_requires_completed_package_and_test(self):
        report = gate.summarize(successful(), 0)
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["passedTests"], 1)
        self.assertEqual(report["excludedTests"], [])

    def test_failures_cannot_be_hidden_by_zero_exit_or_later_pass(self):
        for failure in [event("fail"), event("fail", test="TestConsumer")]:
            with self.subTest(failure=failure):
                self.assertEqual(gate.summarize([failure] + successful(), 0)["status"], "fail")
        self.assertEqual(gate.summarize(successful(), 1)["status"], "fail")

    def test_missing_truncated_and_malformed_evidence_is_rejected(self):
        for events in [[], successful()[:-1], [event("start")],
                       successful() + ["not json"], successful() + ["[]"],
                       successful() + ["{}"], successful() + [event("run", test="TestInterrupted")]]:
            with self.subTest(events=events):
                self.assertEqual(gate.summarize(events, 0)["status"], "fail")

    def test_skipped_postgres_or_nested_child_blocks_even_with_passing_parent(self):
        for test in ["TestRealPostgres", "TestConsumer/postgres"]:
            report = gate.summarize(successful() + [event("skip", test=test)], 0)
            self.assertEqual(report["status"], "fail")
            self.assertIn("skip: example/package/" + test, report["problems"])

    def test_exclusion_is_exact_and_not_counted_as_pass(self):
        package, test = sorted(gate.EXCLUDED)[0]
        events = successful() + [event("start", package), event("run", package, test),
                                 event("skip", package, test), event("pass", package)]
        report = gate.summarize(events, 0)
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["passedTests"], 1)
        self.assertEqual(report["excludedTests"], [package + "/" + test])
        for wrong_package, wrong_test in [(package + "other", test), (package, test + "/child")]:
            rejected = successful() + [event("start", wrong_package),
                                       event("skip", wrong_package, wrong_test), event("pass", wrong_package)]
            self.assertEqual(gate.summarize(rejected, 0)["status"], "fail")

    def test_qualification_prerequisite_exclusions_are_exact_and_never_successes(self):
        cases = [
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestAdoptMovesVMMOutputsToNodeIdempotently"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestAdoptRefusesLinkedOrForeignOutputs"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestAdoptRejectsDestinationSymlinks"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRejectsUnsafeInputs"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperUsesPinnedInput"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRefusesExistingVMDirectory"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperSlotCustody"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperCleanDoesNotFollowSymlinks"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRejectsUnsafeCgroups"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperAuthorityRejectsWritableAssets"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRejectsLegacyPathFlags"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperDescriptorLookupsRejectMagiclinks"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperInternalRequiresRootSocketpair"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperReservesOneSlotPerID"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRejectsUnsafeStateMount"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRejectsDisabledProtectedHardlinks"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestCopyCaptureAcrossFilesystems"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestAdoptRejectsOversizeCapturePair"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestCaptureHugeSparseFileRemainsSparse"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestCaptureCopyBoundsMutationAndOwnership"),
            ("github.com/cwj2001/cellglen/internal/nodeagent", "TestWriteHelperMetricsDaemonScrape"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHostNATPrefixObservationIsolatedPerSlot"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestPartitionNamespaceRulesetKernelParity"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestNFTNetlinkKernel"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestNetlinkZeroSubprocessKernel"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHostIPCacheKernel"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHostIPCacheDirtyDuringFill"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestCurrentBootPolicyUsesOnlyDaemonHeldGeneration"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestJailUFFDSocketMount"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestJailerProcess/root"),
            ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestJailerExecve"),
            ("github.com/cwj2001/cellglen/internal/helperpolicy", "TestLockTightensModeOnlyWhenNeeded"),
            ("github.com/cwj2001/cellglen/internal/helperpolicy", "TestPlanChecksPolicyLockWithoutCreatingOrTighteningIt"),
            ("github.com/cwj2001/cellglen/internal/helperpolicy", "TestPlanChecksLegacyAuditCustodyWithoutPinning"),
            ("github.com/cwj2001/cellglen/internal/cli", "TestSecretSyncOnceSecuresSeparateHelperSocketMount"),
            ("github.com/cwj2001/cellglen/internal/deploymentcheck", "TestHelmHelperStagingAndLock"),
            ("github.com/cwj2001/cellglen/internal/vmm/firecracker", "TestUFFDRealKernelPageIn"),
            ("github.com/cwj2001/cellglen/internal/worker", "TestFCUFFDZstdOverlay/kernel"),
            ("github.com/cwj2001/cellglen/internal/worker", "TestFCUFFDChunkParityAndRebase/32MiB/kernel"),
            ("github.com/cwj2001/cellglen/internal/worker", "TestFCUFFDChunkParityAndRebase/256MiB/kernel"),
            ("github.com/cwj2001/cellglen/internal/worker", "TestFCChunkHotFrontAndRestore/kernel"),
        ]
        for package, test in cases:
            with self.subTest(package=package, test=test):
                skipped = successful() + [event("start", package), event("run", package, test),
                                          event("skip", package, test), event("pass", package)]
                report = gate.summarize(skipped, 0)
                self.assertEqual(report["status"], "pass")
                self.assertEqual(report["passedTests"], 1)
                self.assertEqual(report["excludedTests"], [package + "/" + test])
                failed = successful() + [event("start", package), event("run", package, test),
                                         event("fail", package, test), event("pass", package)]
                self.assertEqual(gate.summarize(failed, 0)["status"], "fail")
                for other_package, other_test in [(package + "-other", test), (package, test + "/child")]:
                    other = successful() + [event("start", other_package),
                                             event("skip", other_package, other_test),
                                             event("pass", other_package)]
                    self.assertEqual(gate.summarize(other, 0)["status"], "fail")

    def test_package_without_tests_is_distinct_from_package_skip(self):
        events = successful() + [event("start", "empty"),
                                 event("output", "empty", Output="? empty [no test files]\n"),
                                 event("skip", "empty")]
        self.assertEqual(gate.summarize(events, 0)["status"], "pass")
        self.assertEqual(gate.summarize(successful() + [event("skip", "unknown")], 0)["status"], "fail")

    def test_test_events_require_package_completion(self):
        self.assertEqual(gate.summarize(successful() + [event("pass", "missing", "TestOther")], 0)["status"], "fail")

    def test_cli_exit_status_and_report_agree(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("\n".join(successful()) + "\n")
            for code, expected in [(0, "pass"), (2, "fail")]:
                result = subprocess.run([sys.executable, str(Path(gate.__file__)), str(path),
                                         "--exit-code", str(code)], capture_output=True, text=True)
                self.assertEqual(result.returncode, int(expected == "fail"))
                self.assertEqual(json.loads(result.stdout)["status"], expected)


class BaselinePrerequisite(unittest.TestCase):
    def test_missing_postgres_refuses_before_creating_evidence(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence"
            environment = dict(os.environ)
            environment.pop("CELLGLEN_TEST_POSTGRES_DSN_FILE", None)
            result = subprocess.run(["bash", str(root / "scripts/merge-gate.sh"), str(evidence)],
                                    env=environment, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(evidence.exists(), "missing fixture must not start a partial baseline")

    def test_inherited_qualification_inputs_refuse_before_any_baseline_dispatch(self):
        root = Path(__file__).resolve().parents[1]
        for variable in ["CELLGLEN_ENVD_BIN",
                         "CELLGLEN_ENVD_PROFILE_MANIFEST",
                         "CELLGLEN_RUNTIME_CPU_QUALIFICATION_ROOT",
                         "CELLGLEN_RUNTIME_CPU_QUALIFICATION_STATE"]:
            with self.subTest(variable=variable), tempfile.TemporaryDirectory() as directory:
                private = Path(directory)
                evidence, dispatched = private / "evidence", private / "unexpected-go-dispatch"
                dsn = private / "postgres.dsn"
                dsn.write_text("postgres://never-connect@127.0.0.1:1/never-connect?sslmode=disable\n")
                dsn.chmod(0o600)
                tools = private / "bin"
                tools.mkdir()
                launcher = tools / "go"
                launcher.write_text("#!/bin/sh\n: > \"$ABC_GATE_DISPATCH_SENTINEL\"\nexit 97\n")
                launcher.chmod(0o755)
                environment = {key: value for key, value in os.environ.items()
                               if key not in ("CELLGLEN_ENVD_BIN",
                                              "CELLGLEN_ENVD_PROFILE_MANIFEST",
                                              "CELLGLEN_RUNTIME_CPU_QUALIFICATION_ROOT",
                                              "CELLGLEN_RUNTIME_CPU_QUALIFICATION_STATE")}
                environment.update(PATH=str(tools) + os.pathsep + environment["PATH"],
                                   CELLGLEN_TEST_POSTGRES_DSN_FILE=str(dsn),
                                   ABC_GATE_DISPATCH_SENTINEL=str(dispatched))
                environment[variable] = str(private / "qualification-input")
                result = subprocess.run(["bash", str(root / "scripts/merge-gate.sh"), str(evidence)],
                                        env=environment, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 2)
                self.assertIn(variable, result.stderr)
                self.assertFalse(evidence.exists(), "inherited fixture must not start a baseline")
                self.assertFalse(dispatched.exists(), "inherited fixture must not launch Go tooling")


if __name__ == "__main__":
    unittest.main()
