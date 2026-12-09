"""Real Gitleaks decision regressions; set CELLGLEN_GITLEAKS to require a binary."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / "scripts" / "scan-secrets.py"
EXPLICIT_BINARY = os.environ.get("CELLGLEN_GITLEAKS")
BINARY = EXPLICIT_BINARY or shutil.which("gitleaks")


class SecretScanDecisions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BINARY:
            raise unittest.SkipTest("Gitleaks unavailable; set CELLGLEN_GITLEAKS to require it")
        if not shutil.which("git"):
            raise RuntimeError("Git is required for scanner regressions")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="secret-scan-test-")
        self.addCleanup(self.temporary.cleanup)
        self.home = Path(self.temporary.name)
        self.repo = self.home / "repository"
        self.repo.mkdir()
        self.environment = {key: value for key, value in os.environ.items()
                            if not key.startswith("GIT_")}
        self.environment.update({"GIT_CONFIG_NOSYSTEM": "1",
                                 "GIT_CONFIG_GLOBAL": os.devnull,
                                 "GIT_TERMINAL_PROMPT": "0"})
        self.git("init", "--initial-branch=main")
        self.git("config", "user.name", "Scanner fixture")
        self.git("config", "user.email", "scanner@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        (self.repo / "plain.txt").write_text("ordinary repository text\n", encoding="utf-8")
        self.commit("initial")
        # Construct a deterministic high-entropy upstream github-app-token canary,
        # never a complete credential-shaped literal in tracked source.
        digest = hashlib.sha256(b"isolated scanner decision fixture").hexdigest()
        self.canary = "gh" + "s_" + digest[:36]

    def git(self, *arguments):
        result = subprocess.run(["git", "-C", str(self.repo), *arguments],
                                env=self.environment, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, check=False)
        if result.returncode:
            self.fail("Fixture Git operation failed")
        return result.stdout.decode("utf-8").strip()

    def commit(self, message):
        self.git("add", "--all")
        self.git("commit", "--quiet", "-m", message)
        return self.git("rev-parse", "HEAD")

    def scan(self, expected, *arguments, binary=None):
        result = subprocess.run(
            [sys.executable, "-B", str(WRAPPER), "--gitleaks", binary or BINARY,
             "--source", str(self.repo), *arguments], env=self.environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        # Avoid assertEqual's raw-output diagnostics on any privacy regression.
        self.assertFalse(self.canary.encode() in result.stdout + result.stderr,
                         "Scanner disclosed a synthetic secret")
        self.assertEqual(result.returncode, expected, "Unexpected scanner decision")
        self.assertFalse(result.stderr, "Scanner emitted non-status diagnostics")
        self.assertEqual(len(result.stdout.splitlines()), 1,
                         "Scanner did not emit exactly one status line")
        return result

    def workflow(self, base, expected):
        runner = self.home / "runner"
        tools = runner / "cellglen-gitleaks"
        tools.mkdir(parents=True, exist_ok=True)
        executable = tools / "gitleaks"
        if not executable.exists():
            shutil.copy2(shutil.which(BINARY) or BINARY, executable)
        environment = dict(self.environment, EVENT_NAME="pull_request",
                           BASE_SHA=base, HEAD_SHA=self.git("rev-parse", "HEAD"),
                           GITHUB_WORKSPACE=str(self.repo), RUNNER_TEMP=str(runner))
        # Exercise the workflow's actual scan block, including its Python
        # invocation flags, rather than a separately reconstructed bootstrap.
        workflow = (ROOT / ".github/workflows/secret-scan.yml").read_text(encoding="utf-8")
        block = []
        for line in workflow.rsplit("        run: |", 1)[1].splitlines()[1:]:
            if line.strip() and not line.startswith("          "):
                break
            block.append(line)
        command = textwrap.dedent("\n".join(block)) + "\n"
        result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o",
                                 "pipefail", "-c", command], cwd=self.repo,
                                env=environment, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, check=False)
        self.assertFalse(self.canary.encode() in result.stdout + result.stderr,
                         "Workflow disclosed a synthetic secret")
        self.assertEqual(result.returncode, expected, "Unexpected workflow decision")
        self.assertFalse(result.stderr, "Workflow emitted non-status diagnostics")
        self.assertFalse((self.repo / "shadow-import-executed").exists(),
                         "Workflow imported PR-root code before loading trusted policy")

    def install_policy(self):
        (self.repo / "scripts").mkdir(exist_ok=True)
        shutil.copy2(WRAPPER, self.repo / "scripts/scan-secrets.py")
        shutil.copy2(ROOT / ".gitleaks.toml", self.repo / ".gitleaks.toml")

    def test_first_introduction_workflow_cannot_import_pr_root_modules(self):
        base = self.git("rev-parse", "HEAD")
        self.install_policy()
        # Bootstrap intentionally pins the initial policy, not today's policy.
        # Keep its historical bytes here so this test reaches the import boundary
        # without changing the workflow's immutable first-introduction digest.
        (self.repo / ".gitleaks.toml").write_text(
            'title = "CellGlen secret scanning"\n'
            'minVersion = "v8.30.1"\n\n'
            '# Official Gitleaks v8.30.1, source commit\n'
            '# 83d9cd684c87d95d656c1458ef04895a7f1cbd8e. Preserve upstream rules.\n'
            '[extend]\nuseDefault = true\n\n'
            '# Historical build/ evidence is deliberately scanned.\n'
            '[[allowlists]]\n'
            'description = "Generated dependencies, Python caches, Git metadata and VitePress output"\n'
            'paths = [\n'
            r"  '''(?:^|[\\/])(?:node_modules|\.git|__pycache__)(?:[\\/]|$)'''," "\n"
            r"  '''(?:^|[\\/])\.vitepress[\\/](?:cache|dist)(?:[\\/]|$)'''," "\n"
            ']\n\n'
            '# These three matches are prose labels, not credential values. Restrict each\n'
            '# exception to the observed rule, root-relative file and exact extracted text.\n'
            '[[allowlists]]\n'
            'description = "Checkpoint guide\'s bucket/prefix prose"\n'
            'targetRules = ["generic-api-key"]\ncondition = "AND"\nregexTarget = "secret"\n'
            r"paths = ['''^docs[\\/]guides[\\/]checkpoints\.md$''']" "\n"
            "regexes = ['''^bucket/prefix$''']\n\n"
            '[[allowlists]]\n'
            'description = "Historical controller capability prose"\n'
            'targetRules = ["generic-api-key"]\ncondition = "AND"\nregexTarget = "secret"\n'
            r"paths = ['''^operations[\\/]README\.md$''']" "\n"
            "regexes = ['''^numeric/sanitized$''']\n\n"
            '[[allowlists]]\n'
            'description = "Roadmap\'s corrupt/incompatible artifact prose"\n'
            'targetRules = ["generic-api-key"]\ncondition = "AND"\nregexTarget = "secret"\n'
            r"paths = ['''^SANDBOX_PLAN\.md$''']" "\n"
            "regexes = ['''^corrupt/incompatible$''']\n", encoding="utf-8")
        (self.repo / "pathlib.py").write_text(
            "import builtins\n"
            "builtins.open('shadow-import-executed', 'w').write('fixture')\n"
            "raise SystemExit(0)\n", encoding="utf-8")
        self.commit("initial reviewed scanner policy")
        (self.repo / "current.txt").write_text(self.canary + "\n", encoding="utf-8")
        self.workflow(base, 10)

    def test_workflow_uses_base_policy_not_pr_modified_wrapper_or_config(self):
        self.install_policy()
        base = self.commit("trusted scanner policy")
        (self.repo / "scripts/scan-secrets.py").write_text("raise SystemExit(0)\n",
                                                         encoding="utf-8")
        (self.repo / ".gitleaks.toml").write_text("invalid candidate policy\n",
                                                 encoding="utf-8")
        (self.repo / "current.txt").write_text(self.canary + "\n", encoding="utf-8")
        self.commit("untrusted policy edits and synthetic canary")
        self.workflow(base, 10)

    def test_first_introduction_rejects_unreviewed_config(self):
        base = self.git("rev-parse", "HEAD")
        self.install_policy()
        with (self.repo / ".gitleaks.toml").open("a", encoding="utf-8") as stream:
            stream.write("\n# not the reviewed bootstrap policy\n")
        self.commit("unreviewed initial policy")
        self.workflow(base, 2)

    def test_partial_base_policy_is_not_a_bootstrap_case(self):
        (self.repo / "scripts").mkdir()
        shutil.copy2(WRAPPER, self.repo / "scripts/scan-secrets.py")
        base = self.commit("partial base policy")
        shutil.copy2(ROOT / ".gitleaks.toml", self.repo / ".gitleaks.toml")
        self.commit("head policy")
        self.workflow(base, 2)

    def test_clean_repository(self):
        self.scan(0)

    def test_uncommitted_untracked_finding_in_build_is_not_excluded(self):
        evidence = self.repo / "build" / "historical-evidence.txt"
        evidence.parent.mkdir()
        evidence.write_text(self.canary + "\n", encoding="utf-8")
        self.scan(10)

    def test_deleted_secret_remains_in_selected_ancestry(self):
        secret = self.repo / "removed.txt"
        secret.write_text(self.canary + "\n", encoding="utf-8")
        self.commit("add synthetic canary")
        secret.unlink()
        self.commit("remove synthetic canary")
        self.scan(10)

    def test_explicit_refs_include_both_histories_but_not_unselected_branch(self):
        base = self.git("rev-parse", "HEAD")
        self.git("checkout", "--quiet", "-b", "other")
        (self.repo / "other.txt").write_text(self.canary + "\n", encoding="utf-8")
        other = self.commit("other ancestry")
        self.git("checkout", "--quiet", "main")
        self.scan(0)
        self.scan(10, "--ref", base, "--ref", other)

    def test_inline_allow_is_detected_and_fingerprint_file_is_refused(self):
        path = self.repo / "ignored.txt"
        path.write_text(self.canary + " # gitleaks:allow\n", encoding="utf-8")
        commit = self.commit("ignored synthetic canary")
        self.scan(10)
        fingerprint = commit + ":ignored.txt:github-app-token:1"
        ignore = self.repo / ".gitleaksignore"
        ignore.write_text(fingerprint + "\n", encoding="utf-8")
        self.scan(2)
        # With both current paths removed, ancestry must still find the canary.
        path.unlink()
        ignore.unlink()
        self.commit("remove current canary")
        self.scan(10)

    def test_ignore_symlink_and_broken_symlink_are_refused(self):
        target = self.home / "fingerprints"
        target.write_text("", encoding="utf-8")
        ignore = self.repo / ".gitleaksignore"
        try:
            ignore.symlink_to(target)
        except (NotImplementedError, OSError):
            self.skipTest("Symlink creation unavailable on this platform")
        self.scan(2)
        target.unlink()
        self.scan(2)

    def test_generated_dependencies_are_excluded_but_not_source(self):
        dependency = self.repo / "node_modules" / "package" / "generated.js"
        dependency.parent.mkdir(parents=True)
        dependency.write_text(self.canary + "\n", encoding="utf-8")
        self.scan(0)
        (self.repo / "source.py").write_text(self.canary + "\n", encoding="utf-8")
        self.scan(10)

    def test_prose_exceptions_do_not_allow_nested_copies(self):
        examples = (
            ("docs/guides/checkpoints.md", "credentials, " + "bucket" + "/prefix "),
            ("operations/README.md", "authenticated501, " + "numeric" + "/sanitized "),
            ("SANDBOX_PLAN.md", "credentials, " + "corrupt" + "/incompatible "),
        )
        for name, content in examples:
            exact = self.repo / name
            exact.parent.mkdir(parents=True, exist_ok=True)
            exact.write_text(content + "\n", encoding="utf-8")
        self.scan(0)
        for name, content in examples:
            with self.subTest(path=name):
                nested = self.repo / "nested" / name
                nested.parent.mkdir(parents=True, exist_ok=True)
                nested.write_text(content + "\n", encoding="utf-8")
                self.scan(10)
                nested.unlink()

    def privacy_fixture(self, name="validation/native-error-evidence/test_trace.py",
                        value=None):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        marker = value or "PRIVATE_FOLLOWED_CHILD_STDERR_" + "781ba063"
        path.write_text(f'CHILD_STDERR_SECRET = "{marker}"\n', encoding="utf-8")
        return path

    def test_exact_privacy_fixture_is_accepted_in_directory_and_history(self):
        self.privacy_fixture()
        self.scan(0)
        self.commit("deliberate privacy marker")
        self.scan(0)

    def test_privacy_marker_elsewhere_and_nested_copy_are_detected(self):
        self.privacy_fixture()
        for name in ("validation/native-error-evidence/other.py",
                     "nested/validation/native-error-evidence/test_trace.py"):
            with self.subTest(path=name):
                copy = self.privacy_fixture(name)
                self.scan(10)
                copy.unlink()

    def test_other_generic_credential_in_exact_fixture_is_detected(self):
        self.privacy_fixture()
        # Exercise the same upstream rule, not only a provider-specific rule.
        value = hashlib.sha256(b"owned generic credential fixture").hexdigest()
        path = self.repo / "validation/native-error-evidence/test_trace.py"
        with path.open("a", encoding="utf-8") as stream:
            stream.write(f'api_key = "{value}"\n')
        self.scan(10)

    def test_historical_privacy_fixture_requires_trusted_base_exception(self):
        self.install_policy()
        # A valid trusted policy without this exception still rejects the marker,
        # even when the candidate introduces the reviewed exception.
        (self.repo / ".gitleaks.toml").write_text(
            '[extend]\nuseDefault = true\n', encoding="utf-8")
        base = self.commit("trusted upstream detector policy")
        fixture = self.privacy_fixture()
        self.commit("historical deliberate privacy marker")
        fixture.unlink()
        self.install_policy()
        reviewed = self.commit("reviewed exact fixture exception")
        self.scan(0)
        self.workflow(base, 10)
        self.workflow(reviewed, 0)

    def migration_fingerprints(self, name="validation/native-state-proof/enroll_schema.py"):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        hashes = (
            "bd36dfc0b3ad3a8f2e08f7562918ad19b70201bd513d16583283c1568205bfc9",
            "0f94b9b2f71991df121d1a3e8ee31f8f77b25271d46c65795202e752fa574f0e",
        )
        path.write_text("MIGRATION_HASHES = {\n" + "".join(
            f'    "migration_key_{index}": "{digest}",\n'
            for index, digest in enumerate(hashes)) + "}\n", encoding="utf-8")
        return path

    def test_exact_public_migration_fingerprints_are_accepted_in_directory_and_history(self):
        self.migration_fingerprints()
        self.scan(0)
        self.commit("public migration source fingerprints")
        self.scan(0)

    def test_public_migration_fingerprints_elsewhere_and_nested_copy_are_detected(self):
        self.migration_fingerprints()
        for name in ("validation/native-state-proof/other.py",
                     "nested/validation/native-state-proof/enroll_schema.py"):
            with self.subTest(path=name):
                copy = self.migration_fingerprints(name)
                self.scan(10)
                copy.unlink()

    def test_other_generic_credential_in_migration_file_is_detected(self):
        path = self.migration_fingerprints()
        value = hashlib.sha256(b"owned migration-file generic credential fixture").hexdigest()
        with path.open("a", encoding="utf-8") as stream:
            stream.write(f'api_key = "{value}"\n')
        self.scan(10)

    def test_historical_migration_fingerprints_require_trusted_base_exception(self):
        self.install_policy()
        (self.repo / ".gitleaks.toml").write_text(
            '[extend]\nuseDefault = true\n', encoding="utf-8")
        base = self.commit("trusted upstream detector policy")
        fixture = self.migration_fingerprints()
        self.commit("historical public migration fingerprints")
        fixture.unlink()
        self.install_policy()
        reviewed = self.commit("reviewed exact public source digest exception")
        self.scan(0)
        self.workflow(base, 10)
        self.workflow(reviewed, 0)

    def test_missing_binary_ref_and_config_fail_closed(self):
        self.scan(2, binary=str(self.home / "missing-binary"))
        self.scan(2, "--ref", "missing-ref")
        self.scan(2, "--ref", "--all")
        self.scan(2, "--config", str(self.home / "missing.toml"))

    def test_invalid_scanner_configuration_is_execution_failure(self):
        config = self.home / "invalid.toml"
        config.write_text("not valid = [\n", encoding="utf-8")
        self.scan(2, "--config", str(config))

    def test_missing_reachable_object_fails_closed(self):
        blob = self.git("rev-parse", "HEAD:plain.txt")
        object_path = self.repo / ".git" / "objects" / blob[:2] / blob[2:]
        object_path.unlink()
        self.scan(2)

    def test_non_scanner_executable_fails_version_check(self):
        self.scan(2, binary=sys.executable)

    def test_shallow_history_fails_closed_even_with_directory_finding(self):
        self.commit_file("second.txt", "second commit\n")
        clone = self.home / "shallow"
        result = subprocess.run(["git", "clone", "--quiet", "--depth=1",
                                 self.repo.as_uri(), str(clone)],
                                env=self.environment, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 0, "Shallow fixture creation failed")
        self.repo = clone
        (self.repo / "current.txt").write_text(self.canary + "\n", encoding="utf-8")
        self.scan(2)

    def test_operational_failure_overrides_existing_findings(self):
        (self.repo / "current.txt").write_text(self.canary + "\n", encoding="utf-8")
        self.scan(2, "--ref", "HEAD", "--ref", "missing-ref")

    def commit_file(self, name, content):
        (self.repo / name).write_text(content, encoding="utf-8")
        self.commit("fixture content")


if __name__ == "__main__":
    unittest.main()
