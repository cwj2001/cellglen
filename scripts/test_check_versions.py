import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECK = Path("scripts/check-versions.py")


class VersionCheckTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.files = ["docs/.vitepress/version.ts", "deploy/helm/cellglen/Chart.yaml",
                      "sdk/python/pyproject.toml", "sdk/python/src/cellglen/__init__.py",
                      "docs/index.md", "docs/getting-started/installation.md"]
        for relative in [CHECK, *self.files, "CHANGELOG.md"]:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)
        self.version, = re.findall(r"\d+\.\d+\.\d+", (self.root / self.files[0]).read_text())

    def check(self, *args):
        return subprocess.run([sys.executable, str(self.root / CHECK), *args],
                              text=True, capture_output=True, check=False)

    def test_match_and_release_tag(self):
        result = self.check("--expected", self.version)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.check("--expected", "999.0.0").returncode, 0)

    def test_independent_drift_including_repeated_labels(self):
        for relative in self.files:
            path = self.root / relative
            original = path.read_text()
            for match in re.finditer(re.escape(self.version), original):
                with self.subTest(path=relative, position=match.start()):
                    path.write_text(original[:match.start()] + "999.0.0" + original[match.end():])
                    result = self.check()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(relative, result.stderr)
            path.write_text(original)

    def test_rejects_v_prefix_in_changelog_heading(self):
        changelog = self.root / "CHANGELOG.md"
        heading = f"## [{self.version}] - "
        changelog.write_text(changelog.read_text().replace(heading, f"## [v{self.version}] - "))
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CHANGELOG.md", result.stderr)

    def test_rejects_duplicate_current_changelog_heading(self):
        changelog = self.root / "CHANGELOG.md"
        with changelog.open("a") as file:
            file.write(f"\n## [{self.version}] - 2027-01-01\n\n- Duplicate release.\n")
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CHANGELOG.md", result.stderr)

    def test_missing_app_version_is_not_a_match(self):
        chart = self.root / "deploy/helm/cellglen/Chart.yaml"
        chart.write_text(re.sub(r"(?m)^appVersion:.*$", "", chart.read_text()))
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("appVersion", result.stderr)
