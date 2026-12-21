import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "extract-release-notes.py"
SPEC = importlib.util.spec_from_file_location("extract_release_notes", SCRIPT_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class ExtractReleaseNotesTests(unittest.TestCase):
    def test_extracts_current_v050_section_from_repo_changelog(self) -> None:
        changelog = (Path(__file__).resolve().parent.parent / "CHANGELOG.md").read_text(
            encoding="utf-8"
        )
        checksums = "deadbeef" * 8 + "  cellglen-v0.5.0-linux-amd64.tar.gz\n"
        rendered = MODULE.render_release_notes(
            tag="v0.5.0",
            changelog_text=changelog,
            checksums_text=checksums,
            repo="cwj2001/cellglen",
        )
        self.assertIn("# CellGlen v0.5.0", rendered)
        self.assertIn("virtio-vsock", rendered)
        self.assertIn("`cellglen-v0.5.0-linux-amd64.tar.gz`: `" + "deadbeef" * 8 + "`", rendered)
        self.assertIn(
            "**Full Changelog**: https://github.com/cwj2001/cellglen/compare/v0.4.1...v0.5.0",
            rendered,
        )
        self.assertNotIn("## [0.4.1]", rendered)

    def test_rewrites_relative_docs_links_and_handles_initial_release(self) -> None:
        sample = (
            "# Changelog\n\n"
            "## [0.2.0] - 2026-12-19\n\n"
            "See [benchmarks](docs/operations/benchmarks.md).\n\n"
            "## [0.1.0] - 2026-12-16\n\n"
            "Initial release.\n\n"
            "[0.2.0]: https://github.com/cwj2001/cellglen/releases/tag/v0.2.0\n"
        )
        checksums = "abcd" * 16 + "  cellglen-v0.2.0-linux-amd64.tar.gz\n"
        rendered_v02 = MODULE.render_release_notes(
            tag="v0.2.0",
            changelog_text=sample,
            checksums_text=checksums,
            repo="cwj2001/cellglen",
        )
        self.assertIn(
            "[benchmarks](https://github.com/cwj2001/cellglen/blob/v0.2.0/docs/operations/benchmarks.md)",
            rendered_v02,
        )
        self.assertIn("compare/v0.1.0...v0.2.0", rendered_v02)

        rendered_v01 = MODULE.render_release_notes(
            tag="v0.1.0",
            changelog_text=sample,
            checksums_text="1234" * 16 + "  cellglen-v0.1.0-linux-amd64.tar.gz\n",
            repo="cwj2001/cellglen",
        )
        self.assertIn("Initial release.", rendered_v01)
        self.assertNotIn("[0.2.0]:", rendered_v01)
        self.assertIn("commits/v0.1.0", rendered_v01)

    def test_rejects_missing_version_section(self) -> None:
        with self.assertRaisesRegex(ValueError, "no section"):
            MODULE.render_release_notes(
                tag="v9.9.9",
                changelog_text="# Changelog\n\n## [0.1.0] - 2026-12-16\n\nInit.\n",
                checksums_text="0" * 64 + "  cellglen-v9.9.9-linux-amd64.tar.gz\n",
                repo="cwj2001/cellglen",
            )

    def test_cli_writes_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cl = root / "CHANGELOG.md"
            cs = root / "SHA256SUMS"
            out = root / "notes.md"
            cl.write_text("## [0.6.0] - 2026-12-22\n\n- New feature.\n", encoding="utf-8")
            cs.write_text("f" * 64 + "  cellglen-v0.6.0-linux-amd64.tar.gz\n", encoding="utf-8")
            rc = MODULE.main(
                ["--tag", "v0.6.0", "--changelog", str(cl), "--checksums", str(cs), "--out", str(out)]
            )
            self.assertEqual(rc, 0)
            self.assertIn("# CellGlen v0.6.0", out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
