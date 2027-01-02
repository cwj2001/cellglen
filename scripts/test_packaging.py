import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = REPO_ROOT / "scripts" / "build-release.sh"
INSTALL_SCRIPT = REPO_ROOT / "scripts" / "install.sh"
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"

REQUIRED_BINS = (
    "cellglen",
    "vmm-helper",
)


def make_synthetic_release(root: Path, version: str = "v0.1.0-test", include_envd: bool = True):
    pkg_name = f"cellglen-{version}-linux-amd64"
    stage = root / pkg_name
    (stage / "bin").mkdir(parents=True)
    (stage / "operations" / "systemd").mkdir(parents=True)
    (stage / "scripts" / "fc-template").mkdir(parents=True)

    for b in REQUIRED_BINS:
        p = stage / "bin" / b
        p.write_text(f"#!/bin/sh\necho {b}\n", encoding="utf-8")
        p.chmod(0o755)
    if include_envd:
        (stage / "share" / "cellglen").mkdir(parents=True)
        envd = stage / "share" / "cellglen" / "envd"
        envd.write_bytes(b"\x7fELF-fake-envd-binary\n")
        envd.chmod(0o755)
    (stage / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (stage / "NOTICE").write_text("CellGlen\n", encoding="utf-8")
    (stage / "THIRD_PARTY_NOTICES.txt").write_text("Third-party notices\n", encoding="utf-8")
    (stage / "operations" / "systemd" / "README.md").write_text("# systemd\n", encoding="utf-8")
    (stage / "operations" / "systemd" / "render.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    (stage / "operations" / "systemd" / "render.py").chmod(0o755)
    (stage / "scripts" / "fc-template" / "Dockerfile").write_text("FROM alpine:3.23\n", encoding="utf-8")
    (stage / "scripts" / "fc-template" / "init.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (stage / "scripts" / "fc-template" / "init.sh").chmod(0o755)
    (stage / "scripts" / "fc-template" / "artifacts.json").write_text("{}\n", encoding="utf-8")
    interpreter = Path("scripts/fc-template/codeinterp_server.py")
    (stage / interpreter).write_bytes((REPO_ROOT / interpreter).read_bytes())

    lines = []
    for p in sorted(stage.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            rel = p.relative_to(stage).as_posix()
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            lines.append(f"{digest}  {rel}")
    (stage / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")

    archive = root / f"{pkg_name}.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(stage, arcname=pkg_name)
    archive_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    checksums = root / "SHA256SUMS"
    checksums.write_text(f"{archive_sha}  {archive.name}\n", encoding="utf-8")
    return stage, archive, checksums, archive_sha


class PackagingAndInstallerTest(unittest.TestCase):
    def test_shell_syntax(self):
        res = subprocess.run(
            ["bash", "-n", str(BUILD_SCRIPT), str(INSTALL_SCRIPT)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_install_dry_run_and_custom_prefix(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, archive, checksums, _ = make_synthetic_release(root)
            prefix = root / "prefix"

            # Dry-run verifies checksums and writes nothing to prefix.
            dry = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SCRIPT),
                    "--dry-run",
                    "--archive",
                    str(archive),
                    "--checksums",
                    str(checksums),
                    "--prefix",
                    str(prefix),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
            self.assertFalse(prefix.exists(), "dry-run must not create prefix")
            self.assertIn('cellglen" up --user', dry.stdout)
            self.assertIn('cellglen" artifacts fetch', dry.stdout)
            self.assertIn('cellglen" init', dry.stdout)
            self.assertIn('cellglen" host setup', dry.stdout)
            self.assertIn('cellglen" doctor', dry.stdout)
            self.assertIn("share/cellglen/envd", dry.stdout)
            if os.geteuid() != 0:
                self.assertIn('--helper "/usr/local/bin/vmm-helper"', dry.stdout)
                self.assertNotIn("vmm-helper-admin", dry.stdout)
                self.assertIn('sudo "/usr/local/bin/cellglen" host setup', dry.stdout)
                self.assertNotIn(f'sudo "{prefix}/bin/cellglen"', dry.stdout)

            # Real install to non-root custom prefix installs the 2 host binaries, bundled envd, and assets cleanly.
            inst = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SCRIPT),
                    "--archive",
                    str(archive),
                    "--checksums",
                    str(checksums),
                    "--prefix",
                    str(prefix),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(inst.returncode, 0, inst.stdout + inst.stderr)
            for b in REQUIRED_BINS:
                target = prefix / "bin" / b
                self.assertTrue(target.is_file(), f"missing installed binary {b}")
                self.assertEqual(target.stat().st_mode & 0o777, 0o755)
            envd_target = prefix / "share" / "cellglen" / "envd"
            self.assertTrue(envd_target.is_file(), "missing installed bundled envd")
            self.assertEqual(envd_target.stat().st_mode & 0o777, 0o755)
            self.assertTrue((prefix / "share" / "cellglen" / "LICENSE").is_file())
            self.assertTrue((prefix / "share" / "cellglen" / "NOTICE").is_file())
            self.assertTrue((prefix / "share" / "cellglen" / "THIRD_PARTY_NOTICES.txt").is_file())
            self.assertTrue((prefix / "share" / "cellglen" / "fc-template" / "Dockerfile").is_file())
            interpreter = prefix / "share" / "cellglen" / "fc-template" / "codeinterp_server.py"
            self.assertEqual(interpreter.read_bytes(), (REPO_ROOT / "scripts/fc-template/codeinterp_server.py").read_bytes())
            self.assertEqual(interpreter.stat().st_mode & 0o777, 0o644)
            self.assertTrue((prefix / "share" / "cellglen" / "systemd" / "render.py").is_file())

            # Archive without bundled envd still installs cleanly with fallback guidance.
            no_envd_root = root / "no-envd"
            no_envd_root.mkdir()
            _, archive2, checksums2, _ = make_synthetic_release(no_envd_root, include_envd=False)
            prefix2 = root / "prefix-no-envd"
            inst2 = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SCRIPT),
                    "--archive",
                    str(archive2),
                    "--checksums",
                    str(checksums2),
                    "--prefix",
                    str(prefix2),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(inst2.returncode, 0, inst2.stdout + inst2.stderr)
            self.assertFalse((prefix2 / "share" / "cellglen" / "envd").exists())
            self.assertIn("--envd /opt/cellglen/envd", inst2.stdout)

    def test_build_release_envd_bin_validation(self):
        help_res = subprocess.run(["bash", str(BUILD_SCRIPT), "--help"], capture_output=True, text=True)
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("--envd-bin", help_res.stdout)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Missing --envd-bin file rejected cleanly.
            missing = subprocess.run(
                ["bash", str(BUILD_SCRIPT), "--version", "v0.1.0-test", "--envd-bin", str(root / "missing")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(missing.returncode, 2)

            # Symlink --envd-bin rejected cleanly.
            real = root / "real-envd"
            real.write_bytes(b"envd")
            link = root / "link-envd"
            link.symlink_to(real)
            sym = subprocess.run(
                ["bash", str(BUILD_SCRIPT), "--version", "v0.1.0-test", "--envd-bin", str(link)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(sym.returncode, 2)

    def test_install_refuses_unverified_or_tampered_archives(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage, archive, checksums, _ = make_synthetic_release(root)
            prefix = root / "prefix"

            # Refuses --archive without --checksums or --sha256.
            r1 = subprocess.run(
                ["bash", str(INSTALL_SCRIPT), "--dry-run", "--archive", str(archive), "--prefix", str(prefix)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r1.returncode, 0)

            # Refuses wrong SHA-256.
            r2 = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SCRIPT),
                    "--dry-run",
                    "--archive",
                    str(archive),
                    "--sha256",
                    "0" * 64,
                    "--prefix",
                    str(prefix),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r2.returncode, 0)

            # Refuses tampered file in --from-dir.
            (stage / "bin" / "cellglen").write_text("#!/bin/sh\necho tampered\n", encoding="utf-8")
            r3 = subprocess.run(
                ["bash", str(INSTALL_SCRIPT), "--dry-run", "--from-dir", str(stage), "--prefix", str(prefix)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r3.returncode, 0)

            # Refuses relative --prefix.
            r4 = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SCRIPT),
                    "--dry-run",
                    "--archive",
                    str(archive),
                    "--checksums",
                    str(checksums),
                    "--prefix",
                    "relative/prefix",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r4.returncode, 0)

            # Refuses archive containing symlink entry.
            bad_tar = root / "bad-symlink.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as tf:
                info = tarfile.TarInfo("cellglen-bad/bin/evil")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
            bad_sha = hashlib.sha256(bad_tar.read_bytes()).hexdigest()
            r5 = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SCRIPT),
                    "--dry-run",
                    "--archive",
                    str(bad_tar),
                    "--sha256",
                    bad_sha,
                    "--prefix",
                    str(prefix),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r5.returncode, 0)

            # Regression for pipefail + tar | grep -Eq SIGPIPE bypass (>64 KiB listing):
            # symlink and path traversal entries preceded/followed by 2500 padding entries.
            for kind in ("symlink", "traversal"):
                big_tar = root / f"big-{kind}.tar.gz"
                with tarfile.open(big_tar, "w:gz") as tf:
                    if kind == "symlink":
                        mal = tarfile.TarInfo("cellglen-evil/bin/pwn")
                        mal.type = tarfile.SYMTYPE
                        mal.linkname = "/etc/passwd"
                        tf.addfile(mal)
                    else:
                        mal = tarfile.TarInfo("cellglen-evil/../../../etc/pwn")
                        mal.size = 0
                        tf.addfile(mal)
                    for i in range(2500):
                        pad = tarfile.TarInfo(f"cellglen-evil/padding/entry-{i:04d}-padding-filename.txt")
                        pad.size = 0
                        tf.addfile(pad)
                big_sha = hashlib.sha256(big_tar.read_bytes()).hexdigest()
                res = subprocess.run(
                    [
                        "bash",
                        str(INSTALL_SCRIPT),
                        "--dry-run",
                        "--archive",
                        str(big_tar),
                        "--sha256",
                        big_sha,
                        "--prefix",
                        str(prefix),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(
                    res.returncode,
                    0,
                    f"large >64KiB {kind} archive bypassed check: {res.stdout}\n{res.stderr}",
                )

    def test_install_rejects_unverified_interpreter_asset(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage, _, _, _ = make_synthetic_release(root)
            checksums = stage / "SHA256SUMS"
            checksums.write_text(
                "".join(line for line in checksums.read_text().splitlines(keepends=True) if "codeinterp_server.py" not in line),
                encoding="utf-8",
            )
            res = subprocess.run(
                ["bash", str(INSTALL_SCRIPT), "--dry-run", "--from-dir", str(stage), "--prefix", str(root / "prefix")],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("release asset not listed in SHA256SUMS: scripts/fc-template/codeinterp_server.py", res.stderr)

    def test_release_workflow_pins_all_actions_by_sha(self):
        text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        uses_lines = [line.strip() for line in text.splitlines() if "uses:" in line]
        self.assertGreaterEqual(len(uses_lines), 3)
        for line in uses_lines:
            self.assertRegex(
                line,
                r"uses:\s+[\w.-]+/[\w.-]+@[0-9a-f]{40}\b",
                f"unpinned action in release.yml: {line}",
            )
        self.assertNotIn("scripts/build-envd-rotation.sh", text)
        self.assertNotIn("--envd-bin", text)
        self.assertIn("scripts/build-release.sh", text)

        build_text = BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("./cmd/cellglen-envd", build_text)
        self.assertIn("$repo_root/LICENSE", build_text)
        self.assertIn("$repo_root/NOTICE", build_text)
        self.assertIn("$repo_root/THIRD_PARTY_NOTICES.txt", build_text)


if __name__ == "__main__":
    unittest.main()
