#!/usr/bin/env python3
"""Scan selected complete Git ancestry and this repository's current directory.

Supply an independently installed official Gitleaks 8.30.1 binary. No downloads,
reports, or scanner diagnostics are emitted. Exit 0: clean; 10: findings;
2: incomplete/failed execution. Repeated --ref selects ancestry, default HEAD.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
VERSION = "8.30.1"
STATUSES = {0: "Secret scan: clean.", 10: "Secret scan: findings.",
            2: "Secret scan: execution failure."}


class ScanFailure(Exception):
    pass


class PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        raise ScanFailure()


def run(arguments, environment, cwd, capture=False):
    return subprocess.run(arguments, cwd=cwd, env=environment,
                          stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, check=False)


def checked(arguments, environment, cwd):
    result = run(arguments, environment, cwd, capture=True)
    if result.returncode:
        raise ScanFailure()
    return result.stdout.decode("utf-8", errors="strict").strip()


def scan(arguments=None):
    parser = PrivateParser(add_help=False)
    parser.add_argument("--gitleaks", required=True)
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--config", type=Path, default=ROOT / ".gitleaks.toml")
    parser.add_argument("--ref", action="append")
    options = parser.parse_args(arguments)
    source = options.source.resolve(strict=True)
    config = options.config.resolve(strict=True)
    if not source.is_dir() or not config.is_file():
        raise ScanFailure()
    # Gitleaks also loads the source-root ignore file unconditionally, even
    # with an explicit empty ignore path. Refuse every such path, including
    # broken symlinks, rather than silently accepting fingerprint bypasses.
    if os.path.lexists(source / ".gitleaksignore"):
        raise ScanFailure()
    # Do not inherit Git routing, replacement objects, external diff drivers, or
    # automatic partial-clone fetching from the caller's environment.
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("GIT_")}
    environment.update({"GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
                        "GIT_TERMINAL_PROMPT": "0"})
    binary = options.gitleaks
    # A relative executable path is relative to the caller, not --source.
    if os.path.dirname(binary):
        binary = str(Path(binary).resolve(strict=True))
    version = checked([binary, "version"], environment, source)
    if version not in (VERSION, "v" + VERSION):
        raise ScanFailure()
    git = ["git", "-C", str(source)]
    top = checked(git + ["rev-parse", "--show-toplevel"], environment, source)
    if Path(top).resolve() != source:
        raise ScanFailure()
    shallow = checked(git + ["rev-parse", "--is-shallow-repository"], environment, source)
    if shallow != "false":
        raise ScanFailure()
    grafts = checked(git + ["rev-parse", "--git-path", "info/grafts"], environment, source)
    if (source / grafts).exists():
        raise ScanFailure()
    commits = []
    for ref in options.ref or ["HEAD"]:
        commit = checked(git + ["rev-parse", "--verify", "--end-of-options",
                                ref + "^{commit}"], environment, source)
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
            raise ScanFailure()
        if commit not in commits:
            commits.append(commit)
    # Traverse all reachable objects before scanning: no shallow boundary, absent
    # ancestor/tree/blob, or unavailable promised object may become a clean scan.
    history = run(git + ["rev-list", "--objects", "--missing=error", *commits, "--"],
                  environment, source)
    if history.returncode:
        raise ScanFailure()
    with tempfile.TemporaryDirectory(prefix="cellglen-secret-scan-") as directory:
        ignore = Path(directory) / "empty.gitleaksignore"
        ignore.touch()
        flags = ["--config", str(config), "--gitleaks-ignore-path", str(ignore),
                 "--ignore-gitleaks-allow", "--redact=100", "--exit-code=10",
                 "--no-banner"]
        # Include roots and merge-resolution additions, never the implicit --all.
        log_options = "--full-history --root -m --no-ext-diff --no-textconv "
        log_options += " ".join(commits) + " --"
        # "." keeps finding paths repository-relative, so exact-file allowances
        # cannot accidentally match a nested copy or an arbitrary checkout prefix.
        history = run([binary, "git", *flags, "--log-opts=" + log_options, "."],
                      environment, source)
        current = run([binary, "dir", *flags, "."], environment, source)
    codes = (history.returncode, current.returncode)
    if any(code not in (0, 10) for code in codes):
        return 2
    return 10 if 10 in codes else 0


def main():
    try:
        code = scan()
    except (ScanFailure, OSError, ValueError, UnicodeError, KeyboardInterrupt):
        code = 2
    print(STATUSES[code])
    return code


if __name__ == "__main__":
    sys.exit(main())
