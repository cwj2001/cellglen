#!/usr/bin/env python3
"""Check current release labels without importing the SDK or building the site."""

import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def label(path: str, pattern: str) -> str:
    matches = re.findall(pattern, (ROOT / path).read_text(encoding="utf-8"), re.MULTILINE)
    if len(matches) != 1:
        raise SystemExit(f"{path}: expected one version matching {pattern!r}, found {len(matches)}")
    return matches[0]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected", help="release version without the v prefix")
    args = parser.parse_args()
    home = "docs/.vitepress/version.ts"
    version = label(home, r'''^export const version = ["']([0-9]+\.[0-9]+\.[0-9]+)["'];?$''')
    if args.expected is not None and version != args.expected:
        raise SystemExit(f"{home}: expected {args.expected}, found {version}")

    # Match current-release fields, not historical comparisons in the same page.
    for path, patterns in {
        "deploy/helm/cellglen/Chart.yaml": [r'^version: "?([^"\s]+)"?$', r'^appVersion: "?([^"\s]+)"?$'],
        "sdk/python/pyproject.toml": [r'^version = "([^"]+)"$'],
        "sdk/python/src/cellglen/__init__.py": [r'^__version__ = "([^"]+)"$'],
        "docs/index.md": [r'^description: .*CellGlen v(\S+) ', r'^## New in v(\S+)$'],
        "docs/getting-started/installation.md": [
            r'^Download, verify, preview, and install `v([^`]+)`',
            r'^VERSION=v(\S+)$',
            r'^git clone --branch v(\S+) ',
        ],
    }.items():
        for pattern in patterns:
            actual = label(path, pattern)
            if actual != version:
                raise SystemExit(f"{path}: expected {version} from {home}, found {actual}")

    # Historical releases can coexist, but the current release needs exactly one heading.
    label("CHANGELOG.md", rf"^## \[({re.escape(version)})\] - ")
    print(f"Documentation, Helm and Python versions agree: {version}")


if __name__ == "__main__":
    main()
