#!/usr/bin/env python3
"""Render structured GitHub Release notes directly from CHANGELOG.md and SHA256SUMS."""

import argparse
import re
import sys
from pathlib import Path

HEADING_RE = re.compile(r"^## \[([^\]]+)\](?:\s*-\s*(.*))?$")
TAG_RE = re.compile(r"^v[0-9A-Za-z][0-9A-Za-z._+-]{0,62}$")
REL_LINK_RE = re.compile(r"\]\((docs/[^)\s]+)\)")


def extract_section(changelog_text: str, version: str) -> tuple[str, str | None]:
    """Return (section_body, previous_version) for `version` (without leading 'v')."""
    lines = changelog_text.splitlines()
    start_idx = None
    end_idx = None
    prev_version = None

    for idx, line in enumerate(lines):
        m = HEADING_RE.match(line.strip())
        if not m:
            continue
        heading_ver = m.group(1).strip()
        if start_idx is None:
            if heading_ver == version:
                start_idx = idx + 1
        else:
            end_idx = idx
            if heading_ver.lower() != "unreleased":
                prev_version = heading_ver
            break

    if start_idx is None:
        raise ValueError(f"CHANGELOG.md has no section for version [{version}]")

    if end_idx is None:
        end_idx = len(lines)

    body_lines = []
    for line in lines[start_idx:end_idx]:
        # Stop before trailing reference link definitions if this is the oldest section.
        if re.match(r"^\[[^\]]+\]:\s+https?://", line):
            break
        body_lines.append(line)

    body = "\n".join(body_lines).strip()
    if not body:
        raise ValueError(f"CHANGELOG.md section [{version}] is empty")

    return body, prev_version


def parse_checksums(checksums_text: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for raw in checksums_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"invalid SHA256SUMS line: {raw!r}")
        digest, filename = parts[0], parts[1].lstrip("*")
        entries.append((filename, digest))
    if not entries:
        raise ValueError("SHA256SUMS is empty")
    return entries


def render_release_notes(
    tag: str,
    changelog_text: str,
    checksums_text: str,
    repo: str,
) -> str:
    if not TAG_RE.match(tag):
        raise ValueError(f"invalid release tag: {tag!r}")
    version = tag[1:]
    body, prev_version = extract_section(changelog_text, version)
    # Rewrite relative docs/ links so they resolve cleanly on GitHub Releases.
    body = REL_LINK_RE.sub(
        lambda m: f"](https://github.com/{repo}/blob/{tag}/{m.group(1)})",
        body,
    )
    checksums = parse_checksums(checksums_text)

    checksum_lines = "\n".join(
        f"- `{filename}`: `{digest}`" for filename, digest in checksums
    )
    if prev_version:
        changelog_footer = (
            f"**Full Changelog**: https://github.com/{repo}/compare/v{prev_version}...{tag}"
        )
    else:
        changelog_footer = (
            f"**Full Changelog**: https://github.com/{repo}/commits/{tag}"
        )

    return (
        f"# CellGlen {tag}\n\n"
        f"{body}\n\n"
        f"## Quick Install (Linux `x86_64` with `/dev/kvm`)\n\n"
        f"```sh\n"
        f': "${{SERVICE_USER:?Set the dedicated non-root CellGlen service account}}"\n'
        f"curl -fsSLO https://github.com/{repo}/releases/download/{tag}/cellglen-{tag}-linux-amd64.tar.gz\n"
        f"curl -fsSLO https://github.com/{repo}/releases/download/{tag}/SHA256SUMS\n"
        f"sha256sum -c SHA256SUMS\n"
        f"tar -xzf cellglen-{tag}-linux-amd64.tar.gz\n"
        f"sudo bash cellglen-{tag}-linux-amd64/scripts/install.sh --prefix /usr/local\n"
        f'sudo cellglen up --user "$SERVICE_USER" --preset python\n'
        f"```\n\n"
        f"## Checksums (`SHA256SUMS`)\n\n"
        f"{checksum_lines}\n\n"
        f"{changelog_footer}\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="Release tag (e.g. v0.6.0)")
    parser.add_argument("--changelog", required=True, type=Path)
    parser.add_argument("--checksums", required=True, type=Path)
    parser.add_argument("--repo", default="cwj2001/cellglen")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    notes = render_release_notes(
        tag=args.tag,
        changelog_text=args.changelog.read_text(encoding="utf-8"),
        checksums_text=args.checksums.read_text(encoding="utf-8"),
        repo=args.repo,
    )
    args.out.write_text(notes, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
