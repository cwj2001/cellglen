#!/usr/bin/env bash
# Build a reproducible Linux/amd64 CellGlen release archive and SHA256SUMS.
set -euo pipefail
umask 022

usage() {
  cat <<'USAGE'
Usage: bash scripts/build-release.sh [OPTIONS]

Build Linux/amd64 CellGlen binaries, bundle systemd and fc-template assets,
and produce a reproducible .tar.gz archive plus SHA256SUMS.

Options:
  --version VERSION   Release version label (default: git describe or dev)
  --out-dir DIR       Output directory for archive and SHA256SUMS (default: build/release)
  --go-bin PATH       Go compiler binary (default: go)
  --envd-bin PATH     Optional prebuilt guest envd binary override for share/cellglen/envd (default: build ./cmd/cellglen-envd)
  --help              Print this help and exit
USAGE
}

script_dir="$(dirname -- "$(readlink -f -- "$0")")"
repo_root="$(dirname -- "$script_dir")"

version=""
out_dir="$repo_root/build/release"
go_bin="${GO_BIN:-go}"
envd_bin=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || { echo "error: --version requires a value" >&2; exit 2; }
      version="$2"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "error: --out-dir requires a value" >&2; exit 2; }
      out_dir="$2"
      shift 2
      ;;
    --go-bin)
      [[ $# -ge 2 ]] || { echo "error: --go-bin requires a value" >&2; exit 2; }
      go_bin="$2"
      shift 2
      ;;
    --envd-bin)
      [[ $# -ge 2 ]] || { echo "error: --envd-bin requires a file path" >&2; exit 2; }
      envd_bin="$2"
      shift 2
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$version" ]]; then
  if git -C "$repo_root" rev-parse --git-dir >/dev/null 2>&1; then
    version="$(git -C "$repo_root" describe --tags --always --dirty 2>/dev/null || echo dev)"
  else
    version="dev"
  fi
fi

if [[ ! "$version" =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$ ]]; then
  echo "error: invalid version label: $version" >&2
  exit 2
fi

if [[ -n "$envd_bin" ]]; then
  if [[ ! -f "$envd_bin" || -L "$envd_bin" || ! -s "$envd_bin" ]]; then
    echo "error: --envd-bin must be an existing non-empty regular file: $envd_bin" >&2
    exit 2
  fi
fi

command -v "$go_bin" >/dev/null 2>&1 || { echo "error: go binary not found: $go_bin" >&2; exit 2; }
command -v cc >/dev/null 2>&1 || { echo "error: cc not found" >&2; exit 2; }
command -v tar >/dev/null 2>&1 || { echo "error: tar not found" >&2; exit 2; }
command -v gzip >/dev/null 2>&1 || { echo "error: gzip not found" >&2; exit 2; }
command -v sha256sum >/dev/null 2>&1 || { echo "error: sha256sum not found" >&2; exit 2; }

source_date_epoch="${SOURCE_DATE_EPOCH:-}"
if [[ -z "$source_date_epoch" ]]; then
  if git -C "$repo_root" rev-parse HEAD >/dev/null 2>&1; then
    source_date_epoch="$(git -C "$repo_root" log -1 --format=%ct HEAD)"
  else
    source_date_epoch="0"
  fi
fi

mkdir -p -- "$out_dir"
out_path="$(readlink -f -- "$out_dir")"

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/cellglen-release-build.XXXXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT

pkg_name="cellglen-${version}-linux-amd64"
stage_dir="$work_dir/$pkg_name"
mkdir -p -- \
  "$stage_dir/bin" \
  "$stage_dir/operations/systemd" \
  "$stage_dir/scripts/fc-template"

# CGO-enabled unified CLI/daemon binary (bundled go-sqlite3).
cgo_binaries=(
  "cellglen:./cmd/cellglen"
)

# Pure-Go static Linux/amd64 root helper binary.
static_binaries=(
  "vmm-helper:./cmd/vmm-helper"
)

(
  cd "$repo_root"
  for entry in "${cgo_binaries[@]}"; do
    name="${entry%%:*}"
    pkg="${entry#*:}"
    echo "Building $name (linux/amd64, CGO_ENABLED=1)..."
    env GOWORK=off GOOS=linux GOARCH=amd64 CGO_ENABLED=1 \
      "$go_bin" build -trimpath -ldflags "-s -w" \
      -o "$stage_dir/bin/$name" "$pkg"
    chmod 0755 "$stage_dir/bin/$name"
  done

  for entry in "${static_binaries[@]}"; do
    name="${entry%%:*}"
    pkg="${entry#*:}"
    echo "Building $name (linux/amd64, static CGO_ENABLED=0)..."
    env GOWORK=off GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
      "$go_bin" build -trimpath -ldflags "-s -w" \
      -o "$stage_dir/bin/$name" "$pkg"
    chmod 0755 "$stage_dir/bin/$name"
  done

  echo "Building vmm-jailer (linux/amd64)..."
  cc -O2 -Wall -Wextra -Werror -s -o "$stage_dir/bin/vmm-jailer" ./cmd/vmm-jailer/main.c
  chmod 0755 "$stage_dir/bin/vmm-jailer"
)

# Bundle Apache-2.0 license, notices, third-party attributions, operational systemd renderer, and offline fc-template assets.
install -m 0644 "$repo_root/LICENSE" "$stage_dir/LICENSE"
install -m 0644 "$repo_root/NOTICE" "$stage_dir/NOTICE"
install -m 0644 "$repo_root/THIRD_PARTY_NOTICES.txt" "$stage_dir/THIRD_PARTY_NOTICES.txt"
install -m 0644 "$repo_root/operations/systemd/README.md" "$stage_dir/operations/systemd/README.md"
install -m 0755 "$repo_root/operations/systemd/render.py" "$stage_dir/operations/systemd/render.py"
install -m 0644 "$repo_root/scripts/fc-template/Dockerfile" "$stage_dir/scripts/fc-template/Dockerfile"
install -m 0755 "$repo_root/scripts/fc-template/init.sh" "$stage_dir/scripts/fc-template/init.sh"
install -m 0644 "$repo_root/scripts/fc-template/codeinterp_server.py" "$stage_dir/scripts/fc-template/codeinterp_server.py"
install -m 0644 "$repo_root/scripts/fc-template/artifacts.json" "$stage_dir/scripts/fc-template/artifacts.json"
if [[ -f "$repo_root/scripts/install.sh" ]]; then
  install -m 0755 "$repo_root/scripts/install.sh" "$stage_dir/scripts/install.sh"
fi
install -d -m 0755 "$stage_dir/share/cellglen"
if [[ -n "$envd_bin" ]]; then
  install -m 0755 "$envd_bin" "$stage_dir/share/cellglen/envd"
else
  echo "Building native guest envd (linux/amd64, static CGO_ENABLED=0)..."
  (
    cd "$repo_root"
    env GOWORK=off GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
      "$go_bin" build -trimpath -ldflags "-s -w" \
      -o "$stage_dir/share/cellglen/envd" ./cmd/cellglen-envd
  )
  chmod 0755 "$stage_dir/share/cellglen/envd"
fi

# Generate sorted internal SHA256SUMS covering every bundled file.
(
  cd "$stage_dir"
  LC_ALL=C find . -type f ! -name 'SHA256SUMS' | LC_ALL=C sort | sed 's|^\./||' | xargs sha256sum > SHA256SUMS
  chmod 0644 SHA256SUMS
)

archive_name="${pkg_name}.tar.gz"
archive_path="$out_path/$archive_name"

# Create a deterministic tar.gz archive (fixed owner, sorted order, fixed mtime, gzip -n).
tar \
  --sort=name \
  --owner=0 \
  --group=0 \
  --numeric-owner \
  --mtime="@${source_date_epoch}" \
  -C "$work_dir" \
  -cf - "$pkg_name" | gzip -n -9 > "$archive_path"

chmod 0644 "$archive_path"
(
  cd "$out_path"
  sha256sum "$archive_name" > SHA256SUMS
  chmod 0644 SHA256SUMS
)

echo "Release archive ready: $archive_path"
cat "$out_path/SHA256SUMS"
