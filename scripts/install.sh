#!/usr/bin/env bash
# Auditable CellGlen single-host release installer and prerequisite checker.
# Never invokes sudo silently and always verifies SHA256SUMS before installing.
set -euo pipefail
umask 022

usage() {
  cat <<'USAGE'
Usage: bash scripts/install.sh [OPTIONS]

Verify a CellGlen Linux/amd64 release archive or extracted release directory,
audit single-host KVM/nftables/reflink prerequisites, install binaries and
template/systemd assets to PREFIX, and print explicit next steps.

Options:
  --archive FILE      Path to cellglen-*-linux-amd64.tar.gz release archive
  --checksums FILE    Path to SHA256SUMS file matching --archive
  --sha256 HEX        Explicit expected 64-hex SHA-256 for --archive
  --from-dir DIR      Path to an extracted release directory containing SHA256SUMS
  --prefix DIR        Installation prefix (default: /usr/local)
  --dry-run           Verify checksums and host prerequisites without writing to PREFIX
  --check-only        Run only read-only host prerequisite checks and exit
  --help              Print this help and exit

Security notes:
  - This script never downloads executables or runs sudo silently.
  - Archive checksums AND internal SHA256SUMS are strictly verified before install.
  - vmm-helper and its sibling vmm-jailer MUST be owned by root:root (mode 0755)
    before running live Firecracker sandboxes.
USAGE
}

archive=""
checksums=""
expected_sha256=""
from_dir=""
prefix="/usr/local"
dry_run=0
check_only=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --archive)
      [[ $# -ge 2 ]] || { echo "error: --archive requires a file path" >&2; exit 2; }
      archive="$2"
      shift 2
      ;;
    --checksums)
      [[ $# -ge 2 ]] || { echo "error: --checksums requires a file path" >&2; exit 2; }
      checksums="$2"
      shift 2
      ;;
    --sha256)
      [[ $# -ge 2 ]] || { echo "error: --sha256 requires a 64-char hex digest" >&2; exit 2; }
      expected_sha256="$2"
      shift 2
      ;;
    --from-dir)
      [[ $# -ge 2 ]] || { echo "error: --from-dir requires a directory path" >&2; exit 2; }
      from_dir="$2"
      shift 2
      ;;
    --prefix)
      [[ $# -ge 2 ]] || { echo "error: --prefix requires an absolute directory path" >&2; exit 2; }
      prefix="$2"
      shift 2
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    --check-only)
      check_only=1
      shift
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

validate_prefix() {
  local p="$1"
  if [[ "$p" != /* || "$p" == "/" ]]; then
    echo "error: --prefix must be a non-root absolute path: $p" >&2
    exit 2
  fi
  case "/$p/" in
    *"/../"*|*"/./"*)
      echo "error: --prefix must not contain . or .. segments: $p" >&2
      exit 2
      ;;
  esac
}

check_host_prereqs() {
  local warnings=0
  echo "==> Auditing Linux single-host prerequisites (read-only)"

  local arch
  arch="$(uname -m)"
  if [[ "$arch" == "x86_64" ]]; then
    echo "  [OK]   architecture: $arch"
  else
    echo "  [WARN] architecture: $arch (CellGlen release builds target x86_64)"
    warnings=$((warnings + 1))
  fi

  if [[ -c /dev/kvm ]]; then
    if [[ -r /dev/kvm && -w /dev/kvm ]]; then
      echo "  [OK]   /dev/kvm: present and accessible to current user"
    else
      echo "  [WARN] /dev/kvm: present, but current user lacks rw access (add service user to kvm group and ensure jailed Firecracker UIDs can open /dev/kvm; verify with 'cellglen doctor' kvm_jail_access)"
      warnings=$((warnings + 1))
    fi
  else
    echo "  [WARN] /dev/kvm: not found (KVM virtualization is required to run Firecracker VMs)"
    warnings=$((warnings + 1))
  fi

  if command -v nft >/dev/null 2>&1; then
    echo "  [OK]   nftables: $(nft --version 2>/dev/null | head -n 1 || echo present)"
  else
    echo "  [WARN] nftables (nft): not found in PATH (required for N1 egress firewalling)"
    warnings=$((warnings + 1))
  fi

  # Check reflink / XFS support on target filesystem without persisting files.
  local probe_base="${TMPDIR:-/tmp}"
  local fs_type
  fs_type="$(stat -f -c %T "$probe_base" 2>/dev/null || echo unknown)"
  local probe_dir
  probe_dir="$(mktemp -d "$probe_base/cellglen-reflink-check.XXXXXXXX")"
  printf 'probe\n' > "$probe_dir/src"
  if cp --reflink=always -- "$probe_dir/src" "$probe_dir/dst" >/dev/null 2>&1; then
    echo "  [OK]   reflink CoW ($fs_type on $probe_base): supported"
  else
    echo "  [WARN] reflink CoW ($fs_type on $probe_base): not supported here (place worker.home on XFS with reflink=1 or btrfs)"
    warnings=$((warnings + 1))
  fi
  rm -rf -- "$probe_dir"

  if [[ -r /proc/sys/fs/protected_hardlinks ]]; then
    local hardlinks
    hardlinks="$(cat /proc/sys/fs/protected_hardlinks)"
    if [[ "$hardlinks" == "1" ]]; then
      echo "  [OK]   fs.protected_hardlinks=1"
    else
      echo "  [WARN] fs.protected_hardlinks=$hardlinks (must be 1 for vmm-helper jail security)"
      warnings=$((warnings + 1))
    fi
  else
    echo "  [INFO] fs.protected_hardlinks: requires root to read (verify with: sudo sysctl fs.protected_hardlinks)"
  fi

  if [[ -x /opt/cellglen/firecracker ]]; then
    echo "  [OK]   Firecracker binary: /opt/cellglen/firecracker"
  else
    echo "  [INFO] Firecracker binary not yet at /opt/cellglen/firecracker (install pinned binary from scripts/fc-template/artifacts.json)"
  fi

  if [[ -f /opt/cellglen/vmlinux ]]; then
    echo "  [OK]   Guest kernel: /opt/cellglen/vmlinux"
  else
    echo "  [INFO] Guest kernel not yet at /opt/cellglen/vmlinux (install pinned CONFIG_FUSE_FS=y kernel from scripts/fc-template/artifacts.json)"
  fi

  if command -v systemctl >/dev/null 2>&1; then
    echo "  [OK]   systemd: $(systemctl --version 2>/dev/null | head -n 1 || echo present)"
  else
    echo "  [INFO] systemctl not found (foreground 'cellglen serve controller -config' execution still supported)"
  fi

  if command -v docker >/dev/null 2>&1; then
    echo "  [OK]   docker: present (needed only for offline template builds, not runtime)"
  else
    echo "  [INFO] docker not found (only needed if building new templates on this host)"
  fi

  if [[ "$warnings" -gt 0 ]]; then
    echo "  Note: $warnings host prerequisite warning(s) above; review before starting live VMs."
  fi
}

print_next_steps() {
  local bin_dir="$1"
  local share_dir="$2"
  local needs_root_helper="$3"
  local has_envd="$4"

  local helper_path="${bin_dir}/vmm-helper"
  local root_cellglen="${bin_dir}/cellglen"
  local init_extra=""
  if [[ "$needs_root_helper" == "1" ]]; then
    helper_path="/usr/local/bin/vmm-helper"
    root_cellglen="/usr/local/bin/cellglen"
    init_extra=" --helper \"${helper_path}\""
  fi

  echo ""
  echo "==> Next steps (no privileged changes were performed silently)"
  if [[ "$has_envd" == "1" ]]; then
    echo "  Bundled native guest envd: ${share_dir}/envd (auto-detected by cellglen template build)"
  fi
  local step=1
  if [[ "$needs_root_helper" == "1" ]]; then
    echo "  ${step}. Install root-executed binaries root-owned (required before running sudo or live VMs):"
    local bin
    for bin in "${required_bins[@]}"; do
      echo "       sudo install -o root -g root -m 0755 \"${bin_dir}/${bin}\" \"/usr/local/bin/${bin}\""
    done
    step=$((step + 1))
  fi
  echo "  Quick guided bootstrap (use a dedicated non-root service account, e.g. SERVICE_USER=cellglen):"
  echo "       SERVICE_USER=cellglen"
  echo "       sudo \"${root_cellglen}\" up --user \"\$SERVICE_USER\" --preset python"
  echo ""
  echo "  Or run each step explicitly with an explicit deployment directory (e.g. DEPLOY_DIR=/home/cellglen/cellglen-local):"
  echo "  ${step}. [Administrator] Fetch and SHA-256 verify pinned Firecracker and FUSE guest kernel:"
  echo "       sudo \"${root_cellglen}\" artifacts fetch --out /opt/cellglen"
  step=$((step + 1))
  echo "  ${step}. [Service user (\$SERVICE_USER)] Generate a single-host local deployment directory:"
  echo "       \"${bin_dir}/cellglen\" init --dir \"\$DEPLOY_DIR\" --template-id python --set-default-profile --bin-dir \"${bin_dir}\"${init_extra}"
  step=$((step + 1))
  echo "  ${step}. [Administrator] Provision host privileges, delegated cgroup v2, sudoers (vmm-helper ONLY), and /etc/cellglen/vmm-helper.json:"
  echo "       sudo \"${root_cellglen}\" host setup --dir \"\$DEPLOY_DIR\" --install-systemd"
  step=$((step + 1))
  echo "  ${step}. [Service user (\$SERVICE_USER)] Verify host readiness and capture your first Firecracker template using an administrator-prepared --rootfs ext4 image:"
  echo "       \"${bin_dir}/cellglen\" doctor --dir \"\$DEPLOY_DIR\""
  if [[ "$has_envd" == "1" ]]; then
    echo "       \"${bin_dir}/cellglen\" template build --preset python --rootfs /path/to/rootfs.ext4 --out \"\$DEPLOY_DIR/templates/python\" --helper \"${helper_path}\""
  else
    echo "       \"${bin_dir}/cellglen\" template build --preset python --rootfs /path/to/rootfs.ext4 --out \"\$DEPLOY_DIR/templates/python\" --helper \"${helper_path}\" --envd /opt/cellglen/envd"
  fi
  step=$((step + 1))
  echo "  ${step}. [Administrator] Start single-host controller via systemd (or run foreground as \$SERVICE_USER):"
  echo "       sudo systemctl enable --now cellglen-local.service"
  echo "       # Foreground as \$SERVICE_USER: \"${bin_dir}/cellglen\" serve controller -config \"\$DEPLOY_DIR/config/sandboxd.json\""
}

if [[ "$check_only" == "1" ]]; then
  check_host_prereqs
  exit 0
fi

validate_prefix "$prefix"
prefix="${prefix%/}"

if [[ -n "$archive" && -n "$from_dir" ]]; then
  echo "error: pass either --archive or --from-dir, not both" >&2
  exit 2
fi

if [[ -z "$archive" && -z "$from_dir" ]]; then
  script_dir="$(dirname -- "$(readlink -f -- "$0")")"
  candidate_root="$(dirname -- "$script_dir")"
  if [[ -f "$candidate_root/SHA256SUMS" && -d "$candidate_root/bin" ]]; then
    from_dir="$candidate_root"
  else
    echo "error: specify --archive FILE (with --checksums or --sha256) or --from-dir DIR" >&2
    exit 2
  fi
fi

command -v sha256sum >/dev/null 2>&1 || { echo "error: sha256sum not found" >&2; exit 2; }

extract_work=""
cleanup() {
  if [[ -n "$extract_work" && -d "$extract_work" ]]; then
    rm -rf -- "$extract_work"
  fi
}
trap cleanup EXIT

source_dir=""
if [[ -n "$archive" ]]; then
  [[ -f "$archive" && ! -L "$archive" ]] || { echo "error: archive must be a regular file: $archive" >&2; exit 2; }
  if [[ -z "$checksums" && -z "$expected_sha256" ]]; then
    echo "error: --archive requires --checksums FILE or --sha256 HEX (refusing unverified archive)" >&2
    exit 2
  fi
  if [[ -n "$expected_sha256" ]]; then
    if [[ ! "$expected_sha256" =~ ^[0-9a-f]{64}$ ]]; then
      echo "error: --sha256 must be 64 lowercase hex characters" >&2
      exit 2
    fi
    actual_sha256="$(sha256sum -- "$archive" | awk '{print $1}')"
    if [[ "$actual_sha256" != "$expected_sha256" ]]; then
      echo "error: archive SHA-256 mismatch (got $actual_sha256, expected $expected_sha256)" >&2
      exit 1
    fi
    echo "==> Verified archive SHA-256 against --sha256"
  fi
  if [[ -n "$checksums" ]]; then
    [[ -f "$checksums" && ! -L "$checksums" ]] || { echo "error: checksums file must be a regular file: $checksums" >&2; exit 2; }
    archive_base="$(basename -- "$archive")"
    archive_dir="$(dirname -- "$(readlink -f -- "$archive")")"
    matched_line="$(awk -v target="$archive_base" '$2 == target || $2 == "*"target { print $1 "  " target; found=1 } END { if (!found) exit 1 }' "$checksums")" || {
      echo "error: archive $archive_base not listed in $checksums" >&2
      exit 1
    }
    (cd "$archive_dir" && printf '%s\n' "$matched_line" | sha256sum -c --status -) || {
      echo "error: archive checksum verification failed against $checksums" >&2
      exit 1
    }
    echo "==> Verified archive SHA-256 against $checksums"
  fi

  # Capture complete tar listings first so early-exit pipe readers (SIGPIPE)
  # can never mask malicious entries or tar failures under pipefail.
  tar_names="$(tar -tzf "$archive")" || {
    echo "error: failed to list archive entries: $archive" >&2
    exit 1
  }
  if printf '%s\n' "$tar_names" | awk '
    /^\// || /^\.\.$/ || /^\.\.\// || /\/\.\.\// || /\/\.\.$/ { found=1 }
    END { exit(found ? 0 : 1) }
  '; then
    echo "error: archive contains unsafe path traversal entries" >&2
    exit 1
  fi
  tar_verbose="$(tar -tvzf "$archive")" || {
    echo "error: failed to inspect archive metadata: $archive" >&2
    exit 1
  }
  if printf '%s\n' "$tar_verbose" | awk '
    $0 != "" && substr($0, 1, 1) !~ /^[-d]$/ { found=1 }
    END { exit(found ? 0 : 1) }
  '; then
    echo "error: archive contains disallowed link, device, or special entries" >&2
    exit 1
  fi

  extract_work="$(mktemp -d "${TMPDIR:-/tmp}/cellglen-install.XXXXXXXX")"
  tar -xzf "$archive" -C "$extract_work"

  if [[ -n "$(find "$extract_work" ! -type f ! -type d -print -quit)" ]]; then
    echo "error: extracted archive contains non-regular or link entries" >&2
    exit 1
  fi

  top_dirs=()
  while IFS= read -r d; do
    top_dirs+=("$d")
  done < <(find "$extract_work" -mindepth 1 -maxdepth 1 -type d | LC_ALL=C sort)
  if [[ "${#top_dirs[@]}" -ne 1 ]]; then
    echo "error: expected exactly one top-level release directory in archive" >&2
    exit 1
  fi
  source_dir="${top_dirs[0]}"
else
  [[ -d "$from_dir" && ! -L "$from_dir" ]] || { echo "error: --from-dir must be a real directory: $from_dir" >&2; exit 2; }
  source_dir="$(readlink -f -- "$from_dir")"
fi

if [[ ! -f "$source_dir/SHA256SUMS" || -L "$source_dir/SHA256SUMS" ]]; then
  echo "error: release directory missing regular SHA256SUMS file: $source_dir" >&2
  exit 1
fi

echo "==> Verifying bundled SHA256SUMS in $source_dir"
(cd "$source_dir" && sha256sum -c --status SHA256SUMS) || {
  echo "error: SHA256SUMS verification failed in $source_dir" >&2
  exit 1
}
echo "  [OK]   all bundled file checksums verified"

required_bins=(
  cellglen
  vmm-helper
)
if [[ -e "$source_dir/bin/vmm-jailer" || -L "$source_dir/bin/vmm-jailer" ]]; then
  required_bins+=(vmm-jailer)
else
  echo "WARNING: This older release lacks vmm-jailer; live volume changes are unavailable." >&2
fi

for bin in "${required_bins[@]}"; do
  p="$source_dir/bin/$bin"
  if [[ ! -f "$p" || -L "$p" ]]; then
    echo "error: release missing regular binary: bin/$bin" >&2
    exit 1
  fi
  if ! grep -Eq "^[[:xdigit:]]{64} [ *](\\./)?bin/$bin\$" "$source_dir/SHA256SUMS"; then
    echo "error: release binary not listed in SHA256SUMS: bin/$bin" >&2
    exit 1
  fi
done

for asset in \
  scripts/fc-template/Dockerfile \
  scripts/fc-template/init.sh \
  scripts/fc-template/codeinterp_server.py \
  scripts/fc-template/artifacts.json \
  operations/systemd/README.md \
  operations/systemd/render.py; do
  p="$source_dir/$asset"
  if [[ ! -f "$p" || -L "$p" ]]; then
    echo "error: release missing regular asset: $asset" >&2
    exit 1
  fi
done
if ! grep -Eq '^[[:xdigit:]]{64} [ *](\./)?scripts/fc-template/codeinterp_server[.]py$' "$source_dir/SHA256SUMS"; then
  echo "error: release asset not listed in SHA256SUMS: scripts/fc-template/codeinterp_server.py" >&2
  exit 1
fi

has_envd=0
if [[ -e "$source_dir/share/cellglen/envd" ]]; then
  if [[ ! -f "$source_dir/share/cellglen/envd" || -L "$source_dir/share/cellglen/envd" ]]; then
    echo "error: bundled share/cellglen/envd must be a regular file" >&2
    exit 1
  fi
  has_envd=1
fi

check_host_prereqs

bin_dir="$prefix/bin"
share_dir="$prefix/share/cellglen"

needs_root_helper=0
bin_install=(install -m 0755)
if [[ "$(id -u)" -ne 0 ]]; then
  needs_root_helper=1
else
  bin_install+=(-o root -g root)
fi

if [[ "$dry_run" == "1" ]]; then
  echo ""
  echo "==> Dry-run install plan (no files written)"
  for bin in "${required_bins[@]}"; do
    echo "  ${bin_install[*]} $source_dir/bin/$bin -> $bin_dir/$bin"
  done
  if [[ "$has_envd" == "1" ]]; then
    echo "  install -m 0755 $source_dir/share/cellglen/envd -> $share_dir/envd"
  fi
  for doc in LICENSE NOTICE THIRD_PARTY_NOTICES.txt; do
    if [[ -f "$source_dir/$doc" && ! -L "$source_dir/$doc" ]]; then
      echo "  install -m 0644 $source_dir/$doc -> $share_dir/$doc"
    fi
  done
  echo "  install scripts/fc-template/* -> $share_dir/fc-template/"
  echo "  install operations/systemd/*  -> $share_dir/systemd/"
  print_next_steps "$bin_dir" "$share_dir" "$needs_root_helper" "$has_envd"
  exit 0
fi

echo ""
echo "==> Installing CellGlen binaries to $bin_dir and assets to $share_dir"
install -d -m 0755 "$bin_dir" "$share_dir/fc-template" "$share_dir/systemd"
for bin in "${required_bins[@]}"; do
  "${bin_install[@]}" "$source_dir/bin/$bin" "$bin_dir/$bin"
done
if [[ "$has_envd" == "1" ]]; then
  install -m 0755 "$source_dir/share/cellglen/envd" "$share_dir/envd"
fi
for doc in LICENSE NOTICE THIRD_PARTY_NOTICES.txt; do
  if [[ -f "$source_dir/$doc" && ! -L "$source_dir/$doc" ]]; then
    install -m 0644 "$source_dir/$doc" "$share_dir/$doc"
  fi
done
install -m 0644 "$source_dir/scripts/fc-template/Dockerfile" "$share_dir/fc-template/Dockerfile"
install -m 0755 "$source_dir/scripts/fc-template/init.sh" "$share_dir/fc-template/init.sh"
install -m 0644 "$source_dir/scripts/fc-template/codeinterp_server.py" "$share_dir/fc-template/codeinterp_server.py"
install -m 0644 "$source_dir/scripts/fc-template/artifacts.json" "$share_dir/fc-template/artifacts.json"
install -m 0644 "$source_dir/operations/systemd/README.md" "$share_dir/systemd/README.md"
install -m 0755 "$source_dir/operations/systemd/render.py" "$share_dir/systemd/render.py"

if [[ "$needs_root_helper" == "1" ]]; then
  echo ""
  echo "WARNING: Installed as non-root UID $(id -u). The installed binaries"
  echo "         MUST be root-owned (root:root, mode 0755) before running live VMs."
fi

print_next_steps "$bin_dir" "$share_dir" "$needs_root_helper" "$has_envd"
