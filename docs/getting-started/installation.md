# Single-host install (60 seconds)

Go from a clean Linux `x86_64` `/dev/kvm` server to running Firecracker microVM sandboxes in 60 seconds with **3 binaries (~14 MB release archive)** — **zero PostgreSQL, zero MinIO, and zero Kubernetes required**.

- Scaling across multiple hosts? Follow the [Multi-machine cluster guide](cluster.md).
- Already have a running deployment and API key? Jump straight to [Your first sandbox](quickstart.md).

## Host prerequisites

- **Linux `x86_64` with `/dev/kvm`** accessible to your non-root service account.
- **`nftables`** (`nft`) for kernel-enforced default-deny egress and audit logs.
- **Filesystem**: standard Linux `ext4` works out of the box via sparse copy fallback (`cellglen doctor` reports a non-fatal warning); **XFS (`reflink=1`)** or **`btrfs`** is recommended for instant copy-on-write sandbox clones.
- **Docker or Podman** (auto-detected offline only on hosts where you build templates; neither is ever a runtime dependency).

```sh
# Ubuntu 24.04
sudo apt-get update && sudo apt-get install -y nftables xfsprogs e2fsprogs ca-certificates

# Rocky Linux 9 / RHEL 9
sudo dnf install -y nftables xfsprogs e2fsprogs ca-certificates
```

> [!NOTE]
> Prebuilt Linux `amd64` release binaries are compiled on **Ubuntu 24.04 (glibc 2.39)** and target **Ubuntu 24.04+**. On older distributions (such as Rocky Linux 9, Ubuntu 22.04, or Debian 12), build the release archive locally per [Build from source](#build-from-source) below.

## 1. Install the release archive

Download `cellglen-v0.1.0-linux-amd64.tar.gz` and `SHA256SUMS` from GitHub Releases (or build them locally), verify the checksum, preview with `--dry-run`, and install to `/usr/local`:

```sh
curl -fsSLO https://github.com/cwj2001/cellglen/releases/download/v0.1.0/cellglen-v0.1.0-linux-amd64.tar.gz
curl -fsSLO https://github.com/cwj2001/cellglen/releases/download/v0.1.0/SHA256SUMS
sha256sum -c SHA256SUMS
tar -xzf cellglen-v0.1.0-linux-amd64.tar.gz
bash cellglen-v0.1.0-linux-amd64/scripts/install.sh --dry-run --prefix /usr/local
sudo bash cellglen-v0.1.0-linux-amd64/scripts/install.sh --prefix /usr/local
```

`install.sh` verifies internal binary SHA-256 digests, installs the unified `cellglen` binary and root-owned `vmm-helper` into `/usr/local/bin`, and installs the bundled native pure-Go guest daemon (`cellglen-envd`) into `/usr/local/share/cellglen/envd` (auto-detected by `cellglen up` and `cellglen template build`).

## 2. Guided 60-second bootstrap (`cellglen up`)

Preview the 6 idempotent steps unprivileged, then run `sudo cellglen up` as your non-root service user (`--preset` accepts `base`, `python`, or `node`, building in ~20 seconds; add `--with-s3fs` only if you plan to mount read-only S3 `/dataset` bindings):

```sh
cellglen up --dry-run
sudo cellglen up --user "$USER" --preset python --enable-disk-quota
cellglen service status
cellglen template list
```

`cellglen up` executes six idempotent steps in order (never invoking `sudo` silently and always refusing `root` as the service user):
1. `artifacts fetch` (root) — downloads and SHA-256 verifies pinned Firecracker and FUSE-capable guest kernel into `/opt/cellglen`.
2. `init` (user) — generates `config/sandboxd.json` (embedded SQLite `data/policy.sqlite`, `"defaultStorageMode": "none"`), `config/vmm-helper.json`, local TLS PKI, and `~/.config/cellglen/config.json`.
3. `host setup` (root) — configures `fs.protected_hardlinks=1`, `nosuid,noexec` `/var/lib/cellglen-vmm`, delegated cgroup v2, exact-path sudoers for `vmm-helper` only, `/etc/cellglen/vmm-helper.json`, and `cellglen-local.service`.
4. `doctor` (user) — verifies host and deployment readiness.
5. `template build` (root + user) — builds the ext4 rootfs directly as root (no `NOPASSWD` sudo required for `docker`/`podman`/`tar`/`mkfs.ext4`), hands off the `0600` image to the service user, and drops to the service user for Firecracker snapshot capture (using only `sudo -n vmm-helper`); skips `s3fs-fuse` unless `--with-s3fs` is passed.
6. `service start` (root) — enables and starts `cellglen-local.service`.

Continue to [Your first sandbox](quickstart.md) to run commands, call secretless APIs, exchange files, inspect egress audit logs, and connect official JavaScript or Python E2B SDKs.

<details>
<summary>Manual step-by-step single-host bootstrap (alternative to cellglen up)</summary>

Run each step individually when customizing flags (`--vcpus`, `--memory-mb`, `--max-instances`, `--memory-pool-mb`, or custom `--image`):

```sh
# 1. Fetch and SHA-256 verify Firecracker + FUSE guest kernel into /opt/cellglen
cellglen artifacts fetch --dry-run
sudo cellglen artifacts fetch

# 2. Initialize private zero-PostgreSQL, zero-MinIO config, TLS PKI, and default CLI profile
cellglen init \
  --dir "$HOME/cellglen-local" \
  --listen 127.0.0.1:8443 \
  --template-id base \
  --enable-disk-quota \
  --set-default-profile

# 3. Provision host jail, cgroup v2, sudoers, helper policy, and systemd unit, then verify
cellglen host setup --dir "$HOME/cellglen-local" --install-systemd --dry-run
sudo cellglen host setup --dir "$HOME/cellglen-local" --install-systemd
cellglen doctor --dir "$HOME/cellglen-local"

# 4. Build a fast preset template (~20s; pass --with-s3fs for S3 /dataset bindings) and start
sudo -v
cellglen template build \
  --preset base \
  --out "$HOME/cellglen-local/templates/base" \
  --vcpus 1 --memory 512 --disk-size-mib 1024

sudo cellglen service start --enable
cellglen service status
cellglen template list
```

</details>

---

## Build from source

Requirements: Linux, **Go 1.26+** with `CGO_ENABLED=1` and a C compiler for SQLite.

Install the `cellglen` CLI directly with Go:

```sh
go install github.com/cwj2001/cellglen/cmd/cellglen@v0.1.0
```

Or clone the repository and build a complete reproducible Linux `amd64` release archive (automatically compiling native `cellglen-envd`, bundling `LICENSE` and `NOTICE`, and writing `SHA256SUMS`):

```sh
git clone https://github.com/cwj2001/cellglen.git
cd cellglen
OUT_DIR="$(mktemp -d)"
bash scripts/build-release.sh --out-dir "$OUT_DIR/release"
sudo bash scripts/install.sh \
  --archive "$OUT_DIR/release"/cellglen-*-linux-amd64.tar.gz \
  --checksums "$OUT_DIR/release/SHA256SUMS" \
  --prefix /usr/local
```

Inspect installed binary build metadata offline without starting daemons:

```sh
cellglen version
cellglen serve controller --version
```

### Host jail invariants

`cellglen up` and `cellglen host setup` configure all six root host invariants automatically. If you automate host provisioning externally, preserve these requirements:

- **Jail config**: `/etc/cellglen/vmm-helper.json` (root-owned `0644`, published atomically in-process via `sudo cellglen host policy-apply --file <FILE> [--initial]`, never edited in place).
- **Protected state mount**: root-owned `0711` `/var/lib/cellglen-vmm` on a **`nosuid,noexec`** bind mount backed under a root-only `0700` parent, plus `fs.protected_hardlinks=1`.
- **Delegated cgroup v2**: `cgroupRoot` delegated to the service UID with `+cpu` and finite `cpu.max`.
- **Exact-path sudoers**: `/etc/sudoers.d/cellglen` (`0440`) grants `NOPASSWD` **only** to `vmm-helper` — never `cellglen` or any other binary.
- **Docker hosts**: if Docker runs on the same KVM host, check `cellglen doctor` for `host_forward_policy` and see [host forwarding prerequisite](../guides/egress.md#host-forwarding-prerequisite).

## Next steps

- [Your first sandbox](quickstart.md) — run sandboxes with `cellglen` CLI and official E2B SDKs.
- [Multi-machine cluster](cluster.md) — deploy Controller, worker `node-agent` hosts, optional `data-gateway`, and HA controller replicas.
- [Configuration walkthrough](configuration.md) — understand origins, credentials, and persistent directories.
