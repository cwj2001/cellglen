# Single-host install

Install CellGlen on one Linux host to run Firecracker sandboxes with a local SQLite policy store. For separate controllers and execution nodes, use the [Multi-machine cluster guide](cluster.md). If CellGlen is already running, start with [Your first sandbox](quickstart.md).

## Host prerequisites

- **Host:** Use `x86_64` Linux with `systemd`, cgroup v2, the `ip` utility (`iproute2` on Ubuntu, `iproute` on RHEL-family hosts), and `nftables` (`nft`) with support for `destroy` operations. Both the dedicated non-root service user and the jailed Firecracker UIDs (`uidBase + slot`, opened without supplementary groups) need read and write access to `/dev/kvm` before template capture—see [Host jail invariants](#host-jail-invariants). An administrator installs the binaries, provisions the host, prepares template root filesystems, and controls systemd. Do not grant those privileges to the runtime account.
- **Template build:** Install Docker or Podman and `mkfs.ext4`. The container runtime must work as root and be able to access the base image and package repositories. The `python` preset uses `python:3.12-alpine`. Allow host access to download the pinned Firecracker and guest kernel artifacts. Docker and Podman are not sandbox runtime dependencies.
- **Memory:** Before bootstrap, check that the effective memory limit (host RAM, capped by any applicable cgroup limit) is at least **8 GiB**: a **4 GiB** sandbox memory pool plus a **4 GiB** system reserve. This is a limit check, not a guarantee of free memory for sandbox starts.
- **Disk:** The quota-enabled examples below use the filesystem backing `~/cellglen-local/home`. Before bootstrap, check that it has at least **34 GiB total capacity**: a **20 GiB** sandbox pool, **8 GiB** for cache, **4 GiB** of headroom, and a **2 GiB** recovery reserve. Also leave sufficient free space and inodes for templates and workloads. Quota enrollment supports only XFS, ext4, and tmpfs with finite byte and inode counts; use XFS or ext4 for persistent state.
- **Copy-on-write:** XFS with `reflink=1` and btrfs support fast reflink copies. If reflinks are unavailable, CellGlen can fall back to sparse copies. To use btrfs for worker storage, omit `--enable-disk-quota`; it is not a supported quota backing filesystem.

For example, install the template-build tools with Podman:

```sh
# Ubuntu 24.04
sudo apt-get update &&
sudo apt-get install -y ca-certificates curl e2fsprogs iproute2 nftables podman

# Rocky Linux 9 / RHEL 9
sudo dnf install -y ca-certificates curl e2fsprogs iproute nftables podman
```

> [!NOTE]
> The published `v0.1.0` Linux `amd64` release archive links at most against `GLIBC_2.34` (`vmm-helper` and `cellglen-envd` are statically linked), and `.github/workflows/release.yml` builds tag releases inside a pinned Rocky Linux 9 (`GLIBC_2.34`) container with an automated `GLIBC_2.34` ceiling check. If you run on a host with an older `glibc`, use [Build from source](#build-from-source) to compile against your system libc. Check that the installed `nftables` and kernel support the helper's `destroy` operations; upgrade host tooling or the distribution if they do not.

## 1. Install the release archive

From a new directory, download the archive and its checksum file. The command chain extracts the archive only after verification succeeds and runs the root installer only after the preview succeeds.

```sh
RELEASE=https://github.com/cwj2001/cellglen/releases/download/v0.1.0
curl -fsSLO "$RELEASE/cellglen-v0.1.0-linux-amd64.tar.gz" &&
curl -fsSLO "$RELEASE/SHA256SUMS" &&
sha256sum -c SHA256SUMS &&
tar -xzf cellglen-v0.1.0-linux-amd64.tar.gz &&
bash cellglen-v0.1.0-linux-amd64/scripts/install.sh --dry-run --prefix /usr/local &&
sudo bash cellglen-v0.1.0-linux-amd64/scripts/install.sh --prefix /usr/local
```

The installer also checks the bundled file digests. It installs `cellglen` and `vmm-helper` under `/usr/local/bin`, and the guest daemon (`cellglen-envd`), license/notice attributions (`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.txt`), and build assets under `/usr/local/share/cellglen`. The template builder finds the installed guest daemon at `/usr/local/share/cellglen/envd`. The installer's single-host prerequisite warnings are advisory.

<a id="guided-bootstrap"></a>

## 2. Guided bootstrap (`cellglen up`)

> [!NOTE]
> `cellglen up` runs `host setup` without `--skip-sudoers`, which sets `Set probe_interfaces false` in host-wide `/etc/sudo.conf`. If your host uses IP-based sudoers rules, use the manual setup below with `host setup --skip-sudoers` instead. Also ensure jailed Firecracker UIDs can open `/dev/kvm` ([Host jail invariants](#host-jail-invariants)) before running `up`.

As the administrator, set `SERVICE_USER` to the dedicated non-root runtime account. The default deployment directory is `cellglen-local` under **that account's** home, not the administrator's. Add `--enable-disk-quota` to both `up` commands if enrolling disk quotas (requires 34 GiB capacity on XFS or ext4), or `--with-s3fs` if you need read-only S3 `/dataset` bindings.

```sh
: "${SERVICE_USER:?Set the dedicated CellGlen service account}"
cellglen up --user "$SERVICE_USER" --dry-run --preset python &&
sudo cellglen up --user "$SERVICE_USER" --preset python &&
cellglen service status --name local
```

As the service user, run `cellglen template list` to confirm that `python` is available.

`cellglen up` performs these steps:

1. `artifacts fetch` downloads and verifies the pinned Firecracker and FUSE-capable guest kernel into `/opt/cellglen` as root.
2. `init` writes the local controller configuration in `config/sandboxd.json`, the helper policy candidate, TLS files, and a default CLI profile as the service user.
3. `host setup` configures the [host jail requirements](#host-jail-invariants) and installs `cellglen-local.service` as root.
4. `doctor` checks the host and deployment from the service account.
5. `template build` builds the `python` root filesystem as root and captures the template as the service user. It does not require passwordless sudo for the container runtime or filesystem tools.
6. `service start` enables and starts `cellglen-local.service` as root.

> [!IMPORTANT]
> Both guided and manual single-host setups enable `runtimeCPU` by default. Automatic state reopening works for daemon restarts within the **same Linux boot**; after a host reboot, the persisted boot identity refuses reopening—publish checkpoints before planned reboots and see [restart and restore limits](../operations/backup-and-recovery.md#restore-node-metadata).

Continue to [Your first sandbox](quickstart.md) with the `python` template.

<details>
<summary>Manual step-by-step single-host bootstrap (alternative to cellglen up)</summary>

Run each step under the indicated account and stop if it fails. For capacity and geometry options, see [`init`](../reference/cli.md#bootstrap-and-foreground-services). Match your templates to the configured geometry.

As the **administrator**, fetch and verify Firecracker and the guest kernel:

```sh
cellglen artifacts fetch --dry-run &&
sudo cellglen artifacts fetch
```

As the **service user**, create a private deployment and set the default CLI profile:

```sh
cellglen init \
  --dir "$HOME/cellglen-local" \
  --listen 127.0.0.1:8443 \
  --template-id python \
  --enable-disk-quota \
  --set-default-profile
```

If using multiple templates, set the [complete catalog](../guides/templates.md#multiple-templates-on-one-node) before the first service start. As the **administrator**, set `DEPLOY_DIR` to the absolute deployment path under the service user's home and install the policy and unit:

```sh
sudo cellglen host setup --dir "$DEPLOY_DIR" --install-systemd --dry-run &&
sudo cellglen host setup --dir "$DEPLOY_DIR" --install-systemd
```

Have an administrator prepare the template on a trusted build host. Install the compatible `python` template in the path configured by `init` (`$HOME/cellglen-local/templates/python` by default, with `$HOME` belonging to the service user). Alternatively, have the administrator provide a private, service-user-readable ext4 image with the matching guest init and `cellglen-envd` already installed. As the **service user**, check the deployment and, if using that image instead of a prebuilt template, capture it with `--rootfs`:

```sh
cellglen doctor --dir "$HOME/cellglen-local"
# Only for an administrator-prepared root filesystem:
cellglen template build --preset python \
  --rootfs "${ROOTFS:?Set the absolute path to the prepared image}" \
  --out "$HOME/cellglen-local/templates/python" \
  --vcpus 1 --memory 512 --disk-size-mib 1024
```

Once the checks pass and the templates are available, the **administrator** runs `sudo cellglen service start --name local --enable`. As the **service user**, run `cellglen service status --name local` and `cellglen template list`. Do not grant the runtime account sudo for the build tools or systemd.

</details>

---

## Build from source

On `x86_64` Linux, use Go 1.26 or later and a C compiler for the CGO-enabled SQLite build. The release script builds the host binaries and guest daemon and packages them with the template assets and `SHA256SUMS`.

```sh
git clone --branch v0.1.0 --depth 1 https://github.com/cwj2001/cellglen.git &&
cd cellglen &&
OUT_DIR="$(mktemp -d)" &&
bash scripts/build-release.sh --version local --out-dir "$OUT_DIR/release" &&
bash scripts/install.sh --dry-run \
  --archive "$OUT_DIR/release/cellglen-local-linux-amd64.tar.gz" \
  --checksums "$OUT_DIR/release/SHA256SUMS" \
  --prefix /usr/local &&
sudo bash scripts/install.sh \
  --archive "$OUT_DIR/release/cellglen-local-linux-amd64.tar.gz" \
  --checksums "$OUT_DIR/release/SHA256SUMS" \
  --prefix /usr/local
```

The installer verifies the archive against the supplied checksum file before extracting it. Building from source does not replace the host prerequisites: Firecracker execution still needs `ip` and `nftables` with `destroy` support. After installing, follow the same bootstrap steps as for the prebuilt archive.

Inspect installed binary build metadata offline without starting daemons:

```sh
cellglen version
cellglen serve controller --version
```

## Host jail invariants

`cellglen up` and `cellglen host setup` configure the host jail. If you provision the host separately, preserve these requirements:

- **Helper policy:** `/etc/cellglen/vmm-helper.json` is root-owned with mode `0644`. Publish it with `sudo cellglen host policy-apply --file FILE` (`--initial` for initial setup), not by editing the installed file in place.
- **Protected state mount:** `/var/lib/cellglen-vmm` is root-owned with mode `0711`, on a `nosuid,noexec` bind mount backed under a root-only `0700` parent. The host must have `fs.protected_hardlinks=1`.
- **Delegated cgroup v2:** Delegate `cgroupRoot` to the service UID with the CPU controller enabled and a finite `cpu.max`.
- **Scoped sudo and `sudo.conf`:** `/etc/sudoers.d/cellglen` (`0440`) grants the service user passwordless sudo only for the exact `vmm-helper` path (with `Defaults:#<uid> !fqdn, !syslog, !pam_session, !use_pty`), not `cellglen` or the build tools. By default, `host setup` also sets `Set probe_interfaces false` in `/etc/sudo.conf` so `sudo` does not probe every host interface at high sandbox density. Because `/etc/sudo.conf` is host-wide and may conflict with IP-based sudoers rules, review it first (or pass `--skip-sudoers` and manage sudoers/`sudo.conf` manually).
- **`/dev/kvm` jail access:** Jailed Firecracker UIDs (`uidBase + slot`) open the bind-mounted `/dev/kvm` without supplementary groups. Configure an appropriate host permission policy or equivalent ACLs for those UIDs—for example, on hosts where `udev` defaults `/dev/kvm` to `0660 root:kvm`, a persistent udev rule (`/etc/udev/rules.d/99-kvm-cellglen.rules` with `KERNEL=="kvm", MODE="0666"`) or equivalent ACLs (advised by `cellglen doctor` via `kvm_jail_access`).

Check `cellglen doctor` for `host_ip_forward` and, especially on hosts running Docker, `host_forward_policy`. See the [host forwarding prerequisite](../guides/egress.md#host-forwarding-prerequisite).

## Next steps

- [Your first sandbox](quickstart.md) — run sandboxes with `cellglen` CLI and official E2B SDKs.
- [Multi-machine cluster](cluster.md) — deploy Controller, worker `node-agent` hosts, optional `data-gateway`, and HA controller replicas.
- [Configuration walkthrough](configuration.md) — understand origins, credentials, and persistent directories.
