# Single-host install

Install CellGlen on one Linux host with a local SQLite policy store. For separate controllers and execution nodes, see the [Multi-machine cluster guide](cluster.md). If CellGlen is already running, jump to [Your first sandbox](quickstart.md).

## Prerequisites

| Requirement | Minimum | Notes |
| --- | --- | --- |
| **OS & kernel** | `x86_64` Linux, `systemd`, cgroup v2 | Requires `ip` (`iproute2`/`iproute`) and `nftables` supporting `destroy`. |
| **KVM access** | `/dev/kvm` R/W | Needed by both the service user and jailed Firecracker UIDs (`uidBase + slot`, no supplementary groups) — see [Host jail invariants](#host-jail-invariants). |
| **Template build** | Docker or Podman + `mkfs.ext4` | Root-capable container runtime for building (`python:3.12-alpine`) and internet access to fetch pinned Firecracker/kernel artifacts. Not needed at sandbox runtime. |
| **Memory** | **8 GiB** recommended | The default sandbox pool is up to 4 GiB, reduced for cloud hosts that report less than 8 GiB. Leave 4 GiB for the system under host and shared cgroup limits. The dedicated workload limit does not need a second 4 GiB reserve. |
| **Disk** | **34 GiB** (when using quotas) | 20 GiB pool + 8 GiB cache + 4 GiB headroom + 2 GiB reserve on XFS/ext4 (`~/cellglen-local/home`). XFS `reflink=1` enables fast clones; for btrfs, omit `--enable-disk-quota`. |

Install host tools (example using Podman):

```sh
# Ubuntu 24.04
sudo apt-get update &&
sudo apt-get install -y ca-certificates curl e2fsprogs iproute2 jq nftables podman

# Rocky Linux 9 / RHEL 9
sudo dnf install -y ca-certificates curl e2fsprogs iproute jq nftables podman
```

> [!NOTE]
> **Two Linux accounts are used in this guide:**
> - **Your admin account (with `sudo`)** runs one-time setup tasks: installing binaries, provisioning the host, building template root filesystems, and starting/stopping `systemd`.
> - **A dedicated non-root service account (e.g., `cellglen`)** runs the CellGlen daemon day to day. Do **not** add it to `sudo`, `wheel`, or `docker`; `host setup` installs the root `cellglen-vmm-helper.service` Unix socket (`0660 root:<nodeGID>`) plus an exact-path `sudo` fallback for `vmm-helper` only.

## 1. Install the release archive

Download, verify, preview, and install `v0.9.5` from a fresh directory:

```sh
VERSION=v0.9.5
RELEASE="https://github.com/cwj2001/cellglen/releases/download/$VERSION"
PACKAGE="cellglen-$VERSION-linux-amd64"
curl -fsSLO "$RELEASE/$PACKAGE.tar.gz" &&
curl -fsSLO "$RELEASE/SHA256SUMS" &&
sha256sum -c SHA256SUMS &&
tar -xzf "$PACKAGE.tar.gz" &&
bash "$PACKAGE/scripts/install.sh" --dry-run --prefix /usr/local &&
sudo bash "$PACKAGE/scripts/install.sh" --prefix /usr/local
```

- Installs `cellglen` and the root-owned `vmm-helper` and `vmm-jailer` to `/usr/local/bin`. It installs the guest daemon (`envd`), licenses (`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.txt`), and build assets to `/usr/local/share/cellglen`.
- Release binaries link at most against `GLIBC_2.34` (`vmm-helper` and `cellglen-envd` are static; verified in CI on Rocky Linux 9). On older `glibc`, use [Build from source](#build-from-source). Single-host prerequisite warnings from `install.sh` are advisory.

<a id="guided-bootstrap"></a>

## 2. Guided bootstrap (`cellglen up`)

> [!IMPORTANT]
> - **`/etc/sudo.conf`**: `cellglen up` sets `Set probe_interfaces false` in `/etc/sudo.conf`. If your host relies on IP-based sudoers rules, use the manual setup below with `host setup --skip-sudoers`.
> - **Host reboots**: Default setup enables `runtimeCPU`. Fully drain the node before rebooting — see [restore limits](../operations/backup-and-recovery.md#restore-node-metadata).

Create the dedicated service account and allow jailed Firecracker UIDs to open `/dev/kvm` (required on default `0660 root:kvm` hosts):

```sh
SERVICE_USER=cellglen
sudo useradd --create-home --shell /bin/bash "$SERVICE_USER"
# Default uidBase=2000000, slots=64. Adjust both ends for a custom jail.
sudo setfacl -m "u:${SERVICE_USER}:rw" /dev/kvm
seq -f 'u:%.0f:rw' 2000001 2000064 | sudo setfacl -M - /dev/kvm
```

Persist these ACLs in the host's device provisioning or udev rules so they survive a reboot. Membership in the service user's `kvm` group does not grant access to the jailed UIDs. `up` checks the service account and every jail slot before host setup; it never changes device permissions. Run `doctor` as the service user to check both `kvm` and `kvm_jail_access`. Without a jail policy, the default range is advisory only.

Bootstrap CellGlen (state defaults to `cellglen-local` under `$SERVICE_USER`'s home directory; add `--enable-disk-quota` for XFS/ext4 disk quotas or `--with-s3fs` for read-only S3 `/dataset` bindings):

```sh
cellglen up --user "$SERVICE_USER" --dry-run --preset python &&
sudo cellglen up --user "$SERVICE_USER" --preset python &&
cellglen service status --name local
```

Verify the template under the service account:

```sh
sudo -iu "$SERVICE_USER" cellglen template list
```

`cellglen up` runs `artifacts fetch` → `init` → jailed KVM preflight → `host setup` → `doctor` → `template build` → `service start`. `--dry-run` shows the plan without writing host state. To set the pool explicitly, pass `--memory-pool-mb N`. For preview URLs, pass `--sandbox-domain apps.example.com` and point wildcard DNS at the public listener; the generated certificate includes `*.apps.example.com`.

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/single-host-bootstrap-light.svg#gh-light-mode-only" alt="Single-host bootstrap with cellglen up showing six ordered steps across Root and Service User lanes: Fetch, Init, Host Setup, Doctor, Template, and Start" />
  <img src="../public/diagrams/single-host-bootstrap-dark.svg#gh-dark-mode-only" alt="Single-host bootstrap with cellglen up showing six ordered steps across Root and Service User lanes: Fetch, Init, Host Setup, Doctor, Template, and Start" />
</p>

Continue to [Your first sandbox](quickstart.md) with the `python` template.

<details>
<summary>Manual step-by-step bootstrap (alternative to cellglen up)</summary>

Run each step under the indicated account and stop on failure. See [`init`](../reference/cli.md#bootstrap-and-foreground-services) for capacity options and [multiple templates](../guides/templates.md#multiple-templates-on-one-node) if registering more than one template before first start.

1. **Administrator** — fetch and verify Firecracker and the guest kernel:
   ```sh
   cellglen artifacts fetch --dry-run &&
   sudo cellglen artifacts fetch
   ```
2. **Service user** — initialize the deployment and default CLI profile:
   ```sh
   cellglen init \
     --dir "$HOME/cellglen-local" \
     --listen 127.0.0.1:8443 \
     --template-id python \
     --enable-disk-quota \
     --set-default-profile
   ```
3. **Administrator** — install host policy and systemd units (`cellglen-vmm-helper.service` + `cellglen-local.service`; `DEPLOY_DIR` = absolute path under the service user's home; append `--skip-sudoers` if managing `/etc/sudo.conf` manually):
   ```sh
   sudo cellglen host setup --dir "$DEPLOY_DIR" --install-systemd --dry-run &&
   sudo cellglen host setup --dir "$DEPLOY_DIR" --install-systemd
   ```
4. **Administrator / Service user** — install a prebuilt `python` template at `$HOME/cellglen-local/templates/python` ([Build a template](../guides/templates.md#build-a-template)), or capture an administrator-prepared ext4 image as the service user:
   ```sh
   cellglen doctor --dir "$HOME/cellglen-local"
   # Only when capturing an administrator-prepared root filesystem:
   cellglen template build --preset python \
     --rootfs "${ROOTFS:?Set the absolute path to the prepared image}" \
     --out "$HOME/cellglen-local/templates/python" \
     --vcpus 1 --memory 512 --disk-size-mib 1024
   ```
5. **Administrator** — start and enable the service (do not grant the runtime account sudo for build tools or systemd):
   ```sh
   sudo cellglen service start --name local --enable
   ```
6. **Service user** — verify status and template availability:
   ```sh
   cellglen service status --name local && cellglen template list
   ```

</details>

## Build from source

Requires `x86_64` Linux, **Go 1.26+**, and a C compiler (CGO-enabled SQLite). Host runtime prerequisites (`ip`, `nftables` with `destroy`, `/dev/kvm`) still apply.

<details>
<summary>Clone, build release archive, install, and inspect version metadata</summary>

```sh
git clone --branch v0.9.5 --depth 1 https://github.com/cwj2001/cellglen.git &&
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

Verify binary metadata offline without starting daemons, then follow [Guided bootstrap](#guided-bootstrap):

```sh
cellglen version
cellglen serve controller --version
```

</details>

## Host jail invariants

`cellglen up` and `cellglen host setup` configure the host jail automatically. Expand below if provisioning hosts manually with your own configuration management.

<details>
<summary>Required permissions, mounts, sudoers, /dev/kvm, and forwarding checks</summary>

| Component | Required invariant |
| --- | --- |
| **Helper policy** | `/etc/cellglen/vmm-helper.json` owned by `root`, mode `0644`. Apply via `sudo cellglen host policy-apply --file FILE` (`--initial` on first setup); never edit in place. |
| **Protected state mount** | `/var/lib/cellglen-vmm` owned by `root`, mode `0711`, on a `nosuid,noexec` bind mount under a root-only `0700` parent. Requires `fs.protected_hardlinks=1`. |
| **Delegated cgroup v2** | Delegate `cgroupRoot` to the service UID with CPU and memory controllers enabled, finite `cpu.max` and `memory.max`, and `memory.oom.group=0`. Keep management processes outside. Workload containment and per-VM OOM attribution require `nodeResources.runtimeCPU` (generated by default on Linux KVM). Template builds create a temporary leaf beneath the delegated root and remove it after confirmed VM exit. Use `--group` only to select a pre-created, operator-managed leaf relative to the root. Check `cgroup_memory_isolation` in `cellglen doctor`. |
| **Resident helper daemon** | `cellglen-vmm-helper.service` runs `vmm-helper daemon --socket /run/cellglen/vmm-helper.sock` as root (`KillMode=process`, `LimitNOFILE=1048576`), binds `/run/cellglen/vmm-helper.sock` (`0660 root:<nodeGID>`, mutual `SO_PEERCRED`), and programs `nftables` over native Netlink (`CELLGLEN_VMM_HELPER_NFT_BACKEND`, default `netlink`). `cellglen doctor` verifies `vmm_helper_daemon`. |
| **Warm network pool** | `CELLGLEN_VMM_HELPER_WARM_POOL` defaults to `min(256, slots/2)` and is capped at `slots/2`. Set `0` to disable it. Below the low watermark of `max(1, target/2)` fresh namespaces, the helper refills immediately when fewer than 12 foreground `net-up` operations are active. At or above the low watermark, refill waits for 250 ms of quiet. Used namespaces are destroyed, never returned to the pool. |
| **Sandbox interfaces** | `cellglen host setup` installs `/etc/udev/rules.d/99-cellglen-net.rules` for `cgv*` interfaces to avoid triggering host udev/systemd network work during bursts. |
| **Scoped sudo & `sudo.conf` (fallback)** | `/etc/sudoers.d/cellglen` (`0440`) allows passwordless sudo **only** for the exact `vmm-helper` path (`Defaults:#<uid> !fqdn, !syslog, !pam_session, !use_pty`) as automatic fallback when the daemon socket is absent. Default `host setup` also sets `Set probe_interfaces false` in host-wide `/etc/sudo.conf` (pass `--skip-sudoers` if IP-based sudoers rules require manual management). |
| **`/dev/kvm` jail access** | Jailed Firecracker UIDs (`uidBase + slot`) open `/dev/kvm` without supplementary groups. Preserve `0660 root:kvm` with explicit read/write ACLs for the configured UIDs. Check `kvm_jail_access` in `cellglen doctor`. |
| **Host forwarding** | Check `cellglen doctor` for `host_ip_forward` and (especially with Docker) `host_forward_policy` — see [host forwarding prerequisite](../guides/egress.md#host-forwarding-prerequisite). |

</details>

## Next steps

- [Your first sandbox](quickstart.md) — run sandboxes via `cellglen` CLI and official E2B SDKs.
- [Multi-machine cluster](cluster.md) — deploy controllers, KVM workers, and optional `data-gateway`.
- [Configuration walkthrough](configuration.md) — trace origins, credentials, and persistent directories.
