# Templates

A template bundles an ext4 root filesystem, Firecracker VM state, and guest memory captured after `cellglen-envd` is healthy — so eligible sandbox creates can restore a snapshot instead of cold-booting Linux. Build templates ahead of time with `cellglen template build`. Each execution node has one runtime limit of **4,096 validated templates total**, shared by statically configured and dynamically registered templates. The Helm values schema separately limits a static `templates` list in chart inputs to **32 entries** (for example, `nodeAgent.worker.templates`); this is not the runtime catalog limit.

## What a template contains

| File | Content |
| --- | --- |
| `rootfs.ext4` | Guest ext4 root filesystem (cloned per VM via `cp --reflink=auto --sparse=always`). |
| `snapshot.mem`, `snapshot.state` | Firecracker Full snapshot captured with `envd` healthy and guest paused. |
| `template.json` | Manifest pinning geometry (`vcpus`, `memMiB`, `diskSizeMB`), jail path, Firecracker/kernel/`envd` SHA-256 digests, and exact restore artifact hashes/sizes. `vsock: true` marks a snapshot captured without a guest NIC. |
| `manifest.json` | Optional application launch plan (agent mode vs. application mode). |

At startup, the worker validates every configured template against host Firecracker/kernel digests, artifact hashes/sizes (`rootfsBytes == diskSizeMB * 1048576`), and geometry (plus ext4 bytes and superblock inodes when `nodeResources.disk` is enabled via `--enable-disk-quota`). `diskSizeMB` is raw block-device size.

New builds use `firecracker.template/3`. Its restore artifact hashes are SHA-256 tree roots, not `sha256sum` values. Workers verify nonzero pages in parallel and check that gaps contain only zeros. A dense copy still validates, but preserve holes when transferring large snapshots (for example, `cp --sparse=always`) for faster startup. Existing `firecracker.template/2` templates work without rebuilding. Use `--manifest-version 2` when building for older workers.

## Build a template

Requires an `x86_64` Linux host with `/dev/kvm`, root-installed `vmm-helper`, and `/etc/cellglen/vmm-helper.json` ([single-host install](../getting-started/installation.md) or [cluster setup](../getting-started/cluster.md)). Assembling a fresh rootfs also requires **Docker or Podman** (Docker checked first), `tar`, and `mkfs.ext4` (not needed at sandbox runtime; XFS/ext4 required for disk quotas, btrfs supports reflinks without quotas).

| Preset | Base image | Typical use |
| --- | --- | --- |
| `base` | `alpine:3.23` | Shell and utilities (cluster default) |
| `python` | `python:3.12-alpine` | Python workloads (single-host `up --preset python`) |
| `node` | `node:22-alpine` | JavaScript runtimes and tooling |
| `code-interpreter` | `python:3.12-slim` | Scientific Python with `numpy`, `pandas`, `matplotlib`, `pillow` and the [authenticated interpreter service](../reference/compatibility.md#optional-e2b-code-interpreter) on port `49999` (defaults `1024 MiB` RAM / `2048 MiB` disk). Incompatible with `--vsock`. |

Keep all secrets out of templates. Pass `--with-s3fs` only when needed for read-only S3 `/dataset` bindings, `--dry-run` to preview, and `--slot` if the default slot is busy. Choose the workflow matching your host:

### Option A — Build on an administrator build host

Assembling a rootfs invokes Docker/Podman, `tar`, and `mkfs.ext4` via `sudo -n`. Run preset or custom OCI builds on an administrator-controlled build host (or during guided `sudo cellglen up`), then copy the output directory to compatible runtime workers:

```sh
cellglen template build --preset base --out "$HOME/templates/base" --vcpus 1 --memory 512 --disk-size-mib 1024
cellglen template build --preset python --out "$HOME/templates/python" --vcpus 1 --memory 512 --disk-size-mib 1024
cellglen template build --preset node --out "$HOME/templates/node" --with-s3fs --vcpus 1 --memory 512 --disk-size-mib 1024

# Custom base image (mutually exclusive with --preset; stock recipe expects apk or apt-get)
cellglen template build --id ubuntu-dev --image ubuntu:24.04 --out "$HOME/templates/ubuntu-dev" \
  --vcpus 1 --memory 512 --disk-size-mib 1024
```

### Option B — Capture a prepared rootfs on a runtime worker

Hardened runtime workers only allow `sudo` for `vmm-helper` (not Docker/Podman/`mkfs.ext4`). Either install a prebuilt template from Option A, or capture an administrator-prepared ext4 image (containing guest init and matching `/usr/local/share/cellglen/envd`) as the worker service account (`nodeUID`):

```sh
cellglen template build --preset base --rootfs /path/to/prepared-rootfs.ext4 \
  --out /srv/cellglen-node/templates/base --vcpus 1 --memory 512 --disk-size-mib 1024
```

> [!IMPORTANT]
> **Larger RAM/disk templates**: Default 512 MiB bootstrap sets `maxCaptureMiB: 1024`, which cannot hold a `1024 MiB` guest + VM state. Provision larger `maxCaptureMiB`, `maxSandboxDiskBytes`, and `maxSandboxInodes` *before* installing helper policy and starting a node.

<details>
<summary>Complete cellglen template build flags</summary>

| Flag | Meaning |
| --- | --- |
| `--out` | Required canonical absolute output path (must not contain `template.json`). |
| `--manifest-version` | `3` (default, sparse integrity) or `2` (legacy whole-file SHA-256). |
| `--preset` / `--image` | Built-in preset (`base`, `python`, `node`, `code-interpreter`) or custom OCI image (mutually exclusive). |
| `--id` | Logical template ID (defaults to preset name or `base`). |
| `--volume-slots` | Local built-in presets reserve four volume slots by default. Pass `0` to disable or choose up to `8`. Custom images default to `0`. |
| `--with-s3fs` | Install `s3fs-fuse` for S3 `/dataset` bindings (default off). |
| `--helper`, `--envd` | Absolute paths to `vmm-helper` (`/usr/local/bin/vmm-helper`) and `cellglen-envd`. |
| `--rootfs` | Prebuilt ext4 image with guest init + `envd` already installed (skips container build). |
| `--slot` | Free temporary slot (`1..32767`, default `1`). The builder contacts `envd` directly without binding a host port. |
| `--vsock` | Capture without a guest NIC; contact `envd` over virtio-vsock (default off, local builds only). |
| `--vcpus`, `--memory`, `--disk-size-mib` | Exact geometry matching node config (defaults `1`, `512`, `1024`; `code-interpreter` defaults to `1024` MiB RAM and `2048` MiB disk). |
| `--source`, `--group`, `--dry-run` | Custom recipe dir (`Dockerfile` + `init.sh`), optional leaf cgroup, or dry-run plan. |

</details>

### Capture an air-gapped template

`--vsock` captures a guest with no NIC. `envd` communicates over Firecracker's jailed virtio-vsock transport. The stock recipe starts `envd` in vsock-only mode when there is no NIC. A custom `--source` recipe or prepared `--rootfs` must provide equivalent guest init (start `envd` with `-vsock-port 49983 -vsock-only` when there is no NIC); the guest kernel must support virtio-vsock.

```sh
cellglen -o json template build --preset base --vsock --id base-vsock \
  --out "$HOME/templates/base-vsock" --dry-run
```

Both dry-run and successful build output report `vsock` (`data.vsock` in JSON). Remove `--dry-run` to capture; the resulting `template.json` records `"vsock": true` in either manifest version. The flag is not accepted with `--remote`.

An air-gapped sandbox needs **deny-only egress with no network grants**. For a fresh create, request `storageMode: "none"` and `allow_internet_access: false`. Do not request application HTTP or raw TCP ports, DNS, IPv6, or credential routes. Network-backed `/dataset` mounts need a NIC. [Explicit shared directory grants](shared-directories.md) use vsock and do not need a NIC. `envd` operations such as file access and command execution still work.

A fresh create that needs networking cold-boots with a NIC from the template's rootfs instead of restoring the pristine `--vsock` snapshot. This also happens when the sandbox inherits application ports from the execution node's `httpPorts`, even if the request omits ports. The template's init must support networked boot for that fallback to succeed.

A running air-gapped sandbox cannot acquire a NIC through an egress update (`409`, `immutable_network_mode`). Prefer a networked template for workloads that need network access.

## Multiple templates on one node

Building a template does not register it. Configure the complete `worker.templates[]` catalog **before the execution node's first start** (the execution journal pins the normalized catalog — changing it later requires provisioning a fresh node, publishing checkpoints, and retiring the old node cleanly):

1. Capture each template (`cellglen -o json template build` prints `data.workerTemplate`).
2. Add the static entries to `worker.templates[]` in `node-agent.json` (or `sandboxd.json` locally). Each static entry consumes one slot in the per-node 4,096-template limit; leave room if you also use dynamic registration. Keep `templateId` aligned with the controller's default and node-directory entry (for example `base` on a cluster bootstrapped with `--template-id base`) — changing only the worker's `templateId` causes `worker_profile_mismatch`.
3. Start the service and verify via `cellglen template list`.

```json
{
  "templateId": "base",
  "worker": {
    "firecracker": "/opt/cellglen/firecracker",
    "kernel": "/opt/cellglen/vmlinux",
    "helper": "/usr/local/bin/vmm-helper",
    "home": "/srv/cellglen/runtime",
    "cpuCount": 1, "memoryMB": 512, "diskSizeMB": 1024, "operationTimeoutSeconds": 60,
    "templates": [
      { "id": "base",   "dir": "/srv/cellglen/templates/base",   "cpuCount": 1, "memoryMB": 512, "diskSizeMB": 1024 },
      { "id": "python", "dir": "/srv/cellglen/templates/python", "cpuCount": 1, "memoryMB": 512, "diskSizeMB": 1024 }
    ]
  }
}
```

- **Default & discovery**: When `templateId` is omitted on the controller, creates must pass `templateID` (`400` otherwise). Placement returns `404` when all nodes are observed without the template, or `503` if availability is unknown or full.
- **Cache recovery**: Validated artifacts live in `worker.home/snapshots/template-<canonical-identity>`. If corrupt, stop the node and remove only that pristine cache entry (never touch live caches or sandbox snapshots).

## Online template builds & live cluster sync

Enable `templateBuild` on the controller and configure `templateStore` on execution nodes ([configuration reference](../reference/configuration.md#controller-server-config)). New bundles live under `worker.home/snapshots/template-<identity>`. Keep `templateCacheDir` at its original location for recovery of legacy registrations.

To import an image, send `POST /v3/templates/pull` with `{"image":"alpine:latest"}`. Tags and multi-platform indexes resolve to the verified `linux/amd64` manifest. Creating from a cached image does not contact the registry. Pull the tag again to refresh it.

For a plain image, the Firecracker builder defaults to daemonless OCI when no runtime is selected. Install `mkfs.ext4` and `debugfs` from e2fsprogs and supply a static Linux amd64 `envd` binary. Set `firecracker.containerRuntime` to `oci` for image-only builds without a recipe source. Presets, Dockerfiles, build arguments, S3FS and application commands require a container recipe; leave the runtime unset for automatic selection or choose `docker`, `podman` or `buildah`.

Configure registry trust once under `templateBuild.oci` or `templateBuild.firecracker.oci`, not both. `caFile` selects private CA roots; `caHosts` limits them to listed HTTPS authorities. `credentialsFile` names a private mode-0600 JSON file with `registry`, `username`, `password` and optional `tokenHost`. Use absolute canonical paths. Private networks are denied by default; prefer specific masked `allowedCIDRs` over `allowPrivateNetworks`. `maxLayerBytes`, `maxTotalBytes` and `maxFiles` cap extraction. Remote builders need their own registry settings and must agree on architecture, image recipe and devices.

For a custom template:

1. Submit `POST /v3/templates` (`X-API-KEY`) with a `baseImage` and/or `dockerfile`, optional `buildArgs`, `startCmd`/`readyCmd`, and geometry (`cpuCount`, `memoryMB`, `diskSizeMB`).
2. Poll `GET /v3/templates/{templateID}/builds/{buildID}/status` (with `?logsOffset=N`) to track build logs, `manifestSHA256`/`bundleSHA256`, and `syncedNodes`/`syncErrors`.
3. When `autoSyncNodes` is enabled (default), the controller publishes the verified bundle to `templateStore` (`localDir` or `s3`) and distributes it to execution nodes over private controller-role mTLS (`SyncTemplate`) for immediate dynamic registration. Remove unused managed templates with `DELETE /v3/templates/{templateID}` ([HTTP API](../reference/api.md#online-template-builds)).

## Agent mode vs. application mode

Without `manifest.json`, templates run in **agent mode** (`envd` only). For **application mode**, bake an executable launcher at `/usr/local/bin/platform-application` (plus `/usr/bin/python3` for HTTP readiness probes, which require `2xx` on `127.0.0.1` with no redirects) into the rootfs and place `manifest.json` in the template dir:

- **Launcher contract**: the worker invokes `/usr/local/bin/platform-application` as **guest root** with positional arguments `user`, `workingDir`, and command `argv` (and reuses it for readiness probes). The launcher **must** switch to the requested guest user (and group if specified), change to `workingDir`, and `exec` the command in the foreground.

| `manifest.json` field | Rule |
| --- | --- |
| `launch.mode` | `agent` (no other fields) or `application`. |
| `launch.command` | Non-empty argv array (invoke a shell explicitly if needed). |
| `launch.user`, `workingDir` | Guest user (`name` or `name:group`) and absolute working directory. |
| `launch.readiness` | Required in application mode: `kind: "http"` (`port` `1..65535`, `path` starting with `/`) **or** `kind: "command"` (`command` argv exiting `0`), plus `timeoutSeconds` (`1..120`). |

<details>
<summary>Example Dockerfile launcher and manifest.json for application mode</summary>

Append to a copied stock recipe (`$HOME/recipe-http`), build with `--source "$HOME/recipe-http"`, and save `manifest.json` in `$HOME/templates/example-http/manifest.json`:

```dockerfile
RUN apk add --no-cache python3
RUN <<'SETUP'
set -eu
cat > /usr/local/bin/platform-application <<'PY'
#!/usr/bin/python3 -I
import os, pwd, sys
user, directory, *argv = sys.argv[1:]
if user != "user":
    raise SystemExit("This example launcher supports the guest user named user")
account = pwd.getpwnam(user)
os.initgroups(user, account.pw_gid)
os.setgid(account.pw_gid)
os.setuid(account.pw_uid)
os.chdir(directory)
os.execv(argv[0], argv)
PY
chmod 755 /usr/local/bin/platform-application
mkdir -p /opt/example-http && printf 'CellGlen application is ready\n' > /opt/example-http/index.html
SETUP
```

```json
{
  "launch": {
    "mode": "application",
    "command": ["/usr/bin/python3", "-m", "http.server", "--bind", "127.0.0.1", "8080"],
    "user": "user",
    "workingDir": "/opt/example-http",
    "readiness": { "kind": "http", "port": 8080, "path": "/", "timeoutSeconds": 30 }
  }
}
```

</details>

Create succeeds only after the readiness probe passes; snapshot restore resumes the captured process instead of relaunching it. To expose the app externally, bind the guest network interface and declare its port in `httpPorts` ([Declared application HTTP](application-http.md)).
