# Templates

A template provides a fresh sandbox's ext4 root filesystem, Firecracker VM state, and guest memory. The builder captures the snapshot after `envd` is healthy; sandbox creation restores it instead of cold-booting Linux.

Build templates ahead of sandbox creation with `cellglen template build`. An execution node can serve one template or a catalog of up to 32 templates. The build does not run as part of a sandbox create request.

## What a template contains

| File | Content |
| --- | --- |
| `rootfs.ext4` | Guest ext4 root filesystem. Each VM gets a private disk copied from the template, using a reflink when available and a sparse copy otherwise. |
| `snapshot.mem`, `snapshot.state` | Firecracker Full snapshot captured with `envd` healthy and the guest paused. |
| `template.json` | Versioned template manifest pinning geometry (`vcpus`, `memMiB`, `diskSizeMB`), jail drive path, Firecracker/kernel/`cellglen-envd` SHA-256 digests, and SHA-256 + exact byte lengths for all three restore artifacts. |
| `manifest.json` | Optional application launch contract (agent mode vs. application mode). |

At startup, the node validates every configured template before creating runtime caches: Firecracker and kernel digests must match the host binaries, all three restore artifact hashes/sizes must match, `rootfsBytes` must equal `diskSizeMB * 1048576`, and geometry must match `cpuCount` / `memoryMB` / `diskSizeMB`. When `nodeResources.disk` is enrolled, each template's `rootfs.ext4` raw bytes and ext4 superblock inode count are also verified against `maxSandboxDiskBytes` and `maxSandboxInodes`.

> [!NOTE]
> `diskSizeMB` is raw block-device capacity; ext4 metadata and installed packages reduce usable guest space. To enforce hard per-sandbox disk byte, inode, and host cache ceilings, enroll `nodeResources.disk` (enabled via `cellglen init --enable-disk-quota`).

## Build a template

Use a prepared Linux `x86_64` host with `/dev/kvm`, a root-installed `vmm-helper`, and `/etc/cellglen/vmm-helper.json`. See [single-host installation](../getting-started/installation.md) or [cluster setup](../getting-started/cluster.md) for host preparation. To assemble a fresh root filesystem, install **Docker or Podman**, `tar`, and `mkfs.ext4`. The build detects Docker first, then Podman. It needs access to the base image and guest package repositories, and `--with-s3fs` also fetches s3fs-fuse source. Execution nodes do not need the container runtime to use a prebuilt template.

The host copy command uses `cp --reflink=auto --sparse=always`. Reflink-capable XFS or btrfs can reduce copy time; sparse copies also work on ext4. If enrolling [disk quotas](../reference/configuration.md), use ext4 or XFS for persistent host storage. Reflink support does not make btrfs eligible for quota enrollment.

Run template capture as the helper configuration's `nodeUID`. Reserve a free helper network slot and a free localhost port for the build; set `--slot` and `--port` if the defaults are in use. For a new single-host installation, an administrator can run `sudo cellglen up --user <service-user> --preset python` to build and register `python`. The builder looks for the bundled guest `cellglen-envd` and supports these presets:

| Preset | Base image | Typical use |
| --- | --- | --- |
| `base` | `alpine:3.23` | Shell and utilities; used in the cluster example |
| `python` | `python:3.12-alpine` | Python workloads; used in the single-host quickstart |
| `node` | `node:22-alpine` | JavaScript runtimes and tooling |

Pass `--with-s3fs` for templates that need a [read-only S3 dataset](storage.md); the default leaves it out. Build into unused output directories:

```sh
cellglen template build --preset base --out "$HOME/templates/base" \
  --vcpus 1 --memory 512 --disk-size-mib 1024
cellglen template build --preset python --out "$HOME/templates/python" \
  --vcpus 1 --memory 512 --disk-size-mib 1024
cellglen template build --preset node --out "$HOME/templates/node" --with-s3fs \
  --vcpus 1 --memory 512 --disk-size-mib 1024

# Custom base image (mutually exclusive with --preset).
cellglen template build \
  --id ubuntu-dev \
  --image ubuntu:24.04 \
  --out "$HOME/templates/ubuntu-dev" \
  --vcpus 1 --memory 512 --disk-size-mib 1024
```

The standard 512 MiB bootstrap sets `maxCaptureMiB: 1024`. This bounds the combined logical size of the full guest memory image and the nonempty VM state file, so a 1,024 MiB guest does not fit. Before building or configuring a larger template, provision the build host and new execution node with a helper policy whose `maxCaptureMiB` exceeds guest RAM plus VM state overhead. With disk quotas enabled, check the new image's raw size and ext4 inode count; raise `maxSandboxDiskBytes` and `maxSandboxInodes` as needed and size the node pool accordingly. Set these limits during provisioning, before installing the helper policy and starting the node.

Use `--dry-run` to preview the plan, or `--envd /path/to/envd` for a guest daemon you built from source. Keep API keys, SSH keys, and S3 credentials out of all template files.

> [!IMPORTANT]
> The examples that assemble a new root filesystem are for a trusted build host. They invoke Docker or Podman, `tar`, `mkfs.ext4`, and temporary-file cleanup through `sudo -n`; keep those privileges with the administrator-controlled build account. On a runtime node, use an administrator-prepared image with `--rootfs` to capture without assembling the filesystem, or install a compatible prebuilt template. The dedicated runtime account needs only exact-path `NOPASSWD` sudo for `vmm-helper`. Guided `sudo cellglen up` builds the filesystem as root and captures the snapshot as the service user.

<details>
<summary>Complete cellglen template build flags</summary>

| Flag | Meaning |
| --- | --- |
| `--out` | Required canonical absolute output path; it must not already contain `template.json`. |
| `--preset` | Built-in preset: `base` (`alpine:3.23`), `python` (`python:3.12-alpine`), or `node` (`node:22-alpine`). Conflicts with `--image`. |
| `--image` | Custom base Docker/OCI image (conflicts with `--preset`). |
| `--id` | Logical template identifier (defaults to preset name, or `base`). |
| `--with-s3fs` | Compile and install `s3fs-fuse` inside the guest for S3 `/dataset` bindings (default: off). |
| `--helper`, `--envd` | Absolute paths to root-owned `vmm-helper` (default `/usr/local/bin/vmm-helper`) and native guest `cellglen-envd` (looked up if omitted). |
| `--rootfs` | Prebuilt ext4 root filesystem with the guest init and envd already installed. Skips the container build. |
| `--slot`, `--port` | Free temporary helper network slot (`1..32767`, default `1`) and localhost envd port (`1024..65535`, default `49990`). |
| `--vcpus`, `--memory`, `--disk-size-mib` | Exact geometry; the node config must match (defaults: `1`, `512`, `1024`). |
| `--source` | Guest recipe directory containing `Dockerfile` and `init.sh`. The builder looks for the installed recipe or `scripts/fc-template` in a checkout when omitted. |
| `--group` | Optional leaf cgroup beneath the helper's `cgroupRoot`. |
| `--dry-run` | Print the build plan without building the template. |

</details>

To customize packages, copy and edit the recipe, or choose a different compatible base image with `--image`. The stock recipe expects `apk` or `apt-get`. Build into a new directory rather than editing a template in use, then register the new directory as described below.

## Multiple templates on one node

Building a template does not register it. Set the complete catalog **before the execution node's first start**:

1. Build or install each template and record its `workerTemplate` entry (`cellglen -o json template build` reports it in `data.workerTemplate`).
2. Set `worker.templates[]` in the execution-node JSON (the controller JSON in single-host mode). Generated JSON already uses this catalog. Include all intended entries and make the baseline worker geometry match the default `templateId` if set.
3. Start the service. Run `cellglen template list` to confirm that the controller observes each intended ID before creating sandboxes with it.

The execution journal records the normalized worker configuration, including the catalog. An initialized node refuses to open its journal with a changed catalog, including changes to template paths or geometry. To change the catalog, provision a fresh node or deployment with the desired catalog and drain and retire the old one. Before retiring it, publish required checkpoints to a compatible receiver and settle retained snapshots and unfinished work. Preserve the old state; do not edit or delete the journal to force a restart.

This config excerpt uses `python` as the default and adds `base`. Adjust the directories to the actual build outputs. A node can serve up to 32 validated entries sharing the pinned Firecracker binary, kernel, helper, runtime directory, and resource pool:

```json
{
  "templateId": "python",
  "worker": {
    "firecracker": "/opt/cellglen/firecracker",
    "kernel": "/opt/cellglen/vmlinux",
    "helper": "/usr/local/bin/vmm-helper",
    "home": "/srv/cellglen/runtime",
    "cpuCount": 1,
    "memoryMB": 512,
    "diskSizeMB": 1024,
    "operationTimeoutSeconds": 60,
    "templates": [
      {
        "id": "base",
        "dir": "/srv/cellglen/templates/base",
        "cpuCount": 1,
        "memoryMB": 512,
        "diskSizeMB": 1024
      },
      {
        "id": "python",
        "dir": "/srv/cellglen/templates/python",
        "cpuCount": 1,
        "memoryMB": 512,
        "diskSizeMB": 1024
      }
    ]
  }
}
```

- **Default template:** In catalog mode, `templateId` is optional. When set, it must name a catalog entry with matching baseline geometry. A create that omits `templateID` uses the controller's default; without a controller default it returns `400`.
- **Discovery and placement:** `cellglen template list` uses `GET /v1/templates`. Placement selects eligible nodes with the requested template. Create returns `404` if all nodes have been observed and none has it, or `503` if availability is unknown or no matching node can accept the request.
- **Cache:** Nodes publish validated artifacts under `worker.home/snapshots/template-<canonical-identity>`. A corrupt entry blocks startup. For recovery, stop the node and remove only the identified pristine cache entry before restarting. Do not modify a live cache or remove sandbox snapshots.

## Agent mode vs. application mode

Without a launch plan, a template runs in **agent mode**: `envd` serves commands, files, PTY, and watch, and no application launches automatically.

For **application mode**, the root filesystem must contain the application and an executable launcher at **`/usr/local/bin/platform-application`**, and the template output directory must contain `manifest.json` with a `launch` plan. The worker invokes the launcher as guest root with positional arguments `user`, `workingDir`, and then the command argv. The launcher must select the requested guest user (and group if specified), change to the working directory, and `exec` the command in the foreground. The worker uses the same launcher to run readiness probes. An HTTP probe requires **`/usr/bin/python3`** in the guest; the worker uses its standard library to issue a `GET` to `127.0.0.1` and accepts only a `2xx` response, without following redirects.

The stock recipe copies `envd` and `init.sh` into the guest but does not install the application launcher. For example, copy the installed recipe to a private build directory and append these Dockerfile instructions for a simple loopback service on the Alpine `base` preset:

```dockerfile
RUN apk add --no-cache python3
RUN <<'SETUP'
set -eu
cat > /usr/local/bin/platform-application <<'PY'
#!/usr/bin/python3 -I
import os
import pwd
import sys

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
mkdir -p /opt/example-http
printf 'CellGlen application is ready\n' > /opt/example-http/index.html
SETUP
```

Put the copied `Dockerfile` and `init.sh` in `$HOME/recipe-http`, then run:

```sh
cellglen template build --id example-http --preset base --source "$HOME/recipe-http" \
  --out "$HOME/templates/example-http"
```

Save this as `$HOME/templates/example-http/manifest.json` before registering the new template:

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

| Field | Rule |
| --- | --- |
| `mode` | `agent` (no other fields) or `application`. |
| `command` | Non-empty argv array (invoke a shell explicitly if shell syntax is needed). |
| `user`, `workingDir` | Guest user (`name` or `name:group`) and absolute working directory. |
| `readiness` | Required in application mode. Use `kind: "http"` with `port` (`1..65535`) and a `path` beginning with `/`, or `kind: "command"` with a `command` argv that exits `0` when ready. Do not combine the two forms. Set `timeoutSeconds` to `1..120`. |

Create reports success only after the application process and its probe pass the readiness checks. A snapshot restore resumes the captured application instead of launching it again. The example binds only to guest loopback. To forward an application over CellGlen's authenticated data plane, have the service listen on the guest network interface, declare its guest port in `httpPorts`, and follow [Declared application HTTP](application-http.md).

## Source contract

- Template validation: [`internal/worker/fc_template.go`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/fc_template.go) and [`internal/fctemplate/manifest.go`](https://github.com/cwj2001/cellglen/blob/main/internal/fctemplate/manifest.go)
- Launch contract: [`internal/imagespec`](https://github.com/cwj2001/cellglen/tree/main/internal/imagespec) and [`internal/worker/application.go`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/application.go)
- Builder & CLI: [`internal/fctemplate`](https://github.com/cwj2001/cellglen/tree/main/internal/fctemplate), [`scripts/fc-template`](https://github.com/cwj2001/cellglen/tree/main/scripts/fc-template), [`internal/cli/template.go`](https://github.com/cwj2001/cellglen/blob/main/internal/cli/template.go)
