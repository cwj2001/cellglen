# Templates

A template is the pristine starting point for every sandbox on a node: an ext4 root filesystem plus a Firecracker memory and VM snapshot taken after `envd` is healthy. Creating a sandbox restores that snapshot so the guest starts in well under a second instead of cold-booting Linux.

Operators build templates **offline** with `cellglen template build` (built directly into the unified `cellglen` binary) and configure either a single template (`worker.templateDir` + `templateId`) or a multi-template catalog (`worker.templates[]`, up to 32 validated templates per node). Online API-driven template builds are planned for v0.2+.

## What a template contains

| File | Content |
| --- | --- |
| `rootfs.ext4` | Guest ext4 root filesystem (read-only template copy; each VM gets a reflinked private copy). |
| `snapshot.mem`, `snapshot.state` | Firecracker Full snapshot captured with `envd` healthy and the guest paused. |
| `template.json` | Versioned template manifest pinning geometry (`vcpus`, `memMiB`, `diskSizeMB`), jail drive path, Firecracker/kernel/`cellglen-envd` SHA-256 digests, and SHA-256 + exact byte lengths for all three restore artifacts. |
| `manifest.json` | Optional application launch contract (agent mode vs. application mode). |

At startup, the node validates every configured template before creating runtime caches: Firecracker and kernel digests must match the host binaries, all three restore artifact hashes/sizes must match, `rootfsBytes` must equal `diskSizeMB * 1048576`, and geometry must match `cpuCount` / `memoryMB` / `diskSizeMB`. When `nodeResources.disk` is enrolled, each template's `rootfs.ext4` raw bytes and ext4 superblock inode count are also verified against `maxSandboxDiskBytes` and `maxSandboxInodes`.

> [!NOTE]
> `diskSizeMB` is raw block-device capacity; ext4 metadata and installed packages reduce usable guest space. To enforce hard per-sandbox disk byte, inode, and host cache ceilings, enroll `nodeResources.disk` (enabled via `cellglen init --enable-disk-quota`).

## Build a template

Build templates on an authorized Linux `x86_64` host with `/dev/kvm`, **Docker or Podman** (auto-detected offline to assemble the rootfs—neither is a runtime dependency), and `/etc/cellglen/vmm-helper.json` configured via `cellglen host setup`. Standard Linux `ext4` works via sparse copy (`cp --reflink=auto --sparse=always`); XFS (`reflink=1`) or `btrfs` is recommended for instant CoW clones.

Run `cellglen template build` as the helper configuration's `nodeUID` (or let `sudo cellglen up --user "$USER" --preset python` build and configure your first template automatically). It auto-detects the bundled native pure-Go `cellglen-envd` binary (`/usr/local/share/cellglen/envd` or `/opt/cellglen/envd`), verifies all template artifact digests, and ships three fast **~20-second presets** (`--preset base|python|node`) plus custom OCI `--image` builds:

| Preset | Base image | Typical use |
| --- | --- | --- |
| `base` | `alpine:3.23` | Minimal shell, `curl`, and fast utility sandboxes |
| `python` | `python:3.12-alpine` | Python AI agent code execution and API scripts |
| `node` | `node:22-alpine` | JavaScript / TypeScript execution and tooling |

By default, `s3fs-fuse` compilation is skipped so presets build in ~20 seconds. Pass **`--with-s3fs`** only for templates that will mount read-only S3 `/dataset` bindings.

```sh
# Fast built-in presets (~20s each; --id defaults to the preset name)
cellglen template build --preset base   --out "$HOME/cellglen-local/templates/base"
cellglen template build --preset python --out "$HOME/cellglen-local/templates/python" --vcpus 2 --memory 1024
cellglen template build --preset node   --out "$HOME/cellglen-local/templates/node"   --with-s3fs

# Custom Docker/OCI base image (mutually exclusive with --preset)
cellglen template build \
  --id ubuntu-dev \
  --image ubuntu:24.04 \
  --out "$HOME/cellglen-local/templates/ubuntu-dev" \
  --vcpus 2 --memory 1024 --disk-size-mib 2048
```

Pass `--dry-run` to preview the exact build plan, or `--envd /path/to/envd` if you built `cellglen-envd` from source instead of installing the release archive. Templates must remain **credential-free**—never bake API keys, SSH keys, or S3 secrets into the recipe.

> [!IMPORTANT]
> Beyond `sudo -n` for `vmm-helper`, standalone `cellglen template build` invokes `sudo -n docker` (or `podman`), `sudo -n tar`, `sudo -n mkfs.ext4`, and `sudo -n rm` when assembling a fresh rootfs offline (unless `--rootfs` is supplied or run via `sudo cellglen up`, which builds the rootfs directly as root and drops to the service user for snapshot capture). Keep these build privileges on an isolated template-build host; production runtime nodes need `NOPASSWD` sudo **only** for `vmm-helper`.

<details>
<summary>Complete cellglen template build flags</summary>

| Flag | Meaning |
| --- | --- |
| `--out` | New output directory (required; must not already contain `template.json`). |
| `--preset` | Built-in preset: `base` (`alpine:3.23`), `python` (`python:3.12-alpine`), or `node` (`node:22-alpine`). Conflicts with `--image`. |
| `--image` | Custom base Docker/OCI image (conflicts with `--preset`). |
| `--id` | Logical template identifier (defaults to preset name, or `base`). |
| `--with-s3fs` | Compile and install `s3fs-fuse` inside the guest for S3 `/dataset` bindings (default: off). |
| `--helper`, `--envd` | Absolute paths of root-owned `vmm-helper` and native guest `cellglen-envd` (auto-detected). |
| `--rootfs` | Optional prebuilt ext4 rootfs image (skips container/mkfs build; captures VM snapshot only). |
| `--slot`, `--port` | Unused temporary helper network slot (`1..32767`, default `1`) and localhost envd port (default `49990`). |
| `--vcpus`, `--memory`, `--disk-size-mib` | Exact geometry; node config must match (defaults: `1`, `512`, `1024`). |
| `--source` | Guest recipe directory (`Dockerfile` + `init.sh`, auto-detected from `/usr/local/share/cellglen/fc-template` or `scripts/fc-template`). |

</details>

To customize packages, edit the recipe `Dockerfile` (or pass `--image`) and build into a **new** output directory—never modify a live template directory in place. Update the node configuration to point at the new directory and restart the node.

## Multiple templates on one node

One node (or single-host `cellglen serve controller`) can serve up to **32** validated templates sharing the same pinned Firecracker binary, kernel, `vmm-helper`, `worker.home`, and `nodeResources` pool:

```json
{
  "templateId": "base",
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
        "id": "python-312",
        "dir": "/srv/cellglen/templates/python-312",
        "cpuCount": 2,
        "memoryMB": 1024,
        "diskSizeMB": 2048
      }
    ]
  }
}
```

- **Mutually exclusive**: configure either `worker.templateDir` (single-template) or `worker.templates[]` (multi-template), not both.
- **Default template**: in multi-template mode, `templateId` is optional. When set, it names the default template used if a create request omits `templateID` (and must appear in `worker.templates` with matching baseline geometry). When empty, every create must pass `templateID` explicitly.
- **Discovery and placement**: list observed cluster templates with `cellglen template list` (`GET /v1/templates`). Placement selects only eligible nodes holding the requested template, returning `404` when all nodes are observed and none carries it, or `503` when availability/capacity is unavailable.
- **Content-addressed cache**: nodes materialize validated templates atomically into `worker.home/snapshots/template-<canonical-identity>`. Incomplete or corrupt entries refuse startup—stop the node, remove only the identified corrupt pristine cache entry, and restart to rematerialize. Never remove tenant snapshots or mutate a live cache.

## Agent mode vs. application mode

Without `manifest.json`, a template runs in **agent mode**: `envd` is ready for commands, files, PTY, and watch, and nothing else launches automatically.

To launch an application inside the guest on sandbox creation, include `manifest.json` in the template directory:

```json
{
  "launch": {
    "mode": "application",
    "command": ["/usr/local/bin/app", "--port", "8080"],
    "user": "user",
    "workingDir": "/home/user",
    "readiness": { "kind": "http", "port": 8080, "path": "/healthz", "timeoutSeconds": 30 }
  }
}
```

| Field | Rule |
| --- | --- |
| `mode` | `agent` (no other fields) or `application`. |
| `command` | Non-empty argv array (invoke a shell explicitly if shell syntax is needed). |
| `user`, `workingDir` | Guest user (`name` or `name:group`) and absolute working directory. |
| `readiness` | Required in application mode: `http` (`port` + `path`, 2xx on guest loopback) or `command` (argv exits `0`). `timeoutSeconds`: `1..120`. |

Create returns only after the readiness probe succeeds. To expose the running HTTP service over CellGlen's authenticated data plane, declare its guest port in `httpPorts` and see [Declared application HTTP](application-http.md).

## Source contract

- Template validation: [`internal/worker/fc_driver.go`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/fc_driver.go) (`NewFirecracker`)
- Launch contract: [`internal/imagespec`](https://github.com/cwj2001/cellglen/tree/main/internal/imagespec) and [`internal/worker/application.go`](https://github.com/cwj2001/cellglen/blob/main/internal/worker/application.go)
- Builder & CLI: [`internal/fctemplate`](https://github.com/cwj2001/cellglen/tree/main/internal/fctemplate), [`scripts/fc-template`](https://github.com/cwj2001/cellglen/tree/main/scripts/fc-template), [`internal/cli/template.go`](https://github.com/cwj2001/cellglen/blob/main/internal/cli/template.go)
