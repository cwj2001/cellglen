<p align="center">
  <a href="#gh-light-mode-only"><img src="docs/public/readme/hero-light.svg#gh-light-mode-only" width="100%" alt="CellGlen: Self-hosted E2B-compatible Firecracker sandboxes on Linux"></a>
  <a href="#gh-dark-mode-only"><img src="docs/public/readme/hero-dark.svg#gh-dark-mode-only" width="100%" alt="CellGlen: Self-hosted E2B-compatible Firecracker sandboxes on Linux"></a>
</p>

CellGlen runs Firecracker microVM sandboxes on Linux hosts with `/dev/kvm`. Use the `cellglen` CLI, the HTTP API, or the official E2B JavaScript and Python SDKs at version `2.55.0` to create sandboxes, run commands, and exchange files.

[Install](docs/getting-started/installation.md) · [Cluster setup](docs/getting-started/cluster.md) · [Benchmarks](docs/operations/benchmarks.md) · [Documentation](docs/index.md) · [Roadmap](ROADMAP.md)

## Why CellGlen

- **Zero Kubernetes, zero hot sandbox table:** Run the controller and execution node on one host with SQLite, or scale out with PostgreSQL (cold rosters, policy, and encrypted secrets only—zero live sandbox rows) and an optional route-tagged `data-gateway`.
- **Zero per-sandbox sidecars:** Workload egress is denied by default in kernel `nftables`. Operators set a node ceiling; applications request narrower policies and host-side TLS credential brokering (real API keys never enter guest env vars or startup config).
- **Lifecycle and recovery:** Pause or hibernate a sandbox and resume it on its owning node with the same ID. Restore a full local snapshot or S3 checkpoint into a new sandbox identity.

## Measured limits (v0.1.0)

| Metric | Measured result | Environment |
| --- | --- | --- |
| **Active density (`32 MiB` dirty RAM/VM)** | **`4,989` live VMs** (`94.7%` RAM, `0` OOM); `429` VMs single-node / `1,251` on 2 workers | 104c / 376.3 GiB bare metal; 16c / 31.1 GiB & 48c / 93.1 GiB nested KVM |
| **Idle / light density** | **`1,000` live VMs** (`4,838 MiB` free, `0` OOM); `1,981` on 2 workers; **`1,500` recorded (`1,908` live)** past nested cliff | 16c / 31.1 GiB & 48c / 93.1 GiB nested KVM; 104c / 376.3 GiB bare metal |
| **Snapshot restore & cold-start burst** | **`P50 206.2 ms`** (`min 196.1 ms`; retest `210.9 ms`), **`28.07 creates/s`** peak (`128/128` zero `503`s) | 104c bare metal (loopback, `probe_interfaces=false`) |
| **Data-plane concurrency (500 live VMs)** | **`2,592.4 ops/s`** `exec`, **`1,163.6 rt/s` (`145.5 MiB/s`)** `64 KiB` file RT (`0.0%` err at `2,048` conc.) | 104c bare metal (`maxConcurrentGuestRequests=4096`) |
| **Multi-tier suspend at 90% ceiling (`4,490` active VMs)** | Resident `pause`/`resume` `100%` pass (`1 → 256` waves + `3×64` cycles); `hibernate` reclaimed `4.29 GiB` & burst `63/63` VMs; `4,490/4,490` teardown in **`131.98 s`** (`0` residue) | 104c / 376.3 GiB bare metal |
| **24h endurance & crash recovery** | **`461,892` creates**, `627,891` brokered HTTPS requests (`0` HTTP `500`s, flat `113–119 MiB` RSS); `300`-VM `SIGKILL` recovery in **`21.2 s`** (`0` residue) | 16c / 31.1 GiB no-swap nested KVM |
| **Zero-K8s HA chaos (4 ctrl + 2 gw + PG16 + ~400 VMs)** | **`564,416` gateway execs** (`0` HTTP `500`s); **`0` gateway errors** across `45 s` all-controller blackout & `35 s` PG16 crash (`82–86 ms` self-heal), **`0` live sandbox rows in PostgreSQL** | 2-host nested KVM (plus 3-host `740.7 ops/s` scaling & live `--force-offline`) |

Full tables, hardware details, and observed bottlenecks (synchronous `rtnl_lock` cold-start networking and `7–11 MiB/VM` helper overhead targeted for `v0.2`) live in [benchmarks and sizing](docs/operations/benchmarks.md); repeatable harnesses live in [`validation/benchmarks/`](validation/benchmarks/README.md). Measurements are not fleet capacity or latency guarantees.

## Single-host quickstart

Use an `x86_64` Linux host with `/dev/kvm`, `systemd`, the `ip` utility (`iproute2` on Ubuntu, `iproute` on RHEL-family hosts), and `nftables` with `destroy` support. Building a preset requires Docker or Podman and access to the base image and package repositories. Use ext4 or XFS for disk quotas; btrfs supports reflinks but not quota enrollment. The prebuilt `v0.1.0` archive targets `glibc 2.34+` (Rocky Linux 9 / RHEL 9, Ubuntu 22.04/24.04, Debian 12); for older `glibc`, see [Build from source](docs/getting-started/installation.md#build-from-source) (the same host tools are required).

Run this block as an administrator. Set `SERVICE_USER` to the dedicated non-root account with `/dev/kvm` access. Bootstrap builds the guest root filesystem as root and runs template capture as the service user. At runtime, that account needs only the exact-path `vmm-helper` sudo rule. See [project status and limits](docs/reference/limits.md) for the v0.1.0 release scope.

```sh
(
  : "${SERVICE_USER:?Set the dedicated CellGlen service account}"
  curl -fsSLO https://github.com/cwj2001/cellglen/releases/download/v0.1.0/cellglen-v0.1.0-linux-amd64.tar.gz &&
  curl -fsSLO https://github.com/cwj2001/cellglen/releases/download/v0.1.0/SHA256SUMS &&
  sha256sum -c SHA256SUMS &&
  tar -xzf cellglen-v0.1.0-linux-amd64.tar.gz &&
  sudo bash cellglen-v0.1.0-linux-amd64/scripts/install.sh --prefix /usr/local &&
  cellglen up --user "$SERVICE_USER" --dry-run --preset python &&
  sudo cellglen up --user "$SERVICE_USER" --preset python &&
  cellglen service status --name local
)
```

As the service user, run `cellglen template list` to confirm that `python` is available. To serve multiple templates, use the [manual setup](docs/getting-started/installation.md#guided-bootstrap) and configure the [catalog](docs/guides/templates.md#multiple-templates-on-one-node) before the first start. Changing the catalog of an initialized node requires a drained replacement or fresh provisioning; restarting with an edited catalog will not work.

## Where to run CellGlen

| Environment | What to check |
| --- | --- |
| Hetzner Dedicated Bare Metal | `AX` and `EX` dedicated servers can run Linux KVM. Hetzner Cloud `CX` and `CPX` VMs do not support nested virtualization; see the [Cloud FAQ](https://docs.hetzner.com/cloud/servers/faq/). |
| Google Compute Engine | Enable nested virtualization on a supported Intel machine series. Check the [Compute Engine restrictions](https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview#restrictions) for supported series and exceptions. |
| Other providers or local Linux | Use an `x86_64` bare-metal host or a VM with provider-supported nested KVM. Verify the service user can access `/dev/kvm`. |

## Use with official E2B SDKs

Set `CELLGLEN_API_URL` to your deployment's trusted HTTPS management origin and `CELLGLEN_API_KEY` to its issued key. Set `CELLGLEN_SANDBOX_URL` if the data gateway has a separate trusted origin. Trust the deployment CA on the client: for a private CA set `NODE_EXTRA_CA_CERTS` before starting Node.js, or `SSL_CERT_FILE` and `SSL_CERT_DIR=""` for the Python example. Both snippets use the `python` template from the bootstrap and need no outbound guest access.

### Python (`pip install e2b==2.55.0`, Python 3.11+)

```python
import os
import re
from urllib.parse import urlsplit

os.environ["E2B_CONNECTION_RETRIES"] = "0"

from e2b import E2B

def https_origin(value):
    if not re.fullmatch(r"https://[^\s/?#@\\]+/?", value):
        raise ValueError("Use a trusted CellGlen HTTPS origin")
    url = urlsplit(value)
    if not url.hostname or url.port == 0:
        raise ValueError("Use a trusted CellGlen HTTPS origin")
    return f"https://{url.netloc}"

api_url = os.environ.get("CELLGLEN_API_URL", "")
api_key = os.environ.get("CELLGLEN_API_KEY", "")
if not api_url.strip() or not api_key.strip():
    raise ValueError("Set CELLGLEN_API_URL and CELLGLEN_API_KEY")
api_url = https_origin(api_url)
sandbox_url = https_origin(os.environ.get("CELLGLEN_SANDBOX_URL", "").strip() or api_url)

client = E2B(
    api_url=api_url,
    sandbox_url=sandbox_url,
    api_key=api_key,
    debug=False,
    retries=0,
)
sandbox = client.Sandbox.create(template="python", timeout=300, retries=0)
try:
    print(sandbox.commands.run("printf 'Hello from CellGlen\\n'").stdout, end="")
finally:
    client.Sandbox.kill(sandbox.sandbox_id)
```

### JavaScript and TypeScript (`npm install e2b@2.55.0`, Node.js 22+)

```js
import { E2B } from 'e2b'

function httpsOrigin(value) {
  if (!/^https:\/\/[^\s/?#@\\]+\/?$/.test(value)) {
    throw new Error('Use a trusted CellGlen HTTPS origin')
  }
  return new URL(value).origin
}

const { CELLGLEN_API_URL, CELLGLEN_API_KEY: apiKey } = process.env
if (!CELLGLEN_API_URL?.trim() || !apiKey?.trim()) {
  throw new Error('Set CELLGLEN_API_URL and CELLGLEN_API_KEY')
}
const apiUrl = httpsOrigin(CELLGLEN_API_URL)
const sandboxUrl = httpsOrigin(process.env.CELLGLEN_SANDBOX_URL?.trim() || apiUrl)

const client = new E2B({ apiUrl, sandboxUrl, apiKey, debug: false, retries: 0 })
const sandbox = await client.Sandbox.create('python', { timeoutMs: 300_000, retries: 0 })
try {
  console.log((await sandbox.commands.run("printf 'Hello from CellGlen\\n'")).stdout.trimEnd())
} finally {
  await client.Sandbox.kill(sandbox.sandboxId)
}
```

See the runnable clients ([Python sync](docs/examples/first-sandbox.py), [Python async](docs/examples/first-sandbox-async.py), [JavaScript](docs/examples/first-sandbox.mjs)) and [SDK compatibility](docs/reference/compatibility.md). Do not replay a create request after a lost reply; follow [uncertain-outcome recovery](docs/reference/limits.md#handling-timeouts-and-uncertain-outcomes).

## Brokered API credentials

Applications can store values in the write-only `/secrets` vault and reference them from `network.rules`. Operators can also configure named routes backed by private host `secretFile` files. Neither mode grants unrestricted guest egress: configure the execution node's ceiling before running network examples, and configure the named route before using `--credential`. See [credential brokering](docs/guides/credentials.md) and [egress policy](docs/guides/egress.md).

The broker injects upstream credentials on the execution host and does not insert vault values into guest configuration or snapshot metadata. An upstream response can still return an injected value to the guest, where it may be captured in RAM, files, or snapshots. Protect all captures as sensitive material. The broker returns upstream redirects to the guest rather than following them with credentials.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/readme-architecture-dark.svg">
    <img src="docs/diagrams/readme-architecture-light.svg" width="480" alt="The controller uses SQLite or PostgreSQL for policy and routes management requests to the execution node. Sandbox I/O reaches that node through the controller proxy or an optional data gateway. Execution nodes run Firecracker microVMs and own guest execution and recovery state.">
  </picture>
</p>

The controller handles management requests and routes them to an embedded or remote execution node. Commands and files reach the owning node through the controller or a separate data gateway. The node runs Firecracker through `vmm-helper` and tracks sandbox lifetimes and resource usage. Inside each guest, `cellglen-envd` serves commands and files. CellGlen does not manage application accounts, billing, tenant IAM, or agent orchestration.

## Further reading

- [Architecture](docs/concepts/architecture.md), [CLI reference](docs/reference/cli.md), and [HTTP API](docs/reference/api.md)
- [Isolation and credential-brokering demo](examples/zero-trust-demo/README.md) and [benchmarks and sizing](docs/operations/benchmarks.md)
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
