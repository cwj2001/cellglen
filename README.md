<p align="center">
  <a href="#gh-light-mode-only"><img src="docs/public/readme/hero-light.svg#gh-light-mode-only" width="100%" alt="CellGlen: Self-hosted E2B-compatible Firecracker sandboxes on Linux"></a>
  <a href="#gh-dark-mode-only"><img src="docs/public/readme/hero-dark.svg#gh-dark-mode-only" width="100%" alt="CellGlen: Self-hosted E2B-compatible Firecracker sandboxes on Linux"></a>
</p>

<p align="center">
  <a href="docs/reference/limits.md"><img src="docs/public/readme/stage.svg" width="118" height="22" alt="Release: v0.1.0"></a>
  <a href="docs/concepts/architecture.md"><img src="docs/public/readme/isolation-badge.svg" width="137" height="22" alt="Isolation: MicroVM"></a>
  <a href="docs/reference/compatibility.md"><img src="docs/public/readme/sdk-badge.svg" width="176" height="22" alt="SDKs: E2B JS &amp; Python v2"></a>
  <a href="docs/guides/checkpoints.md"><img src="docs/public/readme/recovery-badge.svg" width="161" height="22" alt="Recovery: Checkpoint"></a>
</p>

<p align="center">
  <strong>Self-hosted, E2B-compatible Firecracker sandboxes on plain Linux — no Kubernetes, no Nomad, no Terraform. Run AI agents with zero-sidecar secretless API access where real API keys never enter the VM.</strong>
</p>

<p align="center">
  <a href="docs/getting-started/installation.md"><strong>Quickstart</strong></a> ·
  <a href="docs/guides/credentials.md"><strong>Secretless Credentials</strong></a> ·
  <a href="docs/getting-started/cluster.md">Multi-Node Cluster</a> ·
  <a href="examples/zero-trust-demo/README.md">7-Stage Security Demo</a> ·
  <a href="docs/reference/cli.md">CLI Reference</a> ·
  <a href="docs/operations/benchmarks.md">Benchmarks</a> ·
  <a href="docs/index.md">Docs</a> ·
  <a href="ROADMAP.md">Roadmap</a>
</p>

## Why CellGlen

- **3 clean binaries (~14 MB release archive)** — `cellglen` (CLI + `serve controller|node-agent|gateway` + `up` + `template build` + `host`), root-owned `vmm-helper`, and bundled pure-Go guest `cellglen-envd`. Deploy on 1–N Linux `x86_64` `/dev/kvm` servers with zero Kubernetes, Nomad, or Terraform.
- **60-second single-host bootstrap** — `sudo cellglen up --user "$USER" --preset python` fetches verified Firecracker + guest kernel, generates TLS PKI and local SQLite config (zero PostgreSQL, zero MinIO), provisions the host jail, builds a fast `--preset base|python|node` template in ~20 seconds (opt-in `--with-s3fs`), and starts `systemd`.
- **Zero-sidecar secretless credential brokering** — selective-SNI TLS brokering built into each slot's network boundary supports both E2B's online write-only `/secrets` vault (`Secret.create` / `Secret.fill` + `network.rules`) and operator `0600` `secretFile` routes (`--credential`). Real API keys stay encrypted at rest or in `0600` host files, live in host RAM only while a sandbox runs, and never enter guest RAM, disks, or snapshots.
- **Hardware microVMs + blast-radius guardrails** — jailed Firecracker KVM microVMs, per-slot default-deny `nftables` + node DNS proxy (cloud-metadata and DNS-rebind protection), atomic runtime egress updates (`PUT /sandboxes/{id}/network`), hard ext4 disk/inode quotas, millisecond HTTP stream cutoff on delete/expiry, millisecond resident pause/resume, snapshots/fork, S3 checkpoints, and forensic audit logs.
- **Drop-in E2B SDKs + `kubectl`-style CLI** — connect unmodified official **E2B JavaScript and Python SDKs (v2.55+, sync & async)** — including `isRunning()`, `pause()`/`connect()` auto-resume, `createSnapshot()`/`fork()`, `getMetrics()`, `Template.exists()`, `updateNetwork()`, and `Secret.*` — alongside `cellglen`.

## Quickstart (60-Second Single-Host)

Requires a Linux `x86_64` `/dev/kvm` host with `nftables` (works out of the box on standard `ext4`; XFS `reflink=1` or `btrfs` is recommended for instant CoW clones). Prebuilt binaries target **Ubuntu 24.04+ (glibc 2.39+)**; on older distros, see [Build from source](docs/getting-started/installation.md#build-from-source).

```sh
# 1. Download, verify, and install the 3-binary release archive (~14 MB)
curl -fsSLO https://github.com/cwj2001/cellglen/releases/download/v0.1.0/cellglen-v0.1.0-linux-amd64.tar.gz
curl -fsSLO https://github.com/cwj2001/cellglen/releases/download/v0.1.0/SHA256SUMS
sha256sum -c SHA256SUMS && tar -xzf cellglen-v0.1.0-linux-amd64.tar.gz
sudo bash cellglen-v0.1.0-linux-amd64/scripts/install.sh --prefix /usr/local

# 2. Preview, then run the 6-step idempotent single-host bootstrap (base | python | node)
cellglen up --dry-run
sudo cellglen up --user "$USER" --preset python
cellglen service status && cellglen template list
```

Need extra templates later? Build fast ~20-second presets anytime with `cellglen template build --preset node --out "$HOME/cellglen-local/templates/node"` (add `--with-s3fs` only when mounting read-only S3 `/dataset` bindings). Scaling across servers? Follow the [Multi-Machine Cluster Guide](docs/getting-started/cluster.md).

## Secretless API Access (Real Keys Never Enter the VM)

Use **E2B's online write-only `/secrets` vault + `network.rules`** (encrypted with AES-256-GCM at rest, injected into host RAM only, rotatable mid-flight via `updateNetwork`) **or** operator-pinned `0600` `secretFile` routes (`--credential`). In both modes, `cellglen-envd` automatically wires an in-RAM ephemeral CA and selective-SNI brokering runs directly on the slot boundary—no sidecar containers, no eBPF, no code changes:

```sh
# Option 1: Online write-only secret vault + runtime network rules (E2B v2.55+ compatible)
printf '%s' "$OPENAI_KEY" | cellglen secret create openai --value-stdin
SID=$(cellglen -o json sandbox create --storage-mode none | jq -r '.data.sandboxID')
cellglen sandbox network set "$SID" \
  --allow-out api.openai.com \
  --rule 'api.openai.com:Authorization=Bearer ${e2b.secrets.openai}'
cellglen exec run "$SID" -- curl -fsS https://api.openai.com/v1/models   # real key injected on host

# Option 2: Operator-pinned 0600 secretFile route with per-sandbox cg_ph_... placeholder
SID=$(cellglen -o json sandbox create --storage-mode none --credential openai | jq -r '.data.sandboxID')
cellglen exec run "$SID" -- sh -c 'echo "$OPENAI_API_KEY"'               # prints cg_ph_... (zero real secret bytes)
cellglen egress audit "$SID"                                             # structured broker allow/deny trail
```

Cross-route placeholder exfiltration (`403`), SNI/Host mismatches (`403`), ungranted SNIs (TLS abort), and 3xx credential redirects are blocked at the host boundary. Snapshots capture zero secrets, and restore rotates or purges ephemeral CAs. See the [Secretless Credential Brokering Guide](docs/guides/credentials.md).

## Where to Run `/dev/kvm` in 2 Minutes

| Environment | Instance / Setup | Notes |
| --- | --- | --- |
| **Hetzner Cloud / Bare Metal** | CX / CPX / AX / EX dedicated or KVM cloud | Dedicated bare-metal or KVM servers with `/dev/kvm` out of the box |
| **AWS EC2** | `c7i.metal-*`, `m7i.metal-*`, `i4i.metal` | Any `.metal` instance exposes bare-metal `/dev/kvm` |
| **Google Cloud (GCP)** | Compute Engine with `--enable-nested-virtualization` | Intel Haswell+ / AMD Milan+ custom image with nested KVM license |
| **Microsoft Azure** | `Dv5` / `Ev5` / `Fsv2` series | Nested virtualization enabled on Linux VMs |
| **Local Linux** | Bare-metal workstation or homelab server | Check `ls -l /dev/kvm`; add service user to the `kvm` group |

## Use with Official E2B SDKs

### Python (`pip install e2b`, Python 3.11+)

```python
import os
os.environ.setdefault("E2B_CONNECTION_RETRIES", "0")

from e2b import E2B

client = E2B(
    api_url=os.environ["CELLGLEN_API_URL"],
    sandbox_url=os.environ.get("CELLGLEN_SANDBOX_URL", os.environ["CELLGLEN_API_URL"]),
    api_key=os.environ["CELLGLEN_API_KEY"],
    retries=0,
)
sandbox = client.Sandbox.create(
    template="python", timeout=300,
    network={"allow_public_traffic": False, "allow_out": ["api.example.com"]},
    retries=0,
)
try:
    print(sandbox.commands.run("python3 -c 'print(\"Hello from CellGlen\")'").stdout)
finally:
    client.Sandbox.kill(sandbox.sandbox_id)
```

### JavaScript / TypeScript (`npm install e2b`, Node.js 20+)

```js
import { E2B } from "e2b"

const client = new E2B({
  apiUrl: process.env.CELLGLEN_API_URL,
  sandboxUrl: process.env.CELLGLEN_SANDBOX_URL || process.env.CELLGLEN_API_URL,
  apiKey: process.env.CELLGLEN_API_KEY,
  retries: 0,
})
const sandbox = await client.Sandbox.create("python", { timeoutMs: 300_000, retries: 0 })
try {
  console.log((await sandbox.commands.run("printf 'Hello from CellGlen\\n'; id -u")).stdout)
} finally {
  await client.Sandbox.kill(sandbox.sandboxId)
}
```

See the runnable clients ([Python sync](docs/examples/first-sandbox.py), [Python async](docs/examples/first-sandbox-async.py), [JavaScript](docs/examples/first-sandbox.mjs)) and the [E2B SDK Compatibility Matrix](docs/reference/compatibility.md).

## How It Works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/readme-architecture-dark.svg">
    <img src="docs/diagrams/readme-architecture-light.svg" width="480" alt="Management requests go from the application through cellglen serve controller to the execution node; sandbox data uses the controller proxy or optional gateway to reach that same node. Nodes own Firecracker MicroVM execution, journals, credential brokering, and physical resource ledgers.">
  </picture>
</p>

- **Execution belongs to the node** — each execution node owns its jailed Firecracker microVMs (`vmm-helper`), local SQLite execution journal, physical CPU/RAM/disk/inode ledger, per-slot DNS proxy, selective-SNI credential broker, and egress audit collector.
- **3 binaries, single host to cluster** — run `cellglen serve controller` solo with an embedded SQLite policy store on one host, then grow to PostgreSQL, role-mTLS `cellglen serve node-agent` workers, standalone `cellglen serve gateway` relays, and S3 checkpoints using the same 3 binaries and SDKs.
- **Focused infrastructure boundary** — CellGlen owns microVMs, processes, files, declared HTTP ports, egress/credential policy, and checkpoints; user accounts, billing, tenant IAM, and agent orchestration belong in your application layer.

## 7-Stage Security Demo, Documentation & License

- **2-Minute Zero-Trust & Secretless Demo** — run the 7-stage live attack-defense gauntlet (metadata/rebind block, DNS bypass block, disk/inode `ENOSPC`, millisecond stream cutoff, pause/resume, NFLOG audit, and secretless credential brokering + anti-exfiltration) in [`examples/zero-trust-demo/`](examples/zero-trust-demo/README.md).
- **Documentation** — browse the [full documentation](docs/index.md), [Secretless Credentials](docs/guides/credentials.md), [Architecture](docs/concepts/architecture.md), [CLI Reference](docs/reference/cli.md), [HTTP API](docs/reference/api.md), [Egress Policy](docs/guides/egress.md), [Contributing](CONTRIBUTING.md), and [Security Policy](SECURITY.md). See the [verified v0.1.0 benchmarks](docs/operations/benchmarks.md) for single-node density, concurrency, and soak results.

CellGlen is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for copyright and attribution details.
