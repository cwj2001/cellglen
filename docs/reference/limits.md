# Project status and limits

CellGlen targets Linux `x86_64` execution nodes with `/dev/kvm`. Use this page to evaluate workload fit. See [SDK compatibility](compatibility.md) and the [roadmap](https://github.com/cwj2001/cellglen/blob/main/ROADMAP.md) for API coverage and planned work.

## Shipped capabilities (v0.1.0)

| Area | Capability |
| --- | --- |
| Deployment | `cellglen serve controller\|node-agent\|gateway`, `vmm-helper`, and `cellglen-envd`. Single-host bootstrap uses SQLite; a multi-node cluster uses PostgreSQL. |
| Placement and readiness | Placement filters by the requested template and excludes nodes with stale observations. Controller `GET /readyz` distinguishes readiness from admission during a drain; `/healthz` checks process liveness only. |
| Networking and credentials | Default-deny egress, numeric and domain allowlists, a node DNS proxy, and egress audit. `PUT /sandboxes/{id}/network` replaces the running sandbox's policy. Static credential routes use operator-managed files; `/secrets` and `network.rules` support encrypted vault values and host-side header injection. |
| Sandbox lifecycle | Explicit `POST /sandboxes/{id}/pause` (also used by SDK `betaPause`), local and remote hibernation, and management connect that resumes suspended sandboxes without changing identity. Connect without a timeout preserves the existing lease. Data requests never wake a sandbox. |
| Snapshots and restore | Full local snapshots, `POST /sandboxes/{id}/fork`, and S3 checkpoints restore into new sandbox identities. |
| Templates and storage | Build presets ahead of sandbox creation (`cellglen template build --preset base\|python\|node`); configure one template or a node catalog. Sandboxes use a private disk and can optionally mount an operator-configured read-only S3 dataset at `/dataset`. |
| Resource limits | CPU and memory admission, optional cgroup v2 CPU limits, and optional private disk, inode, and host cache quotas. Disk quota enrollment supports XFS, ext4, and tmpfs, not btrfs. |
| Guest data | E2B SDK commands, files, PTY, and directory watch; authenticated HTTP forwarding to operator-declared guest ports. Active data streams are tied to the sandbox lease and revoked on expiry or lifecycle changes such as deletion. |
| Operations | Per-sandbox `GET /sandboxes/{id}/metrics`, bounded diagnostic metrics, recoverable create intents, and revision-checked node drain and ready actions. |

<a id="current-scope-limits--planned-work"></a>

## Current limits and planned work

- **Hosts and reboots:** macOS, Windows, and ARM64 are not execution targets for this release. Reflink support can reduce template copy costs; it is separate from disk quota support. Default provisioning (`cellglen init` and `cellglen cluster node-bundle`) enables `runtimeCPU`, whose persisted boot identity limits automatic state reopening to same-boot daemon restarts rather than host reboots (publish checkpoints before planned reboots; see [restart and restore limits](../operations/backup-and-recovery.md#restore-node-metadata)).
- **Storage:** Writable remote workspace volumes are planned. There is no incremental checkpoint transport or shared checkpoint garbage collection.
- **Failover and fleet operations:** Controller replicas do not provide automated failover orchestration or automatic relocation of sandboxes when an execution node fails. Mixed-version rolling upgrades and Kubernetes packaging are not supported here.
- **E2B extensions:** Automatic pause at timeout (`autoPause`) and traffic-triggered wake-up are not implemented. `getHost` URLs, raw TCP/WebSocket forwarding, signed file URLs, and Code Interpreter are not supported.
- **Capacity:** Controller-host write-capacity protection and per-sandbox disk I/O bandwidth caps are not provided.
- **Application layer:** Accounts, billing, tenant IAM, and workflow orchestration are out of scope.

## Performance expectations

See [benchmarks and sizing](../operations/benchmarks.md) for measured bare-metal, nested-KVM, and multi-node workloads plus host sizing details. Measured baselines are not fleet capacity or latency guarantees; size the deployment with your own workload.

## Handling timeouts and uncertain outcomes

If a request times out or loses its reply, execution may already have started:

- **Create intent:** Poll the saved descriptor with `cellglen sandbox intent-get --descriptor ...`.
- **Ordinary create:** Inspect the original operation with `cellglen diagnostics` rather than replaying create.
- **Uncertain cleanup:** Preserve the node journal (`stateDir`) and resource ledger (`nodeResources.stateDir`) and follow [owned-resource release](../operations/troubleshooting.md#owned-resource-release-after-an-uncertain-operation). Never delete journal or ledger rows to dismiss an error.
