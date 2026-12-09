# CellGlen Roadmap

CellGlen provides self-hosted, E2B-compatible Firecracker microVM sandboxes on plain Linux `/dev/kvm` hosts — with zero Kubernetes, Nomad, or Terraform required. This roadmap tracks shipped capabilities and upcoming milestones; dates and priorities may evolve with community feedback.

## v0.1.0 (Current Release)

A lean, 3-binary self-hosted Firecracker sandbox appliance (`cellglen`, `vmm-helper`, `cellglen-envd`) deployable in 60 seconds on a single Linux server (`sudo cellglen up`) or in 10 minutes as a multi-machine cluster:

- **3-Binary Consolidation & 60-Second Bootstrap** — single unified `cellglen` binary (`up`, `init`, `serve controller|node-agent|gateway`, `template build`, `host setup|policy-apply`, `cluster`, `doctor`, `service`, and sandbox ops), root-owned `vmm-helper`, and bundled pure-Go Apache-2.0 `cellglen-envd` (~14 MB release archive). Zero-PostgreSQL, zero-MinIO single-host bootstrap (`sudo cellglen up --preset base|python|node`) and multi-machine mTLS cluster provisioning (`cellglen cluster init`, `node-bundle`, `gateway-bundle`, `controller-bundle`, `join`, `publish`, `status`, `node-remove`).
- **Transparent Zero-Sidecar Secretless Credential Brokering & Encrypted `/secrets` Vault** — zero-sidecar, zero-eBPF selective-SNI TLS brokering built into CellGlen's per-slot network boundary, supporting both static operator routes (`egressBroker` + `--credential`) and E2B-compatible write-only AES-256-GCM `/secrets` + `network.rules` (`${e2b.secrets.<name>}`) dynamic header injection (`cellglen secret`, `Secret.create/update/fill/destroy`). Terminates TLS only for granted credentialed domains, auto-wires an in-RAM ephemeral per-sandbox CA via `cellglen-envd`, blocks cross-route exfiltration (`403`), SNI/Host mismatches (`403`), ungranted SNIs, and 3xx redirects, keeps worker disks/snapshots/logs secret-free with CA rotation/purge on restore, and records structured `broker:*` + kernel NFLOG audit events.
- **Blast-Radius Guardrails & Live Runtime Network Updates** — jailed Firecracker microVMs (`vmm-helper`), per-slot default-deny `nftables` egress with atomic live `PUT /sandboxes/{id}/network` (`sandbox.updateNetwork()`, `cellglen sandbox network set`, `Generation++` connection severing and NFLOG reattachment), canonical domain & wildcard allowlists via per-slot DNS proxy with cloud-metadata and DNS-rebind protection, privilege-dropped NFLOG audit (`cellglen egress audit`), hard ext4 disk and inode quotas, and millisecond HTTP/Connect stream revocation on expiry or deletion.
- **Fast Presets, Storage & Recovery** — fast ~20-second offline template presets (`--preset base|python|node`, opt-in `--with-s3fs`) and multi-template catalogs (up to 32 per node), zero-MinIO private-disk mode or strict-TLS read-only S3 `/dataset` bindings, millisecond same-node resident pause/resume, local & S3 remote hibernate, full RAM + private-disk snapshots and shared S3 checkpoints, declared application HTTP ports, and owner-scoped create intents.
- **SDKs & 7-Stage Security Demo** — drop-in support for official E2B v2.55.0 JavaScript and Python SDKs (sync & async, including JS & Python PTY, `isRunning()`, `getMetrics()`, `pause()` / `connect()` auto-resume, `createSnapshot()` / `listSnapshots()` / `fork()` / `deleteSnapshot()`, `Template.exists()`, `updateNetwork()`, and `Secret.*`), `kubectl`-style `cellglen` CLI with automatic private handle caching, and a self-contained 7-stage zero-trust & secretless security demo.

## v0.2.0 (Next)

### Flagship Capabilities

- **ST1 Persistent Remote Workspace Volumes** — host-side drivers for S3 read-write, JuiceFS, and operator-mounted POSIX/NFS volumes with managed/external lifecycles, read-only or read-write attachments, host-isolated storage credentials, and automatic reattachment across hibernate/resume and checkpoint restore.

### Platform & Ecosystem Expansion

- **Automated Multi-Controller Failover & Scheduling** — readiness probes, PostgreSQL primary/standby multi-host DSNs, N-controller convergence, template/label-aware multi-node placement, missed-heartbeat exclusion, and automatic execution-node failover (building on v0.1.0's active-active `controller-bundle` setup).
- **Optional Kubernetes Packaging** — Helm chart for controllers and data gateways plus DaemonSet execution-node packaging keeping VM cgroups outside Pod cgroups. Kubernetes remains strictly optional and never enters the per-sandbox hot path.
- **Prometheus Observability & Controller Capacity Protection** — complete Prometheus metrics, alert rules, dashboards, and controller-host write-capacity protection.
- **Incremental Diff Snapshots & Memory Density** — Firecracker dirty-page diff snapshots, incremental checkpoint transport, reference-based shared checkpoint garbage collection, virtio-balloon free-page reporting, and optional KSM density tooling.
- **Online OCI/Dockerfile Template Builder** — isolated microVM template builder service with build status, catalog listing, deletion, and node distribution.
- **Extended E2B APIs** — SDK-native auto-pause and traffic-triggered wake-up, WebSocket/TCP `getHost` forwarding, signed file URLs, and `@e2b/code-interpreter` support.

## v1.0 (Production Scale)

- Bare-metal fleet capacity and endurance admission benchmarks
- Zero-downtime mixed-version rolling upgrades
- Multi-node operator drills and formal version support policy
- Live workspace volume attach/detach

## Scope Boundaries

| Area | CellGlen Position |
| --- | --- |
| **Target deployment** | Small-to-mid engineering teams running 1–N Linux `/dev/kvm` servers who want Firecracker isolation without adopting Kubernetes, Nomad, or Terraform |
| **Default network posture** | Deny by default; host interfaces, RFC1918/loopback ranges, and cloud metadata (`169.254.169.254`, `fd00:ec2::254`) remain blocked unless explicitly permitted by operator `protectedAllow` |
| **Packaging** | Reproducible 3-binary Linux `amd64` release archive (`cellglen`, `vmm-helper`, bundled native `cellglen-envd`), auditable `install.sh`, `cellglen up`, and `systemd` units (`.deb`/`.rpm` and optional Helm charts in v0.2+) |
| **Out of scope** | Business user accounts, billing, tenant IAM, approval workflows, and agent orchestration — these belong in the application layer above CellGlen |
