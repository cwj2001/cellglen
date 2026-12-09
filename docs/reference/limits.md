# Project status and limits

CellGlen **v0.1.0** is built for **small engineering teams running 1–N Linux `x86_64` `/dev/kvm` servers** (no Kubernetes, no Nomad, no Terraform). Reproducible **3-binary** Linux `amd64` release archives (~14 MB: `cellglen`, `vmm-helper`, and bundled native pure-Go `cellglen-envd`), an auditable `install.sh` installer, and guided 60-second `sudo cellglen up` bootstrap ship out of the box. A formal availability SLA, security-response SLA, and long-term version support policy are planned for `v1.0`.

Use this page to verify whether v0.1.0 fits your workload. For exact per-method JS & Python SDK verification status, see [compatibility](compatibility.md); for upcoming milestones, see [`ROADMAP.md`](https://github.com/cwj2001/cellglen/blob/main/ROADMAP.md).

## Shipped capabilities (v0.1.0)

| Area | Current capability |
| --- | --- |
| **3-binary architecture & deployment modes** | Unified `cellglen` binary (`up`, `init`, `serve controller|node-agent|gateway`, `template build`, `host setup|policy-apply`, `cluster`, `doctor`, `service`, and sandbox ops), root-owned `vmm-helper`, and bundled native pure-Go `cellglen-envd`. Single-host local mode (`sudo cellglen up --preset python` — embedded SQLite policy store, zero PostgreSQL, zero MinIO) and multi-node cluster mode (`cellglen cluster` — PostgreSQL policy store with tiered `postgresTlsPolicy`, mTLS worker nodes, optional gateway, active-active HA controller replicas via `controller-bundle`, and optional S3 `checkpointStore`). |
| **Secretless credential brokering** | Zero-sidecar, zero-eBPF selective-SNI TLS brokering (`egressBroker` + `cellglen sandbox create --credential`). Auto-wires an in-RAM ephemeral per-sandbox CA via `cellglen-envd`, injects `cg_ph_...` placeholders while real secrets stay in `0600` host files, blocks `SNI!=Host`, cross-route exfiltration (`403`), ungranted SNIs, and 3xx redirects, strips credentials from snapshots with CA rotation/purge on restore, and emits `broker:<route>` audit records ([guide](../guides/credentials.md)). |
| **Isolation & egress** | Jailed Firecracker KVM microVMs (`vmm-helper`), per-slot `nftables` default-deny egress, canonical IP/CIDR + domain/wildcard allowlists via per-slot node DNS proxy, netlink millisecond TTL expiry, cloud metadata & DNS-rebind protection, and privilege-dropped NFLOG + broker audit (`cellglen egress audit`). |
| **SDKs & CLI** | Official E2B JavaScript and Python SDKs (v2, sync & async, including JS & Python PTY) core lifecycle, commands, files, stat/directory ops, directory watch, and egress selectors; `kubectl`-style `cellglen` CLI for bootstrap, host setup, diagnostics, service management, cluster provisioning, and sandbox operations. |
| **Stream revocation & leases** | Extend-only `setTimeout` and explicit-timeout `connect` (`endAt = max(endAt, now + timeout)`). Active HTTP/Connect and brokered streams are bound to the committed journal lease and revoked within **3–15 ms** on expiry, delete, capture, suspension, storage refresh, or integrity fence. |
| **Fast preset templates** | Offline-built, SHA-256 verified Firecracker templates (`cellglen template build --preset base|python|node`, ~20 s build time with opt-in `--with-s3fs`), supporting single-template or multi-template catalogs (up to 32 per node, `cellglen template list`). |
| **Resource quotas** | CPU/RAM admission, optional delegated cgroup v2 `runtimeCPU`, and optional hard per-sandbox ext4 private disk bytes, guest/host inode (`ENOSPC`), and bounded host cache quotas (`nodeResources.disk`, enrolled via `cellglen init --enable-disk-quota`). |
| **Storage** | Zero-MinIO private-disk mode (`defaultStorageMode: "none"` by default) or operator-configured strict-TLS read-only S3 dataset bindings mounted at `/dataset`. |
| **Suspension & checkpoints** | Same-node explicit suspension (`resident` pause, `hibernate`, `remote` hibernate) preserving exact SID/token/lease; Full RAM + private-disk local snapshots and shared S3 sparse zstd checkpoints restoring into new sandbox identities. |
| **Declared application HTTP** | Operator-declared guest HTTP ports (`httpPorts`) over the authenticated data plane with header stripping and capture/restore preservation. |
| **Create intents & operations** | Owner-scoped recoverable create intents (`/v1/create-intents`), read-only diagnostics & bounded Prometheus gauges, and revision-fenced `cellglen node drain`/`ready`/`action`. |

## Current scope limits & planned work

The following are **not** shipped in v0.1.0:

- **Hardware & OS**: Firecracker KVM execution targets **Linux `x86_64` with `/dev/kvm`**. Standard Linux `ext4` works out of the box via sparse copy fallback, while XFS (`reflink=1`) or `btrfs` is recommended for instant zero-copy clones. macOS, Windows, and ARM64 KVM are not supported in v0.1.0.
- **Writable remote workspace volumes (`ST1`, `v0.2.0`)**: S3 read-write, JuiceFS, and POSIX/NFS attached volumes are scheduled for v0.2.0; v0.1.0 supports private ephemeral ext4 disk plus optional read-only S3 `/dataset`.
- **Automated failover & fleet scale (`v0.2.0` / `v1.0`)**: while `cellglen cluster controller-bundle` ships active-active multi-controller setup in v0.1.0, automated failover, readiness probes, automatic execution-node failover, mixed-version rolling upgrades, and optional Kubernetes Helm/DaemonSet packaging are planned for v0.2+.
- **E2B ecosystem extensions (`v0.2+`)**: SDK-native `autoPause` / `betaPause`, traffic-triggered wakeup, browser `getHost` URLs, raw TCP/WebSocket forwarding, signed file URLs, and `@e2b/code-interpreter`.
- **Checkpoints & capacity**: incremental diff checkpoints, shared checkpoint garbage collection, controller-host write-capacity protection, and per-sandbox disk I/O bandwidth limits.
- **Application-layer concerns (out of scope)**: multi-tenant user accounts, billing, tenant IAM, and agent workflow orchestration belong above CellGlen.

## Performance expectations

Single-host engineering observations (such as ~600–690 ms cold template-restore create, ~19–24 ms resident pause/resume, and 3–15 ms stream revocation) were measured on one Linux `/dev/kvm` development host — see [compatibility](compatibility.md#observed-single-host-kvm-receipts). Do not treat single-host observations or future v1.0 scale targets as fleet capacity or SLA guarantees without measuring on your own target hardware.

## Handling timeouts and uncertain outcomes

If a request times out or loses its reply, execution may already have started:

- **Create intent**: poll the saved descriptor (`cellglen sandbox intent-get --descriptor ...`).
- **Ordinary create**: inspect the owning node via `cellglen diagnostics` rather than replaying create.
- **Uncertain cleanup**: preserve the node journal (`stateDir`) and resource ledger (`nodeResources.stateDir`) and follow [owned-resource release](../operations/troubleshooting.md#owned-resource-release-after-an-uncertain-operation). Never delete journal or ledger rows to make an error disappear.
