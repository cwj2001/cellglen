# CellGlen roadmap

<a id="v010-current-release"></a>

## v0.1.0 baseline

CellGlen v0.1.0 provides Linux Firecracker sandboxes with SQLite single-host and PostgreSQL multi-node deployments, optional standalone data gateways, E2B `2.55.0` SDK compatibility, default-deny `nftables` egress with host-side credential brokering, local/S3 checkpoints, and Day-2 CLI operations. See [project status and limits](docs/reference/limits.md) and the [CLI reference](docs/reference/cli.md) for the complete shipped scope.

<a id="v020-next"></a>

## v0.2.0 plans

- Reduce per-sandbox helper memory overhead and improve cold-start creation throughput at high density.
- Sparse compressed diff hibernation, incremental snapshots and checkpoint transport, and shared checkpoint garbage collection.
- Online OCI/Dockerfile template builds and template distribution across cluster nodes.
- Writable remote workspace volumes backed by object or operator-managed network storage, with reattachment after resume or restore.
- Automated controller failover, PostgreSQL failover integration, label-based placement constraints, and execution-node failover.
- Optional Kubernetes packaging for controllers, data gateways, and execution nodes.
- Broader Prometheus coverage, alerting, and controller-host write-capacity protection.
- Automatic pause at lease expiry, traffic-triggered wake-up, `getHost` forwarding (including WebSocket/TCP), signed file URLs, and Code Interpreter support.

<a id="v10-production-scale"></a>

## v1.0 goals

- Large-fleet (>10-node) capacity and endurance benchmarks building on the v0.1.0 harnesses.
- Mixed-version rolling upgrades and a formal version support policy.
- Broader multi-node qualification and live workspace volume attach/detach.
