# CellGlen roadmap

## v0.1.0 baseline

The v0.1.0 release provides Linux Firecracker sandboxes, single-host SQLite and PostgreSQL-backed cluster deployments, controller `/readyz`, shared vault keys across controller replicas, cluster maintenance commands (`renew-certs`, `rotate-api-key`, `join --update`, `node-remove --force-offline`), and placement that filters by template availability and node lease freshness. The E2B-compatible API includes explicit pause (`betaPause` is an SDK alias), management connect with resume, snapshots, fork, per-sandbox metrics, an encrypted `/secrets` vault, and running-sandbox network updates. See [project status](docs/reference/limits.md) and the [CLI reference](docs/reference/cli.md) for the full v0.1.0 scope.

The broker injects upstream credentials on the execution host and does not insert vault values into guest configuration or snapshot metadata. An upstream response can still return an injected value to the guest, where it may be captured in RAM, files, or snapshots. Protect all captures as sensitive material.

<a id="v010-current-release"></a>

<a id="v020-next"></a>

## v0.2.0 plans

- Writable remote workspace volumes backed by S3, JuiceFS, or operator-managed POSIX/NFS storage, with reattachment after resume or restore.
- Automated controller failover, PostgreSQL failover configuration, label-based placement constraints, and execution-node failover. Template filtering and stale-lease exclusion already exist.
- Optional Kubernetes packaging for controllers, data gateways, and execution nodes.
- Broader Prometheus coverage, alerting, and controller-host write-capacity protection. Per-sandbox metrics and bounded node diagnostics already exist.
- Incremental snapshots and checkpoint transport, shared checkpoint garbage collection, and memory-density improvements.
- An online OCI/Dockerfile template builder and template distribution across nodes.
- Automatic pause at lease expiry, traffic-triggered wake-up, `getHost` forwarding including WebSocket/TCP, signed file URLs, and Code Interpreter support.

<a id="v10-production-scale"></a>

## v1.0 goals

- Fleet capacity and endurance benchmarks, with reproducible workloads.
- Mixed-version rolling upgrades and a formal version support policy.
- Multi-node operational tests and live workspace volume attach/detach.

## Scope boundaries

CellGlen manages sandbox infrastructure. User accounts, billing, tenant IAM, and workflow orchestration belong in the application layer.
