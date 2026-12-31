---
layout: home
title: CellGlen documentation
description: Deploy, operate, and integrate CellGlen v0.9.3 Firecracker sandboxes on Linux.
---

<CellGlenHome />

<div class="cg-directory">

## New in v0.9.3

- [Single-sandbox `runtimeCPU` custody isolation & storage hardening](operations/upgrades.md#upgrading-from-v0-9-2-to-v0-9-3) preventing node-wide lockouts, closing S3 Checkpoint GC `archives/`/`specs/` races, and adding `16`-slot parallel `vmm-helper` orphan sweeping (`3.15×–3.67×` faster).
- [High-density `MemBackendHybrid` & S3 batch volume deletes](operations/benchmarks.md#v093-live-kvm) cutting `64`-VM total host PSS by `55.8%` (`1.20 GiB` saved) and reducing `256 MiB` S3 volume teardown RPCs by `200×+` (`5` requests, `441.7 ms`).
- [Kubernetes/Helm & Day-2 observability closure](operations/observability.md) resolving `readOnlyRootFilesystem` `EROFS` and read-only PostgreSQL gateway crashes, adding controller read-only metrics tokens, Helm `node-agent` mTLS `ServiceMonitor`, and webhook auth/CA support.
- [Verified `v0.9.3` 9-track heavy regression & chaos benchmarks](operations/benchmarks.md#v093-live-kvm) across `>5,000` real microVMs with `0` regressions vs. `v0.9.1`/`v0.9.2`, including `Sync c=1000` P50 `-26.7%`, `134/134` live kernel `cgroup v2` tests, `systemd 252` fault drills, and `2.5×` RAM OOM survival.

## Documentation directory

| Task | Guides |
| --- | --- |
| Get started | [Single-host install](getting-started/installation.md), [your first sandbox](getting-started/quickstart.md), [multi-machine cluster](getting-started/cluster.md) |
| Choose a deployment | [Deployment options](getting-started/overview.md), [architecture](concepts/architecture.md), [Firecracker internals](architecture/firecracker-runtime.md), [configuration walkthrough](getting-started/configuration.md) |
| Run sandbox workloads | [Commands and files](guides/commands-and-files.md), [PTY and file watch](guides/pty-and-watch.md), [application HTTP](guides/application-http.md), [lifecycle and outcomes](concepts/lifecycle.md), [create intents](guides/create-intents.md) |
| Configure network access | [Egress policy and DNS proxy](guides/egress.md), [credential brokering](guides/credentials.md) |
| Configure templates and storage | [Templates](guides/templates.md), [storage bindings](guides/storage.md), [checkpoints](guides/checkpoints.md) |
| Operate a deployment | [Deployment](operations/deployment.md), [day-two operations](operations/day-two.md), [observability](operations/observability.md), [troubleshooting](operations/troubleshooting.md), [backup and recovery](operations/backup-and-recovery.md), [upgrades](operations/upgrades.md), [security](operations/security.md) |
| Look up a contract | [CLI](reference/cli.md), [HTTP API](reference/api.md), [configuration](reference/configuration.md), [SDK compatibility](reference/compatibility.md), [project status and limits](reference/limits.md) |
| Contribute | [Development and verification](development/contributing.md), [documentation workflow](development/documentation.md) |
| Size a deployment | [Benchmarks and sizing](operations/benchmarks.md) |

</div>
