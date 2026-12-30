---
layout: home
title: CellGlen documentation
description: Deploy, operate, and integrate CellGlen v0.9.2 Firecracker sandboxes on Linux.
---

<CellGlenHome />

<div class="cg-directory">

## New in v0.9.2

- [Differentiated per-template and per-sandbox QoS](reference/configuration.md) with dynamic Stream 2 ceilings, tightening-only create overrides, and durable post-mortem exit summaries across `node-agent` restarts.
- [Authenticated `CGUFFD2` remote Range UFFD](guides/checkpoints.md) delivers `6.01×` faster cross-host cold restores with `-82.2%` S3 transfer and `0 MiB` full-archive downloads.
- [Verified `v0.9.2` 10-track bare-metal KVM benchmarks](operations/benchmarks.md#v092-live-kvm) including `100%` admission across heterogeneous `c=64..1000` bursts (`3,920/3,920` VMs), `1,000`-VM observability under `0.75%` host CPU, and `2.41×` RAM OOM storm survival.
- [OCI-first templates](guides/templates.md) with zero-PG execution nodes and edge gateways, relocatable S3 object-volume failover, and hot-reloading OCI registry credentials.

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
