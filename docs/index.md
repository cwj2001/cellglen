---
layout: home
title: CellGlen documentation
description: Deploy, operate, and integrate CellGlen v0.9.5 Firecracker sandboxes on Linux.
---

<CellGlenHome />

<div class="cg-directory">

## New in v0.9.5

- [Faster Sync `201` cold restores](operations/benchmarks.md#v095-live-kvm): `64.7 VMs/s` at `c=1000` (`+15.1%` vs. `v0.9.4`) and `100%` admission (`3,920/3,920` VMs) in the two-node live KVM `T7` burst qualification.
- [Guest workload containment](reference/limits.md#current-limits) runs `envd` as PID 1 and keeps health checks and PTY sessions responsive when command workloads saturate their PID budget.
- [Standalone remote template builders](https://github.com/cwj2001/cellglen/blob/main/operations/systemd/README.md#render-complete-units-offline) can use a dedicated `systemd` unit and renderer profile.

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
