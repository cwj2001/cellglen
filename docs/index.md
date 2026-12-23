---
layout: home
title: CellGlen documentation
description: Deploy, operate, and integrate CellGlen v0.7.0 Firecracker sandboxes on Linux.
---

<CellGlenHome />

<div class="cg-directory">

## New in v0.7.0

- [Live workspace volumes](reference/api.md#live-workspace-volumes) attach and detach without restarting the sandbox.
- [Opt-in shared directories](reference/api.md#create-request) work over vsock, even without a guest NIC.
- [Live node port policy](reference/api.md#internal-operator-and-transport-routes) updates application access, and [native TLS endpoints](reference/api.md#native-tls-endpoints) connect TCP clients without a local forwarder.
- [Firecracker memory settings](reference/configuration.md#firecracker-runtime-environment) cover `SharedMemfd` readiness and the legacy UFFD fallback verified in the [v0.7.0 live KVM run](operations/benchmarks.md#v070-live-kvm).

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
