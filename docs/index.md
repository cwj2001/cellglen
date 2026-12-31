---
layout: home
title: CellGlen documentation
description: Deploy, operate, and integrate CellGlen v0.9.4 Firecracker sandboxes on Linux.
---

<CellGlenHome />

<div class="cg-directory">

## New in v0.9.4

- [Faster Sync `201` cold restores](operations/benchmarks.md#v094-live-kvm) with up to `2.41×` the previous throughput and `100%` admission (`3,920/3,920` VMs) in the two-node live KVM `T7` burst qualification.
- [Tier-2 credential substitution](reference/api.md#tier-2-placeholder-substitutions) supports multiple placeholders in headers, query strings, paths, and structured bodies without exposing raw credentials to the guest.
- [Live credential rotation](guides/credentials.md#select-credentials-with-placeholders) preserves the sandbox CA, and sealed substitutions survive pause or hibernate and resume.
- [Upgrading from v0.9.3 to v0.9.4](https://github.com/cwj2001/cellglen/blob/v0.9.4/CHANGELOG.md#upgrading-from-v093-to-v094) requires no database migration or guest `envd` wire changes. Upgrade node agents before controllers to enable Tier-2 substitutions.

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
