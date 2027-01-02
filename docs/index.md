---
layout: home
title: CellGlen documentation
description: Deploy, operate, and integrate CellGlen v0.9.9 Firecracker sandboxes on Linux.
---

<CellGlenHome />

<div class="cg-directory">

## New in v0.9.9

- [Solo Profile A, v0.9.9 candidate vs. v0.9.8](operations/benchmarks.md#v099-live-kvm): on the same Alpine 3.25.0 disk, 16-way dirty fork branch P50 fell from `7,495.9 ms` to `3,384.5 ms`. Across 50 dirty turns, Wake + Tool P50 fell `14.8%`.
- [E2B clients](reference/compatibility.md#optional-e2b-code-interpreter) can use application-only tokens, template aliases and an optional Python and Bash interpreter.
- Inspect [template provenance](guides/templates.md) without exposing build arguments, and set [guest PID limits](reference/limits.md#current-limits) for new workloads.
- [Single-host deployments](getting-started/installation.md) gain standby and memory controls. The Python SDK adds spawn clients, and release jobs package the runtime image and Helm chart.

## Documentation directory

| Task | Guides |
| --- | --- |
| Get started | [Single-host install](getting-started/installation.md), [your first sandbox](getting-started/quickstart.md), [multi-machine cluster](getting-started/cluster.md) |
| Choose a scenario | [Agent in a sandbox](scenarios/agent-in-sandbox.md), [agent uses a sandbox](scenarios/agent-use-sandbox.md), [agentic RL](scenarios/agentic-rl.md), [compare runtimes](concepts/comparisons.md) |
| Choose a deployment | [Deployment options](getting-started/overview.md), [architecture](concepts/architecture.md), [Firecracker internals](architecture/firecracker-runtime.md), [configuration walkthrough](getting-started/configuration.md) |
| Run sandbox workloads | [Commands and files](guides/commands-and-files.md), [PTY and file watch](guides/pty-and-watch.md), [application HTTP](guides/application-http.md), [lifecycle and outcomes](concepts/lifecycle.md), [create intents](guides/create-intents.md) |
| Configure network access | [Egress policy and DNS proxy](guides/egress.md), [credential brokering](guides/credentials.md) |
| Configure templates and storage | [Templates](guides/templates.md), [storage bindings](guides/storage.md), [checkpoints](guides/checkpoints.md) |
| Operate a deployment | [Deployment](operations/deployment.md), [day-two operations](operations/day-two.md), [observability](operations/observability.md), [troubleshooting](operations/troubleshooting.md), [backup and recovery](operations/backup-and-recovery.md), [upgrades](operations/upgrades.md), [security](operations/security.md) |
| Look up a contract | [CLI](reference/cli.md), [HTTP API](reference/api.md), [configuration](reference/configuration.md), [SDK compatibility](reference/compatibility.md), [project status and limits](reference/limits.md) |
| Contribute | [Development and verification](development/contributing.md), [documentation workflow](development/documentation.md) |
| Size a deployment | [Benchmarks and sizing](operations/benchmarks.md) |

</div>
