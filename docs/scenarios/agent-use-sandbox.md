---
description: Keep a planner and its keys outside the VM. Choose NIC-less command execution or an authenticated E2B Code Interpreter tool.
---

# Use a sandbox as an agent tool

Keep the planner, model key and grading logic in your application. Send only the input and generated program to the guest. For example, let the planner propose Python to summarize a dataset, check the result outside the VM, then discard the VM. Reuse a sandbox only when successive calls should share state.

## Choose the transport first

| Tool needs | Template and interface |
| --- | --- |
| Run a command against uploaded files with no guest network | Build a [local `--vsock` template](../guides/templates.md) such as `base-vsock`. There is no guest NIC. The host reaches `envd` over `virtio-vsock` for [commands and files](../guides/commands-and-files.md). Include dependencies at build time. |
| Keep Python variables between calls | Use the networked `code-interpreter` preset and reuse one code context. It provides an authenticated HTTP application on `49999` and is **incompatible** with `--vsock`. Leave public access off. |

On a [Linux KVM installation](../getting-started/installation.md), check the selected profile before running an example. In a private shell with tracing off, install the example's dependencies and run from its directory:

```sh
cellglen config check &&
  settings=$(cellglen env) && eval "$settings" &&
  python run.py --offline-model
```

`cellglen env` emits the management key. Do not print the export, log it or pass the client environment into the guest. The planner can run offline, but these examples still create **real VMs**:

- [LangGraph](https://github.com/cwj2001/cellglen/tree/main/examples/langgraph-sandbox-agent) separates planning, execution and independent verification.
- [smolagents](https://github.com/cwj2001/cellglen/tree/main/examples/smolagents-code-agent) runs two actions in one interpreter namespace.
- [E2B Code Interpreter](https://github.com/cwj2001/cellglen/tree/main/examples/e2b-code-interpreter) creates a context, evaluates two cells and removes the context before deleting the sandbox.

## Keep the two tokens separate

Use the [tested SDK combination](../reference/compatibility.md#optional-e2b-code-interpreter) (`e2b==2.55.0`, `e2b-code-interpreter==2.10.3`). Without an `Idempotency-Key`, set `retries=0` on the E2B client and create call. For E2B Python create with `network`, explicitly set `allow_public_traffic=False` inside it.

Send `trafficAccessToken` as `E2b-Traffic-Access-Token` to the declared interpreter port `49999`. On `envd` port `49983`, send only `X-Access-Token` with `envdAccessToken`. A traffic header there always returns `401`, even with a valid master token. Do not install a global header for both endpoints.

## Bound work and clean up

Guest PID 1 (`envd`) stays outside the user and PTY workload groups. On supported cgroup v2 guests, `worker.workloadPidsMax` limits processes **and threads** in those groups. This helps preserve management access under overload; it is [not a privilege boundary](../reference/limits.md#current-limits). Set a lease and enforce output limits in the caller. Save the created ID privately, collect results and delete that ID in a `finally` block. Reconcile an uncertain create rather than blindly starting another.

For repeated fresh calls, the optional [standby pool](../reference/configuration.md#local-warm-standby-pool) serves matching pristine VMs, not a previous user's session. [v0.9.7](../operations/benchmarks.md#v097-live-kvm) qualified air-gapped `base-vsock`; [v0.9.8](../operations/benchmarks.md#v098-live-kvm) added direct-peer networked `bare` and static `hardened` profiles. A miss can go cold. Credential transforms, deterministic creation and storage attachments require the cold path.
