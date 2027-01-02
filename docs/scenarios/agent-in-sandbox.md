---
description: Run a long-lived agent in a Firecracker microVM, broker credentials on the host and wake the same workspace on demand.
---

# Run an agent inside a sandbox

A coding agent opens a repository, calls a model API and waits for a reviewer. Its process and working tree need to survive the wait, but a package install script should never see the model key. Run the loop inside a networked microVM and keep the authority to call upstream services on the execution host.

If only the generated code needs isolation, [keep the agent outside](./agent-use-sandbox.md) instead.

## Give the agent a workspace, not a management key

1. [Install on Linux x86_64 with `/dev/kvm`](../getting-started/installation.md). Prepare a template with the tools the agent needs. For browser work, use the [`browser` preset](../guides/templates.md) and size `shmMiB` for Chromium. Only supported `chromiumFlags` are accepted.
2. Create the sandbox from a trusted client. Keep the controller API key there. For a project that must outlive the VM, [attach a workspace volume](../reference/api.md#live-workspace-volumes) to a free drive slot on a prepared template. Use the private disk for disposable changes.
3. Start with default-deny `nftables` egress. Allow only the required destinations. For an allowed direct domain the [DNS proxy](../guides/egress.md#dns-proxy-anti-rebinding) checks the answer, installs timed grants and waits for the helper to read them back over Netlink. The answer's TTL cannot outlast the verified grant. Check NFLOG records and the audit gap indicator when diagnosing a denial.

## Let the host sign the request

Use [Selective-SNI credential brokering](../guides/credentials.md) for the model endpoint. Scope the rule to the intended host, method and path. The agent sends a placeholder; the host terminates TLS for the brokered route and substitutes the real credential upstream. Ordinary allowed HTTPS traffic passes through without decryption.

The broker redacts matching echoes in response headers and streaming bodies. This does not prevent an agent from spending an authorized API budget or an upstream from transforming a secret. Limit the upstream account too. After rotating `/secrets`, call `update_network()` with the **complete** replacement policy on every affected sandbox. Omitted grants are cleared.

## Wait for review and resume

Set `autoPause: true` and enable traffic wake. At lease expiry CellGlen hibernates the VM, or keeps it resident and paused if snapshot capacity is full. Concurrent authenticated requests share one resume once suspension starts. This single-flight wake does **not** deduplicate the application requests. Use an application operation ID for actions such as submitting a patch.

For delegated work, an administrator can issue a [scoped spawn capability](../reference/api.md#scoped-orchestrators) (`SpawnCapability`) for a running parent. Give the trusted orchestrator that token, not the admin key. The native Python `SpawnClient` manages direct children on the controller; it does not execute guest commands. Limit templates, destinations, lifetime and child count. Delegation can only narrow those grants. Record and delete the exact child IDs before retiring the parent.

**Rewinding a VM does not undo external API calls or volume writes.** Reconcile upstream state before resuming a workflow. Writable attached volumes block step capture and rewind. For a controlled exercise on a disposable deployment, see the [isolation and credential demo](https://github.com/cwj2001/cellglen/tree/main/examples/zero-trust-demo).
