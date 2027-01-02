---
description: Compare agent rollouts from a common Firecracker checkpoint with same-ID rewind, local step forks and explicit cleanup.
---

# Branch and rewind agentic RL rollouts

To compare candidate patches, prepare the repository and dependencies once, then capture the environment **before** the first action. Keep the evaluator, rewards and branch ledger outside the VM. This also works for evaluation without a training loop.

## Choose the identity you need

Use the [native Python SDK](https://github.com/cwj2001/cellglen/tree/main/sdk/python) against a [Linux KVM execution node](../getting-started/installation.md). Start with a private disk and reserve headroom on the node that owns the source.

| Action on a running `box` | What to expect |
| --- | --- |
| `box.step("ready")` | Capture a named step. Save its generation and watch for evicted steps. |
| `box.rewind("ready")` | Restore in place for the next sequential trial. The sandbox ID, access token and lease survive. Export scores first: private disk changes after capture disappear. |
| `box.fork_step("ready", count=4, concurrency=2)` | Create independent sandbox IDs without rewinding the parent. The node's `fork_from_step` operation accepts `1..64` branches. Concurrency limits parallel work, not the number of live children. |

[Step forks](../reference/api.md#fork-from-a-step) are node-local, not a cluster-wide placement request. To move a baseline to a compatible node, publish and restore a [shared checkpoint](../guides/checkpoints.md) under a new identity. Writable attached volumes block step capture and rewind. Read-only volume identities, versions, slots and mount paths must still match at rewind. External writes and API effects are not rolled back.

## Make trials comparable

`deterministic` provides seeded initialization and initial clock synchronization, not instruction replay. Branch `i` gets `seed + i` and the common `fixedClockUnix` setting. Have the workload consume the rollout environment and record its inputs. Scheduling, external services and subsequent clock progress can differ. Already-running processes can inherit [identical PRNG state](../reference/limits.md#live-process-entropy-after-fork-and-rewind); reseed them explicitly.

Inspect every `result.branches` entry even on HTTP success. By default successful siblings survive a failed branch. With `rollback_on_error=True`, a validated partial rollback raises `PartialForkError`: retain `exc.survivors` privately and clean up those IDs before retrying. Delete only confirmed live children from this run, then the source. Never log branch tokens.

## Size the owning node

[`MemBackendHybrid`](../architecture/firecracker-runtime.md#memory-restore-and-branching) shares clean pages through private file mappings where possible. Eligible `FCSDC1` dirty chunks use userfaultfd (UFFD), with an `S3-FIFO` cache shared across step branches. Remote `CGUFFD2` restores fetch authenticated ranges on demand. Remote paging does not make local steps portable.

- [v0.9.9 candidate `daf3d8ff`, solo ASB v2 Profile A](../operations/benchmarks.md#v099-live-kvm): on nested KVM (16 vCPUs, 31 GiB, hybrid, standby off), 16-way dirty fork **branch P50** fell from 7,495.9 to 3,384.5 ms (−54.9%) versus solo v0.9.8 on the same Alpine 3.25.0 disk. This is not wall time for all children. The historical Debian pair used different images and did not show that gain.
- [v0.9.3 H2](../operations/benchmarks.md#v093-live-kvm): for 64 concurrent `base-vsock` guests (1 vCPU, 512 MiB each), total measured PSS was 55.8% lower with `hybrid` than `uffd`. Size for the pages **your** branches dirty, not just the shared baseline.
- [v0.9.1 P1 hardened OOM trial](../operations/benchmarks.md#v091-live-kvm): on a 31 GiB host with `Swap=0`, the 240 × 512 MiB surge profile reached 2.41× host RAM in demand. No host daemons were killed in the hardened run; guest VMs were killed and reclaimed. This is a failure-containment test, not a recommended overcommit ratio.
