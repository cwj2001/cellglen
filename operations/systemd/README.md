# Remote-node systemd profile

Use this profile to supervise a controller, remote execution nodes and an optional
standalone gateway with the **system manager on systemd 252 or newer**.
The renderer generates unit files offline. A host administrator installs the
reviewed role units after the deployment inputs and service identity are prepared.

- **Operators:** follow this page to prepare, render, install and maintain units.
- **Qualification owners:** use [verification and real-candidate qualification](../../validation/systemd/README.md)
  for offline checks, synthetic manager experiments and native core evidence.

**Firecracker node unit:** the node runs the root-owned `vmm-helper` through `sudo -n`, so its generated unit sets `NoNewPrivileges=no` and a bounding set of exactly the capabilities the helper needs (see the policy table). The node process itself has no effective, permitted or ambient capabilities. Controller and gateway units keep `NoNewPrivileges=yes` and empty capability sets. The administrator still installs `vmm-helper`, its `/etc/cellglen/vmm-helper.json` and a `NOPASSWD` sudo rule for that exact helper path.

The preprovisioned root helper policy must include `controlAddresses`: a complete
inventory of 1–64 numeric controller, node-management and data-gateway addresses,
including globally routed endpoints. Missing inventory refuses network admission.
Rendering a unit does not discover these addresses, write root policy, or place
this helper-only field in a node/controller JSON configuration.

Administrator-only drained policy replacement/bootstrap runs via
`sudo cellglen host policy-apply --file ...` (never add `cellglen` to the node
sudoers rule or generated service commands). The node's exact-path rule covers
only `vmm-helper`; that binary refuses `policy-replace`.
See the [installation instructions](../../docs/getting-started/installation.md).

## Prepare the existing deployment

Use the same candidate's [installation](../../docs/getting-started/installation.md),
[configuration](../../docs/reference/configuration.md) and
[deployment](../../docs/operations/deployment.md) instructions before rendering:

1. Obtain independently approved platform/Firecracker/helper/kernel/envd/template
   bytes and verify release archive checksums (`SHA256SUMS`) and binary
   `--version` output; matching checksums alone are not deployment approval.
2. Select an existing **persistent nonroot numeric UID** on each host. Have the
   authorized host owner provision its KVM/device access and private permissions.
   Use a dedicated production identity without unrelated administrative or
   container-daemon authority; nonzero UID alone does not establish least privilege.
3. Keep role JSON and credential files private regular **0600** files and their
   separately owned persistent directories **0700**. Preserve controller binding,
   node journal, physical-resource ledger and native homes. Agents sharing a
   physical node/UID must share the same physical authority.
4. Configure the controller for **remote nodes**, not embedded execution, using
   the actual database, TLS, origins, capacity, template and storage inputs. The
   renderer neither reads those inputs nor replaces coordinated configuration
   checking, node initialization, owner registration or gateway pin preparation.
5. Inspect effective service/slice resource and OOM policy on the actual host.
   Detached VM/producer processes can share the service cgroup: agent-sized
   `MemoryMax`/`TasksMax` or parent-slice limits can constrain them too. Keep the
   existing capacity ledger; do not change host limits just to make startup pass.

A node's accepted native identity includes cgroup and affinity. Initialize a new
approved deployment in its intended service scope, or use a supported stopped
transition. **Do not move existing VMs, rename their owning unit or replace
configuration/authority paths to bypass ownership refusal.** Same-authority
restart retains the unit name, configuration and stores.

## Render complete units offline

All seven options are required. This **example is not a set of defaults**: UID
2001 and the paths must match the prepared host, and the output must not exist.
Run from the repository root; first arrange the trusted existing output parent.

```sh
python3 operations/systemd/render.py \
  --uid 2001 \
  --bin-dir /opt/cellglen/bin \
  --config-dir /etc/cellglen/private \
  --output-dir /var/lib/cellglen/unit-review/new-units \
  --stop-timeout-seconds 31 \
  --restart-delay-seconds 1 \
  --start-limit 3
```

Choose and qualify timing/retry policy for the actual maintenance workload.
The minimum stop timeout is **31 seconds**, leaving the existing 30-second HTTP
drain inside the manager budget, not proving shutdown completes within it.
UID must be nonzero and cannot be systemd's reserved 65535; delay and start limit
must be positive. See `python3 operations/systemd/render.py --help` and
[renderer source](render.py) for complete numeric/path bounds.

The output parent must already exist, be owned by the caller or root, have no
group/world write bits and no direct symlink; ancestor trust is the caller's
responsibility. A private 0700 parent under `/tmp` is suitable, `/tmp` itself is
not. Rendering creates a **new-only** directory and three private complete files:

| File | Foreground program and fixed private input |
| --- | --- |
| `cellglen-controller.service` | `BIN/cellglen serve controller -config CONFIG/controller.json` |
| `cellglen-node.service` | `BIN/cellglen serve node-agent -config CONFIG/node.json` |
| `cellglen-gateway.service` | `BIN/cellglen serve gateway -config CONFIG/gateway.json` |

Rendering executes no supplied program and contacts no manager or network.
Success emits JSON with `version: 1`, `ok: true`, `units: 3`; rejection is nonzero.
Existing output is never overwritten. An I/O failure can leave partial output:
preserve and inspect that same owned directory, do not install it or delete it
to force a retry. Generation is not atomic installation or release approval.

Use absolute paths without control characters or `.`/`..` segments. Spaces,
literal `$` and `%` are supported; quote shell arguments when needed. Direct
executable paths cannot contain quotes/backslashes, and each complete executable
path must fit 4095 filesystem bytes with 255-byte components. Config arguments
support escaped quotes/backslashes. The renderer uses systemd quoting, the `:`
execution prefix and `%%`, not a shell or an alternate executable alias.

## Why the stop/restart policy is explicit

| Generated policy | Operational meaning and limit |
| --- | --- |
| `Type=exec`, direct `ExecStart` | Tracks the foreground program. Active means execution succeeded, not initialization, registration, admission or guest readiness. |
| Controller/gateway: `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=` and `AmbientCapabilities=` | These services never gain privileges. |
| Node: `NoNewPrivileges=no`, `CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SYS_ADMIN CAP_NET_ADMIN CAP_SYS_RESOURCE CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_KILL CAP_AUDIT_WRITE`, empty `AmbientCapabilities=` | Allows `sudo -n vmm-helper` (network namespaces, VMM jail, cgroup placement, capture hand-off, stopping a jailed VMM, sudo audit records) and nothing beyond it. The node process holds no capabilities; any privilege comes only through the sudo rule for the helper. Verified by running the helper's net-up, jailed spawn and restore, kill, clean and net-down under exactly the rendered properties; the controller/gateway policy refuses the same flow at sudo. |
| Gateway `KillMode=mixed`; node/controller `KillMode=process` | Gateway shutdown may escalate within its unit; node/controller signals target the tracked main/control process. Stopping a main does not settle guests or reservations. |
| `SendSIGKILL=yes`, explicit `TimeoutStopSec` | Can terminate a wedged main after the selected bound. Forced exit is recovery, not a resource-release acknowledgement; exit status alone does not settle node close errors. |
| `Restart=on-failure`, explicit `RestartSec` | Restarts against the same authority after the chosen delay. It neither proves the original operation failed nor authorizes effect replay, fresh create/restore or extra lifetime. Explicit stops do not auto-restart. |
| `StartLimitIntervalSec=infinity`, explicit `StartLimitBurst` | Finite starts while manager limiter state is retained, including initial/manual starts. It is not a persistent global budget: reset-failed, garbage collection and manager lifecycle can reset it. |
| `OOMPolicy=continue` | Avoids service-wide OOM-kill selection, not individual kernel kills, parent-slice limits or independent userspace OOM policy. |

Units also retain numeric `User`, `UMask=0077`, disabled core dumps and journal
output, without guessed resource limits or disposable authority directories.
Restrict journal access and retention through authorized host policy: startup
errors are not uniformly public-safe. Keep secrets out of unit files, arguments,
public receipts and copied raw journals. Implementation references are the
[node close path](../../internal/nodeagent/agent.go),
[Firecracker helper startup](../../internal/vmm/firecracker/driver.go) and
[systemd v252 service policy](https://github.com/systemd/systemd/blob/v252/src/core/service.c).
`mixed`/`control-group` with `SendSIGKILL=no` is not equivalent preservation:
systemd 252 refuses restart with leftover processes in those modes.

## Verify, install only with host authority, then admit work

1. Retain approved bytes, generated units and reviewed policy with the candidate.
   Check the actual paths from the example (adjust together for your output):

   ```sh
   systemd-analyze --generators=no --man=no verify \
     /var/lib/cellglen/unit-review/new-units/cellglen-controller.service \
     /var/lib/cellglen/unit-review/new-units/cellglen-node.service \
     /var/lib/cellglen/unit-review/new-units/cellglen-gateway.service
   ```

   Inspect warnings as well as exit status. This checks syntax and executable
   availability, not configuration, TLS, PostgreSQL, KVM or native readiness.
2. With explicit host installation authority, have the administrator install only
   that host's corresponding role unit(s) into its system manager, retaining names
   and reviewed contents. Match executable/configuration paths and persistent UID;
   this is not a user-manager production profile.
3. **Keep external admission closed.** Follow the existing
   [bootstrap sequence](../../docs/operations/deployment.md#start-the-services):
   initialize the node, register its actual owner through the controller, obtain
   the persisted incarnation and prepare gateway pins, then start the gateway.
   `network-online.target` is ordering, not these proofs. There are no cross-role
   stop dependencies or automatic registration, migration or cleanup hooks.
4. Check HTTPS liveness, current owner/lease/desired versus applied policy and an
   existing owned sandbox data path separately. Require applicable candidate-bound
   core/affected-case evidence before release admission; a successful start is not it.

## Maintenance, failures and retained work

Follow the [upgrade and restart workflow](../../docs/operations/upgrades.md),
including admission closure and trust overlap. Stop only the correct owned role.
A stopped node main can leave native work alive and charged: preserve the original
journal, pool, home, SID, operation, token, finite expiry and recovery guards.
Inspect the same unit and original operations before recovery. UNKNOWN remains
held until proved; do not replay effects, refresh clocks, automatically reset a
start limit or create another unit to obtain a new allowance.

Shared-pool maintenance/backup requires **every participating authority stopped**.
Use the [supported stopped backup/recovery direction](../../docs/operations/upgrades.md).
Unit stop is not physical zero, a VM/RAM backup, rollback or secure erasure.
Release capacity/retire private roots only after
[exact-owned release](../../docs/operations/troubleshooting.md#owned-resource-release-after-an-uncertain-operation)
proves the required dimensions; cgroup-wide kill is not ordinary node/controller cleanup.
