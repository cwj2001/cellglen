# Systemd verification and qualification

Use the [operator guide](../../operations/systemd/README.md) for deployment and
maintenance. This page is for qualification owners; commands run from the
repository root and confer no host, runtime or release authority by themselves.

| Evidence level | Establishes | Does not establish |
| --- | --- | --- |
| Offline renderer/parser regressions | Unit rendering, refusal/publication boundaries and available syntax checks | Manager behavior or product readiness |
| Real system-manager process acceptance | Selected signal, child-survival, escalation and start-budget observations using synthetic Python processes | Node/native/guest continuity, physical release or core-chain acceptance |

## Offline checks

```sh
python3 -B -m unittest discover -s validation -p 'test_systemd_profile.py' -v
```

These tests execute no service and contact no manager. They use owned inert
executables for `systemd-analyze --generators=no --man=no verify` when available;
missing parser/strace support is a skip, not qualification. See the operator
[rendering policy](../../operations/systemd/README.md#why-the-stoprestart-policy-is-explicit)
for the shared production constraints rather than changing them for a test.

## Separately approved manager command

Obtain explicit approval for the exact experiment and selection; the collector
remains the existing **nonroot owner**. Supply an existing owned0700 absolute run
directory without symlink components, short enough for its private Unix socket.
Prerequisites are cgroup v2, Python pidfds, trusted root-owned manager/socket/runtime
directories, fixed systemctl/busctl and noninteractive sudo for exact-owned controls.
The test provisions nothing and changes no foreign unit, account or host policy.

The process collector admits the **systemd 252 transaction model**, not every
version covered by the operator profile. After opt-in, one fixed prerequisite
probe uses `sudo -n /usr/bin/systemctl --system --no-pager show --property=Version`.
It establishes current request availability, not permanent sudo authorization.
Other unit/dependency/device metadata observations are unprivileged. Stable
manager/configuration throughout admission and execution is an explicit premise.

This example explicitly selects **all six** cases and needs approval for all six;
replace the run path with the existing approved private directory:

```sh
python3 validation/systemd/acceptance.py \
  --run-dir /var/tmp/cellglen-process-acceptance \
  --stop-timeout-seconds 31 --restart-delay-seconds 1 --start-limit 3 \
  --cases normal_stop,same_unit_restart,crash_budget,hung_main,gateway_escalation,startup_refusal \
  --execute-system-manager
```

Without `--execute-system-manager`, refusal precedes manager/sudo contact and run
directory access. The flag requests effects; it is not human approval. `--cases`
accepts unique known IDs in canonical order; omission selects all six. A subset
is a new independently approved selection, **not continuation of an old campaign**.
The collector never resumes old units or combines receipts into a full-matrix pass.
Process-test bounds are stop31..60 seconds, delay1..5 seconds, start budget2..5;
these do not narrow the renderer's domain or supply production defaults.

## Six serialized cases

| Case ID | Required synthetic observation |
| --- | --- |
| `normal_stop` | Clean node-policy main exit; its original child survives with the same birth and cgroup. |
| `same_unit_restart` | A second main in the same named unit reuses that exact child, without replacement; then stops normally. |
| `crash_budget` | Original mains receive pidfd SIGUSR1; B failing handshakes/exits and B−1 delayed restarts preserve one child. A correlated manager failed excess-start job creates no extra main. |
| `hung_main` | SIGTERM-ignoring node-policy main reaches timeout/SIGKILL; its exact child survives. |
| `gateway_escalation` | Mixed-policy timeout/SIGKILL ends both original gateway main and child. |
| `startup_refusal` | B handshakes/exits24, no child, delayed restarts and correlated failed excess-start job. Public Result can remain exit-code, not start-limit-hit. |

At most six fresh runtime names use `cellglen-accept-RUNTOKEN-ORIGINAL_INDEX.service`.
Production `User=`/policy bytes remain unchanged; inputs are this run's fixtures.
Nothing is enabled/persistently installed. Link/unlink/reload effects are disclosed
even if effective-state admission then refuses. Before each start, the fixed-v252
guard rejects foreign jobs, overrides/hooks, unsupported relationships, unsafe
STOP propagation and ambiguous device following sets, without repairing prerequisites.
See [acceptance.py](acceptance.py), [start_challenge.py](start_challenge.py) and the
[v252 transaction model](https://github.com/systemd/systemd/blob/v252/src/core/transaction.c)
for bounded repeated observations and the correlated excess-start receipt protocol.

The healthy path has at most two live fixtures. Conditional birth bounds trust the
admitted manager/kernel/budget, not a pre-exec fence; unexpected hello is held before
ACK/fork and aborts. Missing custody is UNKNOWN. The **300-second deadline** includes
cleanup (reserving stop_timeout+30s); unsettled effects stay UNKNOWN at that bound.

## Original identity, cleanup, and UNKNOWN

Private handshakes retain original peer UID, pidfd/PID/start/cgroup and fork
custody. Unit source bytes/inode and the exact root runtime link are pinned
before controls; matching bytes at a replacement path do not establish ownership.
Uncertain start/link/stop replies are observed at the original unit, never replayed
or renamed. Cleanup needs explicit no-job/no-main, settled process/fork custody,
empty cgroup and the original link before conditional failed-state reset/unlink.
Manager cache absence is not link release; saved PIDs are not signal authority.

Preserve the entire private run and remaining original links on UNKNOWN. Do not
rerun to clean up or reset a limiter. Independently re-establish original unit,
fragment and birth/cgroup custody before approving exact-target recovery. Raw
streams stay private; stdout is bounded sanitized JSON. `ok:true` requires selected
cases **and cleanup**; `full_matrix:true` requires all six in this same run.

## Recorded local verification scope

Retained Rocky systemd252-67 cohorts used a nonroot collector, exact-unit controls
and stop31/delay1/budget3 (observed inputs, not defaults/SLA). They established
normal child survival, same-name child reuse, three crash exits/two restarts with
one child, hung-main escalation with child survival and mixed gateway termination.
Startup refusal observed three exits24/no child; a separate original-unit receipt
check correlated a failed START without new execution. Failed cohorts remain failed.
**No single full-six `full_matrix:true` pass is claimed** across these partial
cohorts/observations. Original links/main/job/cgroup responsibilities were checked
closed; private raw records stay outside the checkout. This is process evidence only.
