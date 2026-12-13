# Systemd validation

Use the [operator guide](../../operations/systemd/README.md) for deployment.
These checks test the reference renderer and systemd's handling of synthetic
processes. They do not start CellGlen services or Firecracker guests.

## Offline checks

From the repository root:

```sh
python3 -B -m unittest discover -s validation -p 'test_systemd_profile.py' -v
```

The tests check rendered unit contents, input rejection, and output permissions
without contacting the system manager. They use `systemd-analyze` to check unit
syntax and `strace` to check for unwanted accesses when the tools are available.
See [why the stop/restart policy is explicit](../../operations/systemd/README.md#why-the-stoprestart-policy-is-explicit)
for the behavior the units are intended to preserve.

## Test the system manager

[`acceptance.py`](acceptance.py) is an optional test for a dedicated, trusted
Linux test environment running the **systemd 252 system manager** with cgroup
v2. Run as a nonroot user with Python pidfd support and an existing
caller-owned, absolute mode `0700` run directory. The path must have no symlink
components and be short enough for a Unix socket. The host needs the system
manager socket and runtime directories, `/usr/bin/systemctl`, `/usr/bin/busctl`,
and noninteractive sudo for the test unit controls.

`crash_budget` and `startup_refusal` also use `sudo` to run the test's Python
helper as root. It submits an extra start request for the test unit and
observes whether systemd enforces the exhausted start limit. Run these cases
only with trusted test code in the dedicated environment; do not grant general
passwordless Python execution on a shared or production host.

The test creates temporary runtime unit links, reloads the manager, and starts
and stops the test units. It does not enable or permanently install services.
Without `--execute-system-manager`, the script exits before contacting the
manager. The following command runs all six cases:

```sh
python3 -B validation/systemd/acceptance.py \
  --run-dir /var/tmp/cellglen-process-checks \
  --stop-timeout-seconds 31 --restart-delay-seconds 1 --start-limit 3 \
  --execute-system-manager
```

To run a subset, pass `--cases` with comma-separated, unique IDs from the
table; the script runs them in the order below. The test accepts a stop timeout
of 31–60 seconds, a restart delay of 1–5 seconds, and a start limit of 2–5.
These bounds apply to the test, not to the renderer's operator settings.

| Case | What it checks |
| --- | --- |
| `normal_stop` | The main process exits cleanly and its original child survives. |
| `same_unit_restart` | A restart in the same unit reuses the surviving child. |
| `crash_budget` | Failed mains restart after a delay and retain the same child. The start limit prevents an extra main. |
| `hung_main` | A main that ignores `SIGTERM` is killed after the stop timeout; its child survives. |
| `gateway_escalation` | The gateway unit kills both its hung main and child after the timeout. |
| `startup_refusal` | Mains fail before creating a child and stop restarting when the start limit is reached. |

## Read the results and check cleanup

Exit `0` and `ok: true` require the selected cases and cleanup to succeed.
`full_matrix: true` means all six passed in that run. Exit `1` means a case
or cleanup failed; exit `2` reports a prerequisite or setup error. The
300-second run deadline includes time reserved for cleanup.

If cleanup is incomplete, keep the private run files and inspect the original
test unit, pending jobs, cgroup, and runtime link before removing anything.
Do not run another test to clear the old one, reset the manager's start limits
globally, or signal a process based on a saved PID alone. Keep raw logs private.
