# Go and PostgreSQL validation

[`run.py`](run.py) runs Go tests against a clean, committed source checkout.
Choose `unit` for `./...` or `pg` for `./internal/store` and `./internal/server`
against a disposable PostgreSQL database. Both use uncached tests and a
10-minute Go test timeout. `unit` counts skipped tests separately. `pg` fails
if tests are skipped or if the required cases for HTTPS owner lifecycle,
directory binding, controller configuration publication, or drain reconciliation
do not pass. Neither mode tests live Firecracker guests.

## Prepare a private plan

Use Linux with `/proc` and pidfds, `/usr/bin/git`, Python 3.12 (as in CI), and Go
**1.26.8**. Install the toolchain and prepare the module and build caches first.
Use a clean, full Git checkout and leave it unchanged while the tests run.

Create a new, empty run directory outside the checkout, with mode `0700`. Use
absolute paths for the run directory, plan, and PostgreSQL DSN file. Directories
must be owned by you; the plan and DSN must be regular, single-link files with
mode `0600` in their own caller-owned mode `0700` parent directories. Do not
use symlinks for these files or their immediate parents.

| Plan key | Value |
| --- | --- |
| `version` | Integer `1`. |
| `gate` | `unit` or `pg`. |
| `go` | Absolute path to the real Go executable with no symlink components. |
| `goEnvironment` | Optional object of string settings: `GOCACHE`, `GOMODCACHE`, `GOPATH`, `GOROOT`, and `GOTOOLCHAIN`. Use absolute cache paths and `GOTOOLCHAIN: "local"` to avoid downloading another toolchain. |
| `postgresDSNFile` | Required for `pg` and not accepted for `unit`. Absolute path to the private DSN file for the disposable database. |

For example, save this `unit` plan, substituting your actual paths:

```json
{
  "version": 1,
  "gate": "unit",
  "go": "/absolute/toolchain/bin/go",
  "goEnvironment": {
    "GOTOOLCHAIN": "local",
    "GOCACHE": "/absolute/go-cache",
    "GOMODCACHE": "/absolute/go-modules"
  }
}
```

For PostgreSQL, save a separate plan with `"gate": "pg"` and add
`postgresDSNFile`. Keep the DSN itself out of the JSON and public logs.

## Run and read the result

From the repository root:

```sh
python3 -B validation/qualification/run.py --plan /absolute/private/unit-plan.json \
  --run-dir /absolute/private/unit-run
python3 -B validation/qualification/run.py --plan /absolute/private/pg-plan.json \
  --run-dir /absolute/private/pg-run --family pg
```

`--family` is optional. If supplied, it must match `gate`. The
[Makefile](Makefile) wraps the same commands in `unit` and `required-pg`
targets; set `PLAN` and `RUN_DIR`. Use `gate-tests` to run the runner's offline
regressions.

Exit `0` and `ok: true` mean the selected checks completed with the stated test
counts. A refusal or failure exits nonzero. Look in the private run directory
for `prerequisite.json` if setup failed, or `outcome.json` and any
`stdout.private` and `stderr.private` files once a run was accepted. Keep those
files and the plan's `.accepted.json` record if a test fails or times out. The
runner will not restart accepted tests with an unresolved result. Check the
original test process and disposable database before cleaning up; a test
result is not proof that all temporary resources have been removed.

## PostgreSQL in CI

The [regression workflow](../../.github/workflows/regression.yml) uses
[`ci_pg_gate.py`](ci_pg_gate.py) with `--evidence-dir` (a new absolute path
outside the checkout), `--source-commit` (the expected checkout commit), and
`CELLGLEN_TEST_POSTGRES_DSN_FILE` (the private DSN file). It runs the same `pg`
checks and writes a `public/summary.json` and, on success, filtered Go events
and the source commit. Share only the files in `public/`. The DSN, raw output,
and runner inputs in `private/` are not for upload.

## Firecracker v1.19.x SharedMemfd (live KVM)

Run [`qualify_fc_v119_shared_memfd.sh`](qualify_fc_v119_shared_memfd.sh) only on
a dedicated, disposable Linux execution node. It launches a local controller,
creates and destroys real VMs, and restarts that controller between modes.
It does not install binaries, start the system service, change host THP settings,
or drain a live node.

1. Pin a stable `v1.19.x` build and obtain its SHA-256 from a trusted release
   manifest. Keep one VMM version on the test node. For a fleet rollout,
   qualify separately before using the node cordon/evacuate workflow.
2. Provision a single-host deployment using the
   [manual setup](../../docs/getting-started/installation.md). Use a prebuilt
   Firecracker snapshot template with native envd, at least 8 MiB of free
   `/dev/shm`, and guest `dd`, `test`, and `sha256sum`. Prepare a loopback
   controller configuration as `WORKDIR/controller.json` and its matching
   API key as `WORKDIR/api-key`, both mode `0600`. Use a service-user-owned
   `WORKDIR` with mode `0700` and keep the controller `dataDir` and `worker.home`
   inside it. Set both `worker.firecracker` and the active VMM helper config's
   `firecracker` to the pinned binary, and use the same worker/helper home.
   Keep the configured VMM helper available, but stop any other controller and
   remove test workloads before running. The script will not touch their state.
3. Install Python 3.10+, the SDK dependencies (`pip install ./sdk/python`), and
   the `zstd` CLI. The service user needs the prepared helper/KVM/UFFD access
   and visibility of the test VMM's `/proc/<pid>/cmdline` and `status`. For
   HTTPS, provide the trusted CA via `SSL_CERT_FILE`; the certificate must
   cover the configured loopback address. Check that the selected filesystem
   and template can produce compact diff captures.
4. Run the safe-host matrix as the configured service user:

   ```sh
   FC_BIN=/absolute/firecracker CELLGLEN_BIN=/absolute/cellglen \
     FC_SHA256="$TRUSTED_FC_SHA256" WORKDIR=/absolute/private/qualification \
     validation/qualification/qualify_fc_v119_shared_memfd.sh matrix
   ```

   It checks two cold restores per VM (including capture after the first
   restore), verifies `FCSDC1` RAM and `FCSDF1` rootfs payload headers,
   validates guest RAM and disk canaries, and checks that new sandboxes
   cannot see the previous sandbox's canaries. It checks for a guest-sized
   RAM memfd in the controller after each shared restore and for its
   retirement after hibernate/delete. The defaults are 100 cycles each for
   `off` and `auto`, plus one explicit `on` cycle. A lower `CYCLES` is a smoke
   run only. `TEMPLATE_ID` overrides the controller default.
5. On a **separate disposable Linux < 6.4 host** with an incompatible
   `shmem_enabled` policy, repeat with `unsafe-thp`. It checks that `on`
   refuses a UFFD start, leaves no running VMM, and that `auto` succeeds via
   legacy UFFD on the same host. On Linux >= 6.4 the incompatible-policy
   guard is not applicable; the script refuses to report a negative result
   there. Do not change a shared host's THP settings to run this check.

Each run records a private `summary.json` on success, per-cycle JSONL,
controller logs, and a resource journal. Failed runs also retain partial
evidence. If interrupted or a create reply is lost, use the journal's
sandbox ID or create key and qualification metadata to reconcile before
reusing the deployment. Check for remaining Firecracker processes and
unresolved controller state; do not delete a deployment directory to
force cleanup. Only publish derived metrics and qualification outcomes.

Report the exact binary digest, kernel, THP policy, template, completed
cycles, RSS, and restore P50/P99 in [Benchmarks](../../docs/operations/benchmarks.md).
RSS counts resident pages in each process, including shared pages; do not
sum the two RSS values as physical host memory. Canary and custody checks
detect these tested isolation regressions, not all possible memory leaks.
