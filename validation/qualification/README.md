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
