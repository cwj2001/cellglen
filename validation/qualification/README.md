# Source-bound Go/PostgreSQL qualification

This finite development-tooling CLI supports `unit` and `pg` gates. It owns
private acceptance/evidence records and bounded child custody; it does not
install tools or acquire a shared admission window. Use only run-owned fixtures.
Neither gate establishes native proof. Current Firecracker E2E uses the
[core SDK consumer](../sdk/acceptance.mjs) and
[shared Full SDK consumer](../sdk/shared-checkpoint.mjs) with their real
SDK/S3/helper prerequisites and independent cleanup obligations.

## Prerequisites and private plans

Use Linux with `/proc`, pidfds, `/usr/bin/git`, Python 3.12+, and a real Go executable
reporting **`go1.26.8`**. The source must be a committed, clean full Git checkout.
The Go toolchain and its caches must already be available; the runner does not
install them. Select them explicitly rather than inheriting shell configuration.

Create each plan and run directory outside the checkout, or in a deliberately
ignored owned location. The run directory must already exist, be absolute,
caller-owned, and mode 0700. The plan and PG DSN file must be absolute,
caller-owned, regular single-link mode-0600 files, not symlinks, with mode-0700
caller-owned immediate parents. Use isolated disposable PostgreSQL credentials,
never production or another session's inputs. Keep plans, credentials, caches,
and all private evidence out of uploaded artifacts and public logs.

The exact Go/PG JSON plan schema is (native plans are specified separately below):

| Key | Type and meaning |
| --- | --- |
| `version` | Integer `1` (not a boolean) |
| `gate` | String `unit` or `pg` |
| `go` | Absolute path to the real executable, with no symlink path components |
| `goEnvironment` | Optional object of explicit string-valued Go settings listed below |
| `postgresDSNFile` | Required only for `pg`: absolute private file containing the disposable PostgreSQL URI |

No other plan keys are accepted. `goEnvironment` permits only `GOCACHE`,
`GOMODCACHE`, `GOPATH`, `GOROOT`, and `GOTOOLCHAIN`; unknown names and nonstring or
NUL-containing values reject. Paths for toolchain/cache locations should be
absolute. `GOTOOLCHAIN: "local"` prevents implicit toolchain selection/downloads.
The runner supplies a minimal `PATH`, private run-directory `HOME`, `LANG=C`,
and a separately allocated private `TMPDIR`. Unit/PG children use this CLI's
selected Python binary directory ahead of fixed `/usr/bin:/bin`, so a qualified
Python does not silently become an older system interpreter inside Go consumers.
The runner does not propagate
inherited DSNs, native homes, Go flags, Git routing, or arbitrary caller PATH.
For PG it passes only the explicit file reference as
`CELLGLEN_TEST_POSTGRES_DSN_FILE`; credentials never enter child arguments.

Example unit plan, saved privately rather than printed by the runner:

```json
{"version":1,"gate":"unit","go":"/absolute/toolchain/go1.26.8/bin/go","goEnvironment":{"GOTOOLCHAIN":"local","GOCACHE":"/absolute/owned/go-cache","GOMODCACHE":"/absolute/owned/go-modules"}}
```

Example PG plan (the DSN itself is not part of the JSON):

```json
{"version":1,"gate":"pg","go":"/absolute/toolchain/go1.26.8/bin/go","goEnvironment":{"GOTOOLCHAIN":"local","GOCACHE":"/absolute/owned/go-cache","GOMODCACHE":"/absolute/owned/go-modules"},"postgresDSNFile":"/absolute/private/postgres-dsn"}
```

## Actual commands and result interpretation

From the repository root, after creating a separate private plan and new run
directory for each gate:

```sh
python3 -B validation/qualification/run.py --family unit \
  --plan /absolute/private/unit-plan.json --run-dir /absolute/private/unit-run
python3 -B validation/qualification/run.py --family pg \
  --plan /absolute/private/pg-plan.json --run-dir /absolute/private/pg-run
```

Equivalent Make targets use the same CLI, not detached direct Go commands:

```sh
make -f validation/qualification/Makefile unit \
  PLAN=/absolute/private/unit-plan.json RUN_DIR=/absolute/private/unit-run
make -f validation/qualification/Makefile required-pg \
  PLAN=/absolute/private/pg-plan.json RUN_DIR=/absolute/private/pg-run
```

`--family unit|pg` is optional; when supplied it must match the plan exactly.

Both Go gates execute the selected Go binary with
`test -json -count=1 -timeout=10m`. Unit selects `./...`; PG selects the entire
`./internal/store` and `./internal/server` packages, not just a name-filtered
subset. The child has a 660-second outer deadline. The version probe is bounded
to 15 seconds and must confirm the selected Go version before acceptance.

Unit reports honest external-prerequisite skips separately; they are not passes
or external qualification. PG rejects **any** skipped test and requires explicit
named passes in their expected packages for all four retained cases:

| Case | Required Go package |
| --- | --- |
| `TestControllerHTTPSOwnerLifecycle` | `github.com/cwj2001/cellglen/internal/server` |
| `TestPostgresDirectoryBindingRejectsEmptyReplacement` | `github.com/cwj2001/cellglen/internal/store` |
| `TestPublishedConfigurationJoinsTwoPrivateControllersAndSurvivesClose` | `github.com/cwj2001/cellglen/internal/server` |
| `TestPolicyReconcilerDiscoversCommittedDrainAfterControllerCloses` | `github.com/cwj2001/cellglen/internal/server` |

These establish the selected real PostgreSQL assertions for HTTPS owner lifecycle
and authorization, directory binding, published configuration joining independent
private controllers without rewriting durable policy, and committed drain
discovery/convergence after the original controller closes. The latter cases
retain existing sandbox routes/owners while fencing new admission, using real PG
authority and authenticated remote-node HTTP (not native VM execution). They
replace the removed image-deployment catalog/artifact and legacy-coexistence
requirements with the surviving remote/publication contract; the gate still runs
both complete packages, including their publication, join and policy-action
regressions. Missing required passes, test/package failure,
malformed Go JSON, missing final package passes for either required package, and
nonzero child exits fail the gate. The same test names in another package cannot
satisfy this mapping; an unrelated package pass cannot replace required package
completion. Every started package and test must terminate, with valid start/run,
pause/continue and terminal ordering; reopened or unfinished work rejects even if
another package passed. Unit permits completed skipped packages and no-test
packages; PG rejects package skips as well as test skips. Pass-only synthetic
event streams are not an accepted protocol. A package's successful exit alone
cannot satisfy the required PG tests. Neither
these names nor a successful Go child establish native or physical-resource zero.

Go 1.26.8 compiler `build-output` events use an `ImportPath`, not a test package
event. Well-formed compiler diagnostics remain private and do not count as test
or package completion. Any `build-fail` rejects even if later test events pass.
The retained actual-CLI compiler-warning regression requires a working C compiler
for cgo; it verifies real build diagnostics without publishing their raw text.

Public stdout contains one JSON receipt with fixed codes or safe counts. Go/PG success
includes `version`, `ok`, `gate`, `sourceCommit`, `passedTests`, `skippedTests`,
`passedPackages`, `nativeFaultProof: false`,
`physicalCleanup: "not_established_by_gate"`, and
`evidence: "owned_private_run_directory"`. Source identity is a checkout binding,
not binary provenance or native-zero evidence. Failure exits nonzero and emits
`{"version":1,"ok":false,"check":"fixed_safe_code"}`. Raw child output and
private paths are never published by the runner.

## Source freeze, durable acceptance, and no replay

The runner captures clean Git `HEAD` itself; the caller cannot supply a source
identity. A short `PLAN.acceptance.lock` serializes acceptance metadata across
different run directories. It rechecks the immutable plan and existing claim,
then exclusively reserves `PLAN.accepted.json` before allocating a short Go
temporary directory. Complete acceptance binds `planSHA256`, `sourceCommit`, one
`runDirectory`, and `goTemp` custody, and the outcome is made durable before
dispatch. The plan lock is close-on-exec and released before launching Go; it is
never held across source/version probes, child execution, or network work.

Failed or partial claims remain conservative no-replay markers, never deleted to
enable a fresh attempt. Before dispatch only, metadata failure may remove the
same recorded owned empty temporary directory; nonempty/replaced custody is not
recursively removed. If empty-only removal is unproven, the ordinary UNKNOWN
outcome retains that identity when writable. No child can have been dispatched
on this path. Unresolved filesystem/persistence failures remain blocked custody,
not permission to replay.

The run directory contains mode-0600 `outcome.json`, `stdout.private`, and
`stderr.private`; `.gate.lock` serializes access to that run directory. An early
prerequisite failure records `prerequisite.json` when a safe run directory is
available, without pretending that a business operation was accepted.

The private outcome binds `version`, `gate`, `planSHA256`, `sourceCommit`, `state`,
`phase`, `goTemp`, and the observed process identity. Only `state: "done"` and
`phase: "complete"` include the accepted `result`. The source is checked again
immediately before acceptance and before success. A passing child after source
change remains UNKNOWN, not accepted success.

Repeating a completed exact plan from the same clean source returns its original
receipt without dispatch or rewriting evidence. Dirty source, a different
commit, or legacy completed evidence lacking its source binding reject without
returning old success or changing original accepted/outcome/child evidence.
Accepted, failed, and UNKNOWN epochs cannot dispatch again, even after source is
restored or a different run directory is chosen. Changing a plan cannot overwrite
an existing epoch. Failed child evidence is retained, not retried until green.
There is no numeric continuation cursor: a `cursor` field rejects before source or
Go/PostgreSQL/native prerequisite access. A rejection before acceptance may be corrected
and resubmitted; preserve the original failure receipt separately.

The source fence rejects staged/unstaged tracked changes, nonignored untracked
entries, submodules, and hidden index entries (`assume-unchanged` or
`skip-worktree`, including sparse checkouts). Bounded Git probes ignore inherited
Git routing, global/system configuration, fsmonitor, untracked cache, and
`core.excludesFile`; checkout `.gitignore` and `.git/info/exclude` still apply.
Use Python `-B`; untracked `__pycache__` is source dirt, not an exception.

This is a cooperative checkout fence, not hostile-host hermeticity or an atomic
snapshot. Do not modify source during a gate. Local checkout configuration and
attributes are trusted. Ignored fixtures, toolchains, caches and external inputs
must be frozen separately by the owner. Writers changing and restoring contents
between probes are not detected; `sourceCommit` does not hash private inputs or
prove the origin of an executable.

## Process and short temporary-directory custody

The CLI does not change the caller's umask, and dispatched Go children inherit it.
Select the caller's mask according to the intended fixture behavior; for example,
the baseline workflow selects 022 for its permission-negative cases. Runner
acceptance, state, lock and raw-output files are exclusively created and set to
exact mode 0600 through their held descriptors. The freshly owned temporary
directory is likewise set to exact mode 0700 through its held directory
descriptor, even under a restrictive caller mask. Existing metadata is validated,
not chmod-repaired; caller plans, run directories, DSN files and their parents
retain the same strict input guards. The CLI never changes their permissions or
the caller/child umask. Go itself may naturally fail under a restrictive caller
mask; exact private custody is not a promise to make such a child succeed.
Before child dispatch the runner allocates a
mode-0700 `cgq-*` directory directly under actual `/tmp`, independent of inherited
`TMPDIR` and evidence-path length. Its path, device, inode, UID, and initial
`retained_no_replay` state are bound in acceptance and outcome records before
execution. A long evidence parent therefore does not amplify Go app/build paths
past Unix-socket limits. The private temporary path is not a public receipt field.

The process record binds PID, start ticks, UID, and executable device/inode.
Timeout signals only the held pidfd, with a bounded ten-second post-TERM wait;
it never kills by process name, reads argv, or signals an unowned process group.
Failure, interruption, expiry, or uncertain identity retains the epoch and
resource responsibility. Descendant absence is not inferred from child exit.

On child failure, UNKNOWN, or source change, temporary custody remains
`retained_no_replay`, even if the root appears empty. After settled success and
accepted source/assertions, cleanup attempts only `rmdir` of the same recorded,
caller-owned mode-0700 directory. It never recursively deletes data or removes
descendants. `goTemp.state` distinguishes `removed_empty_after_success`,
`retained_nonempty_after_success`, `retained_identity_unproven`, and
`retained_cleanup_unproven`. Nonempty or uncertain custody remains the owner's
responsibility. Empty-root removal is not descendant, native-process, port,
reservation, or physical-zero proof; `physicalCleanup` always remains
`not_established_by_gate` and `nativeFaultProof` always remains false for Go/PG.

## Retained regressions

```sh
QUALIFICATION_TEST_GO=/absolute/real/go1.26.8/bin/go \
  make -f validation/qualification/Makefile gate-tests
```

The Python suite includes offline event/plan/privacy/no-replay decisions and
isolated actual CLI regressions in temporary Git repositories with tiny real Go
modules. The latter exercise changed/dirty source, cached/legacy evidence,
unsupported plans, PG cursor rejection before missing prerequisites, real child
failure, UNKNOWN retention, caller-selected umask inheritance with explicit private
evidence/temp custody, and a real Unix socket under a long evidence parent.
They do not mutate this checkout's Git state or require a
PostgreSQL/native fixture. `QUALIFICATION_TEST_GO` selects the real pinned Go
executable, otherwise the suite resolves `go` from `PATH`. To select just those
real CLI regressions:

```sh
cd validation/qualification
QUALIFICATION_TEST_GO=/absolute/real/go1.26.8/bin/go \
  python3 -B -m unittest test_run.QualificationSourceCLITests
```

The real PostgreSQL CLI gate remains a separate required workflow exercise; the
tiny Go and offline validator regressions do not substitute for it. Preserve
original failures, exact candidate receipts, and owned cleanup evidence. Native
qualification likewise needs the actual independent cases, not these regressions.

## Hosted PostgreSQL workflow

The owned Actions PostgreSQL service is exercised through the same CLI by:

```sh
python3 -B validation/qualification/ci_pg_gate.py \
  --evidence-dir "$RUNNER_TEMP/qualification-pg-evidence" \
  --source-commit "$GITHUB_SHA"
```

The helper requires the existing private
`CELLGLEN_TEST_POSTGRES_DSN_FILE`, the selected Go 1.26.8 toolchain, and a new
evidence directory outside the checkout. It creates a private PG plan and invokes
`run.py --family pg`, rather than running a detached direct Go command. The hosted
fixture needs no local shared-runtime or native profile.

Only `public/summary.json`, `public/source-sha.txt`, and
`public/go-events.jsonl` under that evidence root are uploadable. The exported
events omit raw `Output` and unknown test names. `private/` retains the plan,
acceptance, run records, raw child diagnostics and failure evidence; never upload
that directory or the caller's DSN file. The helper neither copies the DSN into
artifacts nor deletes the caller's DSN. Source binding and cleanup receipts remain
separate from any native-zero or product-E2E claim.

For a nonzero CLI exit, the summary may additionally contain `cliCheck`: an
explicitly allowlisted fixed `run.py` PG failure code, observed only from an
owned, single-link, mode-0600 regular private stdout file of at most 4096 bytes.
The JSON must contain exactly `version: 1`, `ok: false`, and `check`, with no
duplicate keys. Unknown codes, malformed/oversized JSON, unsafe files, and observer
errors omit the hint. No arbitrary error text, paths, DSNs, tokens, stderr, or Go
`Output` is published. The hint does not change `candidate_cli_failed`, the CLI
exit code, acceptance classification, `effects: not_assessed`, or no-replay
semantics, and does not establish the cause of an unavailable original failure.
Success still requires all existing source, acceptance, outcome, and Go-event
checks. This observer neither dispatches nor retries any command.

Only for `child_failed_private_evidence_retained`, `failureObservation` may
add best-effort facts from the **original** `private/run/stdout.private`.
Its fixed `state` is `observed`, `invalid_stream`, `limit_exceeded`, or
`unavailable`. The `tests` and `packages` maps contain only the four required
test identifiers and two package identifiers from `run.py`'s `PG_TESTS`, with
statuses `pass`, `fail`, `skip`, `unfinished`, or `not_observed`. Test facts
require the exact registered test/package pair; arbitrary tests, subtests,
unknown packages and raw output are never projected. Identical terminals are
deduplicated; contradictory terminals or malformed/duplicate-key/truncated JSON
invalidate the observation. Partial valid streams can show `unfinished`; this
does **not** mean timeout. A nonzero Go exit's cause remains unknown.

The observer opens pinned private directories and the owned, single-link,
mode-0600 regular stream without following symlinks, nonblocking and close-on-exec;
it checks descriptor identity/metadata before and after reading and rejects a
replaced path. Limits are 4 MiB, 64 KiB per line, and 20,000 events. Invalid,
unavailable or over-limit observations release no partial terminal facts.
Observer exceptions cannot replace the original failure. These hints confer no
qualification success, cleanup, custody, replay, retry, or effect authority.
No additional artifact or workflow is introduced.
