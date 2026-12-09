# Official Python / JavaScript core acceptance

Use this bounded, directly runnable acceptance consumer to exercise
interoperability between the official JavaScript SDK and Python sync/async SDK.
It covers the selected public command/file workflows and both JS/Python
interaction directions, not the complete E2B protocol. Retained code and a
passing loopback fixture are not runtime qualification; recorded profiles below
are separate. The public CLI runs the consumer, and observer regressions check
its reporting and custody behavior. The SDK is neither forked nor monkeypatched;
private SDK tokens, transport pools and handle constructors are not accessed.
Executable requirements are in `case-plan.json`.

- [Set up dependencies and run offline checks](#dependencies-and-offline-checks).
- [Supply the canonical guest artifact for built-profile acceptance](#canonical-built-profile-acceptance).
- [Prepare an independent backend and private inputs](#independent-backend-and-private-inputs).
- [Run the public CLI](#exact-public-commands) with the required
  [sequential case custody](#four-births-sequential-custody), then follow
  [durable-state and cleanup responsibilities](#durable-state-and-cleanup-responsibility).
- Read the [historical pre-Firecracker records](#historical-pre-firecracker-records), separate
  [Stat](#public-file-stat-extension) and
  [filesystem lifecycle](#public-filesystem-lifecycle-extension) results, and
  [public-contract gaps](#explicit-public-contract-gaps).

## Dependencies and offline checks

Use Python **3.11 or newer** (the official SDK itself requires 3.10), official
Python `e2b==2.55.0`, official JavaScript `e2b@2.55.0`, and **Node22.23.3**.
The bridge checks the actual Node version and installed JS package version and
uses the existing `validation/sdk` install and lock, not another npm package.
The Node paths shown below are neutral placeholders. Replace them with the
absolute path to your own verified **Node22.23.3** installation, not a
different Node version. From the repository root:

```sh
python3.14 -m venv /absolute/private/python-sdk-venv
/absolute/private/python-sdk-venv/bin/python -m pip install --require-hashes --only-binary=:all: -r validation/sdk-python/requirements-linux-py314.lock
PATH=/absolute/node-v22.23.3-linux-x64/bin:$PATH npm --prefix validation/sdk ci --ignore-scripts
python3 -m unittest discover -s validation/sdk-python -p 'test_*.py'
```

`requirements-linux-py314.lock` freezes all 28 resolved packages with artifact
hashes for the selected Linux x86_64 / CPython 3.14.7 environment. The installed
official SDK passes the no-network consumer preflight in that environment;
this is not guest or product qualification. `requirements.txt` pins only the
official SDK wheel. Other interpreter/platform combinations need their own
recorded dependency resolution and acceptance rather than inheriting this lock's
environment claim.
Reuse an already verified install; do not reinstall dependencies for each run.
The parent discovery loader is `validation/test_sdk_python.py`.

Default discovery is stdlib-only. The command-process regressions use Bash and
optionally Node; the observer cases use a real Python child and loopback protocol
fixture, not a substitute SDK claiming product success. They retain accepted and
lost-reply custody/no-replay, exact cleanup, ownership refusal, incomplete-case
rejection, bridge publication failures and public redaction. These cases do not
require a deployment credential or VM. Explicit built-profile selection below
additionally requires the actual SDKs, Node and Go; missing prerequisites then
fail rather than silently skip.

Select the retained real-SDK async lifetime regression with an existing qualified
interpreter; unset selection is an explicit skip, while an invalid selected
interpreter or SDK version fails:

```sh
CELLGLEN_WATCH_ASYNC_PYTHON=/absolute/private/python-sdk-venv/bin/python python3 -m unittest discover -s validation/sdk-python -p test_watch_async.py -v
```

This uses official2.55.0, loopback HTTP, real local mutations and inotify. Its
protocol process identity is explicitly synthetic; it is not envd/guest
qualification. It covers caller cancellation, server-deadline termination and
resource closure without fallback stop masquerading as deadline success.

## Canonical built-profile acceptance

Built-profile acceptance requires the supplied read-only manifest and its sibling
`envd`, together with the SDK/tool dependencies above. The canonical input is a
real new binary with version
`0.10.0+rotation.transaction41.health1` and SHA
`cb1eca7e2dfc77983d571e2fc1a1a12087d743ee9b5fb5fc4ffb856b0234072b`.
It retains local-patch identity and is not an upstream release claim. Old
`8fc…` artifacts and their original qualification are not rewritten.

**Maintainer context:** the version delivery owns the guest build recipe,
health-response patch and producer migration. PR66 consumes its actual artifact
and retains SDK acceptance; it does not maintain a second build implementation or
profile default. The earlier parallel development-format experiments remain
historical evidence, not the selected runtime input.

Run the consumer's acceptance against the supplied read-only manifest and its
sibling `envd`, reusing the existing SDK environment:

```sh
PATH=/absolute/node-v22.23.3-linux-x64/bin:$PATH \
CELLGLEN_ENVD_PROFILE_MANIFEST=/absolute/supplied-build/manifest.json \
/absolute/private/python-sdk-venv/bin/python -B -m unittest discover -s validation -p 'test_sdk_python.py'
```

`test_version_profile.py` validates the actual bytes, declared source/schema and
patch identities, real Go build information, SHA-gated `-version` early-exit
output, and unmodified Python sync/async and JavaScript descriptor construction.
Both selected SDKs enable the `>=0.1.0`, `>=0.5.7` and `>=0.10.0` feature floors.
Their equality/ordering is not identical: SemVer ignores local build metadata,
while PEP440 orders this local version above its base release.

The new guest reports its actual `pkg.Version` on the existing `/health`
response; it must not infer the value from caller headers, metadata or a CLI.
Neither source tests nor this build/parser acceptance supply a sandbox-bound
version fact. Without an explicitly selected manifest, the external-artifact
case is skipped—not passed—and no old cache is adopted. With one selected,
missing SDK/tool/artifact prerequisites fail.

The canonical producer/pin and execution authority merged through PR76 at
`0f20c379cfad9bd97fbeae8cb1acb8372b449210`. Normal genuine preparation and
trusted final-health observation remain required for each applicable profile.
Do not bypass the pin, relabel `5abc…`, add `/init` merely for a restored
version, or borrow a live fixture. Build/parser success alone is not a Ready
image or guest qualification.

### Historical pre-Firecracker records

Historical pre-cutover passes (preserved in Git history) do not qualify the
current Firecracker + jailed `vmm-helper` + native `cellglen-envd` execution
chain (see [compatibility](../../docs/reference/compatibility.md)). The
consumer's own `productQualification: unqualified` and
`physicalZero: not_established` reports remain unchanged: an API observer does
not grant itself the parent's independent runtime/cleanup proof.

### Public file Stat extension

The same four-case CLI requires public JavaScript `files.getInfo()` and Python
sync/async `files.get_info()` assertions.

Regular and empty files and a directory use absolute owned guest paths.
Compare name/path/type, actual size, permission mode including0, permission
string, owner/group and a controlled whole-second mtime with independent
Bash/BusyBox `stat`; the fixture does not need guest Python. After changing
file size/mode/mtime, the same SDK handles must observe fresh metadata.
Missing paths require the selected SDK's missing-file error, not a pinned
message. Python rounds timestamp microseconds while JavaScript truncates to
milliseconds; this profile does not claim nanosecond equality.

Stat-specific wrong/stale-token and original-expiry checks preserve the existing
raw file/process proof. An SDK missing-file exception alone is never proof that
the instance expired; ambiguous Stat404 requires the same preexpiry token proof
and authoritative management absence. No postexpiry connect or renewal occurs.
Symlinks, xattr writes, recursive listing, large transfers and durability are
outside this selected extension.

This is a non-product consumer/assertion change: its affected real acceptance is
the existing four-birth/zero-Full cohort. The current unchanged core and immutable
runtime qualification remain separate prerequisites. If production behavior,
guest bytes or the core path changes, the parent must reclassify and run the
applicable core/Full gates rather than treating this extension as an exemption.

The original `a2c1d93` attempt remains 3 passed/1 failed at a wrong-token
denial-format assertion before expiry, using4Native/0Full. After a source-proven
observer fix and real HTTP RED/GREEN regression, a separately authorized fresh
four-case cohort passed using another4Native/0Full. The remote node emits
plaintext401/410 via `http.Error`; the gateway can emit JSON. Only exact
non-disclosing plaintext pairs or bounded scalar error envelopes pass; appended
metadata does not. Both cohorts' Native/journal/pool/port/S3 cleanup were
independently proved. Original state/failure and current source-bound receipt
hashes remain separate; no failed create was replayed or refunded.

### Public filesystem lifecycle extension

The existing four-case CLI additionally requires official JavaScript and Python
sync/async directory creation, direct-child listing, rename and scoped removal.

Use only small ordinary files/directories under absolute owned paths and the
explicit guest user. Creation returns true for a new directory and false for an
existing directory; a file at that path is an error. Default and explicit depth1
listing must describe all direct children without duplicates or grandchildren;
no cross-backend lexical-order promise is made. Rename uses an absent sibling
destination on the same filesystem and verifies returned metadata, source
absence, exact destination bytes and unchanged unrelated siblings.

The pinned guest ensures destination parents before attempting rename. A missing
source can therefore leave newly created parent directories despite returning an
error. The selected negative case uses an already-existing parent and checks
the actual bounded namespace rather than inventing transactional rollback.
Removal covers a file and a small nonempty owned directory. Repeating removal
of an absent path succeeds in the guest's `RemoveAll`; the SDK does not silently
swallow authentication or arbitrary not-found errors.

Wrong/stale-token mutation tests compare independent guest membership, permission
modes, sizes and file hashes before and after denied operations. Original-token
expiry tests retain positive preexpiry evidence for every RPC and require both
raw refusal and rejection through the original public SDK handles. An absent
path's idempotent deletion is not evidence of authorization denial. Existing
Stat/file/process proofs, original deadlines, no-replay cleanup and fixed public
reports remain required. No new runner, mode or state format is introduced.

Symlinks/xattrs, large recursive inventories, overwrite or cross-filesystem
rename, atomic replacement, crash durability and a new product/native profile
remain outside this bounded extension.

The original `09a1363` cohort remains2passed/1failed/1notdispatched and charged
3Native/0Full. Its JS-origin persistent process was absent at a later async stdin
write. The observer's Start timeout incorrectly armed a10s remote-process
deadline even though the fixture was intended to span the original finite
sandbox grant. After a source-proven bounded Start/request separation and actual
public-SDK wire probe, a separately authorized fresh cohort passed4/4 using
another4Native/0Full. Neither the original PID's unobserved exit cause nor a
broader hard process-tree timeout guarantee is claimed. Original failures,
identities, resource charges and independent closure proofs remain separate.

### Public watch and polling lifecycle extension

The same four-case runner additionally exercises `WatchDir`, `CreateWatcher`,
`GetWatcherEvents` and `RemoveWatcher`. Python sync2.55.0 uses polling;
Python async and JavaScript use streaming. These are distinct public interfaces:
polling preserves each destructive event batch, while streaming retains callback
events and terminal observations. Neither exact event counts nor global ordering,
deduplication, losslessness or recursive coverage is promised.

Use small, unique, nonrecursive local directories. Each mutation stage requires
the expected create, write, chmod, rename-old/new or remove event and a separate
guest byte/mode/namespace witness. Explicit stop, stream cancellation and finite
stream deadline paths require actual kernel closure before removing the watched
directory. A stopped SDK handle, callback silence or terminal callback alone is
not a backend reclamation acknowledgement.

The pinned async transport creates its stream timeout in the opening caller
Task, although the SDK subsequently reads the stream in a background Task.
Opening the public watch in a dedicated Task prevents that timeout from
cancelling unrelated acceptance work. The finite SDK timeout is unchanged;
deadline acceptance still requires the actual RPC/server terminal callback and
kernel closure before any failure-cleanup stop. This does not qualify a
client-only timeout against a server ignoring the deadline. Early external
cancellation remains a failure, with original-instance cleanup and a redacted,
nonzero CLI report; it is not converted into successful watch termination.

The fixed read-only Bash sampler runs as guest root through the **already
retained public SDK command handle**, with finite10s command/request bounds.
It reads complete `/proc` symlink/fdinfo inventories without opening, duplicating
or consuming an inotify FD. It binds the actual envd PID, start ticks, UID,
executable path/hash/device/inode and retained directory device/inode. Startup
must add one attributable dedicated instance/mark; closure must return to the
actual baseline under unchanged identities. Empty marks on a retained extra FD,
FD counts alone, process restart, directory deletion and incomplete/racy samples
are failures or uncertainty, never proof of zero.

A descriptor can disappear between the `/proc/PID/fd/*` glob and its symlink
read while an unrelated guest command finishes. Such a read is explicitly
incomplete, not an empty inventory. Only the sampler's fixed transient
FD-disappearance/coherence result permits at most three read-only acquisition
attempts; canonical observation version2 retains every incomplete attempt.
The final sample must satisfy all original identity and inventory checks.
Root/tool/permission, executable, process/directory identity, format and arbitrary
SDK errors are not retried. Exhaustion is an evidenced failure. No watcher
creation, destructive Get, Remove or sandbox creation is replayed.

This is independent **kernel-state authority**, not independent transport:
observations share the SDK command path. No out-of-band host exec, reconnect,
renewal, private SDK token/watcher ID or raw VMM control fallback is used.
SDK private registries, Go maps, pending buffers, goroutines, heap reclamation
and abandoned-watcher TTL remain unqualified.

Raw polling retains only its own public Create response ID. Remove followed by
sequential Get/NotFound proves that ID's logical removal, not an SDK-private ID.
Wrong/stale-token calls must preserve the attributable resources and queued
original events without disclosing known names. A lost Create reply is UNKNOWN;
Get destructively drains, so a lost event batch is not replayed. Unknown effects
retain original-VM cleanup responsibility. Original-expiry assertions use
preexpiry positive evidence and retained original handles/tokens, not reconnect.
Outer VM deletion resolves bounded custody but cannot replace midlife stop proof.

Actual guest root/proc/tool access and coherent kernel samples are prerequisites,
not facts inferred from source files or host-only tests. Fresh Firecracker +
jailed `vmm-helper` real-VM execution and independent zero-residue proof remain
required to qualify this chain.





## Independent backend and private inputs

Run the consumer directly against an authorized, compatible test backend, using
owned listener ports, mutable state, credentials, identities and native catalogs.
There is no developer queue, dispatcher installation or per-run peer approval.
Do not create another runtime wrapper or require a per-session container.

The backend must enforce native **one-slot admission** for these four cases and
provide the existing guest Bash/BusyBox/Linux `/proc` template, original-grant
expiry/authentication enforcement and compatible API/gateway origins. The
separate core case needs its own two-instance capacity and catalog. Preserve
the established physical pool authority, aggregate headroom and occupied
capacity: different ports or private ledgers do not allocate physical resources,
and two node processes cannot open the same exclusive pool authority.

The recorded pristine export contains Full RAM and execution state, not merely
filesystem bytes. Successful import/integrity verification and matching
architecture do not establish destination KVM/register-state compatibility.
Use an actually qualified compatible host/artifact; preserve failed startup
identities and custody rather than replaying creates or rewriting saved state.

Use supported configuration interfaces for the required topology. A node has
one configured controller role; do not retarget a peer's live node or copy a
full host budget into another ledger. If no authorized stable backend or actual
independently assigned pool is available, report that execution prerequisite
without restoring an exclusion queue or borrowing private inputs. This consumer
starts no infrastructure and changes no host trust, templates or foreign state.

Fixture and state parents must be current-user-owned real directories, mode0700.
Input must be a current-user-owned nonsymlink regular file, single link, mode0600,
at most1MiB. Keep all files local and private; never put credentials in argv or
publish state/request/result files. Existing fixture fields are retained:

```json
{
  "apiUrl": "https://control.example.invalid",
  "sandboxUrl": "https://gateway.example.invalid",
  "apiKey": "private-deployment-credential",
  "templateID": "base",
  "timeoutMs": 240000,
  "storageBindings": [],
  "expiryTimeoutMs": 60000,
  "nodePath": "/absolute/node-v22.23.3-linux-x64/bin/node",
  "watchObserver": {
    "envdSHA256": "<exact 64-hex envdSHA256 from your firecracker.template/2 manifest.json>"
  }
}
```

`watchObserver.envdSHA256` must be the exact lowercase 64-hex SHA256 digest of
`/usr/local/bin/envd` from your deployment's `firecracker.template/2`
`manifest.json` (for example, built from `./cmd/cellglen-envd` or bundled in
`share/cellglen/envd` and installed by `cmd/fc-template`). `templateID` selects any T1-configured
template on the node. Note that unmodified official SDK `Sandbox.create()` does
not expose CellGlen's `storageMode: "none"` REST field; run against a deployment
with a configured default storage binding (or use `docs/examples/first-sandbox.py`
for explicit `storageMode: "none"` REST creation followed by SDK `connect`).

The example is a shape, not a fallback endpoint or credential. API/gateway
origins must be HTTPS, or literal loopback HTTP for a local protocol fixture.
`timeoutMs` is an explicit original grant120000–600000ms; `expiryTimeoutMs` is
an explicit short original grant15000–60000ms. Both must be whole seconds.
SDK handshake/request, foreground-command and attachment waits remain bounded
at 10s. The persistent stdin fixture's Start timeout is the original finite
sandbox grant: the pinned envd turns `Connect-Timeout-Ms` on Start into a remote
process deadline, whereas Connect only bounds its attachment. Neither deadline
renews the sandbox. Bridge execution is bounded at100s; original expiry waits
are bounded by the original short grant. There is
no keepalive, timeout update, grant extension, token refresh after expiry, create
retry, replay, replacement sandbox, checkpoint or Full-capture call.
Existing nonempty `storageBindings`, `defaultStorageBindingID` and binding payload
fields are preserved in private input and do not disqualify this profile. They
select deployment storage resources, not caller identities or authorization
scopes. Zero Full captures is unrelated to whether the deployment is S3-backed.

Use the existing authorized epoch CA without changing system trust. On the
selected Linux SDK/pyqwest/rustls stack, set `SSL_CERT_FILE` to that CA before
process startup/import and clear inherited `SSL_CERT_DIR`; these replace native
trust sources rather than adding to them. Python urllib uses the same authorized
CA. Node requires `NODE_EXTRA_CA_CERTS` (additive Node behavior). Supply approved
proxy/no-proxy settings consistently; never disable TLS verification or invent
an SDK CA kwarg. `E2B_CONNECTION_RETRIES=0` is mandatory before SDK import;
public `E2B(..., retries=0)` separately disables control-plane retries.
Default Node26 is not the selected runtime.

## Exact public commands

Preflight performs local dependency/runtime checks only: it makes no create,
connect, API or guest request and reserves no state. A run requires a **new,
nonexistent** state-directory name beneath an existing private parent:

```sh
E2B_CONNECTION_RETRIES=0 /absolute/private/python-sdk-venv/bin/python validation/sdk-python/run.py --mode preflight --input /absolute/private/sdk-input.json
E2B_CONNECTION_RETRIES=0 /absolute/private/python-sdk-venv/bin/python validation/sdk-python/run.py --mode run --input /absolute/private/sdk-input.json --state /absolute/private/NEW-run
E2B_CONNECTION_RETRIES=0 /absolute/private/python-sdk-venv/bin/python validation/sdk-python/run.py --mode cleanup --input /absolute/private/sdk-input.json --state /absolute/private/NEW-run
```

Run the separately required core chain with its complete private fixture input
and a new core state file. Its management/list/catalog assertions require an
owned fixture; do not filter foreign rows to make a shared deployment pass.

```sh
NODE22=/absolute/node-v22.23.3-linux-x64/bin/node
"$NODE22" validation/sdk/acceptance.mjs --input /absolute/private/core-input.json --state /absolute/private/NEW-core-state.json --mode snapshot
"$NODE22" validation/sdk/acceptance.mjs --input /absolute/private/core-input.json --state /absolute/private/NEW-core-state.json --mode cleanup
```

The core chain uses three native births and one Full capture; the multilingual
chain uses four births and no captures. Run them sequentially, retaining the
aggregate seven-birth/one-Full/max-two-instance budget, original request deadlines,
and existing memory/disk/admission guards. API cleanup is followed by independent
owned process/native/journal/reservation/port absence proof. Reuse unchanged
qualified artifacts read-only; rebuild changed candidate executables, not the
entire environment by default.


Do not rerun `run` after any outcome: the existing directory is refused before
any create. `cleanup` resumes only reconciliation; it never reruns failed cases,
creates a replacement, refreshes a token or issues connect. Preserve the same
input origins and original state; do not invent a new run identity to escape
unknown custody. The process emits one JSON report with fixed codes, fixed case
names and statuses. It does not expose API keys, tokens, endpoint addresses,
SID, VM bytes, nonce, PID, command output, private paths or exception bodies.
A zero exit status means **only the requested observer mode completed**;
`productQualification` remains `unqualified` pending independent real evidence.

## Four births, sequential custody

The required cases run in fixed order, at most four actual create dispatches,
with no parallel births and **zero Full captures**:

1. Official Python sync create/commands/files/info/list; exact stdout and stderr
   and exit23; guest-generated random binary bytes; JS public connect to the same
   SID, live PID/nonce check and binary marker mutation; Python exact readback.
2. The same using official Python async create and operations, including async
   info/list, followed by JS public connect and async readback.
3. Official JS create with independent custody journal; both Python sync and
   async public connect read and mutate the existing bytes/process state;
   JS verifies both mutations before cleanup. Neither Python connect creates.
4. One short-original-grant Python sandbox with sync and async handles acquired
   before expiry; wrong deployment credential, wrong and stale-prior-killed-instance
   token file/process rejection; unchanged original lifetime; original-handle file
   **and** process expiry denial, not merely management/list absence. Live
   cross-instance isolation belongs to the separate core max2 profile.

All cross-language evidence comes from the **same live VM**: guest random bytes,
a guest-generated nonce, the actual persistent process PID and `/proc` start
ticks, and command-state transitions caused by SDK stdin writes to that same PID.
Both languages attach to the running command and verify its nonce-tagged history;
every retained command handle is disconnected. Matching canned echo is not evidence.
Nonzero command output is checked separately in each language/runtime.

The synthetic guest workload uses Bash, BusyBox-compatible file tools and
`/dev/urandom`; it does not require a guest Python interpreter. Client language
support must not depend on installing that language inside the sandbox.
`test_guest_workload.py` executes the Python builders and the JavaScript-create
state checker against real Bash processes with no Python on the guest PATH.
It checks binary bytes, PID/start identity, stdin state, shell quoting, nonce
refusal and rejection of stale state. Synthetic inner shells skip login/rc
profiles; the test does not replace process output with mock responses.

This four-birth P1 profile **does not replace** the separately required core
profile of **three births and one Full**. The parent must obtain independent
core/Full evidence, native admission evidence, real SDK E2E and cleanup evidence.
No product E2E or native physical-zero result is included here.

## Durable state and cleanup responsibility

`state.json` is atomically replaced and fsynced, including its parent directory;
a per-run OS lock excludes concurrent run/cleanup use. Every case records
create intent **before** dispatch, and the reply's exact SID before observing
commands/files or publishing case success. The JS create child independently
fsyncs `javascript-create-bridge-custody.json` before dispatch and immediately
on reply. Parent failure, child nonzero exit, missing result publication, or
subprocess timeout cannot erase that journal: cleanup imports its exact SID.
There is inevitably no atomic transaction between the remote create and local
journal; a lost reply or crash before SID publication remains **owned unknown**.

Credential-bearing bridge request/result files and private failure diagnostics
live only in the private `bridge-secrets/` child directory. A cleanup exception
must not erase the original SDK error chain: the private diagnostic retains the
exception types and traceback in a mode0600 file, while public stdout stays a
fixed-code report. The credential-free `state.json` and JS create custody
journal remain outside it. Before execution, the run owner records the
private input and the entire secret directory as cleanup obligations. Failed
deletion remains unresolved; a successful API cleanup does not discharge it.
Retire secrets only after their exact original writers have stopped, while
retaining state and custody evidence for unresolved outcomes.

Cleanup requires exact retained SID and exact run/operation/case metadata, then
kills only that instance and requires authoritative `get_info` absence. Metadata
mismatch refuses deletion. Unknown without SID refuses cleanup and remains the
outer owner's reconciliation responsibility; do not substitute list absence,
re-create, or mark it zero. Keep private state and bridge files until the outer
owner resolves custody. Native resource-zero evidence is separate:
`physicalZero: not_established` is never changed by SDK API absence. Sequential
API deletion is not a claim that physical reclamation has completed; one-slot
native admission is an execution prerequisite, not a derived SDK fact.

## Explicit public-contract gaps

The historical baseline advertised `0.10.0-rotation.local`. Official Python
2.55.0 rejected it with `packaging.version.InvalidVersion` on a real JS-created
sandbox. That failure remains retained. PR76's genuine new guest and
execution-owned version observation enabled the positive P66 profile above;
no debug mode, rewritten descriptor, guessed version or private handle was used.

Default released sync/async/JS public connect sends `{}` without timeout or
memory changes. On Firecracker `origin/main`, CellGlen intentionally keeps
omitted-timeout `connect()` read-only (preserving the original deadline), while
explicit `setTimeout` / `set_timeout` and `connect(..., timeout=...)` perform
extend-only node-journal lease extensions (`endAt = max(endAt, now + timeout)`).
Upstream E2B v2 instead promises that omitted timeout can extend the running
sandbox to at least 300 seconds from connect. An unchanged original deadline on
empty connect is an intentional **documented semantic difference**, not upstream
parity. On `origin/main` (PR #167 A1), expiry or deletion also revokes active
HTTP/Connect data streams in milliseconds rather than waiting for client
timeouts.

Python2.55 has no public original-token property. Its `_envd_access_token` is
explicitly private and is never read here. The separately approved public HTTP
`POST /v2/sandboxes/{exact-owned-SID}/connect` with `{}` is bracketed by SDK
`get_info` equality for SID, template, metadata, envd and original deadline.
Before expiry, its public descriptor/token is observed twice across SDK connects,
held only in memory and proved authorized on both raw file and process routes.
The first case's killed-instance token supplies the **stale foreign** negative;
it does not establish live cross-instance isolation.

Opaque original Python handles are retained separately, not reconstructed or
claimed to expose the Python create reply's opaque original token. After the
original grant expires, the same preexpiry-observed HTTP token must receive401/410
for file **and** process;401 additionally requires authoritative management
absence. Each retained original sync/async handle must itself reject both
operations. Typed authentication/not-running denial is reported as `typed`;
exact generic `SandboxException` rejection is reported as `opaque` only when
paired with that exact raw expiry proof. Exception wording is never pinned.
Timeouts, unreachable subclasses, missing files, arbitrary non-SDK errors,
raw success or any successful SDK operation fail. No postexpiry connect occurs.

The real guest cases remain unqualified until exercised through the selected
candidate and actual backend. The independently runnable offline regressions
validate consumer custody only. Retain each real outcome without retrying
births, complete the required core chain, and independently prove owned-resource
and credential cleanup. Other sessions may remain active throughout.

## N1 pinned Python selector lane

`network_selectors.py` uses released `e2b==2.55.0` and the existing
`requirements-linux-py314.lock` (Python 3.14 Linux); no SDK source is modified.
Python's supported `allow_public_traffic=False` emits `allowPublicTraffic:false`.
It asserts the existing authenticated-only ingress invariant, not anonymous
access or additional egress authority. Omitting it defaults to `true`, which N1
rejects with 400. On Firecracker `origin/main` (`74d1844c`, N1 PR #172), both
numeric IP/CIDR selectors and canonical exact/subdomain-wildcard domain
selectors (`api.example.com`, `*.cdn.example.com`, enforced via the node's
per-slot `SO_BINDTODEVICE` DNS proxy and millisecond nftables timeout sets) are
supported within the operator's node ceiling. Invalid wildcards (`*.com`),
`allowPublicTraffic: true`, unrelated network fields (`egressProxy`, transforms),
and runtime network updates (`PUT /sandboxes/{id}/network`) remain rejected
with 400.

Offline, with no deployment or network requests:

```sh
E2B_CONNECTION_RETRIES=0 /path/to/pinned/venv/bin/python validation/sdk-python/network_selectors.py offline
```

This executes actual sync/async `Sandbox.create`, substituting only the exact
`e2b.api.client_sync.get_transport` / `client_async.get_transport` httpx seam
with `httpx.MockTransport`. It captures and checks official outgoing JSON for
`false`, `true`, `overlap` (`198.18.47.2`), `domain` (`api.example.com`,
`*.cdn.example.com`, deny `blocked.cdn.example.com`), and `invalid_domain`
(`*.com`); terminal synthetic 400 responses prevent constructing fake successful
handles. This proves serialization, not server enforcement or native connectivity.

The default `test_*.py` discovery remains stdlib-only. The mandatory pinned SDK
regression command explicitly adds `network_selectors_integration.py`:

```sh
cd validation/sdk-python
E2B_CONNECTION_RETRIES=0 /path/to/pinned/venv/bin/python -m unittest test_network_selectors network_selectors_integration
```

All tests must pass with zero skips. The integration module intentionally
fails if e2b is missing or not exactly 2.55.0; it never skips SDK coverage. It
includes the zero-network offline wire test (10 captures across sync/async) and
actual `real()` loop through official sync/async SDKs against an isolated
loopback HTTP management/data fixture. That fixture returns the public `egress`
descriptor (both numeric-only and domain-bearing shapes), preserves the `/32`
overlap grant narrowed by the node ceiling to TCP/UDP port 19547, checks
`domains`/`domainDeny` projection without leaking `domainProtectedAllow`,
rejects `allowPublicTraffic: true` and `*.com` with 400 and anonymous/foreign
tokens with 401, and checks exact-owned cleanup. It does not qualify a deployed
node or native execution.
The explicit integration lane also requires the `openssl` executable to generate
an owned test CA and a 127.0.0.1-SAN leaf. Its HTTPS protocol regression launches
fresh consumers with `SSL_CERT_FILE` set before SDK import/pool creation and
`SSL_CERT_DIR` cleared. The approved CA must pass; an unrelated CA must fail
without another accepted create. Certificate material and listeners remain local
to the test. Default stdlib discovery does not require OpenSSL or the SDK.

Real mode is explicitly operator-invoked, never auto-created or retried:

```sh
E2B_CONNECTION_RETRIES=0 /path/to/pinned/venv/bin/python validation/sdk-python/network_selectors.py real --input /private/selector-profile.json --receipt /private/new-selector-receipt.json
```

Input is an owner-only regular 0600 JSON file in an owner-only 0700 directory.
Required profile keys (with optional `domainSelector` when the node ceiling
permits domain allowlists):

```json
{
  "apiUrl": "https://management.example",
  "sandboxUrl": "https://data.example",
  "apiKey": "operator-secret",
  "templateID": "prepared-template",
  "timeoutSeconds": 60,
  "domainSelector": {
    "allowOut": ["api.example.com", "*.cdn.example.com"],
    "denyOut": ["blocked.cdn.example.com"]
  }
}
```

Omit `domainSelector` on numeric-only deployments to run the 4 numeric/negative
cases (`false`, `true` -> 400, `overlap`, `invalid_domain` -> 400) across sync
and async. Include `domainSelector` matching your node ceiling to additionally
verify domain allowlist/deny projection across sync and async.

The manual public-response observer uses `ssl.create_default_context()` so it
honors the same startup `SSL_CERT_FILE` trust as the unmodified official SDK.
Set the approved deployment CA before starting real mode and clear inherited
`SSL_CERT_DIR`; redirects and environment proxy discovery remain disabled on the
manual observer. No TLS-verification bypass or SDK CA keyword is supported.

Origins must be HTTPS (HTTP only for loopback), without credentials/path/query.
The operator prepares the deployment, template and existing bounded egress
ceiling. Lifetime is 30–120 seconds. This lane creates at most six originals,
sequentially, with `retries=0` and connection retries zero; true must return 400.
It records intent before each create, exact received owned IDs before observation,
public effective-policy responses, anonymous/invalid-token rejection and exact-ID
cleanup with public absence. No native `egress` keyword is passed to Python.
Go server regressions additionally exercise a genuinely foreign sandbox token.

The receipt must not exist: rerunning with the same receipt refuses before any
create. Lost replies retain UNKNOWN and original operation metadata for operator
inspection; never replace an UNKNOWN original or sweep by metadata/prefix.
Cleanup is attempted only for an exact returned ID; public absence is not physical
zero. Preserve the receipt and independently establish native/resource cleanup.
This lane does not qualify the main multilingual core chain or native connectivity.
