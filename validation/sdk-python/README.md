# Python SDK validation

These tests cover selected workflows with the official E2B Python and
JavaScript SDKs, both pinned to **2.55.0**. Run the commands from the repository root.

## Offline checks

Use Python 3.12, as in regression CI, for the default discovery run:

```sh
python3 -B -m unittest discover -s validation/sdk-python -p 'test_*.py'
```

The default run does not require an SDK install or a VM. It covers the Python
documentation examples and checks local fixtures, client reporting, and
recovery after lost replies. Optional tests are skipped unless selected.

For checks that use the actual SDKs, the Python lock is for Linux `x86_64` and
CPython 3.14.7. `requirements.txt` pins the SDK wheel only; it does not lock its
dependencies. Use Node.js **22.23.3** on `PATH` for the JavaScript bridge and
version test. With that Node.js version selected:

```sh
python3.14 -m venv /absolute/private/sdk-venv
/absolute/private/sdk-venv/bin/python -m pip install --require-hashes --only-binary=:all: \
  -r validation/sdk-python/requirements-linux-py314.lock
npm --prefix validation/sdk ci --ignore-scripts
```

Two optional checks still run without a deployment:

- `test_watch_async.py` uses the installed Python SDK against loopback HTTP
  with real Linux inotify. Set `CELLGLEN_WATCH_ASYNC_PYTHON` to the SDK
  environment's Python executable to check cancellation, deadlines, and stream closure.
- `test_version_profile.py` needs `go` and the pinned Node.js on `PATH`, and the
  installed SDKs. Run it with the SDK environment's Python and set
  `CELLGLEN_ENVD_BIN` to a Linux `amd64` build of `./cmd/cellglen-envd` made with
  `CGO_ENABLED=0` and `-trimpath`. It checks the executable's build settings and
  current default version (`0.10.0+cellglen.native1`), then checks how the SDKs
  parse that version from a loopback response. It does not boot the guest.

## Run the live interoperability tests

[`run.py`](run.py) uses an existing Firecracker test deployment; it does not
provision one. The four cases create sandboxes one at a time and check Python
sync/async and JavaScript reconnects to the same running guest, command output
and stdin, binary file round trips, stat/mkdir/list/rename/remove, and file
watch events and cleanup. The short-lifetime case also checks rejection of
wrong, stale, and expired access tokens. This runner does not capture or restore
checkpoints.

Choose a configured template with the native guest daemon at
`/usr/local/bin/envd`. Build templates with `cellglen template build`; take
`envdSHA256` from that template's `template.json` (`firecracker.template/2` or `firecracker.template/3`).
The watch checks compare it to the executable in
the guest. The runner and
[`first-sandbox.py`](../../docs/examples/first-sandbox.py) both create through
the SDK, without selecting a storage mode in the request. Configure a
deployment default storage binding or a default storage mode of `none`.

Create a JSON input file outside the checkout. It must be a regular, single-link
file owned by the caller, with mode `0600`, at most 1 MiB, in a caller-owned
mode `0700` directory. Use these fields:

| Field | Value |
| --- | --- |
| `apiUrl`, `sandboxUrl` | Management and sandbox data origins. Use HTTPS; HTTP is accepted only for loopback. Omit URL credentials, paths, queries, and fragments. |
| `apiKey`, `templateID` | The test deployment key and configured template ID. Keep the key in the private input file. |
| `timeoutMs` | Initial lifetime from 120,000 to 600,000 milliseconds, in whole seconds. |
| `expiryTimeoutMs` | Optional short lifetime from 15,000 to 60,000 milliseconds, in whole seconds; defaults to 30,000. |
| `nodePath` | Absolute path to the Node.js 22.23.3 executable. |
| `watchObserver` | Object with the template's 64-character lowercase `envdSHA256`. If set, `envdPath` must be `/usr/local/bin/envd`. Required for `run`. |

For private CAs, set `SSL_CERT_FILE` and clear `SSL_CERT_DIR` for Python; set
`NODE_EXTRA_CA_CERTS` for Node.js. Keep TLS verification enabled. Use a new
state directory name under an existing caller-owned mode `0700` directory:

```sh
PYTHON=/absolute/private/sdk-venv/bin/python
export E2B_CONNECTION_RETRIES=0
"$PYTHON" -B validation/sdk-python/run.py --mode preflight --input /absolute/private/sdk-input.json
"$PYTHON" -B validation/sdk-python/run.py --mode run --input /absolute/private/sdk-input.json \
  --state /absolute/private/new-sdk-run
```

Preflight checks dependencies and input without contacting the deployment.
A successful run reports all four cases passed and their sandboxes absent from
the API. If interrupted or cleanup fails, keep the original input and state.
Cleanup checks the recorded ID and metadata before deleting; it does not create
a replacement sandbox.

```sh
"$PYTHON" -B validation/sdk-python/run.py --mode cleanup --input /absolute/private/sdk-input.json \
  --state /absolute/private/new-sdk-run
```

If a create reply was lost and no sandbox ID was recorded, investigate the
original operation using the private state. Keep the state and logs private.
API absence does not prove that all VM processes or host resources were
released; check the test node separately.

## Check network selectors

With the same Python SDK environment and `E2B_CONNECTION_RETRIES=0`,
[`network_selectors.py`](network_selectors.py) has two modes:

```sh
"$PYTHON" -B validation/sdk-python/network_selectors.py offline
"$PYTHON" -B validation/sdk-python/network_selectors.py real \
  --input /absolute/private/selectors.json --receipt /absolute/private/new-selectors-result.json
```

`offline` checks the create request JSON emitted by both Python clients without
network access. `real` uses the same private-file and origin requirements as
`run.py`, but takes only `apiUrl`, `sandboxUrl`, `apiKey`, `templateID`, and
`timeoutSeconds` (30–120), plus an optional `domainSelector` object with
`allowOut` and optional `denyOut` arrays. It needs a node egress ceiling that
allows the test IP `198.18.47.2` and any selected domains. It checks the
effective policy reported by the API, rejection of invalid selectors and
public ingress, and refusal of missing or invalid data tokens. It attempts to
remove each sandbox by its returned ID. Use a new result filename in a private
directory and keep it if the run is interrupted; there is no cleanup mode.

These selector tests cover creation, not runtime mutation or the secret vault.
CellGlen's `PUT /sandboxes/{id}/network` replaces the egress policy and dynamic
header rules of a running sandbox, returning `204` on success. Omitted request
fields are cleared. The controller also exposes authenticated `/secrets` routes
to create, update, or delete vault entries and read their metadata without
returning secret values. The
[JavaScript compatibility suite](../sdk/e2b-compat.mjs) exercises vault CRUD
and runtime network-policy replacement. It defaults to the `base` template;
set `CELLGLEN_TEMPLATE` to select another installed template. The update-only
case requires a node egress ceiling allowing `203.0.113.10/32`. To verify live
HTTPS credential injection, set both `CELLGLEN_TEST_HTTPS_HOST` and
`CELLGLEN_TEST_HTTPS_ECHO_URL` to a trusted test fixture returning the lowercase
hex SHA-256 of the full synthetic `X-CellGlen-Injected` value in the JSON field
`headerSHA256["x-cellglen-injected"]` (as in `mock-infra` `/echo`). Permit HTTPS to the fixture hostname
in the node ceiling and configure DNS for that case.
With `CELLGLEN_TEMPLATE=python`, `CELLGLEN_TEST_HTTPS_HOST=api.mock.test` and
`CELLGLEN_TEST_HTTPS_ECHO_URL=https://api.mock.test/echo`, the suite also uses
`mock-infra`'s `/substitution/{token}` endpoint to check header, query, path,
JSON and form injection and redaction before and after a live key rotation
from a single guest process. Set `CELLGLEN_REQUIRE_SUBSTITUTION_ACCEPTANCE=1`
to fail before starting the suite if this scenario would be skipped.
