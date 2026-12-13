# Development and verification

CellGlen's Go module path is `github.com/cwj2001/cellglen`. Use the component map to find the relevant code and the checklist to pick tests for your change.

See [CONTRIBUTING.md](https://github.com/cwj2001/cellglen/blob/main/CONTRIBUTING.md) for contribution standards, secret scanning, and PR conventions. For writing and previewing docs, use the [documentation workflow](documentation.md).

## Component map

| Location | Responsibility |
| --- | --- |
| `cmd/cellglen` | Unified CLI and daemon binary (`up`, `init`, `serve controller\|node-agent\|gateway`, `template build`, `host setup\|policy-apply`, `cluster`, `doctor`, `service`, diagnostics, and sandbox lifecycle). |
| `cmd/cellglen-envd` | Native pure-Go guest daemon (`envd`) implementing the E2B REST and ConnectRPC guest protocol plus ephemeral broker CA wiring. |
| `cmd/vmm-helper` | Root-owned Firecracker jail, network namespace, cgroup v2, and privilege-dropped NFLOG helper. |
| `internal/server` | Public E2B/management HTTP API, controller policy/placement, and local/remote adapters. |
| `internal/nodeagent` | Local/mTLS node service, SQLite execution journal, operations, credential broker runtime, and ownership. |
| `internal/worker` | Firecracker execution, physical CPU/RAM/disk/inode quotas, storage bindings, and checkpoints. |
| `internal/envd` | Native pure-Go guest daemon implementation (process, PTY, filesystem, watch, metrics, auth, broker CA). |
| `internal/egress`, `internal/egressdns`, `internal/egressbroker` | Default-deny per-slot `nftables` compiler, protection table, per-slot node DNS proxy, and transparent selective-SNI credential broker. |
| `internal/fctemplate`, `internal/helperpolicy` | In-process Firecracker template preset builder and atomic root helper policy updater. |
| `internal/checkpointstore` | Sparse zstd checkpoint S3 artifact storage, publication, and transport. |
| `internal/deploymentcheck` | Offline configuration schema and cross-role consistency validator (exposed via `cellglen config check`). |
| `internal/cli` | Implementation of `cellglen` subcommands, including host setup, cluster setup, and server startup. |
| `operations/` | Optional systemd unit renderer and deployment configuration examples. |
| `validation/` | JavaScript and Python E2B SDK integration tests, storage checks, and Go/PostgreSQL test tooling. |

## Build the Go binaries

Build on Linux with Go 1.26.0 or newer (`go.mod`), CGO enabled, and a C compiler for SQLite. The regression and release workflows use Go 1.26.8. From the repository root:

```sh
mkdir -p build/bin && CGO_ENABLED=1 go build -o build/bin/ \
  ./cmd/cellglen ./cmd/cellglen-envd ./cmd/vmm-helper
```

The executables are in `build/bin/`. For a Linux `amd64` release archive, use `bash scripts/build-release.sh`, which builds the guest daemon with CGO disabled and includes the installer and checksums.

Plain `cellglen config check` validates only the selected client profile. To validate deployment configuration without starting services, use `cellglen config check --local --controller FILE` for single-host mode. For a cluster, use `cellglen config check --controller FILE` with one `--node FILE` for **every** configured execution node, and add `--gateway FILE` if checking a gateway.

## Choose the right checks

| Change | Checks to run |
| --- | --- |
| Prose | Verify instructions against the implementation, validate links (`node docs/scripts/check-links.mjs`), and inspect the built site. |
| Documentation site or build tooling | Use Node.js 22 or newer. Follow the [documentation workflow](documentation.md) for source checks and builds at both `/` and `/cellglen/`. |
| API, CLI, SDK, processes, files, or ports | Run focused Go or SDK tests, then the applicable live Firecracker suite below. |
| Persistence or recovery | Test reopening the relevant SQLite or PostgreSQL store and check the behavior after a restart. |
| Authentication, isolation, or concurrency | Include rejection and cleanup checks. For Go concurrency changes, run the affected tests with `-race`. |
| Performance or capacity | Compare the same workload and environment before and after the change. |

## Run the repository baseline

The regression workflow uses Python 3.12 and Node.js 22.23.3. Install the locked JavaScript test dependencies, set `CELLGLEN_TEST_POSTGRES_DSN_FILE` to the absolute path of a private `0600` file containing the DSN for a disposable PostgreSQL database, and choose a new directory for results:

```sh
npm --prefix validation/sdk ci --ignore-scripts
bash scripts/merge-gate.sh /absolute/path/to/new-private-results
```

The baseline runs `go vet`, uncached race-enabled Go tests (including PostgreSQL tests), and offline Python tests. It reports tests skipped for missing prerequisites separately.

For live tests, use a Firecracker deployment on a Linux `x86_64` host with `/dev/kvm`. Pick a suite that exercises the behavior you changed:

- JavaScript lifecycle and checkpoints: [`acceptance.mjs`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/acceptance.mjs) and [`shared-checkpoint.mjs`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/shared-checkpoint.mjs).
- JavaScript SDK compatibility, including pause/resume, snapshots, vault CRUD, and running network-policy replacement: [`e2b-compat.mjs`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/e2b-compat.mjs). It defaults to the `base` template; set `CELLGLEN_TEMPLATE` to select another installed template. The node ceiling must permit the test destination (`203.0.113.10/32` for the update-only case). To verify live header injection, set both `CELLGLEN_TEST_HTTPS_HOST` and `CELLGLEN_TEST_HTTPS_ECHO_URL` to a trusted HTTPS test fixture that echoes the synthetic `X-CellGlen-Injected` header. For this case allow the fixture hostname on HTTPS in the ceiling and configure a resolver.
- Python sync/async interoperability and egress selectors: [Python SDK validation](https://github.com/cwj2001/cellglen/blob/main/validation/sdk-python/README.md).
- Sandbox isolation and credential brokering: [Security demo](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md).

## Isolate test runs

Use a disposable deployment for live tests so changes to test sandboxes, storage, or network policy cannot affect other users. Follow the selected suite's setup and cleanup instructions. Run performance and capacity tests on dedicated nodes.

## Prepare a pull request

See the [contribution guide](https://github.com/cwj2001/cellglen/blob/main/CONTRIBUTING.md) for branch naming, the PR template, and secret scanning. Include your test commands and results and note any relevant checks you could not run. Review the [security guide](../operations/security.md) before sharing diagnostics.
