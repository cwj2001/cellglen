# Development and verification

Start with the component that owns the behavior you want to change, and test the result through the interface a caller uses. CellGlen's Go module path is `github.com/cwj2001/cellglen`.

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
| `internal/fctemplate`, `internal/helperpolicy` | In-process offline Firecracker template preset builder and atomic root helper policy updater. |
| `internal/checkpointstore` | Sparse zstd checkpoint S3 artifact storage, publication, and transport. |
| `internal/deploymentcheck` | Offline configuration schema and cross-role consistency validator (exposed via `cellglen config check`). |
| `internal/cli` | Implementation of `cellglen` subcommands, `up` bootstrap, `serve` roles, private profiles, and operation receipts. |
| `operations/` | Systemd unit renderer (`operations/systemd/`) and example node/gateway configs. |
| `validation/` | JS & Python E2B SDK consumer suites, storage-mode checks, qualification suites, and merge-gate runner. |

Keep execution outcomes tied to their owning node. If a controller view cannot be updated after a successful operation, preserve that success rather than replaying the operation. User management, billing, and workflow orchestration belong in the application layer above CellGlen.

## Build the Go binaries

Use Go 1.26+ (`go.mod`) with `CGO_ENABLED=1` and a C compiler for SQLite. From the repository root:

```sh
go build ./cmd/cellglen ./cmd/cellglen-envd ./cmd/vmm-helper
```

To build a complete reproducible 3-binary Linux `amd64` release archive (including statically linked `cellglen-envd`, `LICENSE`, `NOTICE`, and `SHA256SUMS`), run `bash scripts/build-release.sh`. Never start `cellglen serve controller` or `cellglen serve node-agent` against live state just to test config syntax — use `cellglen config check` offline instead.

## Choose the right checks

| Change | Checks to run |
| --- | --- |
| Prose | Verify instructions against the implementation, validate links (`node docs/scripts/check-links.mjs`), and inspect the built site. |
| Documentation site or build tooling | Run `npm --prefix docs run check`, `build`, `check:built`, and preview tests for both `/` and `DOCS_BASE=/cellglen/`. |
| API, CLI, SDK, processes, files, or ports | Run unit/race tests and the affected live E2B SDK consumer suites (`validation/sdk/`, `validation/sdk-python/`). |
| Journal, metadata, or recovery | Test the actual storage engine, reopen/restart behavior, partial or corrupt input, and preservation of accepted identities. |
| Authentication, isolation, resources, or concurrency | Test negative boundaries, races (`-race`), cancellation, lost replies, and independent resource cleanup. |
| Performance or capacity | Compare fixed versions, environments, and workloads, including failures and resource cost. |

## Run the repository baseline

Prepare a disposable PostgreSQL database and a private `0600` DSN file in `CELLGLEN_TEST_POSTGRES_DSN_FILE` (test credentials only), then run:

```sh
bash scripts/merge-gate.sh /absolute/path/to/new-private-evidence-dir
```

The baseline runs `go vet`, uncached race-enabled Go suites, disposable PostgreSQL tests, and offline Python suites. Environment-dependent exclusions are reported separately; run affected excluded paths in their proper environment.

For real Firecracker KVM end-to-end verification, use the retained SDK and security suites:

- JavaScript core & checkpoint suites: [`validation/sdk/acceptance.mjs`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/acceptance.mjs) and [`validation/sdk/shared-checkpoint.mjs`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk/shared-checkpoint.mjs)
- Python sync/async & egress selector suites: [`validation/sdk-python/`](https://github.com/cwj2001/cellglen/blob/main/validation/sdk-python/README.md)
- Live 7-stage security gauntlet: [`examples/zero-trust-demo/`](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md)

## Isolate test runs

Run functional end-to-end tests with dedicated ports, processes, temporary directories, and test credentials so concurrent runs never interfere with one another. Performance, capacity, and soak runs should use dedicated test nodes.

If a reply is lost during a test run, retain original IDs, credentials, deadlines, and operation records — inspect the unknown accepted operation rather than replaying under a new identity, and verify owned cleanup independently.

## Prepare a pull request

1. Describe the caller-visible change and identify the owning component.
2. Branch from refreshed `origin/main` and keep changes focused on one logical topic.
3. Add or update behavioral regression tests covering real contracts rather than internal wiring.
4. Run all applicable checks and secret scanning (`scripts/scan-secrets.py` with standalone Gitleaks `8.30.1`).
5. Update the owning guide or reference page when behavior changes.
6. Fill out [`.github/pull_request_template.md`](https://github.com/cwj2001/cellglen/blob/main/.github/pull_request_template.md) with commands, results, and any environment exclusions.

Review the [security guide](../operations/security.md) before sharing any diagnostics or evidence.
