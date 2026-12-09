# Contributing to CellGlen

Thank you for contributing to CellGlen. This guide covers our project scope, local development workflow, pull-request conventions, and secret-scanning hygiene.

- **Architecture and component map:** [Development and verification](docs/development/contributing.md)
- **Documentation authoring and preview:** [Write and preview documentation](docs/development/documentation.md)
- **Vulnerability reporting:** [SECURITY.md](SECURITY.md)

## Scope and Principles

- **Stay in the infrastructure layer.** CellGlen owns sandbox, process, file, port, and checkpoint lifecycles, execution ownership, physical resource protection, storage bindings, and deployment auth/recovery. Business user accounts, billing, tenant IAM, and agent workflow orchestration belong above this layer.
- **Keep one authority per fact.** Update the owning module or documentation page rather than duplicating contracts in multiple places.
- **Prefer clean cutover before 1.0.** Update callers, configuration, tests, and docs together instead of carrying dead compatibility shims.
- **Write in English.** Use English for code, comments, documentation, commit messages, and pull requests.
- **Respect shared environments.** Use isolated ports, credentials, and temporary directories; leave unrelated work and unresolved operations untouched.

## Local Development Quickstart

### Prerequisites

- **Linux** (`x86_64` with `/dev/kvm` for real Firecracker VM execution; standard `ext4` works via sparse copy, and XFS with `reflink=1` or `btrfs` is recommended for instant CoW clones).
- **Go 1.26+** (`github.com/cwj2001/cellglen`, `CGO_ENABLED=1` and a C compiler for SQLite).
- **Python 3.11+** for offline verification suites and helper scripts.
- **Node.js 22+** for documentation builds, link checks, and JS SDK protocol regressions.

> [!NOTE]
> Firecracker template and checkpoint disk copies automatically fall back to sparse copy on standard Linux `ext4` when reflinks are unavailable (`cp --reflink=auto --sparse=always`). For instant zero-copy clones in local tests and deployments, point `TMPDIR` or `worker.home` at XFS (`reflink=1`) or `btrfs`.

### Build and Fast Local Checks

```sh
# Build all 3 CellGlen binaries
go build ./cmd/cellglen ./cmd/cellglen-envd ./cmd/vmm-helper

# Static analysis and race-enabled Go tests
go vet ./...
go test -race -count=1 ./internal/... ./cmd/...

# Documentation link checks (no npm install required)
node docs/scripts/check-links.mjs
node --test docs/scripts/check-links.test.mjs
```

For full VitePress builds and local preview, see [Write and preview documentation](docs/development/documentation.md).

### Full Local Verification

Before opening a merge-ready pull request:

- **Full Go & PostgreSQL baseline**: configure a disposable PostgreSQL database and a private `0600` DSN file in `CELLGLEN_TEST_POSTGRES_DSN_FILE`, then run `bash scripts/merge-gate.sh /absolute/path/to/new-evidence-dir`.
- **Runtime, SDK, egress, or storage changes**: run the affected live Firecracker suites under `validation/sdk/`, `validation/sdk-python/`, and `examples/zero-trust-demo/` and verify zero leftover VM/host resources.
- **Documentation-only changes**: run `npm --prefix docs run check` and verify VitePress builds for both `/` and `DOCS_BASE=/cellglen/`.

## Branch and Pull Request Conventions

- Branch from refreshed `origin/main` using a descriptive topic name (`feat/<topic>`, `fix/<topic>`, `docs/<topic>`, `refactor/<topic>`, `test/<topic>`, `ci/<topic>`, or `chore/<topic>`).
- Keep PRs focused on one logical change with clean, atomic commits.
- Never commit secrets, private keys, DSNs, host-specific paths, runtime journals, or build output.

### PR Title Format

Use Conventional Commits in lowercase imperative mood (under ~72 characters, no trailing period):

```text
<type>(<scope>): <concise imperative summary>
```

| Type | Use for | Example |
| --- | --- | --- |
| `feat` | User- or operator-visible capability | `feat(nodeagent): support multiple templates per node` |
| `fix` | Bug fix or security/correctness repair | `fix(egress): enforce host-only proxy ACLs` |
| `docs` | Documentation updates | `docs: split single-host and multi-node guides` |
| `refactor` | Structural change without behavior change | `refactor(server): unify placement admission validation` |
| `test` | Test additions or regression fixtures | `test(worker): add checkpoint archive corruption cases` |
| `perf` | Measurable latency, memory, or throughput improvement | `perf(worker): reduce template snapshot copies` |
| `ci` | CI workflows or developer tooling | `ci(regression): provision reflink TMPDIR` |
| `chore` | Maintenance or dependency updates | `chore(deps): update locked VitePress dependencies` |

Fill out [`.github/pull_request_template.md`](.github/pull_request_template.md) with a concise summary, grouped changes, verification table, and operational/rollback notes.

## Security and Secret Scanning

Never post credentials, access tokens, private configs, DSNs, guest memory/disks, or unredacted diagnostics in issues or pull requests. See the [security guide](docs/operations/security.md) and report vulnerabilities privately per [SECURITY.md](SECURITY.md).

Before pushing a branch, run the standalone Gitleaks **8.30.1** binary ([official release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)) through the same wrapper used by [secret-scanning CI](.github/workflows/secret-scan.yml):

```sh
python3 -I -B scripts/scan-secrets.py \
  --gitleaks /absolute/path/to/gitleaks \
  --ref origin/main --ref HEAD
```

Exit `0` means clean, `10` means findings, and `2` means a prerequisite or execution failure. Investigate findings privately; do not paste raw scanner output or add broad exclusions.

## License

CellGlen is licensed under the [Apache License 2.0](LICENSE). By contributing, you agree that your contributions will be licensed under the same terms. See [NOTICE](NOTICE) for attribution details.
