# Contributing to CellGlen

Thank you for contributing to CellGlen. This guide explains what belongs in the project and how to prepare a pull request.

- **Architecture and component map:** [Development and verification](docs/development/contributing.md)
- **Documentation authoring and preview:** [Write and preview documentation](docs/development/documentation.md)
- **Vulnerability reporting:** [SECURITY.md](SECURITY.md)

## Scope and principles

CellGlen provides infrastructure for running isolated sandboxes: it manages sandbox, process, file, port, and checkpoint lifecycles, enforces host resource limits, and connects sandboxes to operator-configured storage. Application accounts, billing, and workflow orchestration belong in the application that uses CellGlen.

## Local development quickstart

See [Development and verification](docs/development/contributing.md#build-the-go-binaries) for toolchain requirements and the release build. For a local build from the repository root:

```sh
mkdir -p build/bin && CGO_ENABLED=1 go build -o build/bin/ \
  ./cmd/cellglen ./cmd/cellglen-envd ./cmd/vmm-helper
```

This writes the three executables to `build/bin/`.

### Build and fast local checks

Run the tests for the packages you changed. For documentation, check source links with Node.js 22 or newer:

```sh
node docs/scripts/check-links.mjs
```

### Full local verification

Use the [developer checklist](docs/development/contributing.md#choose-the-right-checks) to pick checks for your change. It covers the Go and PostgreSQL baseline, the live Firecracker suites, and the documentation builds.

## Branch and pull request conventions

- Branch from refreshed `origin/main` using a descriptive topic name (`feat/<topic>`, `fix/<topic>`, `docs/<topic>`, `refactor/<topic>`, `test/<topic>`, `ci/<topic>`, or `chore/<topic>`).
- Keep PRs focused on one logical change with clean, atomic commits.
- Never commit secrets, private keys, DSNs, host-specific paths, runtime journals, or build output.

### PR title format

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

Use the [pull request template](.github/pull_request_template.md) to explain why the change is needed, list the checks you ran, and flag any changes that affect upgrades or rollback.

## Security and secret scanning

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
