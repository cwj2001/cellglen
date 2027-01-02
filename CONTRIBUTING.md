# Contributing to CellGlen

- **Architecture and verification checklist:** [Development and verification](docs/development/contributing.md)
- **Documentation authoring and preview:** [Write and preview documentation](docs/development/documentation.md)
- **Vulnerability reporting:** [SECURITY.md](SECURITY.md)

## Local build and fast checks

See [Development and verification](docs/development/contributing.md#build-the-go-binaries) for toolchain requirements and full checks (`unit`, PostgreSQL, live Firecracker, and VitePress builds).

```sh
# Build the Go binaries and the C jailer to build/bin/
mkdir -p build/bin
CGO_ENABLED=1 go build -o build/bin/ \
  ./cmd/cellglen ./cmd/cellglen-envd ./cmd/vmm-helper
cc -O2 -Wall -Wextra -Werror -o build/bin/vmm-jailer ./cmd/vmm-jailer/main.c

# Check documentation links (Node.js 22+)
node docs/scripts/check-links.mjs
```

Run tests for the packages you changed; use the [developer checklist](docs/development/contributing.md#choose-the-right-checks) to select broader verification.

## Branches and pull requests

- Branch from `origin/main` using a descriptive prefix (`feat/`, `fix/`, `docs/`, `refactor/`, `test/`, `perf/`, `ci/`, or `chore/`).
- Keep PRs focused with atomic commits and Conventional Commit titles in lowercase imperative mood (for example, `fix(egress): enforce host-only proxy ACLs` or `docs: simplify quickstart`).
- Never commit secrets, private keys, DSNs, host-specific paths, runtime journals, or build output.
- Fill out the [pull request template](.github/pull_request_template.md) with rationale, checks run, and any upgrade or rollback impact.

## Security and secret scanning

Never post credentials, access tokens, private configs, DSNs, guest memory/disks, or unredacted diagnostics in issues or pull requests. Report vulnerabilities privately per [SECURITY.md](SECURITY.md).

Before pushing, run the standalone Gitleaks **8.30.1** binary ([official release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)) through the CI wrapper ([secret-scanning CI](.github/workflows/secret-scan.yml)):

```sh
python3 -I -B scripts/scan-secrets.py \
  --gitleaks /absolute/path/to/gitleaks \
  --ref origin/main --ref HEAD
```

Exit `0` means clean, `10` means findings, and `2` means a prerequisite or execution failure. Investigate findings privately; do not paste raw scanner output or add broad exclusions.

## License

CellGlen is licensed under the [Apache License 2.0](LICENSE). By contributing, you agree that your contributions will be licensed under the same terms. See [NOTICE](NOTICE) for attribution details.
