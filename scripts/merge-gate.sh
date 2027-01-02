#!/usr/bin/env bash
# Local and CI share one bounded baseline. Native acceptance is a separate gate.
set -euo pipefail
# Permission-negative fixtures require normal creation modes. Evidence remains
# private through its explicitly mode-0700 directory, not a process-wide mask.
umask 022
if [[ $# != 1 || $1 != /* ]]; then
  echo 'Usage: bash scripts/merge-gate.sh ABSOLUTE_NEW_EVIDENCE_DIRECTORY' >&2
  exit 2
fi
if [[ ${CELLGLEN_TEST_POSTGRES_DSN_FILE:-} != /* || ! -f ${CELLGLEN_TEST_POSTGRES_DSN_FILE:-} ]]; then
  echo 'A private absolute disposable PostgreSQL DSN file is required; baseline not established.' >&2
  exit 2
fi
# Do not accidentally opt into inherited live qualification fixtures.
for variable in CELLGLEN_ENVD_BIN CELLGLEN_ENVD_PROFILE_MANIFEST \
  CELLGLEN_RUNTIME_CPU_QUALIFICATION_ROOT CELLGLEN_RUNTIME_CPU_QUALIFICATION_STATE; do
  if [[ -n ${!variable:-} ]]; then
    echo "Run live qualification separately; baseline refuses inherited $variable." >&2
    exit 2
  fi
done
if ! helm_version=$(helm version --short) || [[ $helm_version != v3.* ]]; then
  echo 'Helm 3 is required for chart validation; baseline not established.' >&2
  exit 2
fi
evidence=$1
mkdir -m 700 "$evidence"
mkdir -m 700 "$evidence/postgres-custody"
export CELLGLEN_TEST_POSTGRES_CUSTODY_DIR="$evidence/postgres-custody"
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname "$0")/.."
git rev-parse HEAD > "$evidence/source-sha.txt"
go version > "$evidence/toolchain.txt"
python3 --version >> "$evidence/toolchain.txt"
printf 'helm %s\n' "$helm_version" >> "$evidence/toolchain.txt"
python3 -B scripts/check-versions.py 2>&1 | tee "$evidence/versions.log"
go vet -p=1 ./... 2>&1 | tee "$evidence/go-vet.log"
set +e
# This is a whole-package budget for the serial combined regression suite, not
# a per-request or product-operation deadline. Keep all tests and race checks.
go test -json -race -count=1 -p=1 -parallel=1 -timeout=10m ./... > "$evidence/go-test.jsonl" 2> "$evidence/go-test.stderr"
go_status=$?
set -e
python3 -B validation/merge_gate.py "$evidence/go-test.jsonl" --exit-code "$go_status" | tee "$evidence/go-summary.json"
# Discovery commands deliberately name each existing suite. Logs expose optional Python integration exclusions.
{
  python3 -B -m unittest discover -s validation -p 'test_*.py'
  python3 -B -m unittest discover -s scripts -p 'test_*.py'
  # These are not Python packages. Discover separately so equal module names
  # never collide and a missing/renamed suite cannot pass with zero tests.
  for suite in scripts/fc-template examples/e2b-code-interpreter \
    examples/smolagents-code-agent examples/langgraph-sandbox-agent examples/zero-trust-demo; do
    echo "Testing $suite"
    "${CELLGLEN_EXAMPLE_PYTHON:-python3}" -B - "$suite" <<'PY'
import os
import sys
import unittest

suite = unittest.defaultTestLoader.discover(sys.argv[1], pattern="test_*.py")
if not suite.countTestCases():
    sys.exit(f"No tests collected in {sys.argv[1]}")
result = unittest.TextTestRunner(verbosity=2).run(suite)
if os.environ.get("CELLGLEN_REQUIRE_EXAMPLE_SDKS") == "1" and result.skipped:
    sys.exit(f"Required loopback tests skipped in {sys.argv[1]}: {result.skipped}")
sys.exit(not result.wasSuccessful())
PY
  done
  if python3 -B -c 'import pytest, httpx' 2>/dev/null; then
    PYTHONPATH=sdk/python/src:sdk/python/tests python3 -B -m pytest -p no:cacheprovider sdk/python/tests
  else
    echo 'Python SDK contract tests skipped: install pytest and the SDK dependencies to run them.'
  fi
} 2>&1 | tee "$evidence/python-tests.log"
if [[ -n $(find "$evidence/postgres-custody" -type f -print -quit) ]]; then
  echo 'PostgreSQL schema responsibility remains unresolved; retain private evidence.' >&2
  exit 1
fi
echo 'BASELINE_PASS_WITH_REPORTED_EXCLUSIONS: apply applicable verification gates before merging.'
