#!/usr/bin/env bash
# Exercise the args-only Helm entrypoint and preStop PATH without KVM or credentials.
set -euo pipefail
image=${1:?usage: test-runtime.sh IMAGE}
for uid in 10001 10002; do
  run=(docker run --rm --network none --read-only --cap-drop ALL --user "$uid:$uid")
  if [[ $uid == 10001 ]]; then
    "${run[@]}" "$image" serve controller --version
    "${run[@]}" "$image" serve node-agent --version
  else
    "${run[@]}" "$image" serve gateway --version
  fi
  "${run[@]}" "$image" secret-sync --help
  "${run[@]}" --entrypoint /bin/sh "$image" -ec '
    test "$(command -v cellglen)" = /usr/local/bin/cellglen
    cellglen drain-wait --duration 0s
    test -s /etc/ssl/certs/ca-certificates.crt
    cd /usr/local/share/cellglen
    for file in /usr/local/bin/cellglen /usr/local/bin/vmm-helper /usr/local/bin/vmm-jailer envd fc-template/init.sh; do
      test -x "$file" && test -r "$file" || exit 1
      test "$(stat -c %a "$file")" = 755
    done
    for file in LICENSE NOTICE THIRD_PARTY_NOTICES.txt fc-template/Dockerfile fc-template/artifacts.json; do
      test -r "$file" && test -s "$file" || exit 1
      test "$(stat -c %a "$file")" = 644
    done
  '
  echo "Runtime smoke passed for UID $uid"
done
