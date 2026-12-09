// Shared by the SDK bridge and real command-process regressions; no SDK import.
export async function checkState(sandbox, payload, value, names) {
  const expected = names.map(name => value.nonce + ':' + name);
  const quote = text => "'" + text.replaceAll("'", "'\\''") + "'";
  const code = `set -euo pipefail
root=${quote(payload.root)}
expected=${quote(JSON.stringify(expected))}
for attempt in {1..100}; do
  if [ "$(cat "$root/command-state" 2>/dev/null)" = "$expected" ]; then
    printf '%s' "$expected"
    exit 0
  fi
  sleep 0.02
done
exit 84
`;
  const result = await sandbox.commands.run('exec /bin/bash --noprofile --norc -c ' + quote(code), { timeoutMs: 10000, requestTimeoutMs: 10000 });
  if (result.exitCode !== 0 || result.stderr !== '') throw new Error('bridge_command_state_mismatch');
}
