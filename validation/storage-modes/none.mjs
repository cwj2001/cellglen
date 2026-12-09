// Fixed explicit-none probe; original broker alone owns create/capture/remove/restart.
import { readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
const need = (v, label) => { if (!v) throw new Error(label); };
const hash = v => createHash('sha256').update(v).digest('hex');
const q = v => `'${String(v).replaceAll("'", "'\\''")}'`;
let close, input, result = { ok: false, checks: [] };
try {
  need(process.argv.length === 4, 'fixed_input_output_arguments');
  input = JSON.parse(await readFile(process.argv[2], 'utf8'));
  need(process.versions.node === '22.23.3', 'qualified_node_version');
  const lifecycle = await import(pathToFileURL(input.transportLifecycle));
  close = lifecycle.closeSDKTransports;
  const { E2B } = await import(pathToFileURL(input.sdkModule));
  const sdk = new E2B({ apiKey: input.apiKey, apiUrl: input.apiUrl, sandboxUrl: input.apiUrl, debug: false, requestTimeoutMs: 180000 });
  const sandbox = await sdk.Sandbox.connect(input.sandboxID);
  need(sandbox.sandboxId === input.sandboxID, 'exact_original_sandbox');
  const info = await sandbox.getInfo();
  need(info.metadata?.acceptanceRun === input.runID, 'exact_owner_metadata');
  const run = async (script, options = {}) => {
    const answer = await sandbox.commands.run(script, { timeoutMs: 30000, ...options });
    need(answer.exitCode === 0, 'real_sdk_command_completed');
    return answer.stdout;
  };
  need((await run('id -u')).trim() === '1000', 'default_uid1000');
  need(await run('printf "%s\\n" "$NONE_PRIVATE_ENV"') === input.envValue + '\n', 'identity_environment_initialization');
  if (input.writeSource) await sandbox.files.write(input.path, input.payload);
  const actual = await sandbox.files.read(input.path, { format: 'bytes', requestTimeoutMs: 30000 });
  need(hash(actual) === hash(input.payload), 'actual_sdk_file_bytes');
  need(await run(`cat ${q(input.path)}`) === input.payload, 'actual_sdk_command_file_bytes');
  const rootPath = input.path + '.root';
  if (input.writeSource) await run(`printf 'NONSECRET_DAC\\n' > ${q(rootPath)}; chown 0:0 ${q(rootPath)}; chmod 600 ${q(rootPath)}`, { user: 'root' });
  need(await run(`test "$(id -u)" = 1000; if cat ${q(rootPath)} >/dev/null 2>&1; then printf BAD; else printf DAC_DENIED; fi`) === 'DAC_DENIED', 'kernel_uid_dac');
  need(await run("while read -r source target kind flags rest; do case \"$target:$kind\" in /dataset:*|*:fuse.s3fs) printf 'BUSINESS_MOUNT\\n';; esac; done < /proc/mounts") === '', 'no_business_s3_mount');
  need(await run("test -d /workspace && test -w /workspace && test ! -e /dataset/.cellglen-readiness && printf PRIVATE_WORKSPACE") === 'PRIVATE_WORKSPACE', 'private_workspace_without_storage_marker');
  need(await run('test -d /run/platform-storage && test -z "$(find /run/platform-storage -mindepth 1 -maxdepth 1 -print -quit)" && printf NO_CREDENTIALS', { user: 'root' }) === 'NO_CREDENTIALS', 'no_business_storage_credentials');
  const data = async (path, token = sandbox.envdAccessToken, port = '49983', method = 'GET') => {
    const response = await fetch(input.apiUrl + path, { method, headers: { 'E2b-Sandbox-Id': input.sandboxID, 'E2b-Sandbox-Port': port, 'X-Access-Token': token }, signal: AbortSignal.timeout(15000) });
    await response.body?.cancel();
    return response.status;
  };
  result.healthStatus = await data('/health');
  await writeFile(process.argv[3], JSON.stringify(result) + '\n', { mode: 0o600 });
  need(result.healthStatus === 204, 'authenticated_envd_health');
  need(await data('/files?path=' + encodeURIComponent(input.path), 'wrong-none-token') === 401, 'wrong_token_denied');
  if (input.oldToken) {
    need(sandbox.envdAccessToken !== input.oldToken, 'restore_rotates_identity');
    need(await data('/files?path=' + encodeURIComponent(input.path), input.oldToken) === 401, 'old_source_token_denied');
  }
  for (const path of ['/init', '/identity/rotate', '/freeze', '/unfreeze']) need(await data(path, sandbox.envdAccessToken, '49983', 'POST') === 403, 'private_envd_path_denied');
  need([400, 403].includes(await data('/health', sandbox.envdAccessToken, '49984')), 'unpublished_port_denied');
  need(await run(`if curl --noproxy '*' --max-time 3 --connect-timeout 2 -k -fsS https://host.cellglen.internal:${input.controllerPort}/healthz >/dev/null 2>&1; then printf BAD; else printf DEFAULT_DENY; fi`) === 'DEFAULT_DENY', 'default_outbound_deny_owned_healthy_controller');
  let counter = input.counter;
  if (input.writeSource) {
    const base = `/tmp/none-counter-${input.runID}`;
    const handle = await sandbox.commands.run(`n=0; while [ ! -f ${q(base + '.stop')} ]; do n=$((n+1)); printf '%s\\n' "$n" > ${q(base + '.next')}; mv ${q(base + '.next')} ${q(base + '.count')}; sleep 0.05; done; printf 'NONE_RAM_RECONNECTED\\n'`, { background: true, timeoutMs: 0 });
    await handle.disconnect();
    counter = { pid: handle.pid, base };
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  if (counter) {
    const lines = (await run(`awk '{print $22}' /proc/${counter.pid}/stat; cat ${q(counter.base + '.count')}`)).trim().split('\n');
    const current = { ...counter, startTime: lines[0], value: Number(lines[1]) };
    need(current.startTime && Number.isInteger(current.value) && current.value > 0, 'real_background_counter_live');
    if (!input.writeSource) need(current.startTime === counter.startTime && current.value > counter.value, 'same_RAM_pid_start_ticks_and_increasing_counter');
    const handle = await sandbox.commands.connect(counter.pid, { timeoutMs: 30000 });
    need(handle.pid === counter.pid, 'official_sdk_connect_original_background_pid');
    if (input.finishCounter) {
      await sandbox.files.write(counter.base + '.stop', 'stop\n');
      const completed = await handle.wait();
      need(completed.exitCode === 0 && completed.stdout.trim() === 'NONE_RAM_RECONNECTED', 'original_background_process_normal_completion');
    } else await handle.disconnect();
    result.counter = current;
  }
  result = { ...result, ok: true, sandboxID: input.sandboxID, checks: ['official_e2b_connect', 'actual_file_bytes', 'actual_command_file_bytes', 'default_uid1000', 'kernel_DAC', 'env_identity', 'workspace_no_business_mount_marker', 'health', 'wrong_and_old_token_rejection', 'private_paths_and_port_denied', 'default_outbound_deny', ...(counter ? ['real_background_PID_RAM_counter_continuity'] : [])], fileSHA256: hash(actual), tokenSHA256: hash(sandbox.envdAccessToken) };
} catch (error) {
  result.errorType = error.constructor?.name;
  result.error = { message: error.message, stack: error.stack, exitCode: error.exitCode, stdout: error.stdout, stderr: error.stderr };
  process.exitCode = 1;
} finally {
  try { if (close) await close(); } catch { result.ok = false; process.exitCode = 1; }
  await writeFile(process.argv[3], JSON.stringify(result) + '\n', { mode: 0o600 });
}
