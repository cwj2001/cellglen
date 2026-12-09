// Supplements retained snapshot mode: verify the exact source private file after restore.
import { readFile, stat, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
class Failure extends Error {}
const need = (v, name) => { if (!v) throw new Failure(name); };
const nonempty = value => typeof value === 'string' && value.length > 0;
const q = value => `'${value.replaceAll("'", "'\\''")}'`;
let close, result = { ok: false };
try {
  need(process.argv.length === 4, 'fixed_input_output');
  const input = JSON.parse(await readFile(process.argv[2], 'utf8'));
  need(input && typeof input === 'object' && !Array.isArray(input), 'core_controls_input');
  const reference = input.sdkState;
  need(reference && nonempty(reference.path) && typeof reference.sha256 === 'string' && /^[a-f0-9]{64}$/.test(reference.sha256), 'sdk_state_reference');
  const stateInfo = await stat(reference.path);
  need(stateInfo.isFile() && stateInfo.size > 0 && stateInfo.size <= 4 << 20, 'sdk_state_file_bound');
  const stateBytes = await readFile(reference.path);
  need(stateBytes.length > 0 && stateBytes.length <= 4 << 20, 'sdk_state_file_bound');
  need(createHash('sha256').update(stateBytes).digest('hex') === reference.sha256, 'sdk_state_sha256');
  let state;
  try { state = JSON.parse(stateBytes.toString('utf8')); }
  catch { throw new Failure('sdk_state_json'); }
  need(state && typeof state === 'object' && !Array.isArray(state), 'sdk_state_object');
  need(nonempty(input.runID) && state.runID === input.runID, 'sdk_state_run');
  need(nonempty(input.apiUrl) && nonempty(input.sandboxUrl) && state.apiUrl === input.apiUrl && state.sandboxUrl === input.sandboxUrl, 'sdk_state_endpoints');
  need(Array.isArray(state.instances) && state.instances.length === 3 && Array.isArray(state.snapshots) && state.snapshots.length === 1, 'sdk_state_rows');
  const [source, peer, restored] = state.instances;
  const [snapshot] = state.snapshots;
  need(state.instances.every(row => row && nonempty(row.id)) && new Set(state.instances.map(row => row.id)).size === 3, 'sdk_state_instance_ids');
  need(source.live === false && peer.live === true && restored.live === true, 'sdk_state_liveness');
  need(restored.id === input.sandboxID, 'sdk_state_restored_id');
  need(nonempty(source.storageBindingID) && nonempty(peer.storageBindingID) && peer.storageBindingID !== source.storageBindingID && restored.storageBindingID === source.storageBindingID && snapshot && nonempty(snapshot.id) && snapshot.storageBindingID === source.storageBindingID, 'sdk_state_bindings');
  // Only the source-owned path/content schema is accepted; no inferred path.
  for (const witness of [source.privateFile, restored.privateFile]) {
    need(witness && typeof witness === 'object' && !Array.isArray(witness) && Object.keys(witness).length === 2 && nonempty(witness.path) && witness.path.startsWith('/') && !witness.path.includes('\0') && nonempty(witness.content), 'sdk_state_private_file');
  }
  need(source.privateFile.path === restored.privateFile.path && source.privateFile.content === restored.privateFile.content, 'sdk_state_private_file_correlation');
  const expected = Buffer.from(source.privateFile.content, 'utf8');
  const path = source.privateFile.path;
  // Validate the original state bytes and all correlations before SDK imports.
  close = (await import(pathToFileURL(input.transportLifecycle))).closeSDKTransports;
  const { E2B } = await import(pathToFileURL(input.sdkModule));
  const sdk = new E2B({ apiKey: input.apiKey, apiUrl: input.apiUrl, sandboxUrl: input.sandboxUrl, debug: false, requestTimeoutMs: 180000, retries: 0 });
  const catalog = async () => {
    const pages = sdk.Sandbox.list();
    const ids = [];
    while (pages.hasNext) ids.push(...(await pages.nextItems()).map(item => item.sandboxId));
    return ids.sort();
  };
  const before = await catalog();
  const denied = await fetch(input.apiUrl + '/v2/sandboxes', { method: 'POST', headers: { 'X-API-KEY': 'invalid-deployment-credential', 'Content-Type': 'application/json' }, body: JSON.stringify({ templateID: 'three-track-pristine' }), signal: AbortSignal.timeout(15000) });
  await denied.body?.cancel();
  need(denied.status === 401 && JSON.stringify(before) === JSON.stringify(await catalog()), 'invalid_deployment_create_rejected_without_instance_effect');
  const sandbox = await sdk.Sandbox.connect(input.sandboxID);
  need(sandbox.sandboxId === input.sandboxID, 'exact_restored_sandbox');
  const contents = await sandbox.files.read(path, { format: 'bytes', requestTimeoutMs: 30000 });
  need(Buffer.from(contents).equals(expected), 'captured_private_file_exact_bytes_after_source_deletion');
  const command = await sandbox.commands.run(`cat ${q(path)}`, { timeoutMs: 30000 });
  need(command.exitCode === 0 && typeof command.stdout === 'string' && Buffer.from(command.stdout, 'utf8').equals(expected), 'restored_private_file_real_guest_command');
  result = { ok: true, sandboxID: sandbox.sandboxId, fileSHA256: createHash('sha256').update(contents).digest('hex'), checks: ['source_private_disk_bytes_after_restore', 'official_sdk_file_and_guest_command', 'invalid_deployment_create_401_without_effect'] };
} catch (error) {
  result.error = { type: error instanceof Failure ? 'Failure' : 'Error', message: error instanceof Failure ? error.message : 'core_controls_operation_failed' };
  process.exitCode = 1;
} finally {
  try { if (close) await close(); } catch { result.ok = false; process.exitCode = 1; }
  await writeFile(process.argv[3], JSON.stringify(result) + '\n', { mode: 0o600 });
}
