/*
 * e2b@2.55.0 public HTTPS cross-OS Full checkpoint qualification. Node 22.23.3.
 * --input PRIVATE --state NEW_PRIVATE --source-ready NEW --capture-continue NEW
 * --publication-ready NEW --delete-continue NEW
 * --source-deleted NEW --restore-continue NEW
 * Parent starts with ONLY node-a in the controller's trusted directory. SDK
 * creates ONCE, then parent launches the fixed UNMANAGED guest RAM/counter
 * witness through the native channel (no active SDK job during Full capture).
 * Two distinct successive Full captures retain both source snapshots through
 * publication of the SECOND. A RAM-only nonce transition distinguishes it
 * from the first capture. Parent streams/verifies the exact committed /2
 * export: one self-contained Full member, with no graph parents.
 * After second-then-first normal local deletion, parent proves source zero,
 * registers real OS node-b, stops source AGENT, and releases target restore.
 * 202 is UNKNOWN, not ready. Persist the complete descriptor BEFORE reentry;
 * replay only that same POST/identity, within the original requested lease.
 * Missing ACK is UNKNOWN and stops this run, never a new SID or new capture.
 * Explicit target-only continuation: --mode target-continuation
 * --cursor after_source_unavailable_descriptor_assertion --prior-state ORIGINAL
 * --prior-state-sha256 SHA --source-export ORIGINAL_INVENTORY
 * --measured-export NEW_RUNTIME_INVENTORY --source-zero ORIGINAL_ZERO
 * --restore-continue ORIGINAL_GATE --input PRIVATE --state NEW_PRIVATE.
 * Only an original failed descriptor assertion with NO restore dispatch may
 * continue. Original bytes/failure remain immutable; this is NOT a fresh pass.
 * No hidden SDK constructors, SDK fork, direct-node public access, HA or perf
 * claim. Parent owns both OS processes, credentials, proof, and normal cleanup.
 */
import { constants } from 'node:fs';
import { open, writeFile, rename, access } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { resolve, posix } from 'node:path';
import { channel } from 'node:diagnostics_channel';
import { E2B } from 'e2b';
import { closeSDKTransports } from './transport-lifecycle.mjs';

class Failure extends Error {}
const need = (value, label) => { if (!value) throw new Failure(label); };
const q = value => `'${String(value).replaceAll("'", "'\\''")}'`;
const sha = value => createHash('sha256').update(value).digest('hex');
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const options = {};
const checks = [];
let input, state, sdk, source, target;

async function privateJSON(path, withDigest = false, limit = 2 ** 20) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const s = await file.stat();
    need(s.isFile() && s.uid === process.geteuid() && (s.mode & 0o777) === 0o600 && s.nlink === 1 && s.size <= limit, 'owned_private_json_required');
    const bytes = await file.readFile();
    const data = JSON.parse(bytes.toString('utf8'));
    return withDigest ? { data, sha256: sha(bytes) } : data;
  } finally { await file.close(); }
}
async function save() {
  const path = options.state + '.next';
  await writeFile(path, JSON.stringify(state) + '\n', { mode: 0o600, flag: 'wx' });
  await rename(path, options.state);
}
function origin(value) {
  const u = new URL(value);
  need(u.protocol === 'https:' && u.pathname === '/' && !u.search && !u.hash && !u.username && !u.password, 'fixed_public_https_origin');
  return u.origin;
}
async function barrier(path, deadline, label) {
  while (true) {
    try { await access(path); return await privateJSON(path); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    need(Date.now() < deadline, label);
    await sleep(100);
  }
}
function beginHTTP(channel, method, path, subjectSandboxID) {
  const events = state.httpObservations ??= [];
  const event = { sequence: events.length + 1, channel, method, path, subjectSandboxID, status: null, statusObserved: false, typedCode: null, typedCodeObserved: false, returnedIDs: {}, bodyState: 'not_received' };
  events.push(event);
  return event;
}
function observeReply(event, data) {
  event.bodyState = data === undefined ? 'empty' : 'json';
  if (data && typeof data === 'object' && !Array.isArray(data)) {
    if (typeof data.code === 'number' || typeof data.code === 'string') {
      event.typedCode = data.code; event.typedCodeObserved = true;
    }
    // Record EXACT observed wire spellings; these are not behavior aliases.
    for (const key of ['id', 'sandboxID', 'snapshotID', 'checkpointID', 'sourceId']) {
      if (typeof data[key] === 'string') event.returnedIDs[key] = data[key];
    }
  }
}
const responseHeadersChannel = channel('undici:request:headers');
function transportHTTP(event) {
  // Non-interfering Node diagnostics: inspect ONLY numeric statusCode. Never
  // read request/response headers, URLs, status text, or bodies; never throw
  // into HTTP or replace any Request/Response constructor.
  try {
    const status = event?.response?.statusCode;
    if (state && Number.isInteger(status) && status >= 100 && status <= 599) {
      const events = state.transportHTTPObservations ??= [];
      events.push({ sequence: events.length + 1, channel: 'undici_request_headers', status, typedCodeObserved: false });
    }
  } catch { /* Diagnostics must not change an accepted business operation. */ }
}
responseHeadersChannel.subscribe(transportHTTP);

function safeException(error) {
  // Source frames and allowlisted classes/codes ONLY, never messages or raw
  // stacks. A frame classification is evidence only when actually observed.
  try {
    const classes = new Set(['Error', 'TypeError', 'SyntaxError', 'RangeError', 'AggregateError', 'DOMException', 'AbortError', 'TimeoutError', 'Failure', 'SandboxError', 'SandboxNotFoundError', 'SandboxNotRunningError', 'SandboxUnreachableError', 'NotFoundError', 'FileNotFoundError', 'CommandExitError', 'AuthenticationError', 'RateLimitError', 'ServiceBusyError', 'ConnectError', 'InvalidArgumentError']);
    const codes = new Set(['ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'ENOTFOUND', 'EAI_AGAIN', 'ABORT_ERR', 'ERR_INVALID_ARG_TYPE', 'ERR_INVALID_URL', 'ERR_HTTP2_STREAM_ERROR', 'ERR_TLS_CERT_ALTNAME_INVALID', 'ERR_SSL_WRONG_VERSION_NUMBER', 'CERT_HAS_EXPIRED', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE']);
    const causes = []; const seen = new Set();
    for (let current = error; current && causes.length < 4 && !seen.has(current); current = current.cause) {
      seen.add(current);
      const type = current.constructor?.name;
      const item = { errorType: classes.has(type) ? type : 'other_error_class', code: codes.has(current.code) || (Number.isInteger(current.code) && current.code >= 0 && current.code <= 16) ? current.code : null, frames: [] };
      if (typeof current.stack === 'string') {
        for (const line of current.stack.split('\n').slice(1)) {
          if (!/^\s*at /.test(line)) continue;
          const dependency = line.match(/\/(openapi-fetch|e2b)\/dist\/index\.(?:mjs|js|cjs):(\d+):(\d+)/);
          const own = line.match(/shared-checkpoint\.mjs:(\d+):(\d+)/);
          if (dependency) item.frames.push({ source: dependency[1] === 'openapi-fetch' ? 'sdk_openapi_fetch' : 'official_e2b_sdk', line: Number(dependency[2]), column: Number(dependency[3]) });
          else if (own) item.frames.push({ source: 'shared_checkpoint_harness', line: Number(own[1]), column: Number(own[2]) });
          if (item.frames.length === 8) break;
        }
      }
      causes.push(item);
    }
    const responseBrandGuard = causes.some(item => item.frames.some(frame => frame.source === 'sdk_openapi_fetch' && frame.line === 171));
    return { classification: responseBrandGuard ? 'observed_sdk_response_middleware_brand_guard' : 'observed_safe_exception_metadata', causes };
  } catch { return { classification: 'safe_exception_metadata_unavailable', causes: [] }; }
}

async function api(method, path, body, deadline = Date.now() + 60000) {
  const remaining = deadline - Date.now();
  need(remaining > 0, 'original_request_deadline_exhausted');
  const observation = beginHTTP('public_management_http', method, path);
  await save();
  const dispatchRemaining = deadline - Date.now();
  need(dispatchRemaining > 0, 'original_request_deadline_exhausted');
  let response;
  try {
    response = await fetch(input.apiUrl + path, { method, redirect: 'error', headers: { 'X-API-KEY': input.apiKey, 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(Math.max(1, Math.min(60000, dispatchRemaining))) });
  } catch (error) {
    observation.bodyState = 'transport_unknown_no_http_reply'; await save(); throw error;
  }
  observation.status = response.status; observation.statusObserved = true;
  await save(); // Persist actual status even if body read/parsing later fails.
  const bytes = await response.arrayBuffer();
  observation.bodyState = bytes.byteLength > 65536 ? 'over_limit' : 'received';
  await save();
  need(bytes.byteLength <= 65536, 'management_response_size_limit');
  let data;
  try { data = bytes.byteLength ? JSON.parse(new TextDecoder().decode(bytes)) : undefined; }
  catch { observation.bodyState = 'not_json'; await save(); throw new Failure('management_response_not_json'); }
  observeReply(observation, data);
  await save(); // Status, typed code and returned IDs precede EVERY assertion.
  return { status: response.status, data, observation };
}
async function guestStatus(sandboxId, token) {
  const observation = beginHTTP('public_data_health_http', 'GET', '/health', sandboxId);
  await save();
  let response;
  try {
    response = await fetch(input.sandboxUrl + '/health', { headers: { 'E2b-Sandbox-Id': sandboxId, 'E2b-Sandbox-Port': '49983', 'X-Access-Token': token }, signal: AbortSignal.timeout(15000), redirect: 'error' });
  } catch (error) {
    observation.bodyState = 'transport_unknown_no_http_reply'; await save(); throw error;
  }
  observation.status = response.status; observation.statusObserved = true;
  observation.bodyState = 'deliberately_not_read';
  await save();
  await response.body?.cancel();
  return response.status;
}
async function command(sandbox, script) {
  const result = await sandbox.commands.run(script, { timeoutMs: 15000 });
  await save(); // Flush any publicly observed SDK HTTP status before checking.
  need(result.exitCode === 0, 'guest_command_failed');
  return result.stdout;
}
async function identity(sandbox) {
  const result = await command(sandbox, `kill -0 ${state.witness.pid} && cut -d ' ' -f 22 /proc/${state.witness.pid}/stat && cat ${q(state.witness.base + '.journal')}`);
  const values = result.trim().split('\n');
  need(values.length === 2 && values.every(value => /^\d+$/.test(value)), 'guest_pid_counter_shape');
  return { startTicks: values[0], counter: Number(values[1]) };
}
async function challenge(sandbox) {
  const value = randomUUID().replaceAll('-', '');
  await sandbox.files.write(state.witness.base + '.challenge', value + '\n');
  const expected = sha(`${state.witness.nonce}:${value}`);
  const result = await command(sandbox, `for n in $(seq 1 100); do if [ -f ${q(state.witness.base + '.answer')} ]; then read proof challenge counter < ${q(state.witness.base + '.answer')}; if [ "$challenge" = ${q(value)} ] && [ "$proof" = ${q(expected)} ]; then printf '%s %s %s\\n' "$proof" "$challenge" "$counter"; exit 0; fi; fi; sleep 0.05; done; exit 91`);
  const values = result.trim().split(' ');
  need(values.length === 3 && values[0] === expected && values[1] === value && /^\d+$/.test(values[2]), 'ram_only_nonce_fresh_challenge');
  return Number(values[2]);
}
const runtimeFields = ['architecture', 'format', 'engineSHA256', 'firmwareSHA256', 'envdSHA256', 'cpuCount', 'memoryMB', 'diskSizeMB', 'ramBytes'];
const templateFields = ['schema', 'vcpus', 'memMiB', 'diskSizeMB', 'drivePath', 'firecrackerSHA256', 'kernelSHA256', 'envdSHA256', 'rootfsSHA256', 'rootfsBytes', 'snapshotMemSHA256', 'snapshotMemBytes', 'snapshotStateSHA256', 'snapshotStateBytes'];
const captureFiles = ['rootfs.ext4', 'snapshot.mem', 'snapshot.state'];
const exactFields = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key));
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positiveBytes = value => Number.isSafeInteger(value) && value > 0;

function verifyTemplateTree(t, name) {
  const size = t[name + 'Bytes'];
  const chunks = t[name + 'Chunks'] ?? '';
  need(t.chunkSize === 4 * 1048576 && typeof chunks === 'string' && chunks.length <= 2 * 1048576 && chunks.length % 64 === 0, 'canonical_template_chunks_required');
  const records = Buffer.from(chunks, 'base64');
  need(records.toString('base64') === chunks, 'canonical_template_chunks_required');
  let end = 0;
  for (let i = 0; i < records.length; i += 48) {
    const off = Number(records.readBigUInt64BE(i));
    const length = Number(records.readBigUInt64BE(i + 8));
    need(off >= end && off < size && off % t.chunkSize === 0 && length === Math.min(t.chunkSize, size - off), 'canonical_template_chunks_required');
    end = off + length;
  }
  const header = Buffer.alloc(16);
  header.writeBigUInt64BE(BigInt(size));
  header.writeBigUInt64BE(BigInt(t.chunkSize), 8);
  need(createHash('sha256').update(t.schema + '\x00').update(header).update(records).digest('hex') === t[name + 'SHA256'], 'template_root_pin_required');
}

function templateRuntime() {
  const t = input.templateManifest;
  const v3 = t?.schema === 'firecracker.template/3';
  const fields = [...templateFields];
  const artifacts = ['rootfs', 'snapshotMem', 'snapshotState'];
  if (v3) {
    fields.push('chunkSize');
    for (const name of artifacts) if (t[name + 'Chunks']) fields.push(name + 'Chunks');
  }
  need(exactFields(t, fields) && (v3 || t.schema === 'firecracker.template/2'), 'complete_firecracker_template_manifest_required');
  need(Number.isSafeInteger(t.vcpus) && t.vcpus >= 1 && t.vcpus <= 32 && Number.isSafeInteger(t.memMiB) && t.memMiB >= 128 && t.memMiB <= 1048576 && positiveBytes(t.diskSizeMB) && positiveBytes(t.rootfsBytes) && t.rootfsBytes === t.diskSizeMB * 1048576 && positiveBytes(t.snapshotMemBytes) && positiveBytes(t.snapshotStateBytes) && t.drivePath === '/rootfs.ext4', 'verified_template_geometry_required');
  need(['firecrackerSHA256', 'kernelSHA256', 'envdSHA256', 'rootfsSHA256', 'snapshotMemSHA256', 'snapshotStateSHA256'].every(key => digest(t[key])), 'complete_template_sha256_pins_required');
  // Same typed field order as internal/fctemplate.Manifest; source JSON byte
  // formatting/order is not template identity. Parent validates actual cached
  // artifacts/binaries; this identity comparison alone is NOT authenticity.
  if (v3) for (const name of artifacts) verifyTemplateTree(t, name);
  const canonical = JSON.stringify(Object.fromEntries(fields.map(key => [key, t[key]])));
  need(Buffer.byteLength(canonical) + 1 <= (v3 ? 2 * 1048576 : 65536), 'template_manifest_size_limit_required');
  need(digest(input.templateManifestIdentity) && sha(canonical) === input.templateManifestIdentity, 'retained_template_manifest_identity_required');
  need(['x86_64', 'aarch64'].includes(input.architecture), 'actual_runtime_architecture_required');
  return { architecture: input.architecture, format: 'firecracker.checkpoint/2', engineSHA256: t.firecrackerSHA256, firmwareSHA256: t.kernelSHA256, envdSHA256: t.envdSHA256, cpuCount: t.vcpus, memoryMB: t.memMiB, diskSizeMB: t.diskSizeMB, ramBytes: t.memMiB * 1048576 };
}

function validateExportProof(proof, context) {
  need(proof && proof.sourceID === context.sourceID && proof.headSnapshotID === context.snapshotID && proof.exactCommittedExportVerified === true && proof.retainedFullCaptures === 2 && proof.receipt === context.receipt.id && proof.manifestSHA256 === context.receipt.manifestSHA256 && digest(proof.archiveSHA256) && positiveBytes(proof.archiveBytes) && proof.templateManifestIdentity === input.templateManifestIdentity, 'exact_source_export_inventory_required');
  const member = proof.members?.[0];
  need(proof.memberCount === 1 && Array.isArray(proof.members) && proof.members.length === 1 && exactFields(member, ['id', 'digest', 'name', 'scope']) && member.id === proof.headID && member.name === 'capture' && member.scope === 'full' && /^sha256:[a-f0-9]{64}$/.test(member.digest) && proof.headID === 'snap_' + member.digest.slice(7, 39) && proof.headID === proof.secondCaptureNativeID && /^snap_[a-f0-9]{32}$/.test(proof.firstCaptureNativeID) && proof.firstCaptureNativeID !== proof.secondCaptureNativeID, 'single_self_contained_second_full_export_required');
  const expected = templateRuntime();
  need(exactFields(proof.measuredRuntime, runtimeFields) && runtimeFields.every(key => proof.measuredRuntime[key] === expected[key]), 'immutable_capture_manifest_bound_runtime_required');
  need(exactFields(proof.measuredCaptureSizes, captureFiles) && captureFiles.every(key => positiveBytes(proof.measuredCaptureSizes[key])) && proof.measuredCaptureSizes['rootfs.ext4'] === input.templateManifest.rootfsBytes, 'actual_full_capture_sizes_required');
  return proof.measuredRuntime;
}

function acceptedDescriptor(kind, value, request) {
  const fields = kind === 'publish'
    ? ['version', 'snapshotID', 'operationID', 'nodeID', 'nodeIncarnation', 'generation', 'state']
    : ['version', 'state', 'checkpointID', 'nodeIncarnation', 'generation', 'templateID', 'cpuCount', 'memoryMB', 'diskSizeMB', 'manifestSHA256', 'timeout', 'nodeID', 'operationID', 'sandboxID', 'storageBindingID'];
  need(value && Object.keys(value).length === fields.length && fields.every(name => name in value) && value.version === 1 && value.state === 'unknown' && value.generation === 1 && typeof value.nodeIncarnation === 'string' && value.nodeIncarnation, 'full_accepted_unknown_descriptor_required');
  if (kind === 'publish') {
    need(value.snapshotID === state.snapshotID && value.operationID === state.snapshotID && value.nodeID === 'node-a', 'same_publication_descriptor_identity');
    if (request.version === 1) need(fields.every(key => value[key] === request[key]), 'accepted_publication_descriptor_never_changes');
  } else {
    const expected = templateRuntime();
    need(value.checkpointID === state.receipt.id && value.manifestSHA256 === state.receipt.manifestSHA256 && value.nodeID === 'node-b' && value.timeout === 600 && value.operationID === state.restoreOperationID && typeof value.sandboxID === 'string' && value.sandboxID !== state.sourceID && value.templateID === (input.templateID ?? 'base') && value.cpuCount === expected.cpuCount && value.memoryMB === expected.memoryMB && value.diskSizeMB === expected.diskSizeMB && value.storageBindingID === (request.storageBindingID ?? ''), 'same_receiver_restore_descriptor_identity');
    if (request.sandboxID) need(fields.every(key => value[key] === request[key]), 'accepted_restore_descriptor_never_changes');
  }
}
async function committed(kind, path, initial, deadline) {
  let request = initial;
  while (true) {
    state[kind] = { state: 'dispatched_unknown_until_reply', request, deadline };
    await save();
    let result;
    try { result = await api('POST', path, request, deadline); }
    catch (error) { state[kind].state = 'transport_unknown_no_new_identity'; await save(); throw error; }
    if (result.status === 201) {
      state[kind] = { state: kind === 'publish' ? 'committed' : 'ready', request, result: result.data, deadline };
      await save();
      return result.data;
    }
    need(result.status === 202, kind === 'publish' ? 'publication_not_committed' : 'target_restore_not_ready');
    acceptedDescriptor(kind, result.data, request);
    state[kind] = { state: 'accepted_unknown_not_ready', descriptor: result.data, deadline };
    await save(); // Full fence saved BEFORE waiting or SAME-descriptor reentry.
    request = result.data;
    need(Date.now() + 250 < deadline, 'accepted_unknown_original_lease_budget_exhausted');
    await sleep(250);
  }
}

function measuredRuntime() {
  return validateExportProof(state.sourceExport, state);
}

async function runTarget(gate) {
  need(gate.sourceStopped === true && gate.sourceID === state.sourceID && gate.receiverNodeID === 'node-b' && /^[a-z2-7]{7}$/.test(gate.receiverRouteTag), 'source_unavailable_receiver_registered_gate');
  need(await guestStatus(state.sourceID, state.sourceToken) === 502, 'source_agent_unavailable_before_target_flow');
  const receiptQuery = `manifestSHA256=${state.receipt.manifestSHA256}&nodeID=node-b`;
  const descriptor = await api('GET', `/v1/checkpoints/${state.receipt.id}?${receiptQuery}`);
  const expected = measuredRuntime();
  need(descriptor.status === 200 && descriptor.data.id === state.receipt.id && descriptor.data.archiveSHA256 === state.sourceExport.archiveSHA256 && descriptor.data.archiveBytes === state.sourceExport.archiveBytes && runtimeFields.every(key => descriptor.data.runtime?.[key] === expected[key]), 'source_independent_captured_runtime_evidence');
  const absent = await api('GET', `/v1/checkpoints/unpublished-${state.runID}?manifestSHA256=${'0'.repeat(64)}&nodeID=node-b`);
  need(absent.status === 404, 'unpublished_manifest_not_restorable');
  const wrong = await api('GET', `/v1/checkpoints/${state.receipt.id}?manifestSHA256=${'0'.repeat(64)}&nodeID=node-b`);
  need([404, 409].includes(wrong.status), 'wrong_receipt_digest_denied');
  state.restoreDeadline = Date.now() + 600000; await save();
  const ready = await committed('restore', `/v1/checkpoints/${state.receipt.id}/restore`, { manifestSHA256: state.receipt.manifestSHA256, timeout: 600, nodeID: 'node-b', operationID: state.restoreOperationID }, state.restoreDeadline - 15000);
  state.targetID = ready.sandboxID; await save();
  need(typeof state.targetID === 'string' && state.targetID !== state.sourceID && state.targetID.slice(1, 8) === gate.receiverRouteTag, 'new_sid_on_registered_real_receiver');
  target = await sdk.Sandbox.connect(state.targetID);
  state.targetToken = target.envdAccessToken; await save();
  need(target.envdAccessToken && target.envdAccessToken !== state.sourceToken, 'fresh_target_token');
  need(await guestStatus(state.targetID, state.sourceToken) === 401, 'old_source_token_denied_on_target');
  need((await command(target, 'id -u')).trim() === '1000', 'target_uid_1000');
  const targetFile = await target.files.read(state.witness.base + '.file'); await save();
  need(targetFile === state.filePayload, 'portable_full_file_preserved');
  await command(target, `for n in $(seq 1 100); do value=$(cat ${q(state.witness.base + '.journal')}); [ "$value" -gt ${state.witness.counter} ] && exit 0; sleep 0.05; done; exit 93`);
  const after = await identity(target);
  need(after.startTicks === state.witness.startTicks && after.counter > state.witness.counter, 'same_guest_pid_start_and_growing_durable_counter');
  need(await challenge(target) >= after.counter, 'portable_original_ram_nonce_fresh_digest');
  const binding = input.storageBindings.find(item => item.id === input.defaultStorageBindingID);
  need(binding?.recoveryPayload && !state.recoveryPayloadRead, 'previously_unread_recovery_object');
  const bytes = await target.files.read(binding.recoveryPayload.path, { format: 'bytes', requestTimeoutMs: 30000 });
  await save();
  need(sha(bytes) === binding.recoveryPayload.sha256, 'target_current_readonly_s3_unread_full_hash');
  state.recoveryPayloadRead = true; await save();
  need((await command(target, `if printf synthetic > /dataset/shared-checkpoint-write-denied; then exit 92; else test ! -e /dataset/shared-checkpoint-write-denied && printf WRITE_DENIED; fi`)).trim() === 'WRITE_DENIED', 'target_readonly_mount_write_denied');
  need(await guestStatus(state.sourceID, state.sourceToken) === 502, 'source_agent_unavailable_after_target_flow');
  checks.push('source_independent_captured_runtime_evidence', 'unpublished_manifest_not_restorable', 'wrong_receipt_digest_denied', 'source_unavailable_throughout_target_flow', 'new_sid_on_real_receiver_os', 'fresh_target_token_old_token_401', 'target_uid_1000', 'portable_full_file_preserved', 'same_guest_pid_start_and_growing_durable_counter', 'portable_original_ram_nonce_fresh_digest', 'target_current_readonly_s3_unread_full_hash', 'target_readonly_mount_write_denied');
}

async function runTargetContinuation() {
  need(options.cursor === 'after_source_unavailable_descriptor_assertion' && ['prior-state', 'prior-state-sha256', 'source-export', 'measured-export', 'source-zero', 'restore-continue'].every(key => options[key]), 'explicit_target_only_cursor_and_prior_evidence_required');
  need(/^[a-f0-9]{64}$/.test(options['prior-state-sha256']) && ['prior-state', 'source-export', 'measured-export', 'source-zero', 'restore-continue'].every(key => resolve(options.state) !== resolve(options[key])), 'continuation_state_must_be_new_and_separate');
  const priorDocument = await privateJSON(options['prior-state'], true);
  need(priorDocument.sha256 === options['prior-state-sha256'], 'immutable_original_state_sha_mismatch');
  const prior = priorDocument.data;
  need(prior.verdict === 'failed_or_unknown_preserve_scope' && prior.firstFailure?.check === 'source_independent_captured_runtime_evidence' && prior.publish?.state === 'committed' && prior.sourceState === 'deleted' && prior.capture?.state === 'deleted' && prior.witness?.captureOrdinal === 2, 'fixed_cursor_original_failure_required');
  need(!Object.hasOwn(prior, 'restore') && !Object.hasOwn(prior, 'restoreDeadline') && !prior.targetID && !prior.targetToken && !(prior.httpObservations ?? []).some(item => item.method === 'POST' && /^\/v1\/checkpoints\/[^/?]+\/restore(?:\?|$)/.test(item.path)), 'continuation_requires_no_prior_restore_dispatch_or_descriptor');
  need(prior.localSnapshots?.length === 2 && prior.localSnapshots.every(item => item.state === 'deleted') && JSON.stringify(prior.localSnapshotDeleteOrder) === JSON.stringify([...prior.localSnapshots].reverse().map(item => item.id)), 'original_two_source_snapshots_deleted_head_first_required');
  const exported = await privateJSON(options['source-export']);
  const measured = await privateJSON(options['measured-export']);
  const zero = await privateJSON(options['source-zero']);
  validateExportProof(exported, prior);
  validateExportProof(measured, prior);
  validateExportProof(prior.sourceExport, prior);
  const inventory = proof => JSON.stringify([proof.sourceID, proof.headSnapshotID, proof.receipt, proof.manifestSHA256, proof.archiveSHA256, proof.archiveBytes, proof.templateManifestIdentity, proof.headID, proof.firstCaptureNativeID, proof.secondCaptureNativeID, proof.members.map(item => [item.id, item.digest, item.name, item.scope]), runtimeFields.map(key => proof.measuredRuntime[key]), captureFiles.map(key => proof.measuredCaptureSizes[key])]);
  need(inventory(exported) === inventory(measured) && inventory(exported) === inventory(prior.sourceExport), 'same_immutable_complete_source_export_required');
  need(zero.ok === true && ['nativeVMs', 'extraArtifacts', 'activeBindings', 'activeResidents'].every(key => zero[key] === 0), 'original_source_zero_proof_required');
  state = {
    version: 1, mode: 'target_only_continuation', cursor: options.cursor,
    priorStateSHA256: priorDocument.sha256, originalHarnessPassed: false,
    originalFailure: structuredClone(prior.firstFailure), runID: prior.runID,
    sourceID: prior.sourceID, sourceToken: prior.sourceToken, sourceState: 'deleted',
    filePayload: prior.filePayload, witness: structuredClone(prior.witness),
    receipt: structuredClone(prior.receipt), snapshotID: prior.snapshotID, restoreOperationID: prior.restoreOperationID,
    localSnapshots: structuredClone(prior.localSnapshots),
    localSnapshotDeleteOrder: structuredClone(prior.localSnapshotDeleteOrder),
    capture: structuredClone(prior.capture),
    sourceExport: structuredClone(measured),
    verdict: 'unexecuted_target_continuation_prepared'
  };
  need(typeof state.restoreOperationID === 'string' && state.restoreOperationID.length > 0 && !prior.recoveryPayloadRead, 'saved_restore_identity_and_unread_payload_required');
  measuredRuntime();
  await writeFile(options.state, JSON.stringify(state) + '\n', { mode: 0o600, flag: 'wx' });
  sdk = new E2B({ apiUrl: input.apiUrl, sandboxUrl: input.sandboxUrl, apiKey: input.apiKey, debug: false, requestTimeoutMs: 60000 });
  // No source create/connect/capture/publication/deletion operation is reachable.
  await runTarget(await privateJSON(options['restore-continue']));
  need((await privateJSON(options['prior-state'], true)).sha256 === priorDocument.sha256, 'original_state_changed_during_continuation');
  state.verdict = 'target_continuation_passed_original_harness_failed'; await save();
  console.log(JSON.stringify({ ok: true, mode: state.mode, originalHarnessPassed: false, priorStateSHA256: state.priorStateSHA256, sourceID: state.sourceID, targetID: state.targetID, checks, cleanup: 'parent_owns_original_and_continuation_custody' }));
}

try {
  need(process.versions.node === '22.23.3', 'pinned_node22_required');
  for (let i = 2; i < process.argv.length; i += 2) {
    const key = process.argv[i]?.slice(2);
    need(process.argv[i]?.startsWith('--') && ['input', 'state', 'mode', 'cursor', 'prior-state', 'prior-state-sha256', 'source-export', 'measured-export', 'source-zero', 'source-ready', 'capture-continue', 'publication-ready', 'delete-continue', 'source-deleted', 'restore-continue'].includes(key) && !(key in options) && process.argv[i + 1], 'arguments');
    options[key] = process.argv[i + 1];
  }
  options.mode ??= 'full';
  need(['full', 'target-continuation'].includes(options.mode) && options.input && options.state, 'arguments');
  if (options.mode === 'full') need(['source-ready', 'capture-continue', 'publication-ready', 'delete-continue', 'source-deleted', 'restore-continue'].every(key => options[key]), 'arguments');
  input = await privateJSON(options.input, false, 3 * 2 ** 20); // Includes up to 2 MiB of template metadata.
  input.apiUrl = origin(input.apiUrl); input.sandboxUrl = origin(input.sandboxUrl);
  need(input.apiUrl !== input.sandboxUrl, 'separate_management_data_origins');
  templateRuntime(); // Reject obsolete/missing template contracts before effects.
  const recovery = Array.isArray(input.storageBindings) && input.storageBindings.find(item => item.id === input.defaultStorageBindingID)?.recoveryPayload;
  need(typeof input.defaultStorageBindingID === 'string' && input.defaultStorageBindingID && recovery && typeof recovery.path === 'string' && recovery.path.startsWith('/dataset/') && recovery.path === posix.normalize(recovery.path) && !recovery.path.includes('\0') && digest(recovery.sha256), 'current_unread_s3_recovery_payload_required');
  const freshKeys = options.mode === 'full' ? ['state', 'source-ready', 'capture-continue', 'publication-ready', 'delete-continue', 'source-deleted', 'restore-continue'] : ['state'];
  for (const key of freshKeys) {
    let exists = false;
    try { await access(options[key]); exists = true; } catch (error) { if (error.code !== 'ENOENT') throw error; }
    need(!exists, 'new_run_files_required_no_business_replay');
  }
  if (options.mode === 'target-continuation') {
    await runTargetContinuation();
  } else {
  state = { version: 1, runID: randomUUID(), sourceState: 'create_dispatched_unknown_until_reply', witness: { nonce: randomUUID().replaceAll('-', ''), base: `/tmp/shared-full-${randomUUID()}` }, restoreOperationID: 'restore-' + randomUUID() };
  await save();
  sdk = new E2B({ apiUrl: input.apiUrl, sandboxUrl: input.sandboxUrl, apiKey: input.apiKey, debug: false, requestTimeoutMs: 60000 });
  source = await sdk.Sandbox.create(input.templateID ?? 'base', { timeoutMs: 600000, metadata: { sharedCheckpointAcceptanceRun: state.runID } });
  state.sourceID = source.sandboxId; state.sourceToken = source.envdAccessToken; state.sourceState = 'ready';
  await save();
  need((await command(source, 'id -u')).trim() === '1000', 'source_uid_1000');
  state.filePayload = 'SHARED_FULL_' + randomUUID() + '\n';
  await source.files.write(state.witness.base + '.file', state.filePayload);
  const sourceFile = await source.files.read(state.witness.base + '.file'); await save();
  need(sourceFile === state.filePayload, 'source_file_roundtrip');
  const sourceInfo = await source.getInfo();
  await save();
  state.sourceEndAt = sourceInfo.endAt.toISOString();
  await save();
  await writeFile(options['source-ready'], JSON.stringify({ ready: true, sandboxId: state.sourceID }) + '\n', { mode: 0o600, flag: 'wx' });
  const witness = await barrier(options['capture-continue'], new Date(state.sourceEndAt).getTime() - 15000, 'source_witness_barrier_deadline');
  need(witness.sourceID === state.sourceID && Number.isInteger(witness.pid) && witness.pid > 1 && witness.unmanagedNativeChannel === true, 'unmanaged_guest_witness_required');
  state.witness.pid = witness.pid;
  const before = await identity(source);
  state.witness.startTicks = before.startTicks; state.witness.counter = before.counter;
  need(await challenge(source) >= before.counter, 'source_ram_only_nonce_challenge');
  checks.push('single_source_sdk_create_node_a', 'source_uid_1000', 'source_file_roundtrip', 'unmanaged_native_guest_witness', 'ram_only_nonce_digest', 'fdatasync_journal_counter');
  const firstJobs = await source.commands.list(); await save();
  need(firstJobs.length === 0, 'no_active_sdk_jobs_during_full_capture');
  checks.push('no_active_sdk_jobs_during_full_capture');
  state.localSnapshots = []; state.localSnapshotDeleteOrder = [];
  state.capture = { state: 'dispatched_unknown_until_reply', ordinal: 1 }; await save();
  const first = await api('POST', `/v1/sandboxes/${state.sourceID}/snapshots`, {}, new Date(state.sourceEndAt).getTime());
  state.capture.reply = first.observation; await save();
  need(first.status === 201 && typeof first.data?.id === 'string' && first.data.id.length > 0, 'first_full_capture_ready');
  state.localSnapshots.push({ id: first.data.id, ordinal: 1, state: 'ready' }); await save();
  // Change only the unmanaged process's RAM epoch. Its first snapshot retains
  // the old nonce; no plaintext nonce is ever written into a guest file.
  await command(source, `kill -USR1 ${state.witness.pid}`);
  state.witness.nonce = sha(`${state.witness.nonce}:second-full`);
  state.witness.firstCaptureCounter = before.counter; await save();
  need(await challenge(source) >= before.counter, 'second_capture_ram_epoch_proven');
  await command(source, `for n in $(seq 1 100); do value=$(cat ${q(state.witness.base + '.journal')}); [ "$value" -gt ${before.counter} ] && exit 0; sleep 0.05; done; exit 94`);
  const secondBefore = await identity(source);
  need(secondBefore.startTicks === state.witness.startTicks && secondBefore.counter > before.counter, 'same_process_before_second_full_capture');
  state.witness.counter = secondBefore.counter; state.witness.captureOrdinal = 2; await save();
  const secondJobs = await source.commands.list(); await save();
  need(secondJobs.length === 0, 'no_active_sdk_jobs_during_second_full_capture');
  state.capture = { state: 'dispatched_unknown_until_reply', ordinal: 2 }; await save();
  const second = await api('POST', `/v1/sandboxes/${state.sourceID}/snapshots`, {}, new Date(state.sourceEndAt).getTime());
  state.capture.reply = second.observation; await save();
  need(second.status === 201 && typeof second.data?.id === 'string' && second.data.id.length > 0 && second.data.id !== first.data.id, 'second_distinct_full_capture_ready');
  state.localSnapshots.push({ id: second.data.id, ordinal: 2, state: 'ready' });
  state.snapshotID = second.data.id; state.capture = { state: 'ready', ordinal: 2, snapshotID: state.snapshotID }; await save();
  need((await api('GET', `/v1/snapshots/${first.data.id}`)).status === 200, 'first_full_retained_for_second_export');
  checks.push('second_capture_ram_epoch_proven');
  state.receipt = await committed('publish', `/v1/snapshots/${state.snapshotID}/publish`, {}, new Date(state.sourceEndAt).getTime() - 5000);
  need(state.receipt.version === 1 && typeof state.receipt.id === 'string' && /^[a-f0-9]{64}$/.test(state.receipt.manifestSHA256), 'committed_receipt_shape');
  await save(); // COMMITTED receipt precedes ANY source deletion.
  const replay = await api('POST', `/v1/snapshots/${state.snapshotID}/publish`, state.publish.request, new Date(state.sourceEndAt).getTime());
  need(replay.status === 201 && replay.data.version === state.receipt.version && replay.data.id === state.receipt.id && replay.data.manifestSHA256 === state.receipt.manifestSHA256, 'exact_publication_receipt_replay');
  need((await api('GET', `/v1/snapshots/${first.data.id}`)).status === 200, 'first_full_retained_through_second_export');
  checks.push('two_distinct_full_captures_first_retained_through_second_export');
  await writeFile(options['publication-ready'], JSON.stringify({ ready: true, sourceID: state.sourceID, snapshotIDs: state.localSnapshots.map(snapshot => snapshot.id), headSnapshotID: state.snapshotID }) + '\n', { mode: 0o600, flag: 'wx' });
  const exportProof = await barrier(options['delete-continue'], new Date(state.sourceEndAt).getTime() - 5000, 'exact_source_export_inventory_barrier_deadline');
  validateExportProof(exportProof, state);
  state.sourceExport = exportProof; await save();
  checks.push('exact_complete_source_export_inventory_verified');
  const killed = await sdk.Sandbox.kill(state.sourceID); await save();
  need(killed, 'normal_source_vm_delete');
  state.sourceState = 'deleted'; await save();
  // Delete the second capture FIRST, then the independent retained first one.
  for (const snapshot of [...state.localSnapshots].reverse()) {
    snapshot.deleteState = 'dispatched_unknown_until_reply'; await save();
    const deleted = await api('DELETE', `/v1/snapshots/${snapshot.id}`);
    need([200, 204].includes(deleted.status), 'normal_local_source_snapshot_delete');
    snapshot.state = 'deleted'; snapshot.deleteState = 'confirmed';
    state.localSnapshotDeleteOrder.push(snapshot.id); await save();
  }
  state.capture.state = 'deleted'; await save();
  checks.push('native_full_capture', 'publication_committed_before_delete', 'exact_publication_receipt_replay', 'normal_source_vm_and_two_snapshots_deleted_head_first');
  await writeFile(options['source-deleted'], JSON.stringify({ ready: true, sandboxId: state.sourceID, snapshotIDs: state.localSnapshots.map(snapshot => snapshot.id) }) + '\n', { mode: 0o600, flag: 'wx' });
  const gate = await barrier(options['restore-continue'], Date.now() + 540000, 'target_registration_source_shutdown_barrier_deadline');
  await runTarget(gate);
  state.verdict = 'passed'; await save();
  console.log(JSON.stringify({ ok: true, sourceID: state.sourceID, targetID: state.targetID, checks, partialNetworkPublicationFault: 'not_injected_by_this_harness', cleanup: 'parent_owns_both_os_normal_cleanup' }));
  }
} catch (error) {
  if (state) {
    state.firstFailure ??= { check: error instanceof Failure ? error.message : 'operation_failed_unknown_preserve_scope', errorType: error.constructor?.name ?? 'Error', explicitHTTPObservation: state.httpObservations?.at(-1)?.sequence ?? null, exception: safeException(error) };
    state.verdict = 'failed_or_unknown_preserve_scope';
    try { await save(); } catch {}
  }
  process.exitCode = 1;
  console.log(JSON.stringify({ ok: false, mode: state?.mode ?? options.mode, originalHarnessPassed: state?.mode === 'target_only_continuation' ? false : undefined, priorStateSHA256: state?.priorStateSHA256, sourceID: state?.sourceID, targetID: state?.targetID ?? state?.restore?.descriptor?.sandboxID, check: error instanceof Failure ? error.message : 'operation_failed_unknown_preserve_scope', errorType: error.constructor?.name ?? 'Error', checks, cleanup: 'parent_owns_both_os_normal_cleanup' }));
} finally {
  try { await closeSDKTransports(); } catch { process.exitCode = 1; }
  responseHeadersChannel.unsubscribe(transportHTTP);
}
