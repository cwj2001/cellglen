/*
 * Run with Node 22.23.3; npm ci --ignore-scripts installs the pinned real SDK.
 * node acceptance.mjs --input PRIVATE/sdk-input.json --state PRIVATE/sdk-state.json
 *   --mode smoke|snapshot|snapshot-http|lifetime|concurrency|storage|tls-negative|readiness-negative|cleanup
 * concurrency: --counts 2,4,8 (all newly created VMs remain alive across batches).
 * storage: --action prepare|startCounter|holdOpenFD|releaseOpenFD|verifyRotation|verifyOutage|verifyRecovery
 *   --storageBinding dataset-a (defaults to the configured default mount resource).
 * prepare creates a VM, first-reads payload, starts/disconnects a guest counter.
 * startCounter starts it on an existing prepared VM (or prepares a new one).
 * Parent runs fixture rotate + product storage/refresh before verifyRotation;
 * fixture pause before verifyOutage; fixture unpause before verifyRecovery.
 * verifyRecovery reads recoveryPayload, never the possibly in-flight/cached
 * outagePayload, and requires the previously observed outage and original PID.
 * holdOpenFD retains a dataset FD for the parent's expected refresh409 check;
 * releaseOpenFD closes it so the parent can refresh normally, without force.
 * Negative modes create their selected storage binding through management REST
 * and require no list growth. Accepted-native marker failures require exactly
 * 502 plus the parent's same-operation terminal-cleanup/stage proof;
 * TLS-negative separately requires 503.
 * Official SDK create uses only defaultStorageBindingID; nondefault resources use
 * explicit REST creation followed by official SDK connect/commands/files.
 * Smoke checks global management visibility and per-sandbox token/filesystem
 * isolation, captures an owned snapshot, and optionally restores process continuity.
 * No success-mode VM cleanup occurs implicitly: use --mode cleanup explicitly.
 * Failures clean only IDs observed by this run/state, checking ownership metadata.
 * Private state contains IDs, PID/start time, counters, a synthetic RAM nonce,
 * and synthetic rootfs witness path/content, never keys or access tokens.
 * Input: {apiUrl,sandboxUrl,apiKey,defaultStorageBindingID,storageBindings:[{id,
 *   payload,recoveryPayload,rotationPayload,outagePayload,readiness}]}.
 * Bindings select trusted mount resources, not identities or permission scopes.
 * Optional templateID defaults to base; timeoutMs defaults to 900000.
 * snapshot-http requires httpPublication {guestPort:8080,undeclaredPort:49984,
 *   workload:{path:ABSOLUTE_STATIC_ELF_PATH,sha256:LOWER_HEX64}} before create.
 * Supply a source-pinned static linux/amd64 Go guest-app artifact (<=16MiB).
 * The same Full snapshot lifecycle verifies its live RAM without restarting it.
 * Only snapshot-http restores with an original 60-second lease, retains the
 * public details' canonical endAt, completes continuity before it, then observes
 * real expiry through read-only requests without renewing or replacing the VM.
 * Public host mappings and physical cleanup require the original native checker;
 * this consumer claims only declared guest reachability and undeclared refusal.
 * Qualified HTTP parents opt in with CELLGLEN_HTTP_NATIVE_BARRIER_FD, an
 * inherited connected socketpair FD >=3. Newline JSON events are exactly
 * {event:"source-before-delete"|"source-absent-before-restore",sourceID,peerID};
 * each needs exact {ok:true,event,sourceID} within 45s before the next effect.
 * Refusal/EOF/mismatch/timeout retains UNKNOWN custody without implicit cleanup.
 * Ordinary callers omit the FD and make no physical-barrier claim.
 * lifetime requires lifetime:{profile:"running"|"full"} and a native lifetime
 * capable deployment (maxTimeoutSeconds >=900), fixed 1vCPU/512MiB/1024MiB.
 * All lifetime cases are mandatory, retries are zero. running births one VM;
 * full births a source and one source-deleted Full restore (one live at a time).
 * It proves the same process/RAM/file past the original 60s deadline, replacement
 * shortening, extend-only connect, exact stable-ID replay/conflict and expiry.
 * Native ACK-loss, physical absence and old/new engine Full pairs are parent
 * qualifications, not claims made by this SDK consumer.
 * Optional tls {endpoint,caPath,caSHA256} proves the operator's public CA is
 * installed in the guest; successful uncached S3 reads exercise that TLS path.
 * Negative CA provisioning is controlled by the parent, never by this harness
 * mutating a template, trust file or worker configuration.
 * Output is a single redacted JSON record; errors never include server bodies,
 * command stderr, fixture credentials, SDK options, or original error messages.
 */
import { closeSDKTransports } from './transport-lifecycle.mjs';
import { readFile, writeFile, rename, stat, lstat, open } from 'node:fs/promises';
import { constants as fsConstants, fstatSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { performance } from 'node:perf_hooks';
import { channel } from 'node:diagnostics_channel';
import { posix, isAbsolute } from 'node:path';
import { Socket } from 'node:net';
import { AuthenticationError, E2B, NotFoundError, SandboxNotFoundError, TimeoutError, ServiceBusyError } from 'e2b';
import { qualification, effectiveView, probeScript, auditEvidence, guestToolPreflight, dnsAnswer } from './egress-contract.mjs';
import { executeGuestProbe, ProbeFailure } from './egress-probe.mjs';

const HELP = 'Required: --input FILE --state FILE --mode smoke|snapshot|snapshot-egress|snapshot-http|lifetime|concurrency|storage|tls-negative|readiness-negative|cleanup; snapshot-egress requires egressQualification; lifetime requires input lifetime:{profile:"running"|"full"}; storage --action prepare|startCounter|holdOpenFD|releaseOpenFD|verifyRotation|verifyOutage|verifyRecovery [--storageBinding ID]; concurrency [--counts 2,4,8]';
class Failure extends Error {
  constructor(check, observed) {
    super(check);
    this.check = check;
    this.observed = observed;
  }
}
// Exact SDK503 allowlist only; never disclose arbitrary error text or infer native effects.
// Optional failure-only diagnostic, not permission to retry. Unknown messages stay redacted.
function serviceBusyClassification(error) {
  if (!(error instanceof ServiceBusyError) || error.statusCode !== 503 || typeof error.message !== 'string') return undefined;
  switch (error.message) {
    case 'Service temporarily unavailable, please retry - no accepting execution node':
      return 'placement_none';
    case 'Service temporarily unavailable, please retry - sandbox identity unavailable':
      return 'identity_unavailable';
    case 'Service temporarily unavailable, please retry - sandbox initialization failed':
      return 'initialization_refused';
    case 'Service temporarily unavailable, please retry - prepared template creation was not accepted':
      return 'prepared_submission_not_accepted';
    default:
      return undefined;
  }
}
function check(value, label, observed) {
  if (!value) throw new Failure(label, observed);
  assertions.add(label);
}
function argsOf(argv) {
  const result = {};
  for (let i = 0; i < argv.length; i += 2) {
    check(argv[i]?.startsWith('--') && argv[i + 1] && !argv[i + 1].startsWith('--'), 'arguments');
    const key = argv[i].slice(2);
    check(['input', 'state', 'mode', 'counts', 'action', 'storageBinding'].includes(key) && !(key in result), 'arguments');
    result[key] = argv[i + 1];
  }
  check(result.input && result.state && ['smoke', 'snapshot', 'snapshot-egress', 'snapshot-http', 'lifetime', 'concurrency', 'storage', 'tls-negative', 'readiness-negative', 'cleanup'].includes(result.mode), 'arguments');
  return result;
}
const q = value => `'${String(value).replaceAll("'", "'\\''")}'`;
const sha = value => createHash('sha256').update(value).digest('hex');
const elapsed = start => Math.round((performance.now() - start) * 100) / 100;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
let config, options, state, sdk, httpWorkload, httpNativeBarrierSocket;
let httpNativeBarrierUnresolved = false;
const observations = [];
const assertions = new Set();
const cleanupErrors = [];
let phase = 'input';
let saveQueue = Promise.resolve();
const managementSendChannel = channel('undici:client:sendHeaders');
let actualCreateSends = 0, expectedCreateSends = 0, sendObservationFailed = false;
let managementOrigin;
function observeManagementSend({ request }) {
  if (!state || !request) return;
  try {
    const url = new URL(request.path, String(request.origin));
    if (url.origin !== managementOrigin) return;
    // Retain every actual management send, including retries, without headers,
    // query values, request bodies, credentials or response error text.
    state.managementSends.push({ method: request.method, path: url.pathname, atUnixMs: Date.now() });
    if (request.method === 'POST' && url.pathname === '/v2/sandboxes') actualCreateSends++;
  } catch {
    sendObservationFailed = true;
  }
}

async function save() {
  const temporary = `${options.state}.${process.pid}.tmp`;
  const content = `${JSON.stringify(state, null, 2)}\n`;
  saveQueue = saveQueue.catch(() => {}).then(async () => {
    await writeFile(temporary, content, { mode: 0o600 });
    await rename(temporary, options.state);
  });
  await saveQueue;
}
function bindingByID(id) {
  const binding = fixtureBindings().find(item => item.id === id);
  check(binding, 'state_storage_binding_known');
  return binding;
}
function client() { return sdk.Sandbox; }
function fixtureBindings() {
  return [...config.storageBindings, ...(config.tlsNegativeBinding ? [config.tlsNegativeBinding] : []), ...(config.readinessNegativeBindings ?? [])];
}
async function list(listOptions = {}, inspectPage) {
  const paginator = client().list({ ...listOptions, retries: 0 });
  const rows = [];
  const seen = new Set();
  const deadline = performance.now() + 60000;
  let pages = 0;
  while (paginator.hasNext) {
    check(pages++ < 100 && performance.now() < deadline, 'sdk_list_pagination_bounded');
    const requestToken = paginator.nextToken;
    const page = await paginator.nextItems({ retries: 0, requestTimeoutMs: Math.max(1, Math.min(15000, Math.floor(deadline - performance.now()))) });
    check(Array.isArray(page) && (listOptions.limit === undefined || page.length <= listOptions.limit), 'sdk_list_page_integrity', { guard: 'page_size' });
    for (const row of page) {
      check(typeof row.sandboxId === 'string' && !seen.has(row.sandboxId), 'sdk_list_page_integrity', { guard: 'duplicate_identity' });
      seen.add(row.sandboxId);
      rows.push(row);
    }
    check(!paginator.hasNext || (page.length > 0 && paginator.nextToken !== requestToken), 'sdk_list_page_integrity', { guard: 'cursor_progress' });
    if (inspectPage) await inspectPage(page, { requestToken, nextToken: paginator.nextToken, timeoutMs: Math.max(1, Math.min(15000, Math.floor(deadline - performance.now()))) });
    check(performance.now() < deadline, 'sdk_list_pagination_bounded', { guard: 'deadline' });
  }
  return rows;
}
async function api(method, path, body, timeoutMs = config.requestTimeoutMs ?? 180000, headers = {}) {
  if (method === 'POST' && path === '/v2/sandboxes') expectedCreateSends++;
  const response = await fetch(`${config.apiUrl}${path}`, {
    method,
    ...(options.mode === 'snapshot-egress' ? { redirect: 'error' } : {}),
    headers: { 'X-API-KEY': config.apiKey, 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const operationID = response.headers.get('X-CellGlen-Operation-ID');
  const lifetimeOutcome = response.headers.get('X-CellGlen-Lifetime-Outcome');
  const totalRunning = response.headers.get('X-Total-Running');
  const nextToken = response.headers.get('X-Next-Token');
  // Error response bodies are deliberately not exposed to output or exceptions.
  if (!response.ok) {
    await response.body?.cancel();
    return { status: response.status, operationID, lifetimeOutcome, totalRunning, nextToken };
  }
  const text = await response.text();
  return { status: response.status, data: text ? JSON.parse(text) : undefined, operationID, lifetimeOutcome, totalRunning, nextToken };
}
async function boundedBody(response, label) {
  const chunks = [];
  let size = 0;
  const reader = response.body?.getReader();
  if (!reader) {
    check(response.body === null, `${label}_body_bounded`);
    return Buffer.alloc(0);
  }
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 4096) throw new Failure(`${label}_body_bounded`);
      chunks.push(value);
    }
  } finally {
    await reader.cancel();
  }
  check(size <= 4096, `${label}_body_bounded`);
  return Buffer.concat(chunks);
}
async function deniedPrivateRead(sandbox, token, label) {
  const record = state.instances.find(item => item.id === sandbox.sandboxId);
  check(record?.privateFile, 'private_file_state_present');
  const response = await fetch(`${config.sandboxUrl}/files?path=${encodeURIComponent(record.privateFile.path)}`, {
    headers: { 'E2b-Sandbox-Id': sandbox.sandboxId, 'E2b-Sandbox-Port': '49983', 'X-Access-Token': token },
    signal: AbortSignal.timeout(15000),
  });
  const body = await boundedBody(response, label);
  check(response.status === 401, label, { status: response.status });
  const text = body.toString('utf8');
  let normalizedJSON = '';
  try { normalizedJSON = JSON.stringify(JSON.parse(text)); } catch { /* Raw UTF8 is checked too. */ }
  const witness = record.privateFile.content.replace(/\n$/, '');
  check(witness.length > 0 && !text.includes(witness) && !normalizedJSON.includes(witness), `${label}_no_private_content`);
}
async function loadHTTPWorkload() {
  const publication = config.httpPublication;
  check(publication && publication.guestPort === 8080 && publication.undeclaredPort === 49984, 'http_publication_declared_ports');
  const workload = publication.workload;
  check(workload && typeof workload.path === 'string' && isAbsolute(workload.path) && /^[a-f0-9]{64}$/.test(workload.sha256), 'http_workload_pinned_input');
  const named = await lstat(workload.path, { bigint: true });
  check(named.isFile() && !named.isSymbolicLink() && named.nlink === 1n && named.size >= 64n && named.size <= 16777216n, 'http_workload_regular_single_link_bounded');
  const file = await open(workload.path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
  try {
    const before = await file.stat({ bigint: true });
    check(before.isFile() && before.nlink === 1n && before.dev === named.dev && before.ino === named.ino && before.size === named.size, 'http_workload_held_identity');
    const bytes = Buffer.alloc(Number(before.size) + 1);
    let length = 0;
    while (length < bytes.length) {
      const { bytesRead } = await file.read(bytes, length, bytes.length - length, length);
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    const after = await file.stat({ bigint: true });
    check(length === Number(before.size) && after.dev === before.dev && after.ino === before.ino && after.size === before.size && after.nlink === 1n && after.mtimeNs === before.mtimeNs && after.ctimeNs === before.ctimeNs, 'http_workload_held_unchanged');
    const artifact = bytes.subarray(0, length);
    check(sha(artifact) === workload.sha256, 'http_workload_sha256_before_create');
    check(artifact.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])) && artifact[4] === 2 && artifact[5] === 1 && artifact[6] === 1 && [2, 3].includes(artifact.readUInt16LE(16)) && artifact.readUInt16LE(18) === 62 && artifact.readUInt32LE(20) === 1, 'http_workload_linux_amd64_elf');
    const offset = artifact.readBigUInt64LE(32);
    const stride = artifact.readUInt16LE(54);
    const count = artifact.readUInt16LE(56);
    check(stride >= 56 && count > 0 && count < 65535 && offset >= 64n && offset + BigInt(stride) * BigInt(count) <= BigInt(length), 'http_workload_elf_program_table');
    let executable = false;
    for (let index = 0; index < count; index++) {
      const entry = Number(offset) + index * stride;
      const type = artifact.readUInt32LE(entry);
      check(type !== 2 && type !== 3, 'http_workload_static_no_dynamic_loader');
      if (type === 1 && (artifact.readUInt32LE(entry + 4) & 1) !== 0) executable = true;
    }
    check(executable, 'http_workload_executable_segment');
    // ArrayBuffer is a declared official SDK write input, unlike Buffer.
    return artifact.buffer.slice(artifact.byteOffset, artifact.byteOffset + artifact.byteLength);
  } finally {
    await file.close();
  }
}
function applicationHeaders(sandbox, { token = sandbox.envdAccessToken, port = 8080, headers = {} } = {}) {
  return {
    'E2b-Sandbox-Id': sandbox.sandboxId,
    'E2b-Sandbox-Port': String(port),
    'X-Access-Token': token,
    'X-API-KEY': 'synthetic-api-canary',
    'X-CellGlen-Node-ID': 'synthetic-node-canary',
    'X-CellGlen-Incarnation': 'synthetic-incarnation-canary',
    'X-CellGlen-Generation': '999',
    'X-CellGlen-Cluster-ID': 'synthetic-cluster-canary',
    ...headers,
  };
}
// Node's built-in client sends genuine CONNECT/Upgrade (fetch rejects them).
// No custom CA, disabled verification, redirects, proxy or retry is installed.
async function rawApplicationRequest(path, { method = 'GET', headers = {}, body = '', timeoutMs = 15000 } = {}) {
  check(Buffer.byteLength(body) <= 1024, 'http_request_body_bounded');
  const origin = new URL(config.sandboxUrl);
  return await new Promise((resolve, reject) => {
    let settled = false, socket, response;
    const chunks = [];
    let size = 0;
    const finish = error => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      response?.destroy();
      socket?.destroy();
      request.destroy();
      if (error) reject(new Failure(error));
      else resolve({ status: response.statusCode, body: Buffer.concat(chunks) });
    };
    const append = chunk => {
      size += chunk.length;
      if (size > 4096) { finish('http_response_body_bounded'); return; }
      chunks.push(chunk);
    };
    const request = (origin.protocol === 'https:' ? httpsRequest : httpRequest)(origin, {
      method, path, headers: { ...headers, 'Content-Length': String(Buffer.byteLength(body)) },
      agent: false, maxHeaderSize: 16384,
    });
    const timer = setTimeout(() => finish('http_request_deadline'), timeoutMs);
    request.on('error', () => finish('http_request_transport'));
    request.on('response', incoming => {
      response = incoming;
      incoming.on('data', append);
      incoming.on('end', () => finish());
      incoming.on('error', () => finish('http_response_transport'));
      incoming.on('aborted', () => finish('http_response_aborted'));
    });
    const tunnel = (incoming, connection, head) => {
      response = incoming;
      socket = connection;
      // A successful tunnel/upgrade is itself a failure; close it immediately.
      if (incoming.statusCode === 101 || (method === 'CONNECT' && incoming.statusCode >= 200 && incoming.statusCode < 300)) {
        finish('http_tunnel_or_upgrade_accepted');
        return;
      }
      append(head);
      if (settled) return;
      connection.on('data', append);
      connection.on('end', () => finish());
      connection.on('close', () => finish());
      connection.on('error', () => finish('http_tunnel_response_transport'));
      connection.resume();
    };
    request.on('connect', tunnel);
    request.on('upgrade', tunnel);
    request.end(body);
  });
}
function applicationJSON(result, label) {
  check(result.status === 200, `${label}_status_200`, { status: result.status });
  let value;
  try { value = JSON.parse(result.body.toString('utf8')); } catch { throw new Failure(`${label}_json`); }
  check(value && typeof value === 'object' && value.runID === state.runID && Number.isSafeInteger(value.pid) && value.pid > 0 && typeof value.startTicks === 'string' && /^\d+$/.test(value.startTicks) && value.uid === 1000 && typeof value.nonce === 'string' && /^[a-f0-9]{64}$/.test(value.nonce) && Number.isSafeInteger(value.counter) && value.counter > 0, `${label}_uid1000_ram_identity`);
  check(Array.isArray(value.credentialHeaders) && value.credentialHeaders.length === 0, `${label}_platform_credentials_stripped`);
  return value;
}
async function observeApplication(sandbox, path, { method = 'GET', body = '', authorization = 'Bearer synthetic-application-only' } = {}, label) {
  const result = await rawApplicationRequest(path, { method, body, headers: applicationHeaders(sandbox, { headers: { Authorization: authorization } }) });
  const value = applicationJSON(result, label);
  check(value.method === method && value.requestURI === path && value.authorization === authorization && value.bodySHA256 === sha(body), `${label}_raw_path_query_body_application_authorization`);
  const record = state.instances.find(item => item.id === sandbox.sandboxId);
  const previous = record.httpApp;
  check(previous && value.pid === previous.pid, `${label}_original_sdk_background_pid`);
  if (previous.nonce) {
    check(value.startTicks === previous.startTicks && value.nonce === previous.nonce && value.counter > previous.counter, `${label}_same_process_ram_continuity`);
  }
  record.httpApp = { pid: value.pid, startTicks: value.startTicks, nonce: value.nonce, counter: value.counter };
  await save();
  return value;
}
async function deniedApplication(sandbox, options, status, label) {
  const target = options.method === 'CONNECT' ? new URL(config.sandboxUrl).host : '/healthz';
  const result = await rawApplicationRequest(target, { ...options, headers: applicationHeaders(sandbox, options) });
  check(result.status === status, label, { status: result.status });
  const nonce = state.instances.find(item => item.id === sandbox.sandboxId).httpApp.nonce;
  const text = result.body.toString('utf8');
  let normalized = '';
  try { normalized = JSON.stringify(JSON.parse(text)); } catch { /* Check plain denials too. */ }
  check(!text.includes(nonce) && !normalized.includes(nonce), `${label}_no_ram_nonce`);
}
async function applicationChecks(sandbox, peer, stage, oldToken) {
  const before = await observeApplication(sandbox, '/health', {}, `http_${stage}_health_is_application`);
  await observeApplication(sandbox, '/healthz', {}, `http_${stage}_selector_before_health`);
  await observeApplication(sandbox, '/api/a%2Fb/%252e%252e//items?encoded=%2F&space=one+two&repeat=a&repeat=b', { method: 'POST', body: `synthetic-body:${state.runID}:${stage}\n` }, `http_${stage}_escaped_post`);
  await observeApplication(sandbox, '/files?path=%2Fsynthetic%20application', { authorization: 'Basic c3ludGhldGljLWFwcDpzeW50aGV0aWMtcGFzcw==' }, `http_${stage}_files_is_application`);
  const challenge = randomUUID().replaceAll('-', '');
  const proof = await observeApplication(sandbox, '/challenge', { method: 'POST', body: challenge }, `http_${stage}_challenge`);
  check(proof.proof === sha(`${proof.nonce}:${challenge}`), `http_${stage}_fresh_ram_challenge_proof`);
  for (const key of ['E2b-Sandbox-Id', 'E2b-Sandbox-Port', 'X-Access-Token']) {
    const result = await rawApplicationRequest('/healthz', { headers: { [key]: '' } });
    check(result.status === 401, `http_${stage}_empty_${key.toLowerCase()}_selector_denied_401`, { status: result.status });
  }
  // Denials must neither disclose the nonce nor advance application RAM state.
  const counter = proof.counter;
  await deniedApplication(sandbox, { token: 'invalid-synthetic-token' }, 401, `http_${stage}_wrong_token_denied_401`);
  await deniedApplication(sandbox, { token: peer.envdAccessToken }, 401, `http_${stage}_cross_vm_token_denied_401`);
  if (oldToken !== undefined) await deniedApplication(sandbox, { token: oldToken }, 401, 'http_after_restore_old_token_denied_401');
  await deniedApplication(sandbox, { port: config.httpPublication.undeclaredPort }, 403, `http_${stage}_undeclared_port_denied_403`);
  await deniedApplication(sandbox, { method: 'CONNECT' }, 403, `http_${stage}_real_connect_denied_403`);
  await deniedApplication(sandbox, { headers: { Connection: 'keep-alive, Upgrade', Upgrade: 'websocket' } }, 403, `http_${stage}_real_upgrade_denied_403`);
  const after = await observeApplication(sandbox, '/health', {}, `http_${stage}_after_denials`);
  check(after.counter === counter + 1, `http_${stage}_denials_no_application_effect`);
  check(after.counter > before.counter, `http_${stage}_counter_strict_growth`);
}
async function restoredHTTPLease(id) {
  // The ordinary restore response contains credentials, not lifetime fields.
  // Details are the public authority for the ORIGINAL completion-based lease.
  const result = await api('GET', `/sandboxes/${id}`, undefined, 5000);
  check(result.status === 200 && result.data?.sandboxID === id, 'http_restore_original_lease_details', { status: result.status });
  const { startedAt, endAt } = result.data;
  const started = Date.parse(startedAt), expires = Date.parse(endAt);
  check(typeof startedAt === 'string' && typeof endAt === 'string' && Number.isFinite(started) && Number.isFinite(expires) && expires - started === 60000 && Date.now() < expires, 'http_restore_original_lease_60_seconds');
  const record = state.instances.find(item => item.id === id);
  record.httpExpiry = { timeoutSeconds: 60, startedAt, endAt };
  await save();
}
async function expireHTTPLease(sandbox) {
  phase = 'http_original_lease_expiry';
  const record = state.instances.find(item => item.id === sandbox.sandboxId);
  const lease = record.httpExpiry;
  const expires = Date.parse(lease.endAt);
  const before = await api('GET', `/sandboxes/${record.id}`, undefined, 5000);
  check(before.status === 200 && before.data?.sandboxID === record.id && before.data.startedAt === lease.startedAt && before.data.endAt === lease.endAt, 'http_before_expiry_original_lease_unchanged', { status: before.status });
  check(Date.now() < expires, 'http_all_restored_continuity_before_original_expiry');
  // Wait only the remaining ORIGINAL wall-clock lease, never another full TTL.
  // The monotonic bound includes at most 30s for safe post-expiry observations.
  const deadline = performance.now() + (expires - Date.now()) + 30000;
  const requestBudget = () => {
    const remaining = Math.floor(deadline - performance.now());
    check(remaining > 0, 'http_expiry_observation_deadline');
    return Math.min(5000, remaining);
  };
  while (Date.now() < expires) {
    requestBudget();
    await sleep(Math.min(1000, expires - Date.now()));
  }
  let management;
  while (true) {
    management = await api('GET', `/sandboxes/${record.id}`, undefined, requestBudget());
    check([200, 404].includes(management.status), 'http_expiry_management_transition', { status: management.status });
    if (management.status === 404) break;
    check(management.data?.sandboxID === record.id && management.data.startedAt === lease.startedAt && management.data.endAt === lease.endAt, 'http_expiry_never_renewed');
    await sleep(Math.min(250, requestBudget()));
  }
  check(management.status === 404, 'http_after_expiry_management_get_404');
  const noPrivateDisclosure = (body, label) => {
    const text = body.toString('utf8');
    let normalized = '';
    try { normalized = JSON.stringify(JSON.parse(text)); } catch { /* Check raw denials too. */ }
    const witnesses = [record.httpApp.nonce, record.counter.nonce, record.privateFile.content.replace(/\n$/, '')];
    check(witnesses.every(value => value.length > 0 && !text.includes(value) && !normalized.includes(value)), label);
  };
  // One app observation only: polling an accidentally reachable app would advance
  // its business counter. Keep the SAME otherwise-valid restored capability.
  const application = await rawApplicationRequest('/healthz', { headers: applicationHeaders(sandbox), timeoutMs: requestBudget() });
  // The data gate returns 410 while expired, then 401 after owned removal.
  check([401, 410].includes(application.status), 'http_after_expiry_valid_token_application_denied', { status: application.status });
  noPrivateDisclosure(application.body, 'http_after_expiry_application_no_private_data');
  const privateFile = await fetch(`${config.sandboxUrl}/files?path=${encodeURIComponent(record.privateFile.path)}`, {
    headers: { 'E2b-Sandbox-Id': record.id, 'E2b-Sandbox-Port': '49983', 'X-Access-Token': sandbox.envdAccessToken },
    signal: AbortSignal.timeout(requestBudget()),
  });
  const privateBody = await boundedBody(privateFile, 'http_after_expiry_private_file');
  check([401, 410].includes(privateFile.status), 'http_after_expiry_valid_token_private_file_denied', { status: privateFile.status });
  noPrivateDisclosure(privateBody, 'http_after_expiry_private_file_no_private_data');
  // Filter by this run, not foreign catalog contents; fewer than 1000 matching
  // rows proves the single page is complete for these original three IDs.
  const query = new URLSearchParams({ limit: '1000', metadata: new URLSearchParams({ acceptanceRun: state.runID }).toString() });
  let managementListAbsent = false;
  while (true) {
    const rows = await api('GET', `/v2/sandboxes?${query}`, undefined, requestBudget());
    check(rows.status === 200 && Array.isArray(rows.data) && rows.data.length < 1000, 'http_expiry_owned_list_complete', { status: rows.status });
    managementListAbsent = !rows.data.some(row => row.sandboxID === record.id);
    if (managementListAbsent) break;
    await sleep(Math.min(250, requestBudget()));
  }
  check(managementListAbsent, 'http_after_expiry_original_sid_absent');
  const after = await api('GET', `/sandboxes/${record.id}`, undefined, requestBudget());
  check(after.status === 404, 'http_after_expiry_management_stable_404', { status: after.status });
  // Logical expiry hides GET/list before asynchronous native removal settles.
  // Preserve cleanup custody until a same-ID normal removal reply is observed.
  record.live = false;
  record.pendingRemoval = true;
  await save();
  observations.push({ httpExpiry: { sandboxID: record.id, ...lease, continuityBeforeExpiry: true, originalExpiryUnchanged: true, applicationStatus: application.status, privateFileStatus: privateFile.status, managementStatus: after.status, managementListAbsent } });
}
async function startApplication(sandbox) {
  check(httpWorkload instanceof ArrayBuffer, 'http_workload_loaded_before_start');
  const upload = `/tmp/sdk-http-upload-${state.runID}`;
  const directory = `/tmp/sdk-http-${state.runID}`;
  const executable = `${directory}/app`;
  await sandbox.files.write(upload, httpWorkload, { requestTimeoutMs: 30000 });
  const copied = await command(sandbox, `set -eu; test "$(id -u)" = 1000; umask 077; mkdir ${q(directory)}; cat ${q(upload)} > ${q(executable)}; chmod 700 ${q(executable)}; stat -c '%u:%a' ${q(executable)}`, { user: 'user' }, 'http_workload_user_owned_copy_command');
  check(copied.exitCode === 0 && copied.stdout === '1000:700\n', 'http_workload_user_owned_executable');
  const handle = await command(sandbox, `exec ${q(executable)} --listen ${q(':8080')} --run-id ${q(state.runID)}`, { user: 'user', background: true, timeoutMs: 0, requestTimeoutMs: 15000 }, 'http_workload_background_start');
  const record = state.instances.find(item => item.id === sandbox.sandboxId);
  record.httpApp = { pid: handle.pid };
  await save();
  await handle.disconnect();
  for (let attempt = 0; attempt < 40; attempt++) {
    const ready = await command(sandbox, `if test -r /proc/${handle.pid}/stat; then for table in /proc/${handle.pid}/net/tcp /proc/${handle.pid}/net/tcp6; do if test -r "$table"; then while read -r slot local remote state rest; do case "$local:$state" in *:1F90:0A) printf 'HTTP_LISTENING\\n'; exit 0;; esac; done < "$table"; fi; done; fi`, { user: 'user', timeoutMs: 3000, requestTimeoutMs: 5000 }, 'http_workload_readonly_readiness');
    if (ready.stdout === 'HTTP_LISTENING\n') {
      const first = await observeApplication(sandbox, '/health', {}, 'http_initial');
      const identity = await command(sandbox, `kill -0 ${handle.pid} && cut -d ' ' -f 22 /proc/${handle.pid}/stat`, { user: 'user' }, 'http_workload_start_ticks_command');
      check(identity.exitCode === 0 && identity.stdout === `${first.startTicks}\n`, 'http_workload_actual_process_start_ticks');
      return;
    }
    await sleep(100);
  }
  throw new Failure('http_workload_ready_before_capture');
}
async function dataRequest(sandbox, path, { method = 'GET', token = sandbox.envdAccessToken, port = '49983' } = {}) {
  const response = await fetch(`${config.sandboxUrl}${path}`, {
    method,
    headers: {
      'E2b-Sandbox-Id': sandbox.sandboxId,
      'E2b-Sandbox-Port': port,
      'X-Access-Token': token,
    },
    signal: AbortSignal.timeout(15000),
  });
  await response.body?.cancel();
  return response.status;
}
async function command(sandbox, script, opts = {}, label = 'guest_command') {
  try {
    return await sandbox.commands.run(script, { timeoutMs: 30000, ...opts });
  } catch (error) {
    throw new Failure(label, {
      errorType: error.constructor?.name ?? 'Error',
      exitCode: Number.isInteger(error.exitCode) ? error.exitCode : undefined,
      sdkTimeout: error.constructor === TimeoutError,
    });
  }
}
async function readPayload(sandbox, binding, name) {
  const payload = binding[name];
  const record = state.instances.find(item => item.id === sandbox.sandboxId);
  check(record && !record.reads.includes(payload.path), 'previously_unread_object');
  const content = await sandbox.files.read(payload.path, { format: 'bytes', requestTimeoutMs: 30000 });
  check(sha(content) === payload.sha256, `${name}_sha256`);
  record.reads.push(payload.path);
  await save();
  return { object: name, sha256: payload.sha256, bytes: content.byteLength };
}
async function ready(sandbox, binding, start) {
  const output = await command(sandbox, "printf 'SDK_READY\\n'; id -u", {}, 'first_command_ready_uid');
  check(output.exitCode === 0 && output.stdout === 'SDK_READY\n1000\n', 'exact_sdk_ready_uid1000');
  const payload = await readPayload(sandbox, binding, 'payload');
  const readyMs = elapsed(start);
  const mount = await command(sandbox, "while read -r source target kind flags rest; do if [ \"$target\" = /dataset ]; then printf '%s %s\\n' \"$kind\" \"$flags\"; fi; done < /proc/mounts", {}, 'readonly_mount_flags_command');
  const [kind, flags] = mount.stdout.trim().split(' ');
  check(mount.exitCode === 0 && kind === 'fuse.s3fs' && ['ro', 'nosuid', 'nodev', 'noexec', 'default_permissions'].every(flag => flags?.split(',').includes(flag)), 'actual_readonly_s3fs_mount');
  const denied = await command(sandbox, "if printf synthetic > /dataset/sdk-write-denied 2>/dev/null; then printf 'WRITE_ALLOWED\\n'; else printf 'WRITE_DENIED\\n'; fi", {}, 'readonly_write_synthetic_command');
  check(denied.stdout === 'WRITE_DENIED\n', 'dataset_readonly');
  return { payload, readyMs };
}
async function createSandbox(binding, timeoutMs = config.timeoutMs ?? 900000) {
  const start = performance.now();
  const metadata = { acceptanceRun: state.runID, acceptanceStorageBinding: binding.id, acceptanceQuery: 'space +&/雪' };
  let sandbox, id;
  const creationPath = binding.id === config.defaultStorageBindingID ? 'official_SDK_create' : 'management_REST_binding_create_then_official_SDK_connect';
  if (binding.id === config.defaultStorageBindingID) {
    expectedCreateSends++;
    sandbox = await client().create(config.templateID ?? 'base', { timeoutMs, metadata, ...(options.mode === 'snapshot-egress' ? { allowInternetAccess: true } : {}) });
    id = sandbox.sandboxId;
  } else {
    const result = await api('POST', '/v2/sandboxes', { templateID: config.templateID ?? 'base', timeout: Math.ceil(timeoutMs / 1000), storageBindingID: binding.id, metadata, ...(options.mode === 'snapshot-egress' ? { allow_internet_access: false } : {}) });
    check([200, 201].includes(result.status), 'rest_storage_binding_create', { status: result.status });
    id = result.data?.sandboxID;
  }
  check(typeof id === 'string' && !state.instances.some(item => item.id === id), 'new_instance_unique');
  state.instances.push({ id, storageBindingID: binding.id, reads: [], live: true });
  await save();
  if (!sandbox) sandbox = await client().connect(id);
  return { sandbox, createMs: elapsed(start), start, creationPath };
}
async function create(binding) {
  const { sandbox, createMs, start, creationPath } = await createSandbox(binding);
  const { payload, readyMs } = await ready(sandbox, binding, start);
  return { sandbox, measurement: { sandboxID: sandbox.sandboxId, storageBindingID: binding.id, creationPath, createMs, readyMs, acceptanceMs: elapsed(start), includes: 'request_queue_auth_worker_mount_init_first_command_first_s3_read_hash_and_local_state_journal', payload } };
}
async function ownedInfo(binding, id) {
  const info = await client().getInfo(id);
  check(info.sandboxId === id && info.state === 'running' && info.metadata.acceptanceRun === state.runID && info.metadata.acceptanceStorageBinding === binding.id, 'owned_running_info');
  return info;
}
async function connect(binding, id) {
  const sandbox = await client().connect(id);
  check(sandbox.sandboxId === id, 'connect_same_id');
  await ownedInfo(binding, id);
  return sandbox;
}
async function expectStatus(method, path, body, statuses, label) {
  const result = await api(method, path, body);
  check(statuses.includes(result.status), label, { status: result.status });
  return result.status;
}
async function counterChallenge(sandbox, counter, label) {
  check(typeof counter.nonce === 'string' && /^[a-f0-9]{32}$/.test(counter.nonce), 'private_counter_nonce_present');
  const challenge = randomUUID().replaceAll('-', '');
  await sandbox.files.write(`${counter.base}.challenge`, `${challenge}\n`, { requestTimeoutMs: 30000 });
  const expected = sha(`${counter.nonce}:${challenge}`);
  const result = await command(sandbox, `for n in $(seq 1 100); do if [ -f ${q(`${counter.base}.answer`)} ]; then read proof challenge counter < ${q(`${counter.base}.answer`)}; if [ "$challenge" = ${q(challenge)} ] && [ "$counter" -gt ${counter.value} ]; then printf '%s %s %s\\n' "$proof" "$challenge" "$counter"; exit 0; fi; fi; sleep 0.05; done; exit 91`, {}, 'counter_fresh_challenge_command');
  const fields = result.stdout.trim().split(' ');
  check(result.exitCode === 0 && fields.length === 3 && fields[0] === expected && fields[1] === challenge && /^\d+$/.test(fields[2]) && Number(fields[2]) > counter.value, label);
  return Number(fields[2]);
}
async function startCounter(sandbox) {
  phase = 'counter_start';
  const base = `/tmp/sdk-counter-${state.runID}`;
  const nonce = randomUUID().replaceAll('-', '');
  // The nonce lives only in this Bash process's RAM/argv and private host state.
  // Only fresh challenges, SHA256 proofs and synced counters enter guest files.
  const loop = `set -eu
nonce=${q(nonce)}
base=${q(base)}
n=0
while [ ! -f "$base.stop" ]; do
  n=$((n+1))
  printf '%s\\n' "$n" > "$base.next"
  sync -d "$base.next"
  mv "$base.next" "$base.count"
  sync -f /tmp
  if [ -f "$base.challenge" ]; then
    read challenge < "$base.challenge" || true
    if [ -n "\${challenge:-}" ]; then
      proof=$(printf '%s:%s' "$nonce" "$challenge" | sha256sum)
      proof=\${proof%% *}
      printf '%s %s %s\\n' "$proof" "$challenge" "$n" > "$base.answer-next"
      mv "$base.answer-next" "$base.answer"
    fi
  fi
  sleep 0.05
done
printf 'RAM_TASK_RECONNECTED\\n'`;
  const handle = await sandbox.commands.run(`/bin/bash -c ${q(loop)}`, { background: true, timeoutMs: 0 });
  await handle.disconnect();
  const record = state.instances.find(item => item.id === sandbox.sandboxId);
  record.counter = { pid: handle.pid, base, nonce };
  for (let attempt = 0; attempt < 40; attempt++) {
    const output = await command(sandbox, `if [ -s ${q(`${base}.count`)} ]; then cat ${q(`${base}.count`)}; fi`, {}, 'counter_initial_value_command');
    if (/^\d+\n$/.test(output.stdout)) {
      record.counter.value = Number(output.stdout.trim());
      const identity = await command(sandbox, `kill -0 ${handle.pid} && cut -d ' ' -f 22 /proc/${handle.pid}/stat`, {}, 'counter_initial_start_time_command');
      check(identity.exitCode === 0 && /^\d+\n$/.test(identity.stdout), 'counter_process_start_time');
      record.counter.startTime = identity.stdout.trim();
      await save();
      record.counter.value = await counterChallenge(sandbox, record.counter, 'counter_initial_fresh_ram_challenge');
      await save();
      return { pid: handle.pid, startTime: record.counter.startTime, counter: record.counter.value };
    }
    await sleep(50);
  }
  throw new Failure('counter_started');
}
async function continuity(sandbox, { finish = false, stage = 'continuity' } = {}) {
  phase = 'counter_continuity';
  const record = state.instances.find(item => item.id === sandbox.sandboxId);
  const counter = record.counter;
  check(counter, 'counter_state_present');
  await sleep(150);
  const result = await command(sandbox, `kill -0 ${counter.pid} && cut -d ' ' -f 22 /proc/${counter.pid}/stat && cat ${q(`${counter.base}.count`)}`, {}, 'counter_original_pid_start_time_value_command');
  const [startTime, value] = result.stdout.trim().split('\n');
  check(result.exitCode === 0 && startTime === counter.startTime && /^\d+$/.test(value) && Number(value) > counter.value, `counter_${stage}_original_pid_start_ticks_growth`);
  const challengedValue = await counterChallenge(sandbox, counter, `counter_${stage}_fresh_ram_challenge`);
  check(challengedValue >= Number(value), 'counter_challenge_not_older_than_observed');
  const handle = await sandbox.commands.connect(counter.pid, { timeoutMs: 30000 });
  check(handle.pid === counter.pid, 'reconnect_original_pid');
  if (finish) {
    await sandbox.files.write(`${counter.base}.stop`, 'stop\n', { requestTimeoutMs: 30000 });
    const final = await handle.wait();
    check(final.exitCode === 0 && final.stdout.trim() === 'RAM_TASK_RECONNECTED', 'original_process_reconnected_completion');
  } else {
    await handle.disconnect();
  }
  counter.value = challengedValue;
  await save();
  return { pid: counter.pid, startTime, counter: challengedValue, disconnected: !finish };
}
async function privateFileBytes(sandbox, label) {
  const record = state.instances.find(item => item.id === sandbox.sandboxId);
  check(record?.privateFile, 'private_file_state_present');
  const bytes = await sandbox.files.read(record.privateFile.path, { format: 'bytes', requestTimeoutMs: 30000 });
  check(Buffer.from(bytes).equals(Buffer.from(record.privateFile.content)), label);
  const guest = await command(sandbox, `cat ${q(record.privateFile.path)}`, { user: 'user' }, `${label}_guest_command`);
  check(guest.exitCode === 0 && guest.stdout === record.privateFile.content, `${label}_guest_command_exact_bytes`);
  return bytes;
}
async function writePrivateFile(sandbox) {
  const record = state.instances.find(item => item.id === sandbox.sandboxId);
  record.privateFile = { path: `/sdk-core-private-${state.runID}`, content: `SDK_CORE_PRIVATE:${state.runID}:${randomUUID()}\n` };
  await save();
  const fixture = await command(sandbox, `printf '' > ${q(record.privateFile.path)} && chown 1000:1000 ${q(record.privateFile.path)} && chmod 600 ${q(record.privateFile.path)}`, { user: 'root' }, 'private_rootfs_fixture_command');
  check(fixture.exitCode === 0, 'private_rootfs_fixture_owned_uid1000');
  // ArrayBuffer is a supported public SDK write input; Buffer is not declared.
  await sandbox.files.write(record.privateFile.path, new TextEncoder().encode(record.privateFile.content).buffer, { requestTimeoutMs: 30000 });
  await privateFileBytes(sandbox, 'private_file_public_sdk_written_bytes');
}
async function boundaries(sandbox, otherSandbox) {
  for (const [path, method] of [['/init', 'POST'], ['/identity/rotate', 'POST'], ['/%69dentity/rotate', 'POST'], ['/upgrade', 'POST'], ['/unfreeze', 'POST'], ['/freeze', 'POST']]) {
    check(await dataRequest(sandbox, path, { method }) === 403, 'internal_data_path_blocked');
  }
  const portStatus = await dataRequest(sandbox, '/health', { port: '49984' });
  check([400, 403].includes(portStatus), 'non_envd_proxy_port_blocked', { status: portStatus });
  await deniedPrivateRead(sandbox, 'invalid-synthetic-token', 'wrong_vm_token_denied');
  await deniedPrivateRead(sandbox, otherSandbox.envdAccessToken, 'cross_vm_token_denied');
  // Files API is root-capable; demonstrate the real boundary using nonsecret data.
  const path = `/tmp/sdk-synthetic-dac-${state.runID}`;
  const root = await command(sandbox, `printf 'SYNTHETIC_NONSECRET\\n' > ${q(path)} && chmod 600 ${q(path)} && chown 0:0 ${q(path)}`, { user: 'root' }, 'synthetic_root_fixture_command');
  check(root.exitCode === 0, 'synthetic_root_fixture');
  check(await sandbox.files.read(path, { user: 'user' }) === 'SYNTHETIC_NONSECRET\n', 'files_api_root_capability_observed');
  const dac = await command(sandbox, `test "$(id -u)" = 1000 && if cat ${q(path)} >/dev/null 2>/dev/null; then printf 'DAC_ALLOWED\\n'; else printf 'DAC_DENIED\\n'; fi`, { user: 'user' }, 'synthetic_uid1000_dac_command');
  check(dac.stdout === 'DAC_DENIED\n', 'kernel_uid1000_synthetic_dac');
  const record = state.instances.find(item => item.id === sandbox.sandboxId);
  let inaccessible = false;
  try { await otherSandbox.files.read(record.privateFile.path, { format: 'bytes', requestTimeoutMs: 30000 }); } catch (error) { inaccessible = error.name === 'FileNotFoundError'; }
  check(inaccessible, 'independent_vm_filesystem');
}
async function tlsProbe(sandbox) {
  check(config.tls, 'fixture_tls_contract_required');
  const { endpoint, caPath, caSHA256 } = config.tls;
  check(typeof endpoint === 'string' && endpoint.startsWith('https://') && typeof caPath === 'string' && caPath.startsWith('/') && /^[a-f0-9]{64}$/.test(caSHA256), 'tls_probe_contract');
  const publicCA = await sandbox.files.read(caPath, { format: 'bytes' });
  check(sha(publicCA) === caSHA256, 'guest_installed_fixture_ca_hash');
  return { guestTLS: 'actual_s3_read_with_expected_public_CA', negativeCA: 'parent_controlled_negative_provision_required', trustedCAUnmodified: true };
}
async function managementBoundaries(a, b, first, second) {
  const firstInfo = await ownedInfo(a, first.sandbox.sandboxId);
  const secondInfo = await ownedInfo(b, second.sandbox.sandboxId);
  const known = [firstInfo, secondInfo];
  for (const info of known) {
    check(info.startedAt instanceof Date && Number.isFinite(info.startedAt.getTime()) && info.endAt instanceof Date && Number.isFinite(info.endAt.getTime()), 'running_discovery_descriptor', { guard: 'dates' });
    check(typeof info.templateId === 'string' && info.templateId.length > 0, 'running_discovery_descriptor', { guard: 'template' });
  }
  const runMetadata = { acceptanceRun: state.runID };
  const discover = async (query, expected, order) => {
    const expectedRows = [...expected].sort((left, right) => {
      const time = right.startedAt.getTime() - left.startedAt.getTime();
      const id = left.sandboxId < right.sandboxId ? -1 : left.sandboxId > right.sandboxId ? 1 : 0;
      return (order === 'asc' ? -1 : 1) * (time || id);
    });
    const expectedIDs = expectedRows.map(info => info.sandboxId);
    let pages = 0;
    const found = await list({ query, order, limit: 1 }, async (page, cursor) => {
      check(page.length === Math.min(1, expectedIDs.length - pages), 'running_discovery_sdk_page_length');
      for (const row of page) {
        const info = expectedRows[pages];
        check(row.sandboxId === info?.sandboxId && row.state === 'running', 'running_discovery_sdk_exact_page_identity');
        check(row.templateId === info.templateId && row.startedAt instanceof Date && row.startedAt.getTime() === info.startedAt.getTime() && row.endAt instanceof Date && row.endAt.getTime() === info.endAt.getTime(), 'running_discovery_sdk_dates_template');
        check(row.metadata?.acceptanceRun === state.runID && row.metadata.acceptanceStorageBinding === info.metadata.acceptanceStorageBinding, 'running_discovery_sdk_metadata');
      }
      // The official paginator exposes only its continuation cursor. Read the
      // count independently through authenticated public HTTP, using the same
      // layered metadata encoding as SDK 2.55 and the same page cursor.
      const params = new URLSearchParams({ state: query.state.join(','), order, limit: '1' });
      const encodedMetadata = Object.fromEntries(Object.entries(query.metadata).map(([key, value]) => [encodeURIComponent(key), encodeURIComponent(value)]));
      params.set('metadata', new URLSearchParams(encodedMetadata).toString());
      if (query.template !== undefined) params.set('template', query.template);
      if (query.startedAfter !== undefined) params.set('startedAfter', query.startedAfter.toISOString());
      if (cursor.requestToken) params.set('nextToken', cursor.requestToken);
      const raw = await api('GET', `/v2/sandboxes?${params}`, undefined, cursor.timeoutMs);
      check(raw.status === 200 && Array.isArray(raw.data), 'running_discovery_http_success', { status: raw.status });
      check(raw.totalRunning === String(expectedIDs.length), 'running_discovery_filtered_total_before_pagination');
      check(raw.data.length === page.length && raw.data.every((row, index) => row.sandboxID === page[index].sandboxId), 'running_discovery_http_sdk_same_page');
      check((raw.nextToken || undefined) === cursor.nextToken, 'running_discovery_http_sdk_same_cursor');
      pages++;
    });
    check(JSON.stringify(found.map(row => row.sandboxId)) === JSON.stringify(expectedIDs), 'running_discovery_exact_ids_no_omissions');
    check(pages === Math.max(1, expectedIDs.length), 'running_discovery_forced_official_pages');
  };
  const earliest = new Date(Math.min(...known.map(info => info.startedAt.getTime())));
  const latest = new Date(Math.max(...known.map(info => info.startedAt.getTime())));
  for (const order of ['asc', 'desc']) {
    const running = { state: ['running'], metadata: runMetadata };
    await discover(running, known, order);
    await discover({ ...running, metadata: { ...runMetadata, acceptanceQuery: 'space +&/雪' } }, known, order);
    await discover({ ...running, metadata: { ...runMetadata, acceptanceQuery: 'space +&/雪!' } }, [], order);
    await discover({ ...running, startedAfter: earliest }, known, order);
    await discover({ ...running, startedAfter: new Date(latest.getTime() + 1) }, [], order);
    for (const info of known) {
      const metadata = { ...runMetadata, acceptanceStorageBinding: info.metadata.acceptanceStorageBinding };
      await discover({ state: ['running'], metadata, template: info.templateId, startedAfter: info.startedAt }, [info], order);
    }
    for (const template of new Set(known.map(info => info.templateId))) {
      await discover({ ...running, template }, known.filter(info => info.templateId === template), order);
    }
    await discover({ ...running, metadata: { ...runMetadata, acceptanceStorageBinding: `missing-${state.runID}` } }, [], order);
  }
  for (const query of ['limit=0', 'order=invalid', 'state=invalid', 'nextToken=not!valid', 'unknown=1']) {
    await expectStatus('GET', `/v2/sandboxes?${query}`, undefined, [400], 'running_discovery_invalid_query_rejected');
  }
  for (const [index, sandbox] of [first.sandbox, second.sandbox].entries()) {
    const after = await ownedInfo(index === 0 ? a : b, sandbox.sandboxId);
    check(after.startedAt.getTime() === known[index].startedAt.getTime() && after.endAt.getTime() === known[index].endAt.getTime(), 'running_discovery_preserves_original_grant');
  }
  await writePrivateFile(first.sandbox);
  const rows = await list();
  check([first.sandbox.sandboxId, second.sandbox.sandboxId].every(id => rows.some(row => row.sandboxId === id)), 'global_management_list');
  const before = rows.map(row => row.sandboxId).sort();
  // N1's numeric/domain selectors and Internet baseline are valid node-bounded inputs.
  // Only unsupported/malformed network syntax must fail before placement, even
  // when every node is full; capacity refusal is not a policy-bypass observation.
  for (const extra of [
    { network: { allowOut: ['*.com'] } },
    { network: { allowPublicTraffic: true } },
    { network: { egressProxy: {} } },
    { network: { allowOut: ['203.0.113.0/33'] } },
  ]) {
    await expectStatus('POST', '/v2/sandboxes', { templateID: config.templateID ?? 'base', ...extra }, [400], 'arbitrary_network_resources_rejected');
  }
  for (const extra of [{ cpuCount: 64 }, { memoryMB: 65536 }, { diskSizeMB: 102400 }, { resources: { cpu: 64, memoryMB: 65536 } }, { storageBindingID: 'unconfigured-synthetic-binding' }]) {
    await expectStatus('POST', '/v2/sandboxes', { templateID: config.templateID ?? 'base', ...extra }, [400, 422], 'arbitrary_network_resources_rejected');
  }
  check(JSON.stringify(before) === JSON.stringify((await list()).map(row => row.sandboxId).sort()), 'rejected_create_no_side_effect');
  const denied = await fetch(`${config.apiUrl}/v2/sandboxes`, { headers: { 'X-API-KEY': 'invalid-synthetic-service-key' }, signal: AbortSignal.timeout(15000) });
  await denied.body?.cancel();
  check(denied.status === 401, 'invalid_deployment_service_credential_rejected');
  expectedCreateSends++;
  const invalidBefore = await list();
  const ids = rows => rows.map(row => row.sandboxId).sort();
  const owned = rows => ids(rows.filter(row => row.metadata?.acceptanceRun === state.runID));
  const invalidCreate = await fetch(`${config.apiUrl}/v2/sandboxes`, {
    method: 'POST',
    headers: { 'X-API-KEY': 'invalid-synthetic-service-key', 'Content-Type': 'application/json' },
    body: JSON.stringify({ templateID: config.templateID ?? 'base', timeout: Math.ceil((config.timeoutMs ?? 900000) / 1000), storageBindingID: a.id, metadata: { acceptanceRun: state.runID, acceptanceStorageBinding: a.id } }),
    signal: AbortSignal.timeout(15000),
  });
  const invalidBody = await boundedBody(invalidCreate, 'invalid_deployment_create');
  // Journal unexpected success before failing, like negative binding creates.
  if (invalidCreate.ok) {
    const id = JSON.parse(invalidBody.toString('utf8')).sandboxID;
    if (typeof id === 'string' && !state.instances.some(item => item.id === id)) {
      state.instances.push({ id, storageBindingID: a.id, reads: [], live: true });
      await save();
    }
  }
  const invalidAfter = await list();
  check(JSON.stringify(ids(invalidBefore)) === JSON.stringify(ids(invalidAfter)), 'invalid_deployment_create_no_global_list_growth');
  check(JSON.stringify(owned(invalidBefore)) === JSON.stringify(owned(invalidAfter)), 'invalid_deployment_create_no_owned_list_growth');
  check(invalidCreate.status === 401, 'invalid_deployment_create_denied_401', { status: invalidCreate.status });
  const invalidSDK = new E2B({ apiKey: 'invalid-synthetic-service-key', apiUrl: config.apiUrl, sandboxUrl: config.sandboxUrl, debug: false, retries: 0, requestTimeoutMs: config.requestTimeoutMs ?? 180000 });
  const sendsBefore = actualCreateSends;
  let accepted, rejected = false;
  expectedCreateSends++;
  try {
    accepted = await invalidSDK.Sandbox.create(config.templateID ?? 'base', { timeoutMs: config.timeoutMs ?? 900000, metadata: { acceptanceRun: state.runID, acceptanceStorageBinding: config.defaultStorageBindingID } });
  } catch (error) {
    rejected = error instanceof AuthenticationError;
  }
  // Preserve any unexpectedly accepted identity before checking rejection.
  if (accepted?.sandboxId) {
    state.instances.push({ id: accepted.sandboxId, storageBindingID: config.defaultStorageBindingID, reads: [], live: true });
    await save();
  }
  const after = await list();
  for (const row of after) {
    if (!before.includes(row.sandboxId) && row.metadata?.acceptanceRun === state.runID && row.metadata?.acceptanceStorageBinding === config.defaultStorageBindingID && !state.instances.some(item => item.id === row.sandboxId)) {
      state.instances.push({ id: row.sandboxId, storageBindingID: config.defaultStorageBindingID, reads: [], live: true });
    }
  }
  await save();
  check(!sendObservationFailed && actualCreateSends - sendsBefore === 1, 'invalid_key_create_one_actual_send_no_retry');
  check(rejected && !accepted, 'invalid_key_create_rejected_without_accepted_identity');
  check(JSON.stringify(before) === JSON.stringify(after.map(row => row.sandboxId).sort()), 'invalid_key_create_management_list_unchanged');
  await boundaries(first.sandbox, second.sandbox);
}

function configureHTTPNativeBarrier() {
  const value = process.env.CELLGLEN_HTTP_NATIVE_BARRIER_FD;
  if (!['snapshot-http', 'snapshot-egress'].includes(options.mode) || value === undefined) return;
  const fd = Number(value);
  check(/^[1-9]\d*$/.test(value) && Number.isSafeInteger(fd) && fd >= 3 && fd <= 0x7fffffff && fstatSync(fd).isSocket(), 'http_native_barrier_inherited_socket_required');
  httpNativeBarrierSocket = new Socket({ fd, readable: true, writable: true });
  // Keep idle failures from becoming unhandled exceptions. The next wait sees
  // the closed socket and refuses; no unsolicited input is read between waits.
  httpNativeBarrierSocket.on('error', () => {});
  httpNativeBarrierSocket.pause();
}

async function httpNativeBarrierReply(socket, request, timeoutMs = 45000) {
  check(socket && !socket.destroyed && !socket.readableEnded && socket.writable, 'http_native_barrier_socket_required');
  await new Promise((resolve, reject) => {
    let bytes = Buffer.alloc(0);
    let settled = false;
    const finish = error => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.pause();
      socket.off('data', data); socket.off('end', end); socket.off('close', close); socket.off('error', failed);
      if (error) { socket.destroy(); reject(error); } else resolve();
    };
    const fail = label => finish(new Failure(label));
    const end = () => fail('http_native_barrier_eof');
    const close = () => fail('http_native_barrier_eof');
    const failed = () => fail('http_native_barrier_socket_failed');
    const data = chunk => {
      if (bytes.length + chunk.length > 4096) { fail('http_native_barrier_reply_limit'); return; }
      bytes = Buffer.concat([bytes, chunk]);
      const newline = bytes.indexOf(10);
      if (newline === -1) return;
      let reply;
      try { reply = JSON.parse(bytes.subarray(0, newline).toString('utf8')); }
      catch { fail('http_native_barrier_reply_required'); return; }
      if (newline !== bytes.length - 1 || !reply || Array.isArray(reply) || Object.keys(reply).length !== 3 || !['ok', 'event', 'sourceID'].every(key => Object.hasOwn(reply, key)) || reply.ok !== true || reply.event !== request.event || reply.sourceID !== request.sourceID) {
        fail('http_native_barrier_reply_mismatch'); return;
      }
      finish();
    };
    const timer = setTimeout(() => fail('http_native_barrier_timeout'), timeoutMs);
    socket.on('data', data); socket.once('end', end); socket.once('close', close); socket.once('error', failed);
    socket.write(JSON.stringify(request) + '\n', error => { if (error) failed(); });
    socket.resume();
  });
}

async function httpNativeBarrier(event, sourceID, peerID) {
  if (!httpNativeBarrierSocket) return;
  httpNativeBarrierUnresolved = true;
  const previousPhase = phase;
  phase = 'http_native_' + event;
  state.httpNativeBarriers ??= [];
  check(event === ['source-before-delete', 'source-absent-before-restore'][state.httpNativeBarriers.length] && typeof sourceID === 'string' && sourceID && typeof peerID === 'string' && peerID && sourceID !== peerID, 'http_native_barrier_original_sequence_required');
  const request = { event, sourceID, peerID };
  const record = { ...request, outcome: 'dispatched_unknown_until_reply' };
  state.httpNativeBarriers.push(record);
  await save(); // Original identities and UNKNOWN custody precede IPC/effects.
  await httpNativeBarrierReply(httpNativeBarrierSocket, request);
  record.outcome = 'acknowledged';
  await save();
  check(true, 'http_native_' + event.replaceAll('-', '_') + '_acknowledged');
  httpNativeBarrierUnresolved = false;
  phase = previousPhase;
}

async function egressChecks(sandbox, stage, allowed, captured) {
  const profile = config.egressQualification;
  const tools = await command(sandbox, guestToolPreflight, { timeoutMs: 5000 }, 'egress_guest_tools_required');
  check(tools.exitCode === 0, 'egress_guest_tools_available');
  const details = await api('GET', `/sandboxes/${sandbox.sandboxId}`);
  check(details.status === 200, 'egress_raw_public_details');
  const view = effectiveView(details.data?.egress, captured);
  const owned = state.instances.find(item => item.id === sandbox.sandboxId);
  owned.egress = view;
  await save();
  const expected = [];
  for (const protocol of ['tcp', 'udp']) {
    for (const port of allowed ? [profile.allowedPort, profile.deniedPort] : [profile.allowedPort]) {
      const permit = allowed && port === profile.allowedPort;
      let probe;
      try {
        probe = await executeGuestProbe({
          run: () => sandbox.commands.run(probeScript(profile, port, protocol), { timeoutMs: profile.probeTimeoutMs + 5000 }),
          persist: async receipt => {
            owned.egressProbes ??= [];
            owned.egressProbes.push({ stage, port, protocol, atUnixMs: Date.now(), ...receipt });
            await save();
          },
        });
      } catch (error) {
        if (error instanceof ProbeFailure) throw new Failure('egress_guest_probe_execution', error.observed);
        throw error;
      }
      check(permit ? probe.outcome === 'echo' && probe.result.stdout === 'echo\n' : probe.outcome === 'unreachable', 'egress_delivery_result', probe.observed);
      expected.push({ port, protocol, verdict: permit ? 'allow' : 'deny' });
    }
  }
  if (allowed) {
    const dns = await command(sandbox, probeScript(profile, profile.allowedPort, 'tcp', true), { timeoutMs: profile.probeTimeoutMs + 5000 }, 'egress_system_dns');
    check(dns.exitCode === 0 && dnsAnswer(dns.stdout, profile), 'egress_system_dns_controlled_answer');
  }
  const noKey = await fetch(`${config.apiUrl}/v1/diagnostics/sandboxes/${encodeURIComponent(sandbox.sandboxId)}/egress?limit=1`, { redirect: 'error', signal: AbortSignal.timeout(profile.auditTimeoutMs) });
  await noKey.body?.cancel();
  check([401, 403].includes(noKey.status), 'egress_audit_requires_management_key');
  const audit = await auditEvidence({ profile, sid: sandbox.sandboxId, digest: view.digest, expected, request: async (path, timeoutMs, maxBytes) => {
    const response = await fetch(`${config.apiUrl}${path}`, { redirect: 'error', headers: { 'X-API-KEY': config.apiKey }, signal: AbortSignal.timeout(timeoutMs) });
    let bytes = 0;
    const chunks = [];
    try {
      for await (const chunk of response.body) {
        bytes += chunk.byteLength;
        check(bytes <= maxBytes, 'egress_audit_bytes_bound');
        chunks.push(chunk);
      }
    } finally { await response.body?.cancel().catch(() => {}); }
    return { status: response.status, bytes, data: response.ok ? JSON.parse(Buffer.concat(chunks).toString()) : undefined };
  } });
  observations.push({ egress: { stage, sandboxID: sandbox.sandboxId, digest: view.digest, audit, cases: ['N1-caller-ceiling-delivery', 'N1-audit-attribution', ...(allowed ? ['N1-system-dns'] : ['N1-peer-default-deny'])] } });
  return view;
}

async function smoke(snapshotMode) {
  check(config.storageBindings.length >= 2, 'two_fixture_storage_resources');
  const a = bindingByID(config.defaultStorageBindingID);
  const b = config.storageBindings.find(binding => binding.id !== a.id);
  check(a.id === config.defaultStorageBindingID && b, 'snapshot_first_binding_is_configured_default');
  const first = await create(a);
  observations.push(first.measurement);
  const second = await create(b);
  observations.push(second.measurement);
  await managementBoundaries(a, b, first, second);
  const tls = await tlsProbe(first.sandbox);
  await startCounter(first.sandbox);
  let connected = await connect(a, first.sandbox.sandboxId);
  await sleep(150);
  const reconnected = await continuity(connected, { stage: 'pre_capture' });
  await privateFileBytes(connected, 'private_file_pre_capture_exact_bytes');
  let capturedEgress;
  if (options.mode === 'snapshot-egress') {
    capturedEgress = await egressChecks(connected, 'source', true);
    await egressChecks(second.sandbox, 'peer', false);
  }
  if (options.mode === 'snapshot-http') {
    await startApplication(connected);
    await applicationChecks(connected, second.sandbox, 'pre_capture');
  }
  const captureStart = performance.now();
  const capture = await api('POST', `/v1/sandboxes/${connected.sandboxId}/snapshots`, {});
  check([200, 201].includes(capture.status), 'snapshot_capture', { status: capture.status });
  const captureMs = elapsed(captureStart);
  const snapshotID = capture.data?.id;
  check(typeof snapshotID === 'string' && snapshotID, 'snapshot_response_id');
  state.snapshots.push({ id: snapshotID, storageBindingID: a.id });
  await save();
  const snapshotInfo = await api('GET', `/v1/snapshots/${snapshotID}`);
  check(snapshotInfo.status === 200, 'global_management_snapshot_info', { status: snapshotInfo.status });
  check(snapshotInfo.data?.id === snapshotID && snapshotInfo.data.sourceId === connected.sandboxId && snapshotInfo.data.state === 'ready' && typeof snapshotInfo.data.createdAt === 'string' && Number.isFinite(Date.parse(snapshotInfo.data.createdAt)), 'snapshot_info_complete_ready_state');
  if (snapshotMode) {
    const oldToken = connected.envdAccessToken;
    const source = state.instances.find(item => item.id === connected.sandboxId);
    if (['snapshot-http', 'snapshot-egress'].includes(options.mode)) await httpNativeBarrier('source-before-delete', connected.sandboxId, second.sandbox.sandboxId);
    check(await client().kill(connected.sandboxId), 'snapshot_source_killed');
    await expectStatus('GET', `/sandboxes/${connected.sandboxId}`, undefined, [404], 'snapshot_source_get_404_before_restore');
    const remainingQuery = { state: ['running'], metadata: { acceptanceRun: state.runID } };
    const remaining = await list({ query: remainingQuery, limit: 1 });
    check(remaining.length === 1 && remaining[0].sandboxId === second.sandbox.sandboxId, 'running_discovery_deleted_source_excluded');
    const remainingParams = new URLSearchParams({ state: 'running', metadata: new URLSearchParams(remainingQuery.metadata).toString(), limit: '1' });
    const remainingRaw = await api('GET', `/v2/sandboxes?${remainingParams}`);
    check(remainingRaw.status === 200 && remainingRaw.totalRunning === '1' && remainingRaw.data?.length === 1 && remainingRaw.data[0].sandboxID === second.sandbox.sandboxId && !remainingRaw.nextToken, 'running_discovery_deleted_source_filtered_total');
    // The surviving peer must still be reachable on the retained execution node.
    const peer = await command(second.sandbox, "printf 'SDK_PEER_REACHABLE\\n'", {}, 'snapshot_peer_reachable_command');
    check(peer.exitCode === 0 && peer.stdout === 'SDK_PEER_REACHABLE\n', 'snapshot_node_reachable_before_restore');
    await expectStatus('GET', `/v1/snapshots/${snapshotID}`, undefined, [200], 'snapshot_retained_after_source_delete');
    source.live = false;
    await save();
    if (['snapshot-http', 'snapshot-egress'].includes(options.mode)) await httpNativeBarrier('source-absent-before-restore', source.id, second.sandbox.sandboxId);
    const restoreStart = performance.now();
    const restored = await api('POST', `/v1/snapshots/${snapshotID}/restore`, options.mode === 'snapshot-http' ? { timeout: 60 } : {});
    check([200, 201].includes(restored.status), 'snapshot_restore', { status: restored.status });
    const id = restored.data?.sandboxID;
    check(typeof id === 'string' && !state.instances.some(item => item.id === id), 'restore_new_instance_id');
    state.instances.push({ id, storageBindingID: a.id, reads: [...source.reads], counter: { ...source.counter }, privateFile: { ...source.privateFile }, ...(source.httpApp ? { httpApp: { ...source.httpApp } } : {}), live: true });
    await save();
    if (options.mode === 'snapshot-http') await restoredHTTPLease(id);
    connected = await connect(a, id);
    check(connected.envdAccessToken && connected.envdAccessToken !== oldToken, 'restore_fresh_access_token');
    await deniedPrivateRead(connected, oldToken, 'old_data_token_rejected_after_restore');
    if (options.mode === 'snapshot-egress') await egressChecks(connected, 'restore', true, capturedEgress);
    phase = 'snapshot_restore_private_file';
    const privateContent = await privateFileBytes(connected, 'private_file_after_source_deleted_restore_exact_bytes');
    let inaccessible = false;
    try { await second.sandbox.files.read(source.privateFile.path, { format: 'bytes', requestTimeoutMs: 30000 }); } catch (error) { inaccessible = error.name === 'FileNotFoundError'; }
    check(inaccessible, 'peer_cannot_read_restored_private_rootfs_file');
    phase = 'snapshot_restore_recovery_payload';
    const payload = await readPayload(connected, a, 'recoveryPayload');
    const restoreAndFirstUnreadReadMs = elapsed(restoreStart);
    check(Buffer.from(privateContent).equals(Buffer.from(source.privateFile.content)), 'restore_private_file_bytes');
    await sleep(150);
    const continuityResult = await continuity(connected, { finish: true, stage: 'after_restore' });
    if (options.mode === 'snapshot-http') {
      await applicationChecks(connected, second.sandbox, 'after_restore', oldToken);
      observations.push({ httpPublication: { guestPort: 8080, undeclaredPort: 49984, sourceDeletedRestore: true, sameProcessRAM: true, freshChallenge: true, platformCredentialsStripped: true, publicHostMapping: 'not_disclosed_or_claimed' } });
    }
    observations.push({ snapshotID, restoredSandboxID: id, captureMs, restoreAndFirstUnreadReadMs, restoreAcceptanceMs: elapsed(restoreStart), payload, privateFile: { sha256: sha(privateContent), bytes: privateContent.byteLength }, continuity: continuityResult });
    if (options.mode === 'snapshot-http') {
      await expireHTTPLease(connected);
      const remaining = await list({ query: { state: ['running'], metadata: { acceptanceRun: state.runID } }, limit: 1 });
      check(remaining.length === 1 && remaining[0].sandboxId === second.sandbox.sandboxId, 'running_discovery_expired_restore_excluded');
    }
  } else {
    observations.push({ snapshotID, captureMs, snapshotOwnership: 'retained_execution_node_and_storage_resource', continuity: await continuity(connected, { finish: true }) });
  }
  observations.push({ managementVisibility: 'deployment_global', forcedNetworkResources: 'rejected', proxyBoundaries: 'rejected', filesUserDAC: 'not_enforced_by_files_api', kernelSyntheticDAC: 'denied_uid1000', reconnected, tls });
}
// One family in the retained official consumer; native ACK-loss and physical
// absence remain separate parent qualifications, never inferred from HTTP.
async function lifetime() {
  const profile = config.lifetime.profile;
  const deadline = performance.now() + (profile === 'full' ? 900000 : 420000);
  const budget = () => {
    const remaining = Math.floor(deadline - performance.now());
    check(remaining > 0, 'lifetime_family_monotonic_budget');
    return Math.min(15000, remaining);
  };
  const binding = bindingByID(config.defaultStorageBindingID);
  const beforeBirths = state.instances.length;
  const created = await createSandbox(binding, profile === 'full' ? 600000 : 60000);
  let sandbox = created.sandbox;
  await ready(sandbox, binding, created.start);
  await writePrivateFile(sandbox);
  await startCounter(sandbox);
  let record = state.instances.find(item => item.id === sandbox.sandboxId);
  const details = async label => {
    const result = await api('GET', `/sandboxes/${sandbox.sandboxId}`, undefined, budget());
    check(result.status === 200 && result.data?.sandboxID === sandbox.sandboxId, `${label}_details`, { status: result.status });
    check(result.data.cpuCount === 1 && result.data.memoryMB === 512 && result.data.diskSizeMB === 1024, 'lifetime_fixed_geometry_1_512_1024');
    check(result.data.metadata?.acceptanceRun === state.runID, 'lifetime_exact_run_metadata');
    check(Number.isFinite(Date.parse(result.data.startedAt)) && Number.isFinite(Date.parse(result.data.endAt)), 'lifetime_canonical_times');
    return result.data;
  };
  if (profile === 'full') {
    phase = 'lifetime_full_source_policy';
    const sourceLease = await details('lifetime_full_source');
    check(Date.parse(sourceLease.endAt) - Date.parse(sourceLease.startedAt) === 600000, 'lifetime_full_source_creation_600s');
    await client().setTimeout(sandbox.sandboxId, 900000, { retries: 0, requestTimeoutMs: budget() });
    const policy = await details('lifetime_full_source_updated');
    check(Date.parse(policy.endAt) > Date.parse(sourceLease.endAt) && policy.startedAt === sourceLease.startedAt, 'lifetime_full_source_policy_extended_before_capture');
    const capture = await api('POST', `/v1/sandboxes/${sandbox.sandboxId}/snapshots`, {});
    check([200, 201].includes(capture.status) && typeof capture.data?.id === 'string', 'lifetime_full_capture');
    const snapshotID = capture.data.id;
    state.snapshots.push({ id: snapshotID, storageBindingID: binding.id });
    await save();
    const source = record;
    const oldToken = sandbox.envdAccessToken;
    check(await client().kill(source.id), 'lifetime_full_source_deleted');
    source.live = false;
    await save();
    await expectStatus('GET', `/sandboxes/${source.id}`, undefined, [404], 'lifetime_full_source_absent_before_restore');
    const restored = await api('POST', `/v1/snapshots/${snapshotID}/restore`, { timeout: 60 });
    check([200, 201].includes(restored.status) && typeof restored.data?.sandboxID === 'string' && !state.instances.some(item => item.id === restored.data.sandboxID), 'lifetime_full_new_destination');
    record = { id: restored.data.sandboxID, storageBindingID: binding.id, reads: [...source.reads], counter: { ...source.counter }, privateFile: { ...source.privateFile }, live: true };
    state.instances.push(record);
    await save();
    sandbox = await client().connect(record.id, { retries: 0, requestTimeoutMs: budget() });
    check(sandbox.sandboxId === record.id && sandbox.envdAccessToken !== oldToken, 'lifetime_full_new_sid_fresh_token');
    await deniedPrivateRead(sandbox, oldToken, 'lifetime_full_old_token_denied');
    await continuity(sandbox, { stage: 'lifetime_full_source_deleted_restore' });
    await privateFileBytes(sandbox, 'lifetime_full_restored_file_exact_bytes');
  }
  const original = await details('lifetime_original');
  const originalExpiry = Date.parse(original.endAt);
  check(originalExpiry - Date.parse(original.startedAt) === 60000, 'lifetime_destination_original_60s_not_source_policy');
  check(originalExpiry - Date.now() >= 20000, 'lifetime_preparation_before_original_deadline');
  const canonical = original.startedAt;
  const token = sandbox.envdAccessToken;
  const opOptions = operationID => ({ retries: 0, requestTimeoutMs: budget(), apiHeaders: { 'X-CellGlen-Operation-ID': operationID } });
  const targetWindow = (lease, start, seconds, label) => {
    check(lease.startedAt === canonical && lease.sandboxID === record.id && sandbox.envdAccessToken === token, 'lifetime_same_sid_token_canonical_started_at');
    const end = Date.parse(lease.endAt);
    check(end >= start + seconds * 1000 - 1000 && end <= Date.now() + seconds * 1000 + 1000, label);
  };
  phase = 'lifetime_static_set_timeout';
  const firstID = randomUUID();
  const firstStart = Date.now();
  check(await client().setTimeout(record.id, 120000, opOptions(firstID)) === undefined, 'lifetime_official_static_set_timeout_void');
  const first = await details('lifetime_static');
  targetWindow(first, firstStart, 120, 'lifetime_static_replaces_deadline');
  check(await client().setTimeout(record.id, 120000, opOptions(firstID)) === undefined, 'lifetime_static_exact_operation_replay');
  const replay = await details('lifetime_replay');
  check(replay.endAt === first.endAt && replay.startedAt === canonical, 'lifetime_replay_original_deadline_not_new_ttl');
  let conflictRejected = false;
  try { await client().setTimeout(record.id, 121000, opOptions(firstID)); } catch (error) { conflictRejected = error.constructor?.name === 'SandboxError'; }
  check(conflictRejected, 'lifetime_official_sdk_semantic_conflict_rejected');
  const conflict = await api('POST', `/sandboxes/${record.id}/timeout`, { timeout: 121 }, budget(), { 'X-CellGlen-Operation-ID': firstID });
  check(conflict.status === 409 && conflict.operationID === firstID, 'lifetime_same_operation_conflict_409');
  check((await details('lifetime_after_conflict')).endAt === first.endAt, 'lifetime_conflict_no_deadline_change');
  const instanceStart = Date.now();
  check(await sandbox.setTimeout(150000, { requestTimeoutMs: budget() }) === undefined, 'lifetime_official_instance_set_timeout_void');
  targetWindow(await details('lifetime_instance'), instanceStart, 150, 'lifetime_instance_replaces_deadline');
  const connectStart = Date.now();
  const connected = await client().connect(record.id, { ...opOptions(randomUUID()), timeoutMs: 180000 });
  check(connected.sandboxId === record.id && connected.envdAccessToken === token, 'lifetime_official_connect_timeout_same_sid_token');
  const extended = await details('lifetime_connect_extended');
  targetWindow(extended, connectStart, 180, 'lifetime_connect_extends_deadline');
  check(await sandbox.connect({ ...opOptions(randomUUID()), timeoutMs: 1000 }) === sandbox, 'lifetime_official_instance_connect_same_object');
  const notShortened = await details('lifetime_connect_short');
  check(notShortened.endAt === extended.endAt && notShortened.startedAt === canonical, 'lifetime_connect_only_extends');
  await client().connect(record.id, { retries: 0, requestTimeoutMs: budget() });
  check((await details('lifetime_connect_omitted')).endAt === extended.endAt, 'lifetime_omitted_connect_read_only');
  const shortID = randomUUID();
  const shortStart = Date.now();
  await client().setTimeout(record.id, 120000, opOptions(shortID));
  const shortened = await details('lifetime_shortened');
  targetWindow(shortened, shortStart, 120, 'lifetime_shortening_target');
  check(Date.parse(shortened.endAt) < Date.parse(extended.endAt) && Date.parse(shortened.endAt) > originalExpiry + 20000, 'lifetime_replace_can_shorten_with_continuity_window');
  record.lifetime = { profile, originalStartedAt: canonical, originalEndAt: original.endAt, endAt: shortened.endAt, operationID: shortID };
  await save();
  const waitUntil = async wall => {
    const stop = performance.now() + Math.max(0, wall - Date.now()) + 5000;
    while (Date.now() < wall) {
      budget();
      check(performance.now() < stop, 'lifetime_wall_wait_monotonic_bound');
      await sleep(Math.min(500, wall - Date.now()));
    }
  };
  await waitUntil(originalExpiry + 1000);
  check(Date.now() < Date.parse(shortened.endAt) - 15000, 'lifetime_continuity_before_new_deadline');
  const liveLease = await details('lifetime_past_old_deadline');
  check(liveLease.endAt === shortened.endAt && liveLease.startedAt === canonical, 'lifetime_past_old_deadline_lease_unchanged');
  const continued = await continuity(sandbox, { stage: 'lifetime_past_old_deadline' });
  await privateFileBytes(sandbox, 'lifetime_past_old_deadline_file_exact_bytes');
  const liveRows = await list();
  check(liveRows.filter(row => row.metadata?.acceptanceRun === state.runID).length === 1 && liveRows.some(row => row.sandboxId === record.id), 'lifetime_updates_no_vm_or_list_growth');
  phase = 'lifetime_new_deadline_expiry';
  await waitUntil(Date.parse(shortened.endAt) + 250);
  record.live = false;
  record.pendingRemoval = true;
  await save();
  const health = await dataRequest(sandbox, '/health');
  const file = await dataRequest(sandbox, `/files?path=${encodeURIComponent(record.privateFile.path)}`);
  check([401, 410].includes(health) && [401, 410].includes(file), 'lifetime_new_deadline_original_capability_denied', { health, file });
  await expectStatus('GET', `/sandboxes/${record.id}`, undefined, [404], 'lifetime_new_deadline_management_404');
  const expiryError = error => error instanceof NotFoundError || error instanceof SandboxNotFoundError || ['AuthenticationError', 'SandboxError'].includes(error.constructor?.name);
  let sdkDenied = false;
  try { await sandbox.files.read(record.privateFile.path, { format: 'bytes', requestTimeoutMs: budget() }); } catch (error) { sdkDenied = expiryError(error); }
  check(sdkDenied, 'lifetime_original_official_sdk_handle_expired');
  check(await client().setTimeout(record.id, 120000, opOptions(shortID)) === undefined, 'lifetime_exact_success_replay_after_expiry');
  let originalProcessDenied = false;
  try {
    const handle = await sandbox.commands.connect(record.counter.pid, { timeoutMs: 5000, requestTimeoutMs: budget() });
    await handle.disconnect();
  } catch (error) { originalProcessDenied = expiryError(error); }
  check(originalProcessDenied, 'lifetime_replay_cannot_reconnect_or_resurrect_original_pid');
  const explicit = await api('POST', `/v2/sandboxes/${record.id}/connect`, { timeout: 180 }, budget(), { 'X-CellGlen-Operation-ID': randomUUID() });
  check(explicit.status === 404, 'lifetime_new_connect_cannot_resurrect');
  const replacement = await api('POST', `/sandboxes/${record.id}/timeout`, { timeout: 120 }, budget(), { 'X-CellGlen-Operation-ID': randomUUID() });
  check(replacement.status === 404, 'lifetime_new_replace_cannot_resurrect');
  await expectStatus('POST', `/v2/sandboxes/${record.id}/connect`, {}, [404], 'lifetime_read_only_connect_cannot_resurrect');
  await expectStatus('GET', `/sandboxes/${record.id}`, undefined, [404], 'lifetime_replay_no_resurrection_management_404');
  check(!(await list()).some(row => row.sandboxId === record.id || row.metadata?.acceptanceRun === state.runID), 'lifetime_expired_sid_absent_from_catalog');
  check(state.instances.length - beforeBirths === (profile === 'full' ? 2 : 1), 'lifetime_exact_birth_count');
  observations.push({ lifetime: { profile, births: profile === 'full' ? 2 : 1, maximumLive: 1, fullCaptures: profile === 'full' ? 1 : 0, sandboxID: record.id, originalEndAt: original.endAt, endAt: shortened.endAt, canonicalStartedAt: canonical, continued, healthStatus: health, privateFileStatus: file, managementStatus: 404, nativeACKLoss: 'parent_separate_qualification_required', physicalAbsence: 'parent_native_check_required' } });
}

async function concurrency() {
  const counts = (options.counts ?? '2,4,8').split(',').map(Number);
  check(counts.length > 0 && counts.every(count => [2, 4, 8].includes(count)), 'concurrency_counts');
  for (const count of counts) {
    const start = performance.now();
    const bindings = config.storageBindings;
    check(bindings.length > 0, 'normal_storage_binding_required');
    const settled = await Promise.allSettled(Array.from({ length: count }, (_, index) => create(bindings[index % bindings.length])));
    // Wait for all started requests before handling failure or cleaning IDs.
    const timings = settled.filter(item => item.status === 'fulfilled').map(item => item.value.measurement);
    observations.push({ concurrency: count, batchMs: elapsed(start), requested: count, ready: timings.length, failures: settled.filter(item => item.status === 'rejected').length, timings });
    const failure = settled.find(item => item.status === 'rejected');
    if (failure) throw failure.reason;
    const live = state.instances.filter(item => item.live);
    const rows = await list();
    for (const instance of live) {
      await ownedInfo(bindingByID(instance.storageBindingID), instance.id);
      check(rows.some(row => row.sandboxId === instance.id && row.state === 'running'), 'concurrent_global_live_sdk_list');
    }
    observations.at(-1).maxLive = live.length;
    observations.at(-1).allKeptAlive = true;
  }
}
async function storage() {
  const binding = bindingByID(options.storageBinding ?? config.defaultStorageBindingID);
  check(['prepare', 'startCounter', 'holdOpenFD', 'releaseOpenFD', 'verifyRotation', 'verifyOutage', 'verifyRecovery'].includes(options.action), 'storage_action');
  let record = [...state.instances].reverse().find(item => item.storageBindingID === binding.id && item.live && item.storage);
  let sandbox;
  if (['prepare', 'startCounter'].includes(options.action) && !record) {
    const created = await create(binding);
    sandbox = created.sandbox;
    observations.push(created.measurement);
    record = state.instances.find(item => item.id === sandbox.sandboxId);
    record.storage = true;
    await save();
  } else {
    check(record, 'storage_prepared_instance_required');
    sandbox = await connect(binding, record.id);
  }
  if (['prepare', 'startCounter'].includes(options.action)) {
    if (!record.counter) await startCounter(sandbox);
    await sleep(150);
    observations.push({ sandboxID: sandbox.sandboxId, storageBindingID: binding.id, readyForOperator: true, tls: await tlsProbe(sandbox), ...await continuity(sandbox) });
    return;
  }
  await continuity(sandbox);
  if (options.action === 'holdOpenFD') {
    check(!record.openFD, 'no_existing_dataset_fd_probe');
    const base = `/tmp/sdk-open-fd-${state.runID}-${randomUUID()}`;
    const handle = await sandbox.commands.run(`exec 9< ${q(binding.payload.path)} || exit 91; printf ready > ${q(`${base}.ready`)}; while [ ! -f ${q(`${base}.stop`)} ]; do sleep 0.05; done; exec 9<&-; printf 'OPEN_FD_RELEASED\\n'`, { background: true, timeoutMs: 0 });
    await handle.disconnect();
    record.openFD = { pid: handle.pid, base };
    await save();
    const confirmation = await command(sandbox, `for n in $(seq 1 40); do if [ -f ${q(`${base}.ready`)} ]; then test -e /proc/${handle.pid}/fd/9 && printf 'DATASET_FD_HELD\\n'; exit; fi; sleep 0.05; done; exit 92`);
    check(confirmation.stdout === 'DATASET_FD_HELD\n', 'dataset_fd_held');
    observations.push({ sandboxID: sandbox.sandboxId, datasetFD: 'held', ...await continuity(sandbox) });
    return;
  }
  if (options.action === 'releaseOpenFD') {
    check(record.openFD, 'dataset_fd_probe_present');
    const handle = await sandbox.commands.connect(record.openFD.pid, { timeoutMs: 30000 });
    await sandbox.files.write(`${record.openFD.base}.stop`, 'stop\n');
    const result = await handle.wait();
    check(result.exitCode === 0 && result.stdout.trim() === 'OPEN_FD_RELEASED', 'dataset_fd_closed_normally');
    delete record.openFD;
    await save();
    observations.push({ sandboxID: sandbox.sandboxId, datasetFD: 'closed', ...await continuity(sandbox) });
    return;
  }
  if (options.action === 'verifyOutage') {
    check(!record.reads.includes(binding.outagePayload.path), 'outage_object_previously_unread');
    phase = 'storage_outage_uncached_read';
    const start = performance.now();
    let readFailure = 'read_denied';
    try {
      const result = await command(sandbox, `timeout 15 sh -c ${q(`sha256sum ${q(binding.outagePayload.path)} >/dev/null 2>/dev/null`)}; code=$?; if [ "$code" = 0 ]; then printf 'OUTAGE_READ_ALLOWED\\n'; else printf 'OUTAGE_READ_DENIED %s\\n' "$code"; fi`, { timeoutMs: 25000, requestTimeoutMs: 25000 }, 'outage_uncached_object_read_command');
      check(/^OUTAGE_READ_DENIED [1-9]\d*\n$/.test(result.stdout), 'outage_uncached_read_denied');
    } catch (error) {
      if (!(error instanceof Failure && error.check === 'outage_uncached_object_read_command' && error.observed?.sdkTimeout === true)) throw error;
      readFailure = 'bounded_sdk_timeout';
    }
    const outageProbeMs = elapsed(start);
    check(outageProbeMs <= 30000, 'outage_read_bounded_deadline', { outageProbeMs });
    record.outageObserved = true;
    // This must still succeed while the operator keeps S3 paused: an expected
    // storage timeout never excuses failure of the private process or its PID.
    const counterContinuity = await continuity(sandbox);
    observations.push({ sandboxID: sandbox.sandboxId, uncachedOutageRead: readFailure, outageProbeMs, ...counterContinuity });
  } else {
    if (options.action === 'verifyRecovery') check(record.outageObserved, 'outage_observed_before_recovery');
    const name = options.action === 'verifyRotation' ? 'rotationPayload' : 'recoveryPayload';
    const payload = await readPayload(sandbox, binding, name);
    observations.push({ sandboxID: sandbox.sandboxId, operatorPhase: options.action, payload, ...await continuity(sandbox) });
  }
  await save();
}
async function rejectStorageBinding(binding, label, expectedStatus) {
  const before = (await list()).map(row => row.sandboxId).sort();
  const start = performance.now();
  const response = await api('POST', '/v2/sandboxes', { templateID: config.templateID ?? 'base', storageBindingID: binding.id, metadata: { acceptanceRun: state.runID, acceptanceStorageBinding: binding.id } });
  // Unexpected success is still owned and journaled before asserting failure.
  if (response.data?.sandboxID) {
    state.instances.push({ id: response.data.sandboxID, storageBindingID: binding.id, reads: [], live: true });
    await save();
  }
  check(response.status === expectedStatus, label, { status: response.status, resource: binding.label });
  check(JSON.stringify(before) === JSON.stringify((await list()).map(row => row.sandboxId).sort()), 'negative_binding_no_global_running_list_growth');
  observations.push({ storageBindingID: binding.id, label: binding.label, reason: binding.reason, provisioning: `management_REST_extension_rejected_${expectedStatus}`, requestMs: elapsed(start), globalRunningListUnchanged: true });
}
async function tlsNegative() {
  check(config.tlsNegativeBinding && typeof config.tlsNegativeBinding.id === 'string', 'negative_ca_storage_binding_required');
  await rejectStorageBinding(config.tlsNegativeBinding, 'negative_ca_provision_failure', 503);
  const normal = bindingByID(config.defaultStorageBindingID);
  const created = await create(normal);
  await ownedInfo(normal, created.sandbox.sandboxId);
  observations.push({ ...created.measurement, tls: await tlsProbe(created.sandbox), normalStorageStillWorks: true });
}
async function readinessNegative() {
  check(config.readinessNegativeBindings?.length === 2, 'readiness_negative_storage_bindings_required');
  // Marker validation occurs after native acceptance. Exactly 502 avoids the
  // SDK's retry-inducing 503; the parent must additionally verify this same
  // operation's terminal cleanup/stage and independent zero, not trust 502 alone.
  for (const binding of config.readinessNegativeBindings) await rejectStorageBinding(binding, 'readiness_negative_provision_failure', 502);
  const [a, b] = config.storageBindings;
  const first = await create(a);
  observations.push({ ...first.measurement, normalStorageStillWorks: true });
  const second = await create(b);
  observations.push({ ...second.measurement, normalStorageStillWorks: true });
  await managementBoundaries(a, b, first, second);
  observations.push({ managementVisibility: 'deployment_global', proxyBoundaries: 'rejected', filesUserDAC: 'not_enforced_by_files_api', kernelSyntheticDAC: 'denied_uid1000', tls: await tlsProbe(first.sandbox), payloadsSeparateFromReadiness: true });
}
async function cleanup() {
  for (const instance of state.instances.filter(item => item.live || item.pendingRemoval)) {
    const binding = bindingByID(instance.storageBindingID);
    try {
      let info;
      try {
        info = await client().getInfo(instance.id);
      } catch (error) {
        if (!(error instanceof NotFoundError || error instanceof SandboxNotFoundError)) throw error;
      }
      if (info) {
        check(info.metadata.acceptanceRun === state.runID && info.metadata.acceptanceStorageBinding === binding.id, 'cleanup_exact_owner_metadata');
        check(await client().kill(instance.id), 'cleanup_owned_sdk_kill');
      } else {
        // Expired GET404 is not removal evidence. The exact accepted SID remains
        // ours; DELETE routes to its original node without an expiry precheck.
        instance.pendingRemoval = true;
        await save();
        const removal = await api('DELETE', `/sandboxes/${instance.id}`);
        check(removal.status === 204, 'cleanup_expired_same_id_delete_204', { status: removal.status });
        observations.push({ sandboxID: instance.id, removal: 'same_id_normal_delete_acknowledged', status: removal.status, physicalAbsence: 'parent_private_journal_and_native_check_required' });
      }
      await expectStatus('GET', `/sandboxes/${instance.id}`, undefined, [404], 'cleanup_deleted_instance_public_get_404');
      instance.live = false;
      if (instance.pendingRemoval) instance.pendingRemoval = false;
      await save();
    } catch (error) {
      cleanupErrors.push({ sandboxID: instance.id, check: error instanceof Failure ? error.check : 'cleanup_transport_or_api_failure' });
    }
  }
  for (const snapshot of state.snapshots.filter(item => !item.deleted)) {
    try {
      const result = await api('DELETE', `/v1/snapshots/${snapshot.id}`);
      check([200, 204, 404].includes(result.status), 'cleanup_owned_snapshot', { status: result.status });
      await expectStatus('GET', `/v1/snapshots/${snapshot.id}`, undefined, [404], 'cleanup_deleted_snapshot_public_get_404');
      snapshot.deleted = true;
      await save();
    } catch { cleanupErrors.push({ snapshotID: snapshot.id, check: 'cleanup_snapshot_failure' }); }
  }
  for (const instance of state.instances) {
    try {
      await expectStatus('GET', `/sandboxes/${instance.id}`, undefined, [404], 'cleanup_recorded_instance_get_404');

    } catch { cleanupErrors.push({ sandboxID: instance.id, check: 'cleanup_instance_absence_failure' }); }
  }
  for (const snapshot of state.snapshots) {
    try {
      await expectStatus('GET', `/v1/snapshots/${snapshot.id}`, undefined, [404], 'cleanup_recorded_snapshot_get_404');
      snapshot.deleted = true;
      await save();
    } catch { cleanupErrors.push({ snapshotID: snapshot.id, check: 'cleanup_snapshot_absence_failure' }); }
  }
  try {
    const ownedIDs = new Set(state.instances.map(item => item.id));
    const rows = await list();
    check(!rows.some(row => ownedIDs.has(row.sandboxId) || row.metadata?.acceptanceRun === state.runID), 'cleanup_no_run_owned_ids_in_sdk_list');
  } catch { cleanupErrors.push({ check: 'cleanup_sdk_list_absence_failure' }); }
  check(cleanupErrors.length === 0, 'cleanup_completed');
}

let result;
try {
  check(process.versions.node === '22.23.3', 'required_node_22_23_3');
  options = argsOf(process.argv.slice(2));
  configureHTTPNativeBarrier(); // Validate an opted-in FD before any VM effects.
  const inputStat = await stat(options.input);
  check((inputStat.mode & 0o077) === 0, 'fixture_input_private_permissions');
  config = JSON.parse(await readFile(options.input, 'utf8'));
  for (const name of ['apiUrl', 'sandboxUrl']) {
    const url = new URL(config[name]);
    const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
    check((url.protocol === 'https:' || (url.protocol === 'http:' && loopback)) && url.pathname === '/' && !url.search && !url.hash && !url.username && !url.password, 'trusted_endpoint_origin');
    config[name] = config[name].replace(/\/$/, '');
  }
  check(typeof config.apiKey === 'string' && config.apiKey.length > 0, 'deployment_service_credential');
  if (options.mode === 'snapshot-egress') {
    config.egressQualification = qualification(config.egressQualification);
    check(new URL(config.apiUrl).protocol === 'https:', 'egress_management_https_required');
  } else check(options.mode === 'cleanup' || !Object.hasOwn(config, 'egressQualification'), 'egress_only_explicit_mode');
  if (options.mode === 'snapshot-http') httpWorkload = await loadHTTPWorkload();
  else check(options.mode === 'cleanup' || !Object.hasOwn(config, 'httpPublication'), 'http_publication_only_explicit_snapshot_http_mode');
  if (options.mode === 'lifetime') {
    check(config.lifetime && Object.keys(config.lifetime).length === 1 && ['running', 'full'].includes(config.lifetime.profile), 'lifetime_required_exact_profile_input');
    check(config.requestTimeoutMs === undefined || Number.isInteger(config.requestTimeoutMs) && config.requestTimeoutMs >= 1000 && config.requestTimeoutMs <= 180000, 'lifetime_bounded_control_request_timeout');
  }
  check(Array.isArray(config.storageBindings) && config.storageBindings.length > 0 && new Set(config.storageBindings.map(item => item.id)).size === config.storageBindings.length, 'fixture_storage_bindings');
  check(config.storageBindings.some(item => item.id === config.defaultStorageBindingID), 'configured_default_storage_binding');
  check(config.readinessNegativeBindings === undefined || Array.isArray(config.readinessNegativeBindings), 'readiness_negative_storage_bindings_array');
  if (config.readinessNegativeBindings !== undefined) {
    check(config.readinessNegativeBindings.length === 2 && new Set(config.readinessNegativeBindings.map(binding => binding.label)).size === 2, 'readiness_negative_fixture_labels');
    for (const binding of config.readinessNegativeBindings) {
      check((binding.label === 'wrongHash' && binding.reason === 'readinessHash') || (binding.label === 'missing' && binding.reason === 'missing'), 'readiness_negative_fixture_reason');
    }
  }
  check(new Set(fixtureBindings().map(binding => binding.id)).size === fixtureBindings().length, 'distinct_negative_and_normal_storage_bindings');
  for (const binding of fixtureBindings()) {
    check(typeof binding.id === 'string' && binding.id.length > 0 && !('apiKey' in binding), 'storage_resource_without_identity_credential');
    const marker = binding.readiness;
    check(marker?.path === '/dataset/.cellglen-readiness' && /^[a-f0-9]{64}$/.test(marker.sha256) && Number.isInteger(marker.bytes) && typeof marker.present === 'boolean', 'fixture_readiness_contract');
    const missing = config.readinessNegativeBindings?.some(item => item.id === binding.id && item.label === 'missing');
    check(missing ? !marker.present && marker.bytes === 0 : marker.present && marker.bytes >= 1 && marker.bytes <= 4096, 'fixture_readiness_size_and_presence');
    for (const name of ['payload', 'recoveryPayload', 'rotationPayload', 'outagePayload']) {
      check(typeof binding[name]?.path === 'string' && binding[name].path.startsWith('/dataset/') && !binding[name].path.split('/').includes('..') && /^[a-f0-9]{64}$/.test(binding[name].sha256), 'fixture_payload_contract');
      check(posix.normalize(binding[name].path) !== marker.path, 'business_object_separate_from_readiness');
    }
    check(new Set(['payload', 'recoveryPayload', 'rotationPayload', 'outagePayload'].map(name => binding[name].path)).size === 4, 'distinct_fixture_probe_objects');
  }
  try {
    const stateStat = await stat(options.state);
    check((stateStat.mode & 0o077) === 0, 'state_private_permissions');
    state = JSON.parse(await readFile(options.state, 'utf8'));
    check(state.apiUrl === config.apiUrl && state.sandboxUrl === config.sandboxUrl && typeof state.runID === 'string' && Array.isArray(state.instances) && Array.isArray(state.snapshots), 'state_endpoint_contract');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    check(options.mode !== 'cleanup', 'cleanup_state_required');
    state = { runID: randomUUID(), apiUrl: config.apiUrl, sandboxUrl: config.sandboxUrl, instances: [], snapshots: [] };
    await save();
  }
  if (['lifetime', 'snapshot-egress'].includes(options.mode)) check(state.instances.length === 0 && state.snapshots.length === 0, 'fresh_empty_owned_state');
  if (options.mode === 'snapshot-egress') {
    check(!Object.hasOwn(state, 'egressAttempt'), 'egress_original_state_attempt_never_replayed');
    // Atomic private journal publication precedes all management traffic. This
    // immutable original disposition survives a lost create reply with no SID.
    state.egressAttempt = { disposition: 'unknown_until_owned_receipt', atUnixMs: Date.now(), noReplay: true };
    await save();
  }
  state.managementSends ??= [];
  managementOrigin = new URL(config.apiUrl).origin;
  managementSendChannel.subscribe(observeManagementSend);
  // Real official clients and authenticated API transports are prepared before
  // batch timers. No VM, template restore, mount or init is done in this phase.
  // Official 2.55.0 ConnectionOpts.retries feeds ApiClient.withRetry; zero
  // disables automatic control-plane retries without replacing SDK APIs.
  sdk = new E2B({ apiKey: config.apiKey, apiUrl: config.apiUrl, sandboxUrl: config.sandboxUrl, debug: false, retries: 0, requestTimeoutMs: config.requestTimeoutMs ?? 180000 });
  phase = 'sdk_client_prepare';
  await list();
  phase = options.mode === 'storage' ? `storage_${options.action}` : options.mode;
  if (['smoke', 'snapshot', 'snapshot-http', 'snapshot-egress'].includes(options.mode)) await smoke(options.mode !== 'smoke');
  else if (options.mode === 'lifetime') await lifetime();
  else if (options.mode === 'concurrency') await concurrency();
  else if (options.mode === 'storage') await storage();
  else if (options.mode === 'tls-negative') await tlsNegative();
  else if (options.mode === 'readiness-negative') await readinessNegative();
  else await cleanup();
  check(!sendObservationFailed && actualCreateSends === expectedCreateSends, 'one_wire_send_per_create_no_retry', { expected: expectedCreateSends, actual: actualCreateSends });
  await save();
  result = { ok: true, mode: options.mode, action: options.action, runID: state.runID, observations, liveSandboxIDs: state.instances.filter(item => item.live).map(item => item.id), cleanup: options.mode === 'cleanup' ? 'complete' : 'explicit_cleanup_mode_required', claims: { officialSDK: 'e2b@2.55.0', debug: false, VMReuse: false, fourThousandPerMinute: 'not_claimed', verified: 'only_this_invocation', cleanupProof: 'public_API_absence_only_parent_native_process_ports_ledger_zero_required' } };
} catch (error) {
  if (sdk && state && options.mode !== 'cleanup' && !httpNativeBarrierUnresolved) {
    try { await cleanup(); } catch { /* Redacted cleanup failures retained below. */ }
  }
  process.exitCode = 1;
  result = { ok: false, phase, check: error instanceof Failure ? error.check : 'operation_failed', errorType: error.constructor?.name ?? 'Error', observed: error instanceof Failure ? error.observed : { exitCode: Number.isInteger(error.exitCode) ? error.exitCode : undefined }, observations, cleanupErrors, liveSandboxIDs: state?.instances?.filter(item => item.live).map(item => item.id), ...(phase === 'input' ? { usage: HELP } : {}) };
  const classification = serviceBusyClassification(error);
  if (classification !== undefined) result.serviceBusyClassification = classification;
} finally {
  httpNativeBarrierSocket?.destroy();
  managementSendChannel.unsubscribe(observeManagementSend);
  if (managementOrigin) {
    try { await save(); }
    catch { process.exitCode = 1; result = { ...result, ok: false, requestEvidenceSave: 'failed' }; }
  }
  try { await closeSDKTransports(); }
  catch { process.exitCode = 1; result = { ...result, ok: false, transportClose: 'failed' }; }
}
// Logical expiry and outstanding removal custody are separate public receipts.
result.pendingRemovalSandboxIDs = state?.instances?.filter(item => item.pendingRemoval).map(item => item.id) ?? [];
// Labels enter this bounded receipt only after their real assertion succeeds.
result.assertions = [...assertions].slice(0, 256);
result.assertionCount = assertions.size;
result.assertionsTruncated = assertions.size > 256;
console.log(JSON.stringify(result));
