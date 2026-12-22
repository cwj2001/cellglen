/* Offline contract/control-flow checks only; no native, S3 or SDK E2E claim.
 * node --test validation/sdk/shared-checkpoint.test.mjs (Node 22.23.3)
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, mkdtemp, writeFile, open, rename, access, rm } from 'node:fs/promises';
import { constants } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, posix } from 'node:path';
import { runInNewContext } from 'node:vm';
import { test } from 'node:test';

const source = await readFile(new URL('./shared-checkpoint.mjs', import.meta.url), 'utf8');
const sha = value => createHash('sha256').update(value).digest('hex');
const hash = 'a'.repeat(64);
const memberHash = 'b'.repeat(64);
const copy = value => structuredClone(value);
function fixture() {
  const templateManifest = {
    schema: 'firecracker.template/2', vcpus: 2, memMiB: 768, diskSizeMB: 1536,
    drivePath: '/rootfs.ext4', firecrackerSHA256: '1'.repeat(64), kernelSHA256: '2'.repeat(64),
    envdSHA256: '3'.repeat(64), rootfsSHA256: '4'.repeat(64), rootfsBytes: 1536 * 1048576,
    snapshotMemSHA256: '5'.repeat(64), snapshotMemBytes: 768 * 1048576,
    snapshotStateSHA256: '6'.repeat(64), snapshotStateBytes: 8192,
  };
  const input = {
    architecture: 'x86_64', templateManifest, templateManifestIdentity: sha(JSON.stringify(templateManifest)),
    templateID: 'qualified', defaultStorageBindingID: 'readonly',
    storageBindings: [{ id: 'readonly', recoveryPayload: { path: '/dataset/unread', sha256: sha('current object') } }],
    apiUrl: 'https://management.invalid', sandboxUrl: 'https://data.invalid', apiKey: 'synthetic-test-only',
  };
  const measuredRuntime = {
    architecture: 'x86_64', format: 'firecracker.checkpoint/2', engineSHA256: templateManifest.firecrackerSHA256,
    firmwareSHA256: templateManifest.kernelSHA256, envdSHA256: templateManifest.envdSHA256,
    cpuCount: 2, memoryMB: 768, diskSizeMB: 1536, ramBytes: 768 * 1048576,
  };
  const state = {
    sourceID: 'source', snapshotID: 'second', sourceToken: 'original-test-token',
    receipt: { version: 1, id: 'receipt', manifestSHA256: hash }, restoreOperationID: 'stable-restore',
    witness: { pid: 100, startTicks: '20', counter: 10, base: '/tmp/witness', nonce: 'ram-second-epoch' },
    filePayload: 'captured file\n',
  };
  const proof = {
    sourceID: 'source', headSnapshotID: 'second', exactCommittedExportVerified: true, retainedFullCaptures: 2,
    receipt: 'receipt', manifestSHA256: hash, archiveSHA256: 'c'.repeat(64), archiveBytes: 1000,
    templateManifestIdentity: input.templateManifestIdentity,
    headID: 'snap_' + memberHash.slice(0, 32), firstCaptureNativeID: 'snap_' + 'd'.repeat(32),
    secondCaptureNativeID: 'snap_' + memberHash.slice(0, 32), memberCount: 1,
    members: [{ id: 'snap_' + memberHash.slice(0, 32), digest: 'sha256:' + memberHash, name: 'capture', scope: 'full' }],
    measuredRuntime, measuredCaptureSizes: { 'rootfs.ext4': templateManifest.rootfsBytes, 'snapshot.mem': 768 * 1048576, 'snapshot.state': 9000 },
  };
  state.sourceExport = proof;
  return { input, state, proof };
}
function harness(overrides = {}) {
  const f = fixture();
  const context = {
    ...f, sha, createHash, Buffer, checks: [], need: (value, label) => { if (!value) throw new Error(label); },
    ...overrides,
  };
  const functions = source.slice(source.indexOf('const runtimeFields ='), source.indexOf('async function runTargetContinuation()'));
  const quote = source.slice(source.indexOf('const q ='), source.indexOf('\n', source.indexOf('const q =')));
  const api = runInNewContext(`${quote}\n${functions}\n({templateRuntime,validateExportProof,acceptedDescriptor,committed,runTarget})`, context);
  return { ...api, context };
}

// Tests cross the same validation functions used before any source deletion.
test('complete manifest binds every runtime field without historical geometry/hash pins', () => {
  const h = harness();
  assert.deepEqual(JSON.parse(JSON.stringify(h.templateRuntime())), h.context.proof.measuredRuntime);
  assert.equal(h.validateExportProof(h.context.proof, h.context.state), h.context.proof.measuredRuntime);
  // Input JSON ordering is not the Go typed manifest's canonical ordering.
  h.context.input.templateManifest = Object.fromEntries(Object.entries(h.context.input.templateManifest).reverse());
  assert.equal(h.templateRuntime().diskSizeMB, 1536);
  h.context.input.architecture = 'aarch64';
  h.context.proof.measuredRuntime.architecture = 'aarch64';
  assert.equal(h.validateExportProof(h.context.proof, h.context.state).architecture, 'aarch64');
});

function pinV3(input, counts) {
  const t = input.templateManifest;
  t.schema = 'firecracker.template/3';
  t.chunkSize = 4 * 1048576;
  for (const name of ['rootfs', 'snapshotMem', 'snapshotState']) {
    const size = t[name + 'Bytes'];
    const records = Buffer.alloc(48 * (counts[name] ?? 0), 1);
    for (let i = 0; i < records.length; i += 48) {
      const off = i / 48 * t.chunkSize;
      records.writeBigUInt64BE(BigInt(off), i);
      records.writeBigUInt64BE(BigInt(Math.min(t.chunkSize, size - off)), i + 8);
    }
    if (records.length) t[name + 'Chunks'] = records.toString('base64');
    const header = Buffer.alloc(16);
    header.writeBigUInt64BE(BigInt(size));
    header.writeBigUInt64BE(BigInt(t.chunkSize), 8);
    t[name + 'SHA256'] = sha(Buffer.concat([Buffer.from(t.schema + '\x00'), header, records]));
  }
  input.templateManifestIdentity = sha(JSON.stringify(t));
}

test('v3 sparse roots bind the canonical chunk records without changing the runtime ABI', () => {
  const h = harness();
  const { input, proof } = h.context;
  pinV3(input, { snapshotMem: 1 });
  input.templateManifest = Object.fromEntries(Object.entries(input.templateManifest).reverse());
  assert.deepEqual(JSON.parse(JSON.stringify(h.templateRuntime())), proof.measuredRuntime);
  delete input.templateManifest.snapshotMemChunks;
  assert.throws(h.templateRuntime, /template_root_pin_required/);
});

test('v3 template byte limit includes all chunk tables and the publication newline', () => {
  const h = harness();
  const { input } = h.context;
  const t = input.templateManifest;
  t.memMiB = 131072;
  t.snapshotMemBytes = t.memMiB * 1048576;
  t.snapshotStateBytes = 1048576;
  const counts = { snapshotMem: 32755, snapshotState: 1 };
  pinV3(input, counts);
  assert.equal(Buffer.byteLength(JSON.stringify(t)) + 1, 2 * 1048576);
  assert.equal(h.templateRuntime().ramBytes, t.snapshotMemBytes);

  // One more decimal digit, still with valid records and a matching identity.
  t.snapshotStateBytes *= 10;
  pinV3(input, counts);
  assert.throws(h.templateRuntime, /template_manifest_size_limit_required/);
});

test('v3 rejects an oversized individual chunk table before decoding it', () => {
  const h = harness();
  const { input } = h.context;
  input.templateManifest.memMiB = 262144;
  input.templateManifest.snapshotMemBytes = 262144 * 1048576;
  pinV3(input, { snapshotMem: 32769 });
  assert.throws(h.templateRuntime, /canonical_template_chunks_required/);
});

test('missing, extra, old-schema, unsafe geometry and unpinned template inputs refuse', () => {
  const mutations = [
    f => { delete f.input.templateManifest; },
    f => { delete f.input.templateManifest.snapshotStateSHA256; },
    f => { f.input.templateManifest.extra = true; },
    f => { f.input.templateManifest.schema = 'firecracker.template/1'; },
    f => { f.input.templateManifest.rootfsBytes--; },
    f => { f.input.templateManifest.diskSizeMB = Number.MAX_SAFE_INTEGER; },
    f => { f.input.templateManifest.vcpus = 0; },
    f => { f.input.templateManifest.memMiB = 127; },
    f => { f.input.templateManifest.snapshotMemBytes = 0; },
    f => { f.input.templateManifest.drivePath = '/other'; },
    f => { f.input.templateManifest.kernelSHA256 = 'A'.repeat(64); },
    f => { f.input.templateManifestIdentity = hash; },
    f => { f.input.architecture = 'amd64'; },
  ];
  for (const mutate of mutations) {
    const h = harness(); mutate(h.context);
    assert.throws(h.templateRuntime, /required/);
  }
});

test('only the second independent Full is exported; dependent/incomplete inventories refuse', () => {
  const mutations = [
    p => { p.memberCount = 2; p.members.push(copy(p.members[0])); },
    p => { p.members[0].parentID = 'first'; },
    p => { p.members[0].parent = null; },
    p => { p.members[0].scope = 'diff'; },
    p => { p.members[0].name = 'image'; },
    p => { p.headID = p.firstCaptureNativeID; },
    p => { p.firstCaptureNativeID = p.secondCaptureNativeID; },
    p => { p.members[0].digest = 'sha256:' + hash; },
    p => { p.retainedFullCaptures = 1; },
    p => { p.headSnapshotID = 'first'; },
    p => { p.exactCommittedExportVerified = false; },
    p => { p.receipt = 'another-receipt'; },
    p => { p.manifestSHA256 = '0'.repeat(64); },
    p => { p.archiveSHA256 = ''; },
    p => { p.archiveBytes = 0; },
    p => { p.templateManifestIdentity = hash; },
    p => { p.measuredCaptureSizes['rootfs.ext4']--; },
    p => { p.measuredCaptureSizes['snapshot.state'] = 0; },
    p => { delete p.measuredCaptureSizes['snapshot.mem']; },
  ];
  for (const mutate of mutations) {
    const h = harness(); mutate(h.context.proof);
    assert.throws(() => h.validateExportProof(h.context.proof, h.context.state), /required/);
  }
});

test('all captured runtime fields must equal the supplied retained manifest/platform', () => {
  for (const key of Object.keys(fixture().proof.measuredRuntime)) {
    const h = harness();
    const value = h.context.proof.measuredRuntime[key];
    h.context.proof.measuredRuntime[key] = typeof value === 'number' ? value + 1 : value + 'wrong';
    assert.throws(() => h.validateExportProof(h.context.proof, h.context.state), /immutable_capture_manifest_bound_runtime_required/);
  }
});

function unknown(h, kind) {
  return kind === 'publish'
    ? { version: 1, snapshotID: 'second', operationID: 'second', nodeID: 'node-a', nodeIncarnation: 'source-incarnation', generation: 1, state: 'unknown' }
    : { version: 1, state: 'unknown', checkpointID: 'receipt', nodeIncarnation: 'receiver-incarnation', generation: 1,
      templateID: 'qualified', cpuCount: 2, memoryMB: 768, diskSizeMB: 1536, manifestSHA256: hash, timeout: 600,
      nodeID: 'node-b', operationID: 'stable-restore', sandboxID: 'nabcdefg-target', storageBindingID: '' };
}
test('UNKNOWN descriptors keep stable complete publication/restore fences', () => {
  for (const kind of ['publish', 'restore']) {
    const h = harness();
    const descriptor = unknown(h, kind);
    h.acceptedDescriptor(kind, descriptor, {});
    h.acceptedDescriptor(kind, copy(descriptor), descriptor);
    for (const key of Object.keys(descriptor)) {
      const changed = copy(descriptor);
      changed[key] = typeof changed[key] === 'number' ? changed[key] + 1 : changed[key] + 'changed';
      assert.throws(() => h.acceptedDescriptor(kind, changed, descriptor), /required|identity|never_changes/);
    }
    assert.throws(() => h.acceptedDescriptor(kind, { ...descriptor, extra: true }, descriptor), /required/);
  }
});

test('202 reentry persists the full descriptor before replay and retains the original deadline', async () => {
  for (const kind of ['publish', 'restore']) {
    const saves = [], sends = [];
    const h = harness({ save: async () => { saves.push(copy(h.context.state[kind])); }, sleep: async () => {} });
    const descriptor = unknown(h, kind);
    const deadline = Date.now() + 60000;
    const initial = kind === 'publish' ? {} : { manifestSHA256: hash, nodeID: 'node-b', operationID: 'stable-restore', timeout: 600 };
    h.context.api = async (_method, _path, request, requestDeadline) => {
      sends.push({ request: copy(request), deadline: requestDeadline });
      if (sends.length === 1) return { status: 202, data: descriptor };
      assert(saves.some(s => s.state === 'accepted_unknown_not_ready' && JSON.stringify(s.descriptor) === JSON.stringify(descriptor)));
      return { status: 201, data: { committed: true } };
    };
    assert.deepEqual(await h.committed(kind, '/fixed', initial, deadline), { committed: true });
    assert.deepEqual(sends.map(s => s.deadline), [deadline, deadline]);
    assert.deepEqual(sends[1].request, descriptor);
  }
});

test('transport loss and exhausted UNKNOWN budget never dispatch a replacement', async () => {
  let sends = 0;
  const h = harness({ save: async () => {}, sleep: async () => {} });
  h.context.api = async () => { sends++; throw new Error('synthetic transport loss'); };
  await assert.rejects(h.committed('restore', '/fixed', {}, Date.now() + 60000), /transport loss/);
  assert.equal(sends, 1);
  assert.equal(h.context.state.restore.state, 'transport_unknown_no_new_identity');
  h.context.api = async () => { sends++; return { status: 202, data: unknown(h, 'restore') }; };
  await assert.rejects(h.committed('restore', '/fixed', {}, Date.now()), /original_lease_budget_exhausted/);
  assert.equal(sends, 2);
});

function targetHarness(overrides = {}) {
  const calls = [];
  const h = harness({
    save: async () => {},
    guestStatus: async (id, token) => { calls.push(['health', id, token]); return id === 'source' ? 502 : 401; },
    command: async (_sandbox, script) => { calls.push(['command', script]); return script === 'id -u' ? '1000\n' : script.includes('WRITE_DENIED') ? 'WRITE_DENIED\n' : ''; },
    identity: async () => ({ startTicks: '20', counter: 11 }), challenge: async () => 12,
    ...overrides,
  });
  const target = { envdAccessToken: 'fresh-test-token', files: { read: async (path, options) => {
    calls.push(['read', path, options]); return path.endsWith('.file') ? 'captured file\n' : Buffer.from('current object');
  } } };
  h.context.sdk = { Sandbox: { connect: async id => { calls.push(['connect', id]); return target; } } };
  h.context.api = async (method, path) => {
    calls.push(['api', method, path]);
    if (method === 'POST') return { status: 201, data: { sandboxID: 'nabcdefg-target' } };
    if (path.includes('unpublished-')) return { status: 404 };
    if (path.includes('0'.repeat(64))) return { status: 409 };
    const p = h.context.proof;
    return { status: 200, data: { id: 'receipt', archiveSHA256: p.archiveSHA256, archiveBytes: p.archiveBytes, runtime: copy(p.measuredRuntime) } };
  };
  return { h, target, calls, gate: { sourceStopped: true, sourceID: 'source', receiverNodeID: 'node-b', receiverRouteTag: 'abcdefg' } };
}
test('receiver-only path retains source unavailability, old401, UID, disk/RAM/PID/counter and readonly unread S3 checks', async () => {
  const { h, calls, gate } = targetHarness();
  await h.runTarget(gate);
  assert.deepEqual(calls.filter(c => c[0] === 'health'), [
    ['health', 'source', 'original-test-token'], ['health', 'nabcdefg-target', 'original-test-token'], ['health', 'source', 'original-test-token'],
  ]);
  assert.equal(h.context.state.recoveryPayloadRead, true);
  assert.equal(calls.filter(c => c[0] === 'read' && c[1] === '/dataset/unread').length, 1);
  assert(calls.some(c => c[0] === 'command' && c[1].includes('WRITE_DENIED')));
  assert(h.context.checks.includes('portable_original_ram_nonce_fresh_digest'));
  assert(h.context.checks.includes('same_guest_pid_start_and_growing_durable_counter'));
});

test('receiver negatives do not weaken auth, runtime, RAM, counter, unread S3 or readonly assertions', async () => {
  const cases = [
    ['source_agent_unavailable_before_target_flow', f => { f.h.context.guestStatus = async () => 200; }],
    ['source_independent_captured_runtime_evidence', f => {
      const api = f.h.context.api; f.h.context.api = async (...args) => { const result = await api(...args); if (result.data?.runtime) result.data.runtime.architecture = 'aarch64'; return result; };
    }],
    ['fresh_target_token', f => { f.target.envdAccessToken = 'original-test-token'; }],
    ['old_source_token_denied_on_target', f => { f.h.context.guestStatus = async id => id === 'source' ? 502 : 200; }],
    ['target_uid_1000', f => { f.h.context.command = async () => '0\n'; }],
    ['portable_full_file_preserved', f => { f.target.files.read = async () => 'wrong'; }],
    ['same_guest_pid_start_and_growing_durable_counter', f => { f.h.context.identity = async () => ({ startTicks: '21', counter: 11 }); }],
    ['same_guest_pid_start_and_growing_durable_counter', f => { f.h.context.identity = async () => ({ startTicks: '20', counter: 10 }); }],
    ['portable_original_ram_nonce_fresh_digest', f => { f.h.context.challenge = async () => 10; }],
    ['previously_unread_recovery_object', f => { f.h.context.state.recoveryPayloadRead = true; }],
    ['target_current_readonly_s3_unread_full_hash', f => { f.h.context.input.storageBindings[0].recoveryPayload.sha256 = hash; }],
    ['target_readonly_mount_write_denied', f => { f.h.context.command = async (_sandbox, script) => script === 'id -u' ? '1000\n' : ''; }],
    ['source_agent_unavailable_after_target_flow', f => { let reads = 0; f.h.context.guestStatus = async id => id === 'source' ? (++reads === 1 ? 502 : 200) : 401; }],
  ];
  for (const [check, mutate] of cases) {
    const f = targetHarness(); mutate(f);
    await assert.rejects(f.h.runTarget(f.gate), new RegExp(check));
  }
});

test('actual script startup refuses obsolete input before SDK construction, fetch or run files', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'shared-full-schema-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const inputPath = join(directory, 'input.json');
  const input = fixture().input;
  delete input.templateManifest;
  await writeFile(inputPath, JSON.stringify(input), { mode: 0o600 });
  const paths = ['state', 'source-ready', 'capture-continue', 'publication-ready', 'delete-continue', 'source-deleted', 'restore-continue'];
  const argv = ['node', 'shared-checkpoint.mjs', '--input', inputPath, ...paths.flatMap(key => ['--' + key, join(directory, key)])];
  const output = [], proc = { argv, versions: { node: '22.23.3' }, geteuid: () => process.geteuid() };
  let sdkConstructions = 0, requests = 0;
  await runInNewContext(`(async () => {\n${source.replace(/^import .*;\n/gm, '')}\n})()`, {
    process: proc, constants, open, writeFile, rename, access, resolve, posix, URL,
    createHash, channel: () => ({ subscribe() {}, unsubscribe() {} }),
    E2B: class { constructor() { sdkConstructions++; } }, fetch: async () => { requests++; },
    closeSDKTransports: async () => {}, console: { log: value => output.push(JSON.parse(value)) },
  });
  assert.equal(proc.exitCode, 1);
  assert.equal(output[0].check, 'complete_firecracker_template_manifest_required');
  assert.equal(sdkConstructions, 0); assert.equal(requests, 0);
  for (const path of paths) await assert.rejects(access(join(directory, path)), { code: 'ENOENT' });
});
