// Private-file bridge. Never writes stdout/stderr, including SDK exception text.
import { constants } from 'node:fs';
import { open, readFile, rename, lstat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { closeSDKTransports } from '../sdk/transport-lifecycle.mjs';
import { checkState } from './guest-state.mjs';
import { watchCycles } from './watch.mjs';

function need(value) { if (!value) throw new Error('bridge_requirement_failed'); }
async function privateDirectory(path) {
  const info = await lstat(path);
  need(info.isDirectory() && !info.isSymbolicLink() && info.uid === process.geteuid() && (info.mode & 0o777) === 0o700);
}
async function privateJSON(path) {
  await privateDirectory(dirname(resolve(path)));
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    need(info.isFile() && info.uid === process.geteuid() && (info.mode & 0o777) === 0o600 && info.nlink === 1 && info.size <= 1048576);
    return JSON.parse(await file.readFile('utf8'));
  } finally { await file.close(); }
}
async function save(path, value, exclusive = false) {
  await privateDirectory(dirname(resolve(path)));
  const temporary = exclusive ? path : `${path}.${randomUUID()}`;
  const file = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { await file.writeFile(JSON.stringify(value) + '\n'); await file.sync(); }
  finally { await file.close(); }
  if (!exclusive) await rename(temporary, path);
  const parent = await open(dirname(resolve(path)), constants.O_RDONLY | constants.O_DIRECTORY);
  try { await parent.sync(); } finally { await parent.close(); }
}
function view(info) {
  return { sandboxID: info.sandboxId, metadata: info.metadata,
    endAt: info.endAt.toISOString(), templateID: info.templateId, envdVersion: info.envdVersion };
}
function sameInfo(actual, expected) {
  need(actual.sandboxID === expected.sandboxID && actual.templateID === expected.templateID && actual.envdVersion === expected.envdVersion &&
    new Date(actual.endAt).getTime() === new Date(expected.endAt).getTime() &&
    JSON.stringify(Object.entries(actual.metadata).sort()) === JSON.stringify(Object.entries(expected.metadata).sort()));
}
const options = { timeoutMs: 10000, requestTimeoutMs: 10000 };
async function exactExit(sandbox, sdk) {
  try {
    await sandbox.commands.run("printf 'stdout-exact\\n'; printf 'stderr-exact\\n' >&2; exit 23", options);
  } catch (error) {
    need(error instanceof sdk.CommandExitError && error.exitCode === 23 &&
      error.stdout === 'stdout-exact\n' && error.stderr === 'stderr-exact\n');
    return;
  }
  throw new Error('nonzero_exit_not_reported');
}
async function identity(sandbox, payload) {
  const result = await sandbox.commands.run(payload.identityCommand, options);
  need(result.exitCode === 0 && result.stderr === '');
  const value = JSON.parse(result.stdout);
  need(Number.isInteger(value.pid) && value.pid > 0 && typeof value.nonce === 'string');
  if (payload.identity) need(value.pid === payload.identity.pid && value.nonce === payload.identity.nonce && value.startTicks === payload.identity.startTicks);
  return value;
}
async function sendState(sandbox, value, label) {
  const handle = await sandbox.commands.connect(value.pid, options);
  try {
    need(handle.pid === value.pid);
    await sandbox.commands.sendStdin(value.pid, value.nonce + ':' + label + '\n', { requestTimeoutMs: 10000 });
  } finally { await handle.disconnect(); }
}
function fileStatObservation(stdout) {
  const line = stdout.endsWith('\n') ? stdout.slice(0, -1) : stdout;
  const fields = line.split('\t');
  need(fields.length === 8 && !/[\r\n]/.test(line));
  const [path, kind, size, mode, permissions, owner, group, modified] = fields;
  const type = { 'regular file': 'file', 'regular empty file': 'file', directory: 'dir' }[kind];
  need(type && /^\d+$/.test(size) && /^[0-7]{1,3}$/.test(mode) &&
    /^-?\d+$/.test(modified) && permissions.length === 10 && owner && group);
  return { name: path.slice(path.lastIndexOf('/') + 1), path, type,
    size: Number(size), mode: Number.parseInt(mode, 8), permissions, owner, group,
    modifiedSeconds: Number(modified) };
}
async function fileStats(sandbox, fixture) {
  const observations = [];
  for (const entry of fixture.entries) {
    const result = await sandbox.commands.run(entry.statCommand, { ...options, user: 'user' });
    need(result.exitCode === 0 && result.stderr === '');
    const expected = fileStatObservation(result.stdout);
    const info = await sandbox.files.getInfo(entry.path, { user: 'user', requestTimeoutMs: 10000 });
    for (const key of ['name', 'path', 'type', 'size', 'mode', 'permissions', 'owner', 'group']) {
      need(info[key] === expected[key]);
    }
    need(info.modifiedTime instanceof Date && info.modifiedTime.getTime() / 1000 === expected.modifiedSeconds);
    observations.push(expected);
  }
  return observations;
}
async function fileStatCycle(sandbox, fixture, sdk, existing) {
  if (existing) await fileStats(sandbox, fixture);
  const setup = await sandbox.commands.run(fixture.setupCommand, { ...options, user: 'user' });
  need(setup.exitCode === 0 && setup.stderr === '');
  const before = await fileStats(sandbox, fixture);
  const changed = await sandbox.commands.run(fixture.changeCommand, { ...options, user: 'user' });
  need(changed.exitCode === 0 && changed.stderr === '');
  const after = await fileStats(sandbox, fixture);
  need(['size', 'mode', 'permissions', 'modifiedSeconds'].every(key => before[0][key] !== after[0][key]));
  try {
    await sandbox.files.getInfo(fixture.missingPath, { user: 'user', requestTimeoutMs: 10000 });
  } catch (error) {
    need(error instanceof sdk.FileNotFoundError);
    return;
  }
  throw new Error('negative_stat_operation_succeeded');
}
function lifecycleEntry(info, expected) {
  for (const key of ['name', 'path', 'type', 'size', 'mode', 'permissions', 'owner', 'group']) {
    need(info[key] === expected[key]);
  }
  need(info.modifiedTime instanceof Date &&
    Math.floor(info.modifiedTime.getTime() / 1000) === expected.modifiedSeconds);
}
async function fileLifecycleCycle(sandbox, fixture, sdk) {
  const opts = { user: 'user', requestTimeoutMs: 10000 };
  const command = async source => {
    const result = await sandbox.commands.run(source, { ...options, user: 'user' });
    need(result.exitCode === 0 && result.stderr === '');
    return result.stdout;
  };
  const snapshot = () => command(fixture.snapshotCommand);
  const members = value => new Set(value.trimEnd().split('\n').map(line => line.split('\t')[1])
    .filter(path => path !== '.').map(path => fixture.root + '/' + path));
  const sameMembers = (actual, expected) => need(actual.size === expected.length && expected.every(path => actual.has(path)));
  const treeChange = (before, after, source, destination = null) => {
    source = source.slice(fixture.root.length + 1);
    if (destination !== null) destination = destination.slice(fixture.root.length + 1);
    const expected = new Set();
    for (const line of before.trimEnd().split('\n')) {
      const fields = line.split('\t');
      if (fields[1] === source || fields[1].startsWith(source + '/')) {
        if (destination === null) continue;
        fields[1] = destination + fields[1].slice(source.length);
      }
      expected.add(fields.join('\t'));
    }
    sameMembers(new Set(after.trimEnd().split('\n')), [...expected]);
  };
  const read = async path => Buffer.from(await sandbox.files.read(path, { ...opts, format: 'bytes' }));
  const preserved = async () => {
    need((await read(fixture.sentinel)).equals(Buffer.from('sentinel')));
    need((await read(fixture.collision)).equals(Buffer.from('collision')));
  };
  const rejected = async (operation, errorType) => {
    const before = await snapshot();
    let denied = false;
    try { await operation(); } catch (error) { need(error instanceof errorType); denied = true; }
    need(denied && await snapshot() === before);
    await preserved();
  };
  await command(fixture.setupCommand);
  const initial = await snapshot();
  need(await sandbox.files.makeDir(fixture.directory, opts) === true);
  const created = await snapshot();
  treeChange(created, initial, fixture.directory);
  need(await sandbox.files.makeDir(fixture.directory, opts) === false);
  need(await snapshot() === created);
  need((await sandbox.files.list(fixture.directory, opts)).length === 0);
  need(/^D\t\.\t[0-7]+\n$/.test(await command(fixture.directorySnapshotCommand)));
  await rejected(() => sandbox.files.makeDir(fixture.collision, opts), sdk.InvalidArgumentError);
  await rejected(() => sandbox.files.list(fixture.collision, opts), sdk.InvalidArgumentError);
  await command(fixture.populateCommand);
  const observed = new Map();
  for (const item of fixture.entries) observed.set(item.path, fileStatObservation(await command(item.statCommand)));
  const tree = await snapshot();
  sameMembers(members(tree), ['directory', 'sentinel', 'collision', 'binary', 'empty', 'child', 'grandchild'].map(key => fixture[key]));
  for (const listOpts of [opts, { ...opts, depth: 1 }]) {
    const entries = await sandbox.files.list(fixture.directory, listOpts);
    need(entries.length === observed.size && new Set(entries.map(info => info.path)).size === entries.length);
    for (const info of entries) { need(observed.has(info.path)); lifecycleEntry(info, observed.get(info.path)); }
  }
  need((await read(fixture.binary)).equals(Buffer.from([0, 97, 255])));
  need((await read(fixture.empty)).length === 0 && (await read(fixture.grandchild)).equals(Buffer.from('tiny')));
  let before = await snapshot();
  need(before === tree);
  const moved = await sandbox.files.rename(fixture.binary, fixture.moved, opts);
  lifecycleEntry(moved, fileStatObservation(await command(fixture.movedStatCommand)));
  let after = await snapshot();
  treeChange(before, after, fixture.binary, fixture.moved);
  let paths = members(after);
  need(!paths.has(fixture.binary) && paths.has(fixture.moved) && (await read(fixture.moved)).equals(Buffer.from([0, 97, 255])));
  await preserved();
  before = await snapshot();
  const directory = await sandbox.files.rename(fixture.child, fixture.movedDirectory, opts);
  lifecycleEntry(directory, fileStatObservation(await command(fixture.movedDirectoryStatCommand)));
  after = await snapshot();
  treeChange(before, after, fixture.child, fixture.movedDirectory);
  paths = members(after);
  need(!paths.has(fixture.child) && !paths.has(fixture.grandchild) && paths.has(fixture.movedDirectory));
  need((await read(fixture.movedDirectory + '/hidden')).equals(Buffer.from('tiny')));
  await preserved();
  await rejected(() => sandbox.files.rename(fixture.missing, fixture.missingDestination, opts), sdk.FileNotFoundError);
  for (const path of [fixture.moved, fixture.movedDirectory]) {
    before = await snapshot();
    await sandbox.files.remove(path, opts);
    after = await snapshot();
    treeChange(before, after, path);
    paths = members(after);
    need(!paths.has(path) && ![...paths].some(value => value.startsWith(path + '/')));
    await preserved();
  }
  before = await snapshot();
  await sandbox.files.remove(fixture.movedDirectory, opts);
  need(await snapshot() === before);
  before = await snapshot();
  await sandbox.files.remove(fixture.directory, opts);
  treeChange(before, await snapshot(), fixture.directory);
  sameMembers(members(await snapshot()), [fixture.sentinel, fixture.collision]);
  await preserved();
}

let failureRequest;
async function run() {
  need(process.versions.node === '22.23.3');
  const packageInfo = JSON.parse(await readFile(new URL('../sdk/node_modules/e2b/package.json', import.meta.url), 'utf8'));
  need(packageInfo.version === '2.55.0');
  const sdk = await import('../sdk/node_modules/e2b/dist/index.js');
  if (process.argv.length === 3 && process.argv[2] === '--preflight') return;
  need(process.argv.length === 4 && process.argv[2] === '--input');
  const request = await privateJSON(process.argv[3]);
  failureRequest = request;
  const { fixture, payload, action } = request;
  need(['create', 'visit', 'confirm'].includes(action));
  need(typeof fixture.watchObserver?.envdSHA256 === 'string'
    && /^[0-9a-f]{64}$/.test(fixture.watchObserver.envdSHA256)
    && typeof payload.watchFixture?.observerCommand === 'string');
  const client = new sdk.E2B({ apiUrl: fixture.apiUrl, sandboxUrl: fixture.sandboxUrl,
    apiKey: fixture.apiKey, debug: false, retries: 0, requestTimeoutMs: 10000 }).Sandbox;
  let sandbox;
  let custody;
  if (action === 'create') {
    custody = { version: 1, operationID: request.operationID, create: 'dispatched_unknown' };
    // Independent custody outlives parent timeout, child exit, or result publication failure.
    await save(request.custody, custody, true);
    sandbox = await client.create(fixture.templateID, { timeoutMs: payload.timeoutMs,
      metadata: payload.metadata, retries: 0, requestTimeoutMs: 10000 });
    custody.sandboxID = sandbox.sandboxId;
    custody.create = 'accepted';
    await save(request.custody, custody);
    const original = view(await sandbox.getInfo({ requestTimeoutMs: 10000 }));
    need(original.sandboxID === custody.sandboxID);
    need(JSON.stringify(Object.entries(original.metadata).sort()) === JSON.stringify(Object.entries(payload.metadata).sort()));
    // Start's timeout is an envd process deadline, not just an attachment wait.
    // Keep this persistent fixture bounded by the original sandbox grant.
    const processHandle = await sandbox.commands.run(payload.setupCommand, {
      ...options, timeoutMs: payload.timeoutMs, user: 'user', background: true, stdin: true
    });
    await processHandle.disconnect();
    const actualIdentity = await identity(sandbox, payload);
    need(actualIdentity.pid === processHandle.pid);
    await sendState(sandbox, actualIdentity, 'javascript-origin');
    await checkState(sandbox, payload, actualIdentity, ['javascript-origin']);
    const bytes = Buffer.from(await sandbox.files.read(payload.root + '/bytes', { format: 'bytes', requestTimeoutMs: 10000 }));
    need(bytes.length === 768 && bytes.subarray(512).equals(Buffer.from(Array.from({ length: 256 }, (_, i) => i))));
    await exactExit(sandbox, sdk);
    await fileStatCycle(sandbox, payload.fileStat, sdk, false);
    await fileLifecycleCycle(sandbox, payload.fileLifecycle, sdk);
    const watchProof = await watchCycles(sandbox, fixture, payload);
    await save(request.result, { ok: true, identity: actualIdentity, bytes: bytes.toString('base64'), originalInfo: original, watchProof }, true);
    return;
  }
  // Public connect receives no timeout/onResume options; the released wire body is {}.
  sandbox = await client.connect(payload.sandboxID, { requestTimeoutMs: 10000 });
  need(sandbox.sandboxId === payload.sandboxID);
  sameInfo(view(await sandbox.getInfo({ requestTimeoutMs: 10000 })), payload.originalInfo);
  const actualIdentity = await identity(sandbox, payload);
  const expectedBytes = Buffer.from(payload.bytes, 'base64');
  const bytes = Buffer.from(await sandbox.files.read(payload.root + '/bytes', { format: 'bytes', requestTimeoutMs: 10000 }));
  need(bytes.equals(expectedBytes));
  await exactExit(sandbox, sdk);
  await fileStatCycle(sandbox, payload.fileStat, sdk, true);
  await fileLifecycleCycle(sandbox, payload.fileLifecycle, sdk);
  const watchProof = action === 'visit' ? await watchCycles(sandbox, fixture, payload) : undefined;
  if (action === 'visit') {
    const changed = Buffer.concat([bytes, Buffer.from([0]), Buffer.from('javascript'), Buffer.from([255])]);
    // ArrayBuffer is the released public binary write type (not Uint8Array).
    await sandbox.files.write(payload.root + '/bytes', changed.buffer.slice(changed.byteOffset, changed.byteOffset + changed.byteLength), { requestTimeoutMs: 10000 });
    const readback = Buffer.from(await sandbox.files.read(payload.root + '/bytes', { format: 'bytes', requestTimeoutMs: 10000 }));
    need(readback.equals(changed));
    await sendState(sandbox, actualIdentity, 'javascript');
  }
  const state = await sandbox.commands.run(payload.stateCommand, options);
  need(state.exitCode === 0 && state.stderr === '');
  sameInfo(view(await sandbox.getInfo({ requestTimeoutMs: 10000 })), payload.originalInfo);
  await save(request.result, { ok: true, identity: actualIdentity, watchProof }, true);
}
let failed = false;
const failures = [];
try { await run(); } catch (error) {
  failed = true;
  failures.push({ phase: 'operation', name: error?.name, message: error?.message, stack: error?.stack });
}
try { await closeSDKTransports(); } catch (error) {
  failed = true;
  failures.push({ phase: 'transport_close', name: error?.name, message: error?.message, stack: error?.stack });
}
if (failureRequest && failures.length) {
  try {
    await save(failureRequest.result + '.failure.private.json', { failures }, true);
  } catch { /* Original VM custody is separate and must survive evidence failure. */ }
}
process.exitCode = failed ? 1 : 0;
