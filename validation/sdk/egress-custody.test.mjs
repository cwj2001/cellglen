import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as contract from './egress-contract.mjs';
import { mkdtemp, writeFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:https';
import { spawn, spawnSync } from 'node:child_process';
import { CommandExitError } from 'e2b';
import { executeGuestProbe, ProbeFailure } from './egress-probe.mjs';
import { randomBytes } from 'node:crypto';

test('BusyBox SIGTERM timeout is unreachable, unsupported commands and syntax fail', () => {
  for (const status of [20, 21, 22, 124, 143]) assert.equal(contract.probeExitOutcome(status), 'unreachable');
  assert.equal(contract.probeExitOutcome(0), 'echo');
  for (const status of [-1, 1, 2, 23, 126, 127, 137, undefined]) assert.throws(() => contract.probeExitOutcome(status));
});

test('generated outer shell waits for a real SIGTERM child and preserves its SDK exit result', async () => {
  const child = spawnSync('/bin/bash', ['-c', contract.waitStatusCommand('/bin/bash', ['-c', 'kill -TERM "$$"'])], { encoding: 'utf8' });
  assert.equal(child.signal, null, 'outer shell must exit normally, not become the signalled child');
  assert.equal(child.status, 143, 'actual SIGTERM wait status, not a fabricated timeout result');
  const saved = [];
  const result = await executeGuestProbe({
    run: async () => { throw new CommandExitError({ exitCode: child.status, stdout: child.stdout, stderr: child.stderr }); },
    persist: async receipt => { saved.push(receipt); },
  });
  assert.equal(result.outcome, 'unreachable');
  assert.equal(saved[0].exitCode, 143);
});

test('outer wait-status capture preserves normal nonce output and all genuine failures', () => {
  const nonce = randomBytes(24).toString('hex');
  const success = spawnSync('/bin/bash', ['-c', contract.waitStatusCommand('/bin/bash', ['-c', 'printf "%s\\n" "$1"', 'fixed-fixture', nonce])], { encoding: 'utf8' });
  assert.equal(success.status, 0);
  assert.equal(success.stdout, `${nonce}\n`);
  for (const status of [20, 21, 22, 23, 126, 127]) {
    const failure = spawnSync('/bin/bash', ['-c', contract.waitStatusCommand('/bin/bash', ['-c', `exit ${status}`])], { encoding: 'utf8' });
    assert.equal(failure.signal, null);
    assert.equal(failure.status, status);
  }
  const unsupported = spawnSync('/bin/bash', ['-c', contract.waitStatusCommand('/nonexistent-egress-fixture-executable', [])], { encoding: 'utf8' });
  assert.equal(unsupported.status, 127);
});

test('real pinned CommandExitError getters survive catch before probe classification', async () => {
  const original = { exitCode: 143, stdout: 'synthetic-original-output\n', stderr: 'synthetic-private-error\n' };
  const error = new CommandExitError(original);
  assert.equal(error.exitCode, 143);
  assert.equal(error.stdout, original.stdout);
  assert.equal(error.stderr, original.stderr);
  const saved = [];
  const probe = await executeGuestProbe({ run: async () => { throw error; }, persist: async receipt => { saved.push(structuredClone(receipt)); } });
  assert.equal(probe.outcome, 'unreachable');
  assert.equal(saved.length, 1);
  assert.equal(saved[0].exitCode, 143);
  assert.equal(saved[0].stdout.prefix, original.stdout);
  assert.equal(saved[0].stderr.prefix, original.stderr);
  assert.equal(probe.result.stdout, original.stdout);
  assert.equal(probe.result.stderr, original.stderr);
  assert(!JSON.stringify(probe.observed).includes('synthetic-private-error'));
  assert(!JSON.stringify(probe.observed).includes('synthetic-original-output'));
  assert.equal(probe.observed.stderr.bytes, Buffer.byteLength(original.stderr));
});

test('unaccepted real SDK exit is persisted before redacted failure, never broadened to denial', async () => {
  const saved = [];
  await assert.rejects(executeGuestProbe({
    run: async () => { throw new CommandExitError({ exitCode: 1, stdout: 'original-stdout', stderr: 'private-stderr'.repeat(1000) }); },
    persist: async receipt => { saved.push(structuredClone(receipt)); },
  }), error => {
    assert(error instanceof ProbeFailure);
    assert.equal(saved.length, 1, 'receipt must precede classification failure');
    assert.equal(saved[0].exitCode, 1);
    assert.equal(saved[0].stdout.prefix, 'original-stdout');
    assert.equal(saved[0].stderr.truncated, true);
    assert.equal(Buffer.byteLength(saved[0].stderr.prefix), 4096);
    assert.equal(error.observed.exitCode, 1);
    assert.equal(error.observed.errorType, 'CommandExitError');
    assert.equal(error.observed.stderr.bytes, 14000);
    assert.match(error.observed.stderr.sha256, /^[a-f0-9]{64}$/);
    assert(!JSON.stringify(error.observed).includes('private-stderr'));
    return true;
  });
});

test('lost actual SDK create response cannot replay an empty original state', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'egress-custody-'));
  let server;
  try {
    const key = join(dir, 'key.pem'), cert = join(dir, 'cert.pem');
    const generated = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'], { encoding: 'utf8' });
    assert.equal(generated.status, 0, 'local fixture certificate generation');
    let sends = 0, deletes = 0;
    server = createServer({ key: await readFile(key), cert: await readFile(cert) }, (request, response) => {
      if (request.method === 'POST' && request.url === '/v2/sandboxes') { sends++; request.socket.destroy(); return; }
      if (request.method === 'DELETE') deletes++;
      response.setHeader('Content-Type', 'application/json'); response.end('[]');
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const origin = `https://127.0.0.1:${server.address().port}`;
    const binding = id => ({ id, readiness: { path: '/dataset/.cellglen-readiness', sha256: 'a'.repeat(64), bytes: 1, present: true }, ...Object.fromEntries(['payload', 'recoveryPayload', 'rotationPayload', 'outagePayload'].map(name => [name, { path: `/dataset/${name}`, sha256: 'a'.repeat(64) }])) });
    const input = join(dir, 'input.json'), state = join(dir, 'state.json');
    await writeFile(input, JSON.stringify({ apiUrl: origin, sandboxUrl: origin, apiKey: 'synthetic-local-fixture', requestTimeoutMs: 1000, defaultStorageBindingID: 'a', storageBindings: [binding('a'), binding('b')], egressQualification: { destinationIPv4: '198.18.0.2', allowedPort: 9000, deniedPort: 9001, dnsName: 'echo.fixture.example', expectedAnswer: '198.18.0.2', probeTimeoutMs: 500, auditTimeoutMs: 1000, auditMaxPages: 2, auditMaxBytes: 4096 } }), { mode: 0o600 });
    const sdkURL = import.meta.resolve('e2b');
    const preload = `data:text/javascript,${encodeURIComponent(`import {registerHooks} from 'node:module';registerHooks({resolve(s,c,n){return s==='e2b'?{url:${JSON.stringify(sdkURL)},shortCircuit:true}:n(s,c)}});`)}`;
    const invoke = mode => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['--import', preload, new URL('./acceptance.mjs', import.meta.url).pathname, '--input', input, '--state', state, '--mode', mode], { env: { ...process.env, NODE_EXTRA_CA_CERTS: cert }, stdio: ['ignore', 'pipe', 'pipe'] });
      let stdout = '', stderr = '';
      child.stdout.on('data', chunk => { stdout += chunk; }); child.stderr.on('data', chunk => { stderr += chunk; });
      child.on('error', reject); child.on('close', code => { try { resolve({ code, data: JSON.parse(stdout), stderr }); } catch (error) { reject(error); } });
    });
    const first = await invoke('snapshot-egress');
    assert.equal(first.code, 1);
    assert.equal(sends, 1, 'actual first SDK create reached local TLS server once');
    const second = await invoke('snapshot-egress');
    assert.equal(second.code, 1);
    assert.equal(sends, 1, 'same original state must never send another create');
    const retained = JSON.parse(await readFile(state, 'utf8'));
    assert.equal(retained.egressAttempt.disposition, 'unknown_until_owned_receipt');
    assert.deepEqual(retained.instances, []);
    assert.deepEqual(retained.snapshots, []);
    assert.equal(deletes, 0, 'unknown SID is never discovered/adopted/deleted');
    const cleanup = await invoke('cleanup');
    assert.equal(cleanup.code, 0);
    assert.equal(sends, 1);
    assert.equal(deletes, 0);
  } finally {
    if (server) await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});
