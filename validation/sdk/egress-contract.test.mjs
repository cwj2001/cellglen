import assert from 'node:assert/strict';
import { test } from 'node:test';
import { qualification, effectiveView, auditMatch, auditEvidence, probeScript, dnsAnswer } from './egress-contract.mjs';
import { spawnSync } from 'node:child_process';
const profile = { destinationIPv4: '198.18.0.2', allowedPort: 9000, deniedPort: 9001, dnsName: 'echo.fixture.example', expectedAnswer: '198.18.0.2', probeTimeoutMs: 500, auditTimeoutMs: 1000, auditMaxPages: 2, auditMaxBytes: 4096 };
const view = { version: 1, digest: 'a'.repeat(64), effective: [], dns: [], ipv6: false };
const row = { sandboxID: 'owned', policyDigest: view.digest, packet: { destinationIP: profile.destinationIPv4, ports: { destination: 9001 }, protocol: 'tcp' }, verdict: 'deny' };
test('exact profile rejects absent input, selectors and uncertain bounds before effects', () => {
  assert.deepEqual(qualification(profile), profile);
  for (const value of [undefined, {}, { ...profile, extra: true }, { ...profile, destinationIPv4: 'example.com' }, { ...profile, deniedPort: 9003 }, { ...profile, probeTimeoutMs: Infinity }, { ...profile, auditMaxPages: 1.1 }, { ...profile, dnsName: "x';false" }, { ...profile, allowPublicTraffic: true }]) assert.throws(() => qualification(value));
  assert.throws(() => probeScript(profile, 22, 'tcp'));
  assert.throws(() => probeScript(profile, 9000, 'icmp'));
});
test('raw captured policy rejects changed restore digest and unsupported shape', () => {
  assert.deepEqual(effectiveView(view, view), view);
  assert.throws(() => effectiveView({ ...view, digest: 'b'.repeat(64) }, view));
  assert.throws(() => effectiveView({ ...view, ipv6: 'false' }));
});
test('audit attribution requires exact SID, digest, tuple and verdict', () => {
  const match = v => auditMatch(v, 'owned', view.digest, profile.destinationIPv4, 9001, 'tcp', 'deny');
  assert.equal(match(row), true);
  for (const patch of [{ sandboxID: 'peer' }, { policyDigest: 'b'.repeat(64) }, { verdict: 'allow' }, { packet: {} }]) assert.equal(match({ ...row, ...patch }), false);
});
test('bounded authenticated page consumption preserves loss and truncation, rejects wrong SID/verdict', async () => {
  const run = (records, nextCursor) => auditEvidence({ profile, sid: 'owned', digest: view.digest, expected: [{ port: 9001, protocol: 'tcp', verdict: 'deny' }], request: async () => ({ status: 200, bytes: 300, data: { version: 1, records, nextCursor, gap: true, lostCountKnown: false, counters: { persistenceAvailable: false } } }) });
  const result = await run([row], 'more');
  assert.equal(result.truncated, true);
  assert.equal(result.health[0].lostCountKnown, false);
  await assert.rejects(run([{ ...row, sandboxID: 'peer' }]));
  await assert.rejects(run([{ ...row, verdict: 'allow' }]));
  await assert.rejects(run([], 'same'));
});
test('shell probes parse without executing guest/network effects', () => {
  for (const protocol of ['tcp', 'udp']) for (const dns of [false, true]) {
    const result = spawnSync('/bin/bash', ['-n'], { input: probeScript(profile, profile.allowedPort, protocol, dns), encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
  }
});
test('system DNS answer parsing excludes resolver address and rejects wrong answers', () => {
  assert.equal(dnsAnswer('Server: 192.0.2.53\nAddress: 192.0.2.53#53\n\nName: echo.fixture.example\nAddress: 198.18.0.2\n', profile), true);
  assert.equal(dnsAnswer('Name: echo.fixture.example\nAddress 1: 198.18.0.2 echo.fixture.example\n', profile), true);
  for (const text of ['Server: 198.18.0.2\nAddress: 198.18.0.2\n', 'Name: other.example\nAddress: 198.18.0.2\n', 'Name: echo.fixture.example\nAddress: 192.0.2.1\n', 'Name: echo.fixture.example\nAddress: 198.18.0.2\nAddress: 192.0.2.1\n']) assert.throws(() => dnsAnswer(text, profile));
});
