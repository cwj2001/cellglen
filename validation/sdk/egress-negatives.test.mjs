/* Offline selection/status assertions over the actual retained consumer loop;
 * no SDK, HTTP, placement or native effect is performed. */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { validCreateEgressShape, validEffectiveEgressShape } from '../core-evidence.mjs';

const source = await readFile(new URL('./acceptance.mjs', import.meta.url), 'utf8');
const before = source.indexOf('  const before = rows.map(row => row.sandboxId).sort();');
const start = source.indexOf('  for (const extra of [', before);
const end = source.indexOf('  check(JSON.stringify(before)', start);
assert(before >= 0 && start > before && end > start, 'retained negative-create loop not found');
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const negatives = new AsyncFunction('config', 'expectStatus', source.slice(start, end));

test('N1 consumer negatives reject unsupported syntax, not valid node-bounded selectors', async () => {
  const requests = [];
  await negatives({ templateID: 'offline' }, async (method, path, body, statuses, label) => {
    requests.push({ method, path, body, statuses, label });
  });
  for (const request of requests) {
    assert.equal(request.method, 'POST');
    assert.equal(request.path, '/v2/sandboxes');
    assert.equal(request.body.templateID, 'offline');
    assert.equal(Object.hasOwn(request.body, 'allow_internet_access'), false,
      'valid Internet baseline must not be asserted unsupported');
  }
  const networks = requests.filter(request => request.body.network);
  assert.deepEqual(networks.map(request => request.body.network), [
    { allowOut: ['*.com'] },
    { allowPublicTraffic: true },
    { egressProxy: {} },
    { allowOut: ['203.0.113.0/33'] },
  ]);
  for (const request of networks) assert.deepEqual(request.statuses, [400]);
  assert.deepEqual(requests.filter(request => !request.body.network).map(request => {
    const { templateID, ...extra } = request.body;
    return extra;
  }), [
    { cpuCount: 64 }, { memoryMB: 65536 }, { diskSizeMB: 102400 },
    { resources: { cpu: 64, memoryMB: 65536 } },
    { storageBindingID: 'unconfigured-synthetic-binding' },
  ]);
});

test('shared consumer shapes retain both boolean assertions for server authorization', () => {
  for (const allowPublicTraffic of [false, true]) {
    assert.equal(validCreateEgressShape({ network: { allowPublicTraffic, allowOut: ['198.18.47.2'] } }), true);
  }
  for (const allowPublicTraffic of [null, 0, 'false', [], {}]) {
    assert.equal(validCreateEgressShape({ network: { allowPublicTraffic } }), false);
  }
  assert.equal(validCreateEgressShape({ network: { AllowPublicTraffic: false } }), false);
  assert.equal(validCreateEgressShape({ network: { allowPublicTraffic: false, egressProxy: {} } }), false);
  assert.equal(validCreateEgressShape({ egress: { mode: 'allowlist', domains: [{ domain: 'api.example.com', protocol: 'tcp', ports: [[443, 443]] }] } }), true);
  assert.equal(validEffectiveEgressShape({ version: 1, digest: 'a'.repeat(64), effective: [], dns: [], ipv6: false }), true);
  assert.equal(validEffectiveEgressShape({
    version: 1,
    digest: 'a'.repeat(64),
    effective: [],
    dns: [{ cidr: '192.0.2.53/32', protocol: 'udp', ports: [[53, 53]] }],
    ipv6: false,
    domains: [{ domain: '*.example.com', protocol: 'tcp', ports: [[443, 443]] }],
    domainDeny: ['blocked.example.com'],
  }), true);
  assert.equal(validEffectiveEgressShape({ version: 1, digest: 'a'.repeat(64), effective: [], dns: [], ipv6: false, domainDeny: ['blocked.example.com'] }), false);
  assert.equal(validEffectiveEgressShape({ version: 1, digest: 'a'.repeat(64), effective: [], dns: [], ipv6: false, domainProtectedAllow: [] }), false);
});
