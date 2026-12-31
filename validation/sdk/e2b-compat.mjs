import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { assertBrokerEcho, assertSubstitutionEcho } from './broker-echo.mjs'

const apiUrl = process.env.CELLGLEN_API_URL
const sandboxUrl = process.env.CELLGLEN_SANDBOX_URL || apiUrl
const apiKey = process.env.CELLGLEN_API_KEY
const template = process.env.CELLGLEN_TEMPLATE || 'base'
const testHttpsHost = process.env.CELLGLEN_TEST_HTTPS_HOST || ''
const testHttpsEchoUrl = process.env.CELLGLEN_TEST_HTTPS_ECHO_URL || ''
const runSubstitution = template === 'python' && /^[a-z0-9-]+\.mock\.test$/.test(testHttpsHost) && Boolean(testHttpsEchoUrl)

if (!runSubstitution) {
  logStep('Tier-2 substitution: SKIPPED (requires CELLGLEN_TEMPLATE=python, CELLGLEN_TEST_HTTPS_HOST=<name>.mock.test and CELLGLEN_TEST_HTTPS_ECHO_URL)')
  if (process.env.CELLGLEN_REQUIRE_SUBSTITUTION_ACCEPTANCE === '1') {
    console.error('CELLGLEN_REQUIRE_SUBSTITUTION_ACCEPTANCE=1 forbids skipping the Tier-2 scenario')
    process.exit(2)
  }
}

if (!apiUrl || !apiKey) {
  console.error('CELLGLEN_API_URL and CELLGLEN_API_KEY are required')
  process.exit(2)
}

const { E2B, Secret, Template } = await import('e2b')
const client = new E2B({ apiUrl, sandboxUrl, apiKey, retries: 0 })
const apiOpts = { apiUrl, sandboxUrl, apiKey, retries: 0 }
const sandboxesToKill = new Set()
const snapshotsToDelete = new Set()
const secretsToDestroy = new Set()

function logStep(name) {
  console.log(`[e2b-compat] ${name}`)
}

// Run against the local mock-infra HTTPS fixture on a Python KVM template.
// The guest retains one placeholder in one process across both network PUTs.
// No actual credential is interpolated into its command or environment.
async function exerciseSubstitutionRotation(sandbox, secretName) {
  const policy = {
    allowOut: [testHttpsHost],
    rules: { [testHttpsHost]: [{
      match: { methods: ['POST'], pathPrefixes: ['/substitution/'] },
      transform: { substitutions: [{
        placeholder: 'cg_fixture_token', envVar: 'FIXTURE_TOKEN', value: Secret.fill(secretName),
        surfaces: ['header', 'query', 'path', 'body'], headerNames: ['X-CellGlen-Token'], queryParams: ['token'],
      }] },
    }] },
  }
  async function rotate() {
    const secret = `${randomBytes(16).toString('hex')} +"&<>=?#%`
    await Secret.update(secretName, secret, apiOpts)
    const res = await fetch(`${apiUrl}/sandboxes/${sandbox.sandboxId}/network`, {
      method: 'PUT', redirect: 'error', signal: AbortSignal.timeout(15_000),
      headers: { 'X-API-KEY': apiKey, 'Content-Type': 'application/json' }, body: JSON.stringify(policy),
    })
    assert.equal(res.status, 204, 'substitution policy refused')
    return secret
  }
  const initial = await rotate()
  const program = `import http.client, json, os, ssl, sys
token = os.environ["FIXTURE_TOKEN"]
assert token == "cg_fixture_token"
trust = ssl.create_default_context()
for turn in range(2):
    conn = http.client.HTTPSConnection("${testHttpsHost}", timeout=10, context=trust)
    payload = json.dumps({"token": token}, separators=(",", ":"))
    for media, body in [("json", payload), ("x-www-form-urlencoded", "token=" + token)]:
        conn.request("POST", "/substitution/" + token + "?token=" + token, body,
                     {"Content-Type": "application/" + media, "X-CellGlen-Token": token})
        response = conn.getresponse()
        assert response.status == 200
        print(response.read().decode(), end="", flush=True)
    conn.close()
    if turn == 0:
        print("RECONNECT", flush=True)
        assert sys.stdin.readline().strip() == "rotate"`
  const ready = Promise.withResolvers()
  let stdout = ''
  const handle = await sandbox.commands.run(`exec python3 -c '${program}'`, {
    background: true, stdin: true, timeoutMs: 60_000,
    onStdout: data => {
      stdout += data
      if (stdout.includes('RECONNECT\n')) ready.resolve()
    },
  })
  const done = handle.wait().then(result => result.exitCode === 0, () => false)
  await Promise.race([ready.promise, done.then(() => { throw new Error('guest exited before rotation') })])
  const rotated = await rotate()
  await sandbox.commands.sendStdin(handle.pid, 'rotate\n', { requestTimeoutMs: 10_000 })
  assert.ok(await done, 'guest did not reconnect after rotation')
  const [before, after] = stdout.split('RECONNECT\n')
  assertSubstitutionEcho(before, initial)
  assertSubstitutionEcho(after, rotated)
}

try {
  // 1. Template.exists() & GET /v2/templates
  logStep('1. Template.exists() and GET /v2/templates')
  assert.equal(await Template.exists(template, apiOpts), true, `expected template ${template} to exist`)
  assert.equal(await Template.exists('nonexistent-tpl-xyz', apiOpts), false, 'expected nonexistent template to return false')

  // 2. Sandbox.create, isRunning(), getInfo(), getMetrics()
  logStep('2. Sandbox.create, isRunning(), getInfo(), getMetrics()')
  const sbx = await client.Sandbox.create(template, { timeoutMs: 180_000, retries: 0 })
  sandboxesToKill.add(sbx.sandboxId)

  assert.equal(await sbx.isRunning(), true, 'running sandbox must report isRunning() === true')
  const info = await sbx.getInfo()
  assert.equal(info.sandboxId, sbx.sandboxId)
  assert.equal(info.state, 'running')

  const metrics = await sbx.getMetrics()
  assert.ok(Array.isArray(metrics) && metrics.length >= 1, 'expected at least 1 metric sample')
  assert.ok(metrics[0].cpuCount >= 1 && metrics[0].memTotal > 0, `invalid metric sample: ${JSON.stringify(metrics[0])}`)

  // Write marker file before pause/snapshot/fork
  const marker = `marker-${randomBytes(6).toString('hex')}`
  await sbx.files.write('/tmp/e2b-compat-marker.txt', marker)

  // 3. E2B pause() -> isRunning() === false -> connect() auto-resume
  logStep('3. pause() -> isRunning()===false -> connect() auto-resume')
  const paused = await sbx.pause()
  assert.equal(paused, true, 'expected pause() to return true')
  assert.equal(await sbx.pause(), false, 'second pause() should return false (already paused)')
  assert.equal(await sbx.isRunning(), false, 'paused sandbox must report isRunning() === false')

  const resumed = await client.Sandbox.connect(sbx.sandboxId, { retries: 0 })
  assert.equal(await resumed.isRunning(), true, 'auto-resumed sandbox must report isRunning() === true')
  assert.equal(await resumed.files.read('/tmp/e2b-compat-marker.txt'), marker, 'paused memory/fs state must survive connect() auto-resume')

  // 4. createSnapshot -> listSnapshots -> Sandbox.create(snap) -> fork(2) -> deleteSnapshot
  logStep('4. createSnapshot, listSnapshots, create(snapshotId), fork(2), deleteSnapshot')
  const snap = await resumed.createSnapshot()
  assert.ok(snap.snapshotId, 'snapshotId must be non-empty')
  snapshotsToDelete.add(snap.snapshotId)

  const snapList = await client.Sandbox.listSnapshots({ sandboxId: resumed.sandboxId }).nextItems()
  assert.ok(snapList.some((s) => s.snapshotId === snap.snapshotId), 'listSnapshots must contain created snapshot')

  const fromSnap = await client.Sandbox.create(snap.snapshotId, { timeoutMs: 120_000, retries: 0 })
  sandboxesToKill.add(fromSnap.sandboxId)
  assert.notEqual(fromSnap.sandboxId, resumed.sandboxId)
  assert.equal(await fromSnap.files.read('/tmp/e2b-compat-marker.txt'), marker, 'snapshot boot must preserve marker')

  const forks = await resumed.fork({ count: 2, timeoutMs: 120_000 })
  assert.equal(forks.length, 2, 'fork({count:2}) must return 2 results')
  for (const fr of forks) {
    assert.ok(!(fr instanceof Error), `fork clone failed: ${fr instanceof Error ? fr.message : fr}`)
    assert.ok(fr && fr.sandboxId, `fork clone missing sandboxId: ${JSON.stringify(fr)}`)
    sandboxesToKill.add(fr.sandboxId)
    assert.equal(await fr.files.read('/tmp/e2b-compat-marker.txt'), marker, 'fork clone must preserve marker')
  }

  assert.equal(await client.Sandbox.deleteSnapshot(snap.snapshotId), true)
  snapshotsToDelete.delete(snap.snapshotId)

  // 5. Write-only Secret CRUD (create, getInfo, list, update, exists, destroy)
  logStep('5. Secret.create / getInfo / list / update / exists / destroy')
  const secretName = `e2b-compat-${randomBytes(4).toString('hex')}`
  const secretVal1 = `cg_secret_v1_${randomBytes(8).toString('hex')}`
  const secretVal2 = `cg_secret_v2_${randomBytes(8).toString('hex')}`

  const createdSec = await Secret.create(secretName, secretVal1, { ...apiOpts, metadata: { suite: 'e2b-compat' } })
  secretsToDestroy.add(secretName)
  assert.ok(createdSec.secretId.startsWith('sec_'))
  assert.equal(createdSec.name, secretName)
  assert.equal(createdSec.version, 1)
  assert.equal(createdSec.metadata.suite, 'e2b-compat')
  assert.ok(!JSON.stringify(createdSec).includes(secretVal1), 'Secret.create must never echo value')

  assert.equal(await Secret.exists(secretName, apiOpts), true)
  const infoSec = await Secret.getInfo(createdSec.secretId, apiOpts)
  assert.equal(infoSec.name, secretName)
  const listedSecs = await Secret.list(apiOpts).nextItems()
  assert.ok(listedSecs.some((s) => s.secretId === createdSec.secretId))

  const updatedSec = await Secret.update(secretName, secretVal2, apiOpts)
  assert.equal(updatedSec.version, 2)
  assert.ok(!JSON.stringify(updatedSec).includes(secretVal2), 'Secret.update must never echo value')

  // 6. Live runtime updateNetwork() & optional live HTTPS header injection
  if (testHttpsHost && testHttpsEchoUrl) {
    logStep(`6. Runtime updateNetwork() + live HTTPS Secret.fill() injection (${testHttpsHost})`)
    // Default deny blocks outbound HTTPS initially.
    const blocked = await resumed.commands.run(
      `curl -fsS --max-time 5 ${JSON.stringify(testHttpsEchoUrl)}`,
      { timeoutMs: 15_000 },
    ).then(() => false, () => true)
    assert.equal(blocked, true, 'default-deny sandbox must block outbound HTTPS before updateNetwork')

    // Dynamically allow host + inject secret header on host boundary!
    await resumed.updateNetwork({
      allowOut: [testHttpsHost],
      rules: {
        [testHttpsHost]: [
          { transform: { headers: { 'X-CellGlen-Injected': `Bearer ${Secret.fill(secretName)}` } } },
        ],
      },
    })

    // Confirm real secret NEVER exists in guest environment.
    const envCheck = await resumed.commands.run('env', { timeoutMs: 10_000 })
    assert.ok(!envCheck.stdout.includes(secretVal2), 'real secret must never appear in guest env')

    // Call upstream HTTPS endpoint using unmodified curl (no auth header from guest).
    const okRes = await resumed.commands.run(
      `curl -fsS --max-time 10 ${JSON.stringify(testHttpsEchoUrl)}`,
      { timeoutMs: 20_000 },
    )
    assert.ok(!okRes.stdout.includes(secretVal2), 'guest received the plaintext secret')
    assertBrokerEcho(okRes.stdout, 'X-CellGlen-Injected', secretVal2)

    if (runSubstitution) {
      logStep('6b. Live four-surface substitution and same-process rotation')
      await exerciseSubstitutionRotation(resumed, secretName)
      logStep('Tier-2 substitution: PASSED')
    }

    // Dynamically revoke egress via updateNetwork({}) -> blocked again!
    await resumed.updateNetwork({})
    const blockedAgain = await resumed.commands.run(
      `curl -fsS --max-time 5 ${JSON.stringify(testHttpsEchoUrl)}`,
      { timeoutMs: 15_000 },
    ).then(() => false, () => true)
    assert.equal(blockedAgain, true, 'updateNetwork({}) must revoke outbound HTTPS immediately')
  } else {
    logStep('6. Runtime updateNetwork() control-plane toggle (no CELLGLEN_TEST_HTTPS_HOST set)')
    await resumed.updateNetwork({ allowOut: ['203.0.113.10/32'] })
    await resumed.updateNetwork({})
  }

  // Destroy secret -> exists() === false
  assert.equal(await Secret.destroy(secretName, apiOpts), true)
  secretsToDestroy.delete(secretName)
  assert.equal(await Secret.exists(secretName, apiOpts), false)

  // 7. Kill sandbox -> isRunning() === false
  logStep('7. kill() -> isRunning() === false')
  await client.Sandbox.kill(resumed.sandboxId)
  sandboxesToKill.delete(resumed.sandboxId)
  assert.equal(await resumed.isRunning(), false, 'killed sandbox must report isRunning() === false')

  logStep(runSubstitution ? 'ALL CHECKS PASSED' : 'OTHER CHECKS PASSED (Tier-2 substitution SKIPPED)')
} finally {
  for (const sid of sandboxesToKill) {
    try { await client.Sandbox.kill(sid) } catch {}
  }
  for (const snapId of snapshotsToDelete) {
    try { await client.Sandbox.deleteSnapshot(snapId) } catch {}
  }
  for (const name of secretsToDestroy) {
    try { await Secret.destroy(name, apiOpts) } catch {}
  }
}
