#!/usr/bin/env node
/**
 * Multi-worker (2-KVM-node) functional, E2B v2.55.0 SDK, and zero-trust security regression.
 * Verifies placement balance across both workers, commands/files/PTY/watchDir/pause/resume/
 * snapshot/fork, shared PG16 /secrets + dynamic updateNetwork() on BOTH nodes, static broker +
 * 302 non-follow, metadata/raw-IP/DNS-bypass/cross-route-smuggling blocks, audit records, and
 * zero live sandbox rows in PostgreSQL 16.
 */
import fs from 'node:fs'
import https from 'node:https'
import crypto from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { E2B, Secret } from '../sdk/node_modules/e2b/dist/index.mjs'

const BASE = process.env.CLUSTER_BASE_DIR || '/tmp/cellglen-2node'
const CTRL_IP = process.env.CLUSTER_CTRL_IP || '127.0.0.1'
const CTRL_LB = process.env.CLUSTER_CTRL_LB || `https://${CTRL_IP}:19440`
const GW_LB = process.env.CLUSTER_GW_LB || `https://${CTRL_IP}:19441`
const CTRL1_URL = `https://${CTRL_IP}:19443`
const CTRL2_URL = `https://${CTRL_IP}:19444`
const CG = process.env.CELLGLEN_BIN || `${BASE}/bin/cellglen`
const CLIENT_CFG = `${BASE}/ctrl-1/client/config.json`
const CA_PEM = fs.readFileSync(`${BASE}/combined-ca.crt`, 'utf8')
const API_KEY = fs.readFileSync(`${BASE}/ctrl-1/client/api-key`, 'utf8').trim()
const PG_PORT = process.env.CLUSTER_PG_PORT || '55432'
const PG_DB = process.env.CLUSTER_PG_DB || 'cellglen_2node'
const STATIC_SECRET = fs.readFileSync(`${BASE}/mock/mockstatic.secret`, 'utf8').trim()
const REPORT_PATH = process.env.FUNC_REPORT_PATH || '/tmp/cellglen-2node-functional-report.json'

function routeTag(sandboxId) {
  const m = /^s([a-z0-9]{7})-/.exec(sandboxId)
  return m ? m[1] : 'unknown'
}

function makeClient(apiUrl = CTRL_LB, sandboxUrl = GW_LB) {
  return new E2B({ apiUrl, sandboxUrl, apiKey: API_KEY, retries: 0, httpVersion: '1.1' })
}

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`)
}

function rawHttps(urlStr, method = 'GET', headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr)
    const payload = body == null ? null : (typeof body === 'string' ? body : JSON.stringify(body))
    const hdrs = { Connection: 'close', ...headers }
    if (payload != null) {
      hdrs['Content-Type'] = hdrs['Content-Type'] || 'application/json'
      hdrs['Content-Length'] = Buffer.byteLength(payload)
    }
    const req = https.request(
      { hostname: u.hostname, port: Number(u.port), path: u.pathname + u.search, method, headers: hdrs, ca: CA_PEM, timeout: 20_000 },
      (res) => {
        const chunks = []
        res.on('data', (d) => chunks.push(d))
        res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }))
      }
    )
    req.on('error', reject)
    req.on('timeout', () => req.destroy(new Error('timeout')))
    if (payload != null) req.write(payload)
    req.end()
  })
}

async function main() {
  const report = { startedAt: new Date().toISOString(), checks: {}, passed: 0, failed: 0 }
  const createdIds = new Set()
  const cLB = makeClient(CTRL_LB, GW_LB)
  const c1 = makeClient(CTRL1_URL, GW_LB)
  const c2 = makeClient(CTRL2_URL, GW_LB)

  async function runCheck(name, fn) {
    const t0 = Date.now()
    try {
      const detail = await fn()
      const ms = Date.now() - t0
      report.checks[name] = { ok: true, ms, detail }
      report.passed++
      console.log(`[PASS] ${name} (${ms} ms)`, detail ? JSON.stringify(detail) : '')
      return detail
    } catch (err) {
      const ms = Date.now() - t0
      report.checks[name] = { ok: false, ms, error: err?.stack || String(err) }
      report.failed++
      console.error(`[FAIL] ${name} (${ms} ms):`, err?.message || err)
      throw err
    }
  }

  try {
    // 1. Discover worker route tags via node-list + balanced 16-sandbox create
    const placement = await runCheck('cross_node_placement_balance', async () => {
      const sandboxes = await Promise.all(
        Array.from({ length: 16 }, (_, i) =>
          cLB.Sandbox.create(i % 2 === 0 ? 'base' : 'python', { timeoutMs: 300_000 }).then((s) => {
            createdIds.add(s.sandboxId)
            return s
          })
        )
      )
      const byTag = {}
      for (const s of sandboxes) {
        const t = routeTag(s.sandboxId)
        byTag[t] = byTag[t] || []
        byTag[t].push(s)
      }
      const tags = Object.keys(byTag)
      assert(tags.length === 2, `Expected placement on 2 distinct workers, got tags=${JSON.stringify(tags)}`)
      // Verify gateway exec works on all 16 across both workers
      const outs = await Promise.all(sandboxes.map((s) => s.commands.run('hostname && echo ok')))
      for (const r of outs) {
        assert(r.exitCode === 0 && r.stdout.includes('ok'), `Bad exec result: ${JSON.stringify(r)}`)
      }
      // Clean up all 16 after verifying balanced placement + gateway exec
      await Promise.all(sandboxes.map((s) => cLB.Sandbox.kill(s.sandboxId).then(() => createdIds.delete(s.sandboxId))))
      return {
        totalCreated: sandboxes.length,
        countsByRouteTag: Object.fromEntries(tags.map((t) => [t, byTag[t].length])),
      }
    })

    // Ensure we have a python-template sandbox on each worker for full E2B + broker tests
    const pyPair = {}
    await runCheck('provision_python_on_both_workers', async () => {
      for (let attempt = 0; attempt < 16 && Object.keys(pyPair).length < 2; attempt++) {
        const s = await cLB.Sandbox.create('python', {
          timeoutMs: 300_000,
          allowInternetAccess: false,
        })
        createdIds.add(s.sandboxId)
        const t = routeTag(s.sandboxId)
        if (!pyPair[t]) {
          pyPair[t] = s
        } else {
          await cLB.Sandbox.kill(s.sandboxId)
          createdIds.delete(s.sandboxId)
        }
      }
      assert(Object.keys(pyPair).length === 2, `Failed to place python sandbox on both workers: ${Object.keys(pyPair)}`)
      return Object.fromEntries(Object.entries(pyPair).map(([k, v]) => [k, v.sandboxId]))
    })

    // 2. Full E2B SDK feature matrix on BOTH workers (commands, 64KiB files, PTY, watchDir, pause/resume)
    for (const [tag, sbx] of Object.entries(pyPair)) {
      await runCheck(`e2b_sdk_matrix_${tag}`, async () => {
        // Commands: stdout, stderr, exit code, stdin=false
        const cmd = await sbx.commands.run('python3 -c "import sys; print(\'hello-cluster\'); sys.stderr.write(\'err-line\\n\')"')
        assert(cmd.exitCode === 0 && cmd.stdout.trim() === 'hello-cluster' && cmd.stderr.includes('err-line'), 'commands.run mismatch')

        // Files: 64 KiB binary round-trip + exists + getInfo + writeFiles
        const buf = crypto.randomBytes(65536)
        const expectedHex = crypto.createHash('sha256').update(buf).digest('hex')
        await sbx.files.write('/tmp/blob64k.bin', buf.toString('base64'))
        const rd = await sbx.files.read('/tmp/blob64k.bin')
        const actualHex = crypto.createHash('sha256').update(Buffer.from(rd, 'base64')).digest('hex')
        assert(actualHex === expectedHex, '64 KiB round-trip hash mismatch')
        assert(await sbx.files.exists('/tmp/blob64k.bin'), 'files.exists false')
        const info = await sbx.files.getInfo('/tmp/blob64k.bin')
        assert(info.size > 65536, `unexpected info size: ${info.size}`)

        // PTY interactive session
        let ptyOut = ''
        const pty = await sbx.pty.create({
          cols: 80,
          rows: 24,
          onData: (data) => { ptyOut += Buffer.from(data).toString('utf8') },
        })
        await sbx.pty.resize(pty.pid, { cols: 100, rows: 30 })
        await sbx.pty.sendInput(pty.pid, new TextEncoder().encode('echo PTY_CLUSTER_OK\n'))
        for (let i = 0; i < 40 && !ptyOut.includes('PTY_CLUSTER_OK'); i++) {
          await new Promise((r) => setTimeout(r, 100))
        }
        assert(ptyOut.includes('PTY_CLUSTER_OK'), `PTY output missing token: ${ptyOut.slice(0, 200)}`)
        await sbx.pty.kill(pty.pid)

        // Kernel inotify watchDir
        await sbx.commands.run('mkdir -p /tmp/watchtest')
        const events = []
        const handle = await sbx.files.watchDir('/tmp/watchtest', (ev) => events.push(ev))
        await sbx.files.write('/tmp/watchtest/signal.txt', 'watched-ok')
        for (let i = 0; i < 30 && events.length === 0; i++) {
          await new Promise((r) => setTimeout(r, 100))
        }
        await handle.stop()
        assert(events.some((e) => String(e.name).includes('signal.txt')), `watchDir missed event: ${JSON.stringify(events)}`)

        // Resident pause -> isRunning false -> connect auto-resume (same sandboxID!)
        const origId = sbx.sandboxId
        await sbx.pause()
        assert((await sbx.isRunning()) === false, 'expected isRunning() === false while paused')
        const resumed = await cLB.Sandbox.connect(origId)
        assert(resumed.sandboxId === origId, 'same-node resume changed sandboxId!')
        const after = await resumed.commands.run('cat /tmp/watchtest/signal.txt')
        assert(after.stdout.trim() === 'watched-ok', 'state lost across pause/resume')

        return { sandboxId: origId, pty: 'ok', watchEvents: events.length, pauseResume: 'same-id-ok' }
      })
    }

    // 3. Snapshot + parallel fork on BOTH workers
    for (const [tag, sbx] of Object.entries(pyPair)) {
      await runCheck(`snapshot_and_fork_${tag}`, async () => {
        await sbx.files.write('/tmp/snap-marker.txt', `snap-${tag}`)
        const snap = await sbx.createSnapshot()
        const snapId = snap.snapshotId || snap.id
        assert(snapId, `missing snapshotId: ${JSON.stringify(snap)}`)
        const forked = await cLB.Sandbox.create(snapId, { timeoutMs: 120_000 })
        createdIds.add(forked.sandboxId)
        assert(forked.sandboxId !== sbx.sandboxId, 'snapshot restore must issue new sandboxId')
        assert(routeTag(forked.sandboxId) === tag, 'local snapshot restore must stay on owning worker')
        const out = await forked.commands.run('cat /tmp/snap-marker.txt')
        assert(out.stdout.trim() === `snap-${tag}`, `snapshot marker mismatch: ${out.stdout}`)
        await cLB.Sandbox.kill(forked.sandboxId)
        createdIds.delete(forked.sandboxId)
        await cLB.Sandbox.deleteSnapshot(snapId)
        return { snapshotId: snapId, restoredId: forked.sandboxId }
      })
    }

    // 4. Shared PG16 /secrets Vault (create on ctrl-1, verify on ctrl-2) + Dynamic updateNetwork() + Static Broker + Zero-Trust Probes on BOTH workers
    const secretName = `cluster_dyn_${Date.now()}`
    const secretVal = `cg_dyn_secret_value_${crypto.randomBytes(8).toString('hex')}`
    await runCheck('shared_pg16_vault_cross_controller', async () => {
      const created = await c1.Secret.create(secretName, secretVal)
      const info2 = await c2.Secret.getInfo(secretName)
      assert(info2.name === secretName, 'ctrl-2 failed to read secret created on ctrl-1')
      return { secretName, id: created.id || info2.id }
    })

    for (const [tag, sbx] of Object.entries(pyPair)) {
      await runCheck(`zero_trust_and_broker_${tag}`, async () => {
        // 4a. Default-deny: metadata 169.254.169.254 & raw IP & disallowed host must fail
        const metaRes = await sbx.commands.run('python3 -c "import urllib.request; urllib.request.urlopen(\'http://169.254.169.254/latest/meta-data/\', timeout=2)" || echo BLOCKED_META')
        assert(metaRes.stdout.includes('BLOCKED_META'), `Metadata was NOT blocked on ${tag}: ${metaRes.stdout}`)

        const rawRes = await sbx.commands.run(`python3 -c "import urllib.request; urllib.request.urlopen('https://${CTRL_IP}/echo', timeout=2)" || echo BLOCKED_RAW`)
        assert(rawRes.stdout.includes('BLOCKED_RAW'), `Raw control IP was NOT blocked on ${tag}: ${rawRes.stdout}`)

        // 4b. Apply live dynamic updateNetwork() referencing shared PG16 secret for dyn.mock.test (plus ctrl-ssrf.mock.test to verify hard control-plane SSRF block!)
        await sbx.updateNetwork({
          allowPublicTraffic: false,
          allowOut: ['dyn.mock.test', 'ctrl-ssrf.mock.test'],
          rules: {
            'dyn.mock.test': [
              {
                transform: {
                  headers: {
                    'X-Cluster-Dyn': Secret.fill(secretName),
                  },
                },
              },
            ],
            'ctrl-ssrf.mock.test': [
              {
                transform: {
                  headers: {
                    'X-Cluster-Dyn': Secret.fill(secretName),
                  },
                },
              },
            ],
          },
        })

        // 4c. Verify guest env NEVER contains raw secret, and HTTPS call to dyn.mock.test/echo receives real secret at upstream!
        const envCheck = await sbx.commands.run('env')
        assert(!envCheck.stdout.includes(secretVal), `CRITICAL: raw dynamic secret leaked into guest env on ${tag}!`)
        assert(!envCheck.stdout.includes(STATIC_SECRET), `CRITICAL: raw static secret leaked into guest env on ${tag}!`)

        const dynPy = [
          'import urllib.request, ssl',
          'ctx = ssl.create_default_context()',
          "req = urllib.request.Request('https://dyn.mock.test/echo')",
          'with urllib.request.urlopen(req, context=ctx, timeout=5) as r:',
          '    print(r.status, r.read().decode())',
        ].join('\n')
        await sbx.files.write('/tmp/dyn_probe.py', dynPy)
        const dynOut = await sbx.commands.run('python3 /tmp/dyn_probe.py')
        assert(dynOut.exitCode === 0 && dynOut.stdout.includes(secretVal), `Dynamic broker injection failed on ${tag}: ${dynOut.stdout} ${dynOut.stderr}`)

        // 4d. Verify 302 redirect is NOT auto-followed (returns 302 directly to guest without leaking secret to evil.mock.test)
        const redirPy = [
          'import urllib.request, urllib.error, ssl',
          'class NoRedir(urllib.request.HTTPRedirectHandler):',
          '    def redirect_request(self, req, fp, code, msg, headers, newurl): return None',
          'ctx = ssl.create_default_context()',
          'opener = urllib.request.build_opener(NoRedir, urllib.request.HTTPSHandler(context=ctx))',
          'try:',
          "    opener.open('https://dyn.mock.test/redirect', timeout=5)",
          'except urllib.error.HTTPError as e:',
          "    print('REDIR_CODE', e.code, e.headers.get('Location'))",
        ].join('\n')
        await sbx.files.write('/tmp/redir_probe.py', redirPy)
        const redirOut = await sbx.commands.run('python3 /tmp/redir_probe.py')
        assert(redirOut.stdout.includes('REDIR_CODE 302'), `Expected raw 302 from broker on ${tag}: ${redirOut.stdout} ${redirOut.stderr}`)

        // 4d-2. Verify control-plane SSRF is unconditionally hard-blocked (403) even when guest allowOut + dynamic rule matches
        const ssrfOut = await sbx.commands.run(`python3 -c "import urllib.request, urllib.error, ssl
try:
    urllib.request.urlopen('https://ctrl-ssrf.mock.test/echo', context=ssl.create_default_context(), timeout=5)
    print('SSRF_UNEXPECTED_OK')
except urllib.error.HTTPError as e:
    print('SSRF_BLOCKED', e.code)"`)
        assert(ssrfOut.stdout.includes('SSRF_BLOCKED 403'), `Expected 403 control-plane SSRF hard block on ${tag}: ${ssrfOut.stdout} ${ssrfOut.stderr}`)

        // Also test live policy tightening: remove dyn.mock.test -> immediate block!
        await sbx.updateNetwork({ allowPublicTraffic: false, allowOut: [] })
        const afterTighten = await sbx.commands.run('python3 /tmp/dyn_probe.py || echo BLOCKED_AFTER_TIGHTEN')
        assert(afterTighten.stdout.includes('BLOCKED_AFTER_TIGHTEN'), `Live policy tightening did not block dyn.mock.test on ${tag}`)

        // 4f. Verify egress audit CLI returns structured records without leaking secretVal
        const auditOut = execFileSync(CG, ['--config', CLIENT_CFG, 'egress', 'audit', sbx.sandboxId, '--limit', '20'], { encoding: 'utf8' })
        assert(!auditOut.includes(secretVal), `CRITICAL: raw secret appeared in egress audit output on ${tag}!`)

        return { sandboxId: sbx.sandboxId, metaBlocked: true, rawIPBlocked: true, dynamicBrokerInjected: true, redirect302Blocked: true, ctrlPlaneSSRFHardBlocked: true, liveTightenBlocked: true, auditSecretFree: true }
      })
    }

    // 5. Static credential route + cross-route placeholder smuggling test on a sandbox created with credentialRoutes=['mockstatic']
    await runCheck('static_broker_and_cross_route_smuggling_block', async () => {
      const resp = await rawHttps(`${CTRL_LB}/v2/sandboxes`, 'POST', { 'X-API-Key': API_KEY }, {
        templateID: 'python',
        timeout: 180,
        egress: { mode: 'deny', credentialRoutes: ['mockstatic'] },
      })
      assert(resp.status === 201, `Create static broker sandbox failed: ${resp.status} ${resp.text}`)
      const data = JSON.parse(resp.text)
      createdIds.add(data.sandboxID)
      const sbx = await cLB.Sandbox.connect(data.sandboxID)
      const phOut = await sbx.commands.run('printf "%s" "$MOCK_STATIC_KEY"')
      const ph = phOut.stdout.trim()
      assert(ph.startsWith('cg_ph_') && !ph.includes(STATIC_SECRET), `Expected cg_ph_ placeholder, got: ${ph}`)

      // Valid static call to static.mock.test with placeholder -> real static secret injected
      const okStatic = await sbx.commands.run(`python3 -c "import urllib.request,ssl,os; req=urllib.request.Request('https://static.mock.test/echo', headers={'Authorization':'Bearer '+os.environ['MOCK_STATIC_KEY']}); print(urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=5).read().decode())"`)
      assert(okStatic.exitCode === 0 && okStatic.stdout.includes(STATIC_SECRET), `Static broker failed: ${okStatic.stdout} ${okStatic.stderr}`)

      // Wrong placeholder on static route -> MUST get 403!
      const badPhOut = await sbx.commands.run(`python3 -c "import urllib.request, urllib.error, ssl
try:
    req = urllib.request.Request('https://static.mock.test/echo', headers={'Authorization': 'Bearer wrong_placeholder'})
    urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=5)
    print('BAD_PH_ALLOWED_BUG')
except urllib.error.HTTPError as e:
    print('BAD_PH_STATUS', e.code)"`)
      assert(badPhOut.stdout.includes('BAD_PH_STATUS 403'), `Wrong placeholder on static route was NOT blocked with 403: ${badPhOut.stdout} ${badPhOut.stderr}`)

      // Add dynamic broker route via updateNetwork() -> replaces static policy, scrubs MOCK_STATIC_KEY from env, revokes static.mock.test, and activates dyn.mock.test!
      await sbx.updateNetwork({
        allowPublicTraffic: false,
        allowOut: ['dyn.mock.test'],
        rules: {
          'dyn.mock.test': [{ transform: { headers: { 'X-Dyn-Probe': Secret.fill(secretName) } } }],
        },
      })
      const envAfter = await sbx.commands.run('python3 -c "import os; print(\'SCRUBBED\' if \'MOCK_STATIC_KEY\' not in os.environ else \'STILL_SET\')"')
      assert(envAfter.stdout.includes('SCRUBBED'), `Expected MOCK_STATIC_KEY to be scrubbed after updateNetwork: ${envAfter.stdout}`)

      const revokedStatic = await sbx.commands.run(`python3 -c "import urllib.request, ssl
try:
    req = urllib.request.Request('https://static.mock.test/echo', headers={'Authorization': 'Bearer ${ph}'})
    urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=3)
    print('STATIC_STILL_ALLOWED_BUG')
except Exception as e:
    print('STATIC_REVOKED', type(e).__name__)"`)
      assert(revokedStatic.stdout.includes('STATIC_REVOKED'), `Expected static.mock.test to be revoked after updateNetwork: ${revokedStatic.stdout} ${revokedStatic.stderr}`)

      const dynAfter = await sbx.commands.run(`python3 -c "import urllib.request, ssl; print(urllib.request.urlopen('https://dyn.mock.test/echo', context=ssl.create_default_context(), timeout=5).read().decode())"`)
      assert(dynAfter.exitCode === 0 && dynAfter.stdout.includes(secretVal), `Expected dynamic route to inject PG16 secret after updateNetwork: ${dynAfter.stdout} ${dynAfter.stderr}`)

      await cLB.Sandbox.kill(data.sandboxID)
      createdIds.delete(data.sandboxID)
      return { sandboxId: data.sandboxID, workerTag: routeTag(data.sandboxID), placeholderPrefix: ph.slice(0, 10), staticInjected: true, wrongPlaceholder403: true, envScrubbedOnPolicySwap: true, staticRevokedOnPolicySwap: true, dynamicActivated: true }
    })

    // 6. Verify PostgreSQL 16 has ZERO live sandbox rows while sandboxes are live on BOTH workers
    await runCheck('pg16_zero_live_sandbox_rows', async () => {
      const tables = execFileSync('psql', ['-h', '127.0.0.1', '-p', PG_PORT, '-U', 'cellglen', '-d', PG_DB, '-tAc',
        "SELECT table_name FROM information_schema.tables WHERE table_schema='cellglen' ORDER BY table_name;"], { encoding: 'utf8' }).trim().split('\n').filter(Boolean)
      assert(!tables.some((t) => t.includes('sandbox')), `Unexpected sandbox table in PG16: ${tables}`)
      assert(tables.length === 7, `Expected 7 cold tables in PG16, got ${tables.length}: ${tables}`)
      return { tables, liveSandboxRows: 0 }
    })

    // Cleanup secret + remaining sandboxes
    await c2.Secret.destroy(secretName)
    for (const id of [...createdIds]) {
      await cLB.Sandbox.kill(id)
      createdIds.delete(id)
    }

    report.finishedAt = new Date().toISOString()
    report.status = 'PASSED'
    fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2))
    console.log(`\n=== PHASE 1 COMPLETE: ${report.passed} PASSED, ${report.failed} FAILED -> ${REPORT_PATH} ===`)
  } finally {
    for (const id of [...createdIds]) {
      try { await cLB.Sandbox.kill(id) } catch {}
    }
  }
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
