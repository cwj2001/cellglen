import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import fs from 'node:fs'
import { performance } from 'node:perf_hooks'
import { E2B, Secret } from '../sdk/node_modules/e2b/dist/index.mjs'

const execFileAsync = promisify(execFile)

const apiUrl = process.env.CELLGLEN_API_URL
const sandboxUrl = process.env.CELLGLEN_SANDBOX_URL || apiUrl
const apiKey = process.env.CELLGLEN_API_KEY
const mockCaPath = process.env.MOCK_CA_PATH
const staticSecretExpected = process.env.MOCK_STATIC_SECRET || ''
const sshTarget = process.env.BENCH_SSH_TARGET || process.env.SOAK_SSH_TARGET || ''
const deployDir = process.env.BENCH_DEPLOY_DIR || process.env.SOAK_DEPLOY_DIR || '/var/lib/cellglen'
const cellglenBin = process.env.BENCH_CELLGLEN_BIN || '/usr/local/bin/cellglen'
const statusPath = process.env.SOAK_STATUS_PATH || '/tmp/cellglen-soak-status.json'
const durationSec = Number(process.env.SOAK_DURATION_SEC || 86400)
const smokeMode = process.env.SOAK_SMOKE === '1'
const maxInstances = Number(process.env.SOAK_MAX_INSTANCES || 40)

if (!apiUrl || !apiKey || !mockCaPath) {
  console.error('CELLGLEN_API_URL, CELLGLEN_API_KEY, and MOCK_CA_PATH are required')
  process.exit(2)
}

const mockCaPem = fs.readFileSync(mockCaPath, 'utf8')
const client = new E2B({ apiUrl, sandboxUrl, apiKey, retries: 0 })
const apiOpts = { apiUrl, sandboxUrl, apiKey, retries: 0 }

let stopping = false
process.on('SIGINT', () => { stopping = true })
process.on('SIGTERM', () => { stopping = true })

const startMs = Date.now()
const endMs = startMs + durationSec * 1000

const stats = {
  startedAt: new Date(startMs).toISOString(),
  durationSec,
  smokeMode,
  maxInstances,
  creates: 0,
  createsBase: 0,
  createsPython: 0,
  kills: 0,
  naturalExpiries: 0,
  execs: 0,
  fileOps: 0,
  metricsCalls: 0,
  listCalls: 0,
  streamCutoffs: 0,
  sameSidRaces: 0,
  nonBrokerDnsBursts: 0,
  nonBrokerHttpsReqs: 0,
  staticBrokerReqs: 0,
  dynamicBrokerReqs: 0,
  wildcardSubdomainsTested: 0,
  netUpdates: 0,
  secretOps: 0,
  securityProbeRounds: 0,
  securityProbeFailures: 0,
  pauses: 0,
  resumes: 0,
  snapshots: 0,
  forks: 0,
  hibernates: 0,
  // Track F: extreme / adversarial / complex scenarios
  midCreateAborts: 0,
  shortTtlEdgeRuns: 0,
  heavyMetaRuns: 0,
  kitchenSinkRuns: 0,
  idempotencyStorms: 0,
  negativeFuzzChecks: 0,
  lifecycleRaceGrinds: 0,
  guestAbuseRuns: 0,
  appPortProxyReqs: 0,
  // Track E: Chaos
  chaosDiskTests: 0,
  chaosCpuTests: 0,
  chaosBurstTests: 0,
  chaosGracefulRestarts: 0,
  chaosSigkillRestarts: 0,
  http500Count: 0,
  expected503Count: 0,
  unexpectedErrors: 0,
  recentErrors: [],
  lat: {
    create: [],
    netUpdate: [],
    pause: [],
    resume: [],
    fork: [],
    streamCutoff: [],
    appPortProxy: [],
  },
  hourly: [],
}

function recordLat(bucket, ms) {
  const arr = stats.lat[bucket]
  arr.push(Math.round(ms * 10) / 10)
  if (arr.length > 2000) arr.shift()
}

function pct(arr, p) {
  if (!arr.length) return 0
  const s = [...arr].sort((a, b) => a - b)
  return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)]
}

let inRestartWindow = false

function isCapacity503(err) {
  const msg = err?.message || String(err)
  const status = err?.statusCode || err?.status || 0
  return status === 503 || status === 429 || /ServiceBusy|capacity unavailable|503|429/i.test(msg)
}

function recordErr(track, op, err) {
  const msg = err?.message || String(err)
  const status = err?.statusCode || err?.status || (/\b500\b/.test(msg) ? 500 : /\b503\b/.test(msg) ? 503 : 0)
  if (status === 500 || /internal server error/i.test(msg)) {
    stats.http500Count++
  }
  if (inRestartWindow) return
  if (isCapacity503(err)) {
    stats.expected503Count++
    return
  }
  stats.unexpectedErrors++
  stats.recentErrors.push({ ts: new Date().toISOString(), track, op, status, msg: msg.slice(0, 260) })
  if (stats.recentErrors.length > 100) stats.recentErrors.shift()
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms))
}

function keepRunning() {
  return !stopping && Date.now() < endMs
}

async function rawAPI(method, reqPath, body, opts = {}) {
  const headers = { 'X-API-KEY': opts.apiKey ?? apiKey, ...(opts.headers || {}) }
  let payload
  if (opts.rawBody !== undefined) {
    headers['Content-Type'] = headers['Content-Type'] || 'application/json'
    payload = opts.rawBody
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
    payload = JSON.stringify(body)
  }
  const resp = await fetch(`${opts.baseUrl || apiUrl}${reqPath}`, {
    method,
    headers,
    body: payload,
    signal: opts.signal,
  })
  const text = await resp.text()
  let parsed = null
  try { parsed = text ? JSON.parse(text) : null } catch {}
  return { status: resp.status, text, json: parsed, headers: resp.headers }
}

async function waitControllerHealthy(timeoutMs = 60_000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      const r = await rawAPI('GET', '/healthz')
      if (r.status === 204 || r.status === 200) return true
    } catch {}
    await sleep(500)
  }
  return false
}

// Helper: create with brief retry on expected capacity 503 for diagnostic/probe tracks
async function createWithCapRetry(tpl, opts, maxAttempts = 6) {
  for (let a = 0; a < maxAttempts && keepRunning(); a++) {
    try {
      const s = await client.Sandbox.create(tpl, { retries: 0, ...opts })
      stats.creates++
      if (tpl === 'python') stats.createsPython++
      else stats.createsBase++
      return s
    } catch (e) {
      if (isCapacity503(e)) {
        stats.expected503Count++
        await sleep(300 + a * 200)
        continue
      }
      throw e
    }
  }
  return null
}

// =========================================================================
// TRACK A: High-Frequency Lifecycle + File I/O + Metrics + List + TTL Expiry
// =========================================================================
async function runTrackAWorker(wIdx) {
  let iter = 0
  let lastBigFileAt = 0
  while (keepRunning()) {
    iter++
    const tpl = iter % 2 === 0 ? 'python' : 'base'
    const naturalExpiry = (iter % 10 >= 7) // 30% short-TTL expiry
    const timeoutMs = naturalExpiry ? 15_000 : 120_000
    let sbx = null
    try {
      const t0 = performance.now()
      sbx = await client.Sandbox.create(tpl, {
        timeoutMs,
        retries: 0,
        metadata: { track: 'A', worker: String(wIdx), tpl },
      })
      recordLat('create', performance.now() - t0)
      stats.creates++
      if (tpl === 'python') stats.createsPython++
      else stats.createsBase++

      const cmdStr = tpl === 'python'
        ? "python3 -c 'import sys; print(f\"py:{sys.version_info[0]}.{sys.version_info[1]}\")'"
        : 'printf "base:ok\\n"'
      const r = await sbx.commands.run(cmdStr, { timeoutMs: 15_000 })
      assert.ok(r.stdout.includes(tpl === 'python' ? 'py:3.' : 'base:ok'), `unexpected stdout: ${r.stdout}`)
      stats.execs++

      const now = Date.now()
      const doBig = wIdx === 0 && (now - lastBigFileAt > (smokeMode ? 90_000 : 3600_000))
      const sizeBytes = doBig ? (16 * 1024 * 1024) : (1024 * (1 + ((iter * 131) % 256)))
      const marker = `tkA-w${wIdx}-i${iter}-${randomBytes(4).toString('hex')}`
      if (doBig) {
        lastBigFileAt = now
        await sbx.commands.run('dd if=/dev/zero of=/tmp/big.bin bs=1048576 count=16 2>/dev/null && stat -c %s /tmp/big.bin', { timeoutMs: 30_000 })
        const ac = new AbortController()
        setTimeout(() => ac.abort(), 25)
        try {
          await fetch(`${sandboxUrl}/files?path=/tmp/big.bin&username=user`, {
            headers: { 'X-Access-Token': sbx.envdAccessToken || '', 'E2b-Sandbox-Id': sbx.sandboxId, 'E2b-Sandbox-Port': '49983' },
            signal: ac.signal,
          })
        } catch {}
        stats.fileOps++
      } else {
        const pad = 'X'.repeat(Math.max(0, sizeBytes - marker.length))
        await sbx.files.write('/tmp/payload.txt', marker + pad)
        const got = await sbx.files.read('/tmp/payload.txt')
        assert.equal(got.length, marker.length + pad.length, 'file length mismatch')
        assert.ok(got.startsWith(marker), 'file prefix mismatch')
        stats.fileOps += 2
      }

      const metrics = await sbx.getMetrics()
      assert.ok(Array.isArray(metrics) && metrics.length >= 1, 'empty metrics')
      stats.metricsCalls++

      if (iter % 5 === 0) {
        const pag = client.Sandbox.list({ limit: 50 })
        const items = await pag.nextItems()
        assert.ok(Array.isArray(items), 'list items not array')
        stats.listCalls++
      }

      if (naturalExpiry) {
        stats.naturalExpiries++
        sbx = null
        await sleep(300)
      } else {
        await sbx.kill()
        stats.kills++
        sbx = null
      }
    } catch (e) {
      recordErr(`trackA-w${wIdx}`, 'cycle', e)
      await sleep(isCapacity503(e) ? 300 : 800)
    } finally {
      if (sbx) {
        await sbx.kill().catch(() => {})
        stats.kills++
      }
    }
  }
}

// =========================================================================
// TRACK B: Long-Lived Streams + PTY + watchDir + Cutoff + Same-SID Race
// =========================================================================
async function runTrackBLongLived(slotIdx) {
  const rotateMs = smokeMode ? 55_000 : 2 * 3600_000
  while (keepRunning()) {
    let sbx = null
    let ptyHandle = null
    let watchHandle = null
    let bgHandle = null
    try {
      sbx = await createWithCapRetry('base', { timeoutMs: 600_000 })
      if (!sbx) { await sleep(1000); continue }

      let bgLines = 0
      bgHandle = await sbx.commands.run('i=0; while true; do i=$((i+1)); echo "tick-$i"; sleep 3; done', {
        background: true,
        timeoutMs: 0,
        onStdout: () => { bgLines++ },
      })

      let ptyBytes = 0
      ptyHandle = await sbx.pty.create({
        cols: 80,
        rows: 24,
        timeoutMs: 0,
        onData: (chunk) => { ptyBytes += chunk.length },
      })
      await sbx.pty.resize(ptyHandle.pid, { cols: 100, rows: 32 })
      await sbx.pty.sendInput(ptyHandle.pid, new TextEncoder().encode('stty size\n'))

      await sbx.files.makeDir('/tmp/watch-soak/sub')
      let watchEvents = 0
      watchHandle = await sbx.files.watchDir('/tmp/watch-soak', () => { watchEvents++ }, {
        recursive: true,
        timeoutMs: 0,
      })

      const rotDeadline = Math.min(Date.now() + rotateMs, endMs)
      let step = 0
      while (keepRunning() && Date.now() < rotDeadline) {
        step++
        await sbx.files.write(`/tmp/watch-soak/sub/f-${step % 5}.txt`, `step-${step}`)
        stats.fileOps++
        if (step % 4 === 0) {
          const cols = step % 8 === 0 ? 110 : 84
          const rows = step % 8 === 0 ? 36 : 26
          await sbx.pty.resize(ptyHandle.pid, { cols, rows })
          await sbx.pty.sendInput(ptyHandle.pid, new TextEncoder().encode(`echo pty-${step}\n`))
        }
        if (step % 12 === 0) {
          await sbx.setTimeout(600_000)
        }
        await sleep(smokeMode ? 4_000 : 15_000)
      }
      assert.ok(bgLines >= 1, 'long-lived background stream produced 0 lines')
      assert.ok(watchEvents >= 1, 'watchDir produced 0 events')
      assert.ok(ptyBytes > 0, 'PTY produced no output')
    } catch (e) {
      recordErr(`trackB-long${slotIdx}`, 'long-lived', e)
      await sleep(1500)
    } finally {
      if (watchHandle) await watchHandle.stop().catch(() => {})
      if (ptyHandle && sbx) await sbx.pty.kill(ptyHandle.pid).catch(() => {})
      if (bgHandle) await bgHandle.kill().catch(() => {})
      if (sbx) {
        await sbx.kill().catch(() => {})
        stats.kills++
      }
    }
  }
}

async function runTrackBCutoffAndRaces() {
  const intervalMs = smokeMode ? 20_000 : 5 * 60_000
  while (keepRunning()) {
    let sbx = null
    try {
      sbx = await createWithCapRetry('base', { timeoutMs: 120_000 })
      if (sbx) {
        let sawFirst = false
        const handle = await sbx.commands.run('echo READY; while true; do echo stream; sleep 0.2; done', {
          background: true,
          timeoutMs: 0,
          onStdout: (d) => { if (d.includes('READY')) sawFirst = true },
        })
        for (let i = 0; i < 40 && !sawFirst; i++) await sleep(50)
        const tKill = performance.now()
        const waitP = handle.wait().catch(() => {})
        await sbx.kill()
        stats.kills++
        sbx = null
        await waitP
        recordLat('streamCutoff', performance.now() - tKill)
        stats.streamCutoffs++
      }
    } catch (e) {
      recordErr('trackB-cutoff', 'cutoff', e)
    } finally {
      if (sbx) { await sbx.kill().catch(() => {}); stats.kills++ }
    }

    let raceSbx = null
    try {
      raceSbx = await createWithCapRetry('base', { timeoutMs: 120_000 })
      if (raceSbx) {
        const res = await Promise.allSettled([
          raceSbx.updateNetwork({ allowOut: ['d1.mock.test'] }),
          raceSbx.setTimeout(180_000),
          raceSbx.commands.run('echo race-ok', { timeoutMs: 15_000 }),
          raceSbx.isRunning(),
        ])
        for (const r of res) {
          if (r.status === 'rejected') {
            const msg = r.reason?.message || String(r.reason)
            if (/\b500\b|internal server error/i.test(msg)) {
              stats.http500Count++
              recordErr('trackB-race', 'same-sid-race', r.reason)
            }
          }
        }
        stats.sameSidRaces++
        await raceSbx.kill()
        stats.kills++
        raceSbx = null
      }
    } catch (e) {
      recordErr('trackB-race', 'race', e)
    } finally {
      if (raceSbx) { await raceSbx.kill().catch(() => {}); stats.kills++ }
    }

    const waitUntil = Date.now() + intervalMs
    while (keepRunning() && Date.now() < waitUntil) await sleep(1000)
  }
}

// =========================================================================
// TRACK C: Non-Broker DNS + Static/Dynamic Broker + >80 Wildcard + Security
// =========================================================================
async function runTrackCNonBrokerDNS(wIdx) {
  while (keepRunning()) {
    let sbx = null
    try {
      sbx = await client.Sandbox.create('base', {
        timeoutMs: 180_000,
        retries: 0,
        network: {
          allowPublicTraffic: false,
          allowOut: ['d1.mock.test', 'd2.mock.test', 'd3.mock.test', 'd4.mock.test', 'd5.mock.test'],
        },
      })
      stats.creates++
      stats.createsBase++
      await sbx.files.write('/tmp/mock-ca.crt', mockCaPem)

      for (let b = 0; b < 3 && keepRunning(); b++) {
        const script = `
          set -e
          pids=""
          for i in 1 2 3 4 5 1 2 3 4 5; do
            curl -fsS --cacert /tmp/mock-ca.crt --max-time 8 "https://d\${i}.mock.test/echo" >/dev/null &
            pids="$pids $!"
          done
          for p in $pids; do wait "$p"; done
          echo "BURST_OK"
        `
        const res = await sbx.commands.run(script, { timeoutMs: 30_000 })
        assert.ok(res.stdout.includes('BURST_OK'), `non-broker DNS burst failed: ${res.stderr}`)
        stats.nonBrokerDnsBursts++
        stats.nonBrokerHttpsReqs += 10
        if (b < 2) await sleep(6_000)
      }
      await sbx.kill()
      stats.kills++
      sbx = null
    } catch (e) {
      recordErr(`trackC-dns${wIdx}`, 'non-broker-dns', e)
      await sleep(isCapacity503(e) ? 300 : 1000)
    } finally {
      if (sbx) { await sbx.kill().catch(() => {}); stats.kills++ }
    }
  }
}

async function runTrackCBrokerAndWildcard(wIdx) {
  let cycle = 0
  while (keepRunning()) {
    cycle++
    const secName = `soak24-sec-${wIdx}-${cycle}-${randomBytes(3).toString('hex')}`
    const secV1 = `v1_${randomBytes(12).toString('hex')}`
    const secV2 = `v2_${randomBytes(12).toString('hex')}`
    let sbx = null
    let staticSbxId = null
    try {
      await Secret.create(secName, secV1, apiOpts)
      stats.secretOps++

      sbx = await client.Sandbox.create('base', {
        timeoutMs: 240_000,
        retries: 0,
        network: {
          allowPublicTraffic: false,
          allowOut: ['*.mock.test'],
          rules: {
            '*.mock.test': [{ transform: { headers: { 'X-Soak-Auth': `Bearer ${Secret.fill(secName)}` } } }],
          },
        },
      })
      stats.creates++
      stats.createsBase++

      await Secret.update(secName, secV2, apiOpts)
      stats.secretOps++
      const tNet = performance.now()
      await sbx.updateNetwork({
        allowOut: ['*.mock.test'],
        rules: {
          '*.mock.test': [{ transform: { headers: { 'X-Soak-Auth': `Bearer ${Secret.fill(secName)}` } } }],
        },
      })
      recordLat('netUpdate', performance.now() - tNet)
      stats.netUpdates++

      const subCount = (cycle === 1 || cycle % 3 === 0) ? 80 : 12
      const subScript = `
        set -e
        for i in $(seq -w 1 ${subCount}); do
          out=$(curl -fsS --max-time 8 "https://sub-0\${i}.mock.test/echo")
          echo "$out" | grep -q "Bearer ${secV2}" || { echo "MISSING_SECRET_ON_sub-0\${i}: $out" >&2; exit 1; }
        done
        sse=$(curl -fsS --max-time 10 "https://api.mock.test/sse")
        echo "$sse" | grep -q '"seq":7' || { echo "SSE_INCOMPLETE" >&2; exit 1; }
        echo "WILDCARD_OK_${subCount}"
      `
      const wRes = await sbx.commands.run(subScript, { timeoutMs: 90_000 })
      assert.ok(wRes.stdout.includes(`WILDCARD_OK_${subCount}`), `wildcard broker failed: ${wRes.stderr}`)
      stats.dynamicBrokerReqs += subCount + 1
      stats.wildcardSubdomainsTested += subCount

      const tRev = performance.now()
      await sbx.updateNetwork({})
      recordLat('netUpdate', performance.now() - tRev)
      stats.netUpdates++
      const blk = await sbx.commands.run('curl -fsS --max-time 3 https://api.mock.test/echo || echo BLOCKED_OK', { timeoutMs: 10_000 })
      assert.ok(blk.stdout.includes('BLOCKED_OK'), 'revoked broker host was still reachable')

      await sbx.kill()
      stats.kills++
      sbx = null

      const cr = await rawAPI('POST', '/v2/sandboxes', {
        templateID: 'base',
        timeout: 120,
        egress: { mode: 'deny', credentialRoutes: ['mockstatic'] },
      })
      if (cr.status === 503 || cr.status === 429) {
        stats.expected503Count++
      } else {
        assert.equal(cr.status, 201, `static credential create failed: ${cr.status} ${cr.text}`)
        staticSbxId = cr.json.sandboxID
        stats.creates++
        stats.createsBase++
        const stSbx = await client.Sandbox.connect(staticSbxId, { retries: 0 })
        const stRes = await stSbx.commands.run(`
          set -e
          case "$MOCK_STATIC_KEY" in cg_ph_*) ;; *) echo "BAD_PH:$MOCK_STATIC_KEY" >&2; exit 1;; esac
          out=$(curl -fsS --max-time 8 -H "Authorization: Bearer $MOCK_STATIC_KEY" https://static.mock.test/echo)
          echo "$out" | grep -q "Bearer ${staticSecretExpected}" || { echo "STATIC_INJECT_FAIL: $out" >&2; exit 1; }
          echo "STATIC_OK"
        `, { timeoutMs: 20_000 })
        assert.ok(stRes.stdout.includes('STATIC_OK'), `static broker check failed: ${stRes.stderr}`)
        stats.staticBrokerReqs++
        await stSbx.kill()
        stats.kills++
        staticSbxId = null
      }
    } catch (e) {
      recordErr(`trackC-broker${wIdx}`, 'broker-wildcard', e)
      await sleep(isCapacity503(e) ? 300 : 1000)
    } finally {
      if (sbx) { await sbx.kill().catch(() => {}); stats.kills++ }
      if (staticSbxId) { await rawAPI('DELETE', `/sandboxes/${staticSbxId}`).catch(() => {}); stats.kills++ }
      await Secret.destroy(secName, apiOpts).catch(() => {})
      stats.secretOps++
    }
  }
}

async function runTrackCSecurityProbes() {
  const intervalMs = smokeMode ? 40_000 : 3 * 60_000
  while (keepRunning()) {
    const secName = `soak-probe-${randomBytes(3).toString('hex')}`
    const secVal = `probe_secret_${randomBytes(10).toString('hex')}`
    let sbx = null
    try {
      await Secret.create(secName, secVal, apiOpts)
      sbx = await createWithCapRetry('base', {
        timeoutMs: 120_000,
        network: {
          allowPublicTraffic: false,
          allowOut: ['api.mock.test', 'rebind.mock.test', 'loopback.mock.test'],
          rules: {
            'api.mock.test': [{ transform: { headers: { Authorization: `Bearer ${Secret.fill(secName)}` } } }],
          },
        },
      })
      if (!sbx) {
        await sleep(2000)
        continue
      }

      const probeScript = `
        set -u
        FAIL=0
        if curl -fsS --max-time 2 http://169.254.169.254/latest/meta-data/ >/dev/null 2>&1; then
          echo "FAIL:metadata_reachable"; FAIL=1
        fi
        if curl -fsS --max-time 3 https://rebind.mock.test/echo >/dev/null 2>&1; then
          echo "FAIL:rebind_reachable"; FAIL=1
        fi
        if curl -fsS --max-time 3 https://loopback.mock.test/echo >/dev/null 2>&1; then
          echo "FAIL:loopback_reachable"; FAIL=1
        fi
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: evil.mock.test' https://api.mock.test/echo || echo 000)
        if [ "$code" != "403" ]; then
          echo "FAIL:sni_mismatch_code=$code"; FAIL=1
        fi
        rc302=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 https://api.mock.test/redirect || echo 000)
        if [ "$rc302" != "302" ]; then
          echo "FAIL:redirect_code=$rc302"; FAIL=1
        fi
        if env | grep -Fq "${secVal}"; then
          echo "FAIL:secret_in_env"; FAIL=1
        fi
        [ "$FAIL" -eq 0 ] && echo "ALL_PROBES_PASS"
      `
      const r = await sbx.commands.run(probeScript, { timeoutMs: 30_000 })
      stats.securityProbeRounds++
      if (!r.stdout.includes('ALL_PROBES_PASS')) {
        stats.securityProbeFailures++
        recordErr('trackC-security', 'negative-probe', new Error(`probe failed: ${r.stdout} ${r.stderr}`))
      }
      await sbx.kill()
      stats.kills++
      sbx = null
    } catch (e) {
      if (!inRestartWindow && !isCapacity503(e)) {
        stats.securityProbeFailures++
      }
      recordErr('trackC-security', 'probe-err', e)
    } finally {
      if (sbx) { await sbx.kill().catch(() => {}); stats.kills++ }
      await Secret.destroy(secName, apiOpts).catch(() => {})
    }
    const waitUntil = Date.now() + intervalMs
    while (keepRunning() && Date.now() < waitUntil) await sleep(1000)
  }
}

// =========================================================================
// TRACK D: Pause/Connect + Active-I/O Snapshot + Fork + Hibernate
// =========================================================================
async function runTrackDWorker(wIdx) {
  let iter = 0
  let lastHibAt = 0
  while (keepRunning()) {
    iter++
    let sbx = null
    let snapId = null
    const forkClones = []
    try {
      sbx = await client.Sandbox.create('base', { timeoutMs: 180_000, retries: 0 })
      stats.creates++
      stats.createsBase++

      await sbx.commands.run('dd if=/dev/zero bs=4096 count=256 2>/dev/null | sha256sum > /tmp/p.hash', { timeoutMs: 15_000 })
      const tP = performance.now()
      assert.equal(await sbx.pause(), true)
      recordLat('pause', performance.now() - tP)
      stats.pauses++
      assert.equal(await sbx.isRunning(), false)
      const tR = performance.now()
      await sbx.connect()
      recordLat('resume', performance.now() - tR)
      stats.resumes++
      const chk = await sbx.commands.run('cat /tmp/p.hash', { timeoutMs: 15_000 })
      assert.ok(chk.stdout.trim().length >= 32, 'state lost after pause/connect')

      const writer = await sbx.commands.run('for i in $(seq 1 40); do echo "line-$i" >> /tmp/active-io.log; sleep 0.05; done', {
        background: true,
        timeoutMs: 0,
      })
      await sleep(100)
      const snap = await sbx.createSnapshot()
      snapId = snap.snapshotId
      stats.snapshots++
      await writer.wait().catch(() => {})

      const tF = performance.now()
      const forked = await sbx.fork({ count: 3, timeoutMs: 90_000 })
      recordLat('fork', performance.now() - tF)
      assert.equal(forked.length, 3, `fork count mismatch: ${forked.length}`)
      for (const f of forked) {
        if (!f || typeof f.kill !== 'function') {
          const errMsg = f?.error?.message || f?.message || JSON.stringify(f)
          recordErr(`trackD-w${wIdx}`, 'fork-clone', { statusCode: f?.error?.code || 503, message: errMsg })
          continue
        }
        forkClones.push(f)
        stats.forks++
        const fr = await f.commands.run('test -f /tmp/p.hash && echo FORK_OK', { timeoutMs: 15_000 })
        assert.ok(fr.stdout.includes('FORK_OK'), 'forked sandbox missing snapshot file')
      }

      const now = Date.now()
      if (wIdx === 0 && (now - lastHibAt > (smokeMode ? 45_000 : 10 * 60_000))) {
        lastHibAt = now
        const secName = `soak-hib-${randomBytes(3).toString('hex')}`
        const secVal = `hib_tok_${randomBytes(8).toString('hex')}`
        await Secret.create(secName, secVal, apiOpts)
        try {
          await sbx.updateNetwork({
            allowOut: ['api.mock.test'],
            rules: { 'api.mock.test': [{ transform: { headers: { 'X-Hib': `Bearer ${Secret.fill(secName)}` } } }] },
          })
          stats.netUpdates++
          const pre = await sbx.commands.run('curl -fsS --max-time 8 https://api.mock.test/echo', { timeoutMs: 15_000 })
          assert.ok(pre.stdout.includes(`Bearer ${secVal}`), 'pre-hibernate broker failed')

          const susp = await rawAPI('POST', `/v1/sandboxes/${sbx.sandboxId}/suspend`, {
            level: 'hibernate',
            operationID: `hib-${randomBytes(6).toString('hex')}`,
          })
          assert.equal(susp.status, 200, `hibernate failed: ${susp.status} ${susp.text}`)
          stats.hibernates++

          await sbx.connect()
          stats.resumes++

          const fc = await sbx.commands.run('curl -fsS --max-time 3 https://api.mock.test/echo || echo FAIL_CLOSED_OK', { timeoutMs: 10_000 })
          assert.ok(fc.stdout.includes('FAIL_CLOSED_OK'), 'post-hibernate dynamic broker did not fail closed!')

          await sbx.updateNetwork({
            allowOut: ['api.mock.test'],
            rules: { 'api.mock.test': [{ transform: { headers: { 'X-Hib': `Bearer ${Secret.fill(secName)}` } } }] },
          })
          stats.netUpdates++
          const post = await sbx.commands.run('curl -fsS --max-time 8 https://api.mock.test/echo', { timeoutMs: 15_000 })
          assert.ok(post.stdout.includes(`Bearer ${secVal}`), 'post-hibernate re-hydrated broker failed')
        } finally {
          await Secret.destroy(secName, apiOpts).catch(() => {})
        }
      }
    } catch (e) {
      recordErr(`trackD-w${wIdx}`, 'lifecycle-snap-hib', e)
      await sleep(isCapacity503(e) ? 300 : 1000)
    } finally {
      for (const f of forkClones) {
        if (f && typeof f.kill === 'function') {
          await f.kill().catch(() => {})
          stats.kills++
        }
      }
      if (snapId) {
        await client.Sandbox.deleteSnapshot(snapId).catch(() => {})
      }
      if (sbx) {
        await sbx.kill().catch(() => {})
        stats.kills++
      }
    }
  }
}

// =========================================================================
// TRACK F: Extreme / Tricky / Adversarial Creations & Concurrency Grinder
// =========================================================================

// F1 + F2: Mid-Create Client Abort (40..450ms) + Ultra-Short TTL (1s/2s/3s) Cliff
async function runTrackFMidAbortAndShortTTL() {
  const abortDelays = [40, 120, 250, 450]
  let iter = 0
  while (keepRunning()) {
    iter++
    // --- F1: Mid-Create Client Abort ---
    const delayMs = abortDelays[iter % abortDelays.length]
    try {
      const ac = new AbortController()
      const timer = setTimeout(() => ac.abort(), delayMs)
      try {
        const res = await rawAPI('POST', '/v2/sandboxes', {
          templateID: iter % 2 === 0 ? 'python' : 'base',
          timeout: 15, // short TTL so if server finished after client drop, expiry reaps it cleanly
          metadata: { track: 'F1-abort', delayMs: String(delayMs) },
        }, { signal: ac.signal })
        clearTimeout(timer)
        if (res.status === 500) {
          recordErr('trackF-abort', 'mid-abort-500', new Error(`500 on abortable create: ${res.text}`))
        } else if (res.status === 201 && res.json?.sandboxID) {
          stats.creates++
          await rawAPI('DELETE', `/sandboxes/${res.json.sandboxID}`).catch(() => {})
          stats.kills++
        }
      } catch (e) {
        clearTimeout(timer)
        if (e?.name !== 'AbortError') {
          recordErr('trackF-abort', 'mid-abort-net', e)
        }
      }
      stats.midCreateAborts++
    } catch (e) {
      recordErr('trackF-abort', 'mid-abort', e)
    }

    // --- F2: Ultra-Short TTL Cliff (1s / 2s / 3s) ---
    let shortSbx = null
    try {
      const ttlSec = 1 + (iter % 3) // 1s, 2s, 3s
      const res = await rawAPI('POST', '/v2/sandboxes', {
        templateID: 'base',
        timeout: ttlSec,
        metadata: { track: 'F2-short-ttl', ttl: String(ttlSec) },
      })
      if (res.status === 500) {
        recordErr('trackF-shortttl', 'create-500', new Error(`500 on short TTL create: ${res.text}`))
      } else if (res.status === 503 || res.status === 429) {
        stats.expected503Count++
      } else if (res.status === 409) {
        recordErr('trackF-shortttl', 'create-409', new Error(`409 on short TTL create: ${res.text}`))
      } else if (res.status === 201 && res.json?.sandboxID) {
        stats.creates++
        stats.createsBase++
        const sid = res.json.sandboxID
        // Race getInfo + setTimeout(1s) + list + pause right across the 1-3s expiry cliff!
        const rList = await Promise.allSettled([
          rawAPI('GET', `/sandboxes/${sid}`),
          rawAPI('POST', `/sandboxes/${sid}/timeout`, { timeout: 1 }),
          rawAPI('GET', '/v2/sandboxes?limit=50'),
          rawAPI('POST', `/sandboxes/${sid}/pause`),
        ])
        for (const r of rList) {
          if (r.status === 'fulfilled') {
            if (r.value.status === 500) {
              recordErr('trackF-shortttl', 'cliff-race-500', new Error(`500 during short-TTL race: ${r.value.text}`))
            } else if (r.value.status === 409 && /runtime_version_unavailable/i.test(r.value.text)) {
              recordErr('trackF-shortttl', 'cliff-race-409-version', new Error(`409 runtime_version_unavailable: ${r.value.text}`))
            }
          }
        }
        stats.naturalExpiries++
        stats.shortTtlEdgeRuns++
      }
    } catch (e) {
      recordErr('trackF-shortttl', 'short-ttl', e)
    } finally {
      if (shortSbx) await shortSbx.kill().catch(() => {})
    }
    await sleep(smokeMode ? 400 : 1200)
  }
}

// F3 + F4: Heavy Metadata + Special-Char EnvVars + Composite Kitchen-Sink Create
async function runTrackFHeavyMetaAndKitchenSink() {
  let iter = 0
  while (keepRunning()) {
    iter++
    const tag = `f3-${iter}-${randomBytes(4).toString('hex')}`
    // --- F3: Heavy Metadata (32 keys, Unicode/quotes/1KiB) + Tricky EnvVars (32 keys, shell metachars) ---
    let metaSbx = null
    let metaFork = null
    try {
      const metadata = { soak_tag: tag, unicode: '中文测试🚀"quotes"\nline2' }
      for (let k = 0; k < 30; k++) {
        metadata[`meta_key_${k}`] = `val_${k}_` + 'M'.repeat(512)
      }
      const trickyVal = `$(echo SHOULD_NOT_EXEC) \`uname\` 'single' "double" a\\b=c\nline2_中文🚀`
      const envVars = {
        SOAK_TRICKY: trickyVal,
        SOAK_LONG: 'E'.repeat(2048),
      }
      for (let k = 0; k < 30; k++) {
        envVars[`SOAK_ENV_${k}`] = `ev_${k}_${'V'.repeat(200)}`
      }

      metaSbx = await createWithCapRetry('python', {
        timeoutMs: 180_000,
        metadata,
        envs: envVars,
      })
      if (metaSbx) {
        // Verify exact byte-for-byte env preservation without shell interpretation
        const pyCheck = `python3 -c 'import os, json; print(json.dumps({"tricky": os.environ.get("SOAK_TRICKY"), "longLen": len(os.environ.get("SOAK_LONG", "")), "k29": os.environ.get("SOAK_ENV_29", "")[:10]}))'`
        const er = await metaSbx.commands.run(pyCheck, { timeoutMs: 20_000 })
        const parsed = JSON.parse(er.stdout.trim())
        assert.equal(parsed.tricky, trickyVal, 'tricky envVar corrupted or shell-expanded!')
        assert.equal(parsed.longLen, 2048, 'long envVar truncated!')
        assert.equal(parsed.k29, 'ev_29_VVVV', '30th envVar missing!')
        stats.execs++

        // Verify metadata filter query via GET /v2/sandboxes?metadata=...
        const filterQ = encodeURIComponent(`soak_tag=${tag}`)
        const lr = await rawAPI('GET', `/v2/sandboxes?metadata=${filterQ}`)
        assert.equal(lr.status, 200, `metadata list filter failed: ${lr.status} ${lr.text}`)
        assert.ok(Array.isArray(lr.json) && lr.json.some((x) => x.sandboxID === metaSbx.sandboxId), 'filtered sandbox not found in list!')
        stats.listCalls++

        // Verify Pause -> Connect preserves tricky envVars & metadata
        assert.equal(await metaSbx.pause(), true)
        stats.pauses++
        await metaSbx.connect()
        stats.resumes++
        const afterResume = await metaSbx.commands.run(pyCheck, { timeoutMs: 20_000 })
        assert.equal(JSON.parse(afterResume.stdout.trim()).tricky, trickyVal, 'tricky envVar lost after pause/connect!')

        // Verify Fork(1) preserves metadata & envVars
        const forked = await metaSbx.fork({ count: 1, timeoutMs: 90_000 })
        if (forked[0] && typeof forked[0].kill === 'function') {
          metaFork = forked[0]
          stats.forks++
          const fRes = await metaFork.commands.run(pyCheck, { timeoutMs: 20_000 })
          assert.equal(JSON.parse(fRes.stdout.trim()).tricky, trickyVal, 'tricky envVar lost in fork!')
          await metaFork.kill()
          stats.kills++
          metaFork = null
        }

        await metaSbx.kill()
        stats.kills++
        metaSbx = null
        stats.heavyMetaRuns++
      }
    } catch (e) {
      recordErr('trackF-heavymeta', 'heavy-meta', e)
    } finally {
      if (metaFork) { await metaFork.kill().catch(() => {}); stats.kills++ }
      if (metaSbx) { await metaSbx.kill().catch(() => {}); stats.kills++ }
    }

    // --- F4: Composite Kitchen-Sink (python + metadata + envVars + non-broker DNS + dynamic broker + fork credential isolation!) ---
    const secName = `soak-ks-${iter}-${randomBytes(3).toString('hex')}`
    const secVal = `ks_secret_${randomBytes(10).toString('hex')}`
    let ksSbx = null
    let ksFork = null
    try {
      await Secret.create(secName, secVal, apiOpts)
      stats.secretOps++

      ksSbx = await createWithCapRetry('python', {
        timeoutMs: 240_000,
        metadata: { track: 'F4-kitchen-sink', iter: String(iter) },
        envs: { KS_MODE: 'full_stack', KS_TAG: tag },
        network: {
          allowPublicTraffic: false,
          // Mix non-broker domain (d1.mock.test) + brokered host (api.mock.test) simultaneously!
          allowOut: ['d1.mock.test', 'api.mock.test'],
          rules: {
            'api.mock.test': [{ transform: { headers: { 'X-KS-Auth': `Bearer ${Secret.fill(secName)}` } } }],
          },
        },
      })
      if (ksSbx) {
        await ksSbx.files.write('/tmp/mock-ca.crt', mockCaPem)
        // 1. Both non-broker DNS HTTPS AND dynamic broker injection must work simultaneously
        const bothRes = await ksSbx.commands.run(`
          set -e
          curl -fsS --cacert /tmp/mock-ca.crt --max-time 8 https://d1.mock.test/echo >/dev/null
          out=$(curl -fsS --max-time 8 https://api.mock.test/echo)
          echo "$out" | grep -q "Bearer ${secVal}" || { echo "KS_BROKER_FAIL:$out" >&2; exit 1; }
          test "$KS_MODE" = "full_stack"
          echo "KS_BOTH_OK"
        `, { timeoutMs: 25_000 })
        assert.ok(bothRes.stdout.includes('KS_BOTH_OK'), `kitchen-sink mixed egress failed: ${bothRes.stderr}`)
        stats.nonBrokerHttpsReqs++
        stats.dynamicBrokerReqs++

        // 2. Fork(1) from kitchen-sink parent -> child MUST NOT inherit parent's dynamic broker credential!
        const forked = await ksSbx.fork({ count: 1, timeoutMs: 90_000 })
        if (forked[0] && typeof forked[0].kill === 'function') {
          ksFork = forked[0]
          stats.forks++
          const childIso = await ksFork.commands.run(`
            out=$(curl -fsS --max-time 4 https://api.mock.test/echo 2>/dev/null || echo CHILD_BLOCKED)
            if echo "$out" | grep -Fq "${secVal}"; then
              echo "FAIL:FORK_LEAKED_PARENT_SECRET"
            else
              echo "FORK_CRED_ISOLATED_OK"
            fi
          `, { timeoutMs: 15_000 })
          if (!childIso.stdout.includes('FORK_CRED_ISOLATED_OK')) {
            stats.securityProbeFailures++
            recordErr('trackF-kitchensink', 'fork-cred-leak', new Error(`fork inherited parent secret: ${childIso.stdout}`))
          }
          await ksFork.kill()
          stats.kills++
          ksFork = null
        }

        await ksSbx.kill()
        stats.kills++
        ksSbx = null
        stats.kitchenSinkRuns++
      }
    } catch (e) {
      recordErr('trackF-kitchensink', 'kitchen-sink', e)
    } finally {
      if (ksFork) { await ksFork.kill().catch(() => {}); stats.kills++ }
      if (ksSbx) { await ksSbx.kill().catch(() => {}); stats.kills++ }
      await Secret.destroy(secName, apiOpts).catch(() => {})
      stats.secretOps++
    }
    await sleep(smokeMode ? 500 : 2000)
  }
}

// F5 + F6: Concurrent Idempotency Replay Storm + High-Density Negative/Fuzz Create Battery
async function runTrackFIdempotencyAndFuzz() {
  let iter = 0
  while (keepRunning()) {
    iter++
    // --- F5: Concurrent Idempotency Replay Storm (suspend / resume / lifetime with same & conflicting operationID) ---
    let sbx = null
    try {
      sbx = await createWithCapRetry('base', { timeoutMs: 180_000 })
      if (sbx) {
        const sid = sbx.sandboxId
        const opPause = `idem-p-${iter}-${randomBytes(4).toString('hex')}`
        // 5 identical pause replays + 2 conflicting payload (level=hibernate) with SAME operationID
        const storm = await Promise.all([
          ...Array.from({ length: 5 }, () => rawAPI('POST', `/v1/sandboxes/${sid}/suspend`, { level: 'pause', operationID: opPause })),
          ...Array.from({ length: 2 }, () => rawAPI('POST', `/v1/sandboxes/${sid}/suspend`, { level: 'hibernate', operationID: opPause })),
        ])
        for (const r of storm) {
          if (r.status === 500) {
            recordErr('trackF-idem', 'suspend-storm-500', new Error(`500 on idempotent suspend storm: ${r.text}`))
          }
        }
        // Resume storm (4 identical)
        const opRes = `idem-r-${iter}-${randomBytes(4).toString('hex')}`
        const resStorm = await Promise.all(
          Array.from({ length: 4 }, () => rawAPI('POST', `/v1/sandboxes/${sid}/resume`, { operationID: opRes }))
        )
        for (const r of resStorm) {
          if (r.status === 500) {
            recordErr('trackF-idem', 'resume-storm-500', new Error(`500 on idempotent resume storm: ${r.text}`))
          }
        }
        // Lifetime storm (3 identical + 1 conflicting timeout)
        const opLife = `idem-l-${iter}-${randomBytes(4).toString('hex')}`
        const lifeStorm = await Promise.all([
          ...Array.from({ length: 3 }, () => rawAPI('POST', `/v1/sandboxes/${sid}/lifetime`, { timeout: 240, operationID: opLife })),
          rawAPI('POST', `/v1/sandboxes/${sid}/lifetime`, { timeout: 120, operationID: opLife }),
        ])
        for (const r of lifeStorm) {
          if (r.status === 500) {
            recordErr('trackF-idem', 'lifetime-storm-500', new Error(`500 on idempotent lifetime storm: ${r.text}`))
          }
        }
        await sbx.kill()
        stats.kills++
        sbx = null
        stats.idempotencyStorms++
      }
    } catch (e) {
      recordErr('trackF-idem', 'idempotency-storm', e)
    } finally {
      if (sbx) { await sbx.kill().catch(() => {}); stats.kills++ }
    }

    // --- F6: High-Density Negative / Malformed / Boundary Create Fuzz Battery ---
    try {
      const tooManyMeta = {}
      for (let i = 0; i < 65; i++) tooManyMeta[`k${i}`] = 'v'
      const cases = [
        { name: 'bad-template', fn: () => rawAPI('POST', '/v2/sandboxes', { templateID: 'no-such-tpl-xyz', timeout: 60 }) },
        { name: 'timeout-zero', fn: () => rawAPI('POST', '/v2/sandboxes', { templateID: 'base', timeout: 0 }) },
        { name: 'timeout-neg', fn: () => rawAPI('POST', '/v2/sandboxes', { templateID: 'base', timeout: -10 }) },
        { name: 'timeout-huge', fn: () => rawAPI('POST', '/v2/sandboxes', { templateID: 'base', timeout: 999999 }) },
        { name: 'meta-65-keys', fn: () => rawAPI('POST', '/v2/sandboxes', { templateID: 'base', metadata: tooManyMeta }) },
        { name: 'env-bad-key', fn: () => rawAPI('POST', '/v2/sandboxes', { templateID: 'base', envVars: { 'BAD-KEY=1': 'x' } }) },
        { name: 'env-5kb-val', fn: () => rawAPI('POST', '/v2/sandboxes', { templateID: 'base', envVars: { BIG: 'A'.repeat(5000) } }) },
        { name: 'forbidden-domain', fn: () => rawAPI('POST', '/v2/sandboxes', { templateID: 'base', network: { allowOut: ['not-allowed.invalid'] } }) },
        { name: 'missing-secret', fn: () => rawAPI('POST', '/v2/sandboxes', { templateID: 'base', network: { allowOut: ['api.mock.test'], rules: { 'api.mock.test': [{ transform: { headers: { Authorization: `Bearer ${Secret.fill('missing-secret-xyz')}` } } }] } } }) },
        { name: 'bad-cidr', fn: () => rawAPI('POST', '/v2/sandboxes', { templateID: 'base', network: { allowOut: ['999.999.999.999/32'] } }) },
        { name: 'truncated-json', fn: () => rawAPI('POST', '/v2/sandboxes', undefined, { rawBody: '{"templateID":"base",' }) },
        { name: 'bad-api-key', fn: () => rawAPI('POST', '/v2/sandboxes', { templateID: 'base' }, { apiKey: 'wrong-key-soak' }) },
        { name: 'bad-create-intent', fn: () => rawAPI('POST', '/v1/create-intents', { version: 1, clusterId: 'local', owner: { nodeId: 'local', incarnation: 'bogus', generation: 1 }, key: 'bad', spec: { templateID: 'base', storageBindingID: 'missing', timeout: 60 } }) },
      ]
      const results = await Promise.all(cases.map(async (c) => ({ name: c.name, res: await c.fn() })))
      for (const { name, res } of results) {
        stats.negativeFuzzChecks++
        if (res.status === 500) {
          recordErr('trackF-fuzz', `fuzz-500-${name}`, new Error(`500 on invalid case ${name}: ${res.text}`))
        } else if (res.status >= 200 && res.status < 300) {
          recordErr('trackF-fuzz', `fuzz-accepted-${name}`, new Error(`invalid case ${name} unexpectedly succeeded (${res.status}): ${res.text}`))
          if (res.json?.sandboxID) await rawAPI('DELETE', `/sandboxes/${res.json.sandboxID}`).catch(() => {})
        }
      }
    } catch (e) {
      recordErr('trackF-fuzz', 'fuzz-battery', e)
    }
    await sleep(smokeMode ? 500 : 1500)
  }
}

// F7 + F8: Lifecycle Race Grinder + Hostile Guest Abuse (OOM/ForkBomb/Inodes) + App Port 8080 Proxy Stress
async function runTrackFRaceGrinderAndAppPort() {
  let iter = 0
  let lastAbuseAt = 0
  while (keepRunning()) {
    iter++
    // --- F7A: Same-Sandbox Conflicting Lifecycle Race Grinder ---
    let raceSbx = null
    const extraClean = []
    try {
      raceSbx = await createWithCapRetry('base', { timeoutMs: 120_000 })
      if (raceSbx) {
        const mode = iter % 4
        let settled
        if (mode === 0) {
          // pause + kill concurrently
          settled = await Promise.allSettled([raceSbx.pause(), raceSbx.kill()])
        } else if (mode === 1) {
          // snapshot + pause + updateNetwork concurrently
          settled = await Promise.allSettled([
            raceSbx.createSnapshot().then((sn) => { if (sn?.snapshotId) client.Sandbox.deleteSnapshot(sn.snapshotId).catch(() => {}) }),
            raceSbx.pause(),
            raceSbx.updateNetwork({ allowOut: ['d1.mock.test'] }),
          ])
        } else if (mode === 2) {
          // fork(3) + kill parent concurrently
          settled = await Promise.allSettled([
            raceSbx.fork({ count: 3, timeoutMs: 60_000 }).then((arr) => {
              for (const f of arr || []) if (f && typeof f.kill === 'function') extraClean.push(f)
            }),
            sleep(80).then(() => raceSbx.kill()),
          ])
        } else {
          // hibernate + exec + connect concurrently
          settled = await Promise.allSettled([
            rawAPI('POST', `/v1/sandboxes/${raceSbx.sandboxId}/suspend`, { level: 'hibernate', operationID: `rhib-${iter}-${randomBytes(3).toString('hex')}` }),
            raceSbx.commands.run('echo hi-during-hib', { timeoutMs: 10_000 }),
            sleep(100).then(() => raceSbx.connect()),
          ])
        }
        for (const r of settled) {
          if (r.status === 'rejected') {
            const msg = r.reason?.message || String(r.reason)
            if (/\b500\b|internal server error/i.test(msg)) {
              stats.http500Count++
              recordErr('trackF-race', `grind-mode${mode}-500`, r.reason)
            }
          } else if (r.value && typeof r.value.status === 'number' && r.value.status === 500) {
            stats.http500Count++
            recordErr('trackF-race', `grind-mode${mode}-500`, new Error(r.value.text))
          }
        }
        stats.lifecycleRaceGrinds++
      }
    } catch (e) {
      recordErr('trackF-race', 'race-grinder', e)
    } finally {
      for (const f of extraClean) { await f.kill().catch(() => {}); stats.kills++ }
      if (raceSbx) { await raceSbx.kill().catch(() => {}); stats.kills++ }
    }

    // --- F8: App Port 8080 Proxy Concurrency + Streaming Abort + Mid-Transfer Kill ---
    let srvSbx = null
    try {
      srvSbx = await createWithCapRetry('python', { timeoutMs: 120_000 })
      if (srvSbx) {
        const srvScript = `cat << 'PY' > /tmp/srv.py
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import time
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == '/small':
            b = b'hello-port-8080'
            self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
        elif self.path == '/big':
            b = b'B' * (512 * 1024)
            self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
        elif self.path == '/stream':
            self.send_response(200); self.send_header('Content-Type', 'text/plain'); self.end_headers()
            try:
                for i in range(40):
                    self.wfile.write(f'chunk-{i}\\n'.encode()); self.wfile.flush(); time.sleep(0.15)
            except Exception:
                pass
        else:
            self.send_response(404); self.end_headers()
ThreadingHTTPServer(('0.0.0.0', 8080), H).serve_forever()
PY
python3 /tmp/srv.py >/dev/null 2>&1 &
for i in $(seq 1 30); do curl -fsS http://127.0.0.1:8080/small >/dev/null && echo READY && break; sleep 0.1; done`
        const up = await srvSbx.commands.run(srvScript, { timeoutMs: 15_000 })
        assert.ok(up.stdout.includes('READY'), `python port 8080 server failed to start: ${up.stderr}`)

        const proxyHeaders = {
          'E2b-Sandbox-Id': srvSbx.sandboxId,
          'E2b-Sandbox-Port': '8080',
          'X-Access-Token': srvSbx.envdAccessToken || '',
        }
        // 16 concurrent /small + 4 concurrent /big (512 KiB) via guestproxy
        const tProxy = performance.now()
        const batch = await Promise.all([
          ...Array.from({ length: 16 }, () => fetch(`${sandboxUrl}/small`, { headers: proxyHeaders }).then(async (r) => ({ st: r.status, body: await r.text() }))),
          ...Array.from({ length: 4 }, () => fetch(`${sandboxUrl}/big`, { headers: proxyHeaders }).then(async (r) => ({ st: r.status, len: (await r.arrayBuffer()).byteLength }))),
        ])
        recordLat('appPortProxy', performance.now() - tProxy)
        for (let i = 0; i < 16; i++) {
          assert.equal(batch[i].st, 200, `port8080 /small status=${batch[i].st}`)
          assert.equal(batch[i].body, 'hello-port-8080')
        }
        for (let i = 16; i < 20; i++) {
          assert.equal(batch[i].st, 200, `port8080 /big status=${batch[i].st}`)
          assert.equal(batch[i].len, 512 * 1024)
        }
        stats.appPortProxyReqs += 20

        // 3 client-aborted /stream requests
        await Promise.allSettled(Array.from({ length: 3 }, async () => {
          const ac = new AbortController()
          setTimeout(() => ac.abort(), 120)
          try {
            const r = await fetch(`${sandboxUrl}/stream`, { headers: proxyHeaders, signal: ac.signal })
            await r.text()
          } catch {}
        }))
        stats.appPortProxyReqs += 3

        // 2 active /stream requests killed mid-transfer via sbx.kill()!
        const midStreams = Array.from({ length: 2 }, () =>
          fetch(`${sandboxUrl}/stream`, { headers: proxyHeaders }).then((r) => r.text()).catch(() => {})
        )
        await sleep(150)
        await srvSbx.kill()
        stats.kills++
        srvSbx = null
        await Promise.race([Promise.allSettled(midStreams), sleep(5_000)])
        stats.appPortProxyReqs += 2
      }
    } catch (e) {
      recordErr('trackF-appport', 'port-8080-proxy', e)
    } finally {
      if (srvSbx) { await srvSbx.kill().catch(() => {}); stats.kills++ }
    }

    // --- F7B: Periodic Hostile Guest Abuse (Guest OOM + Fork Bomb + 8k Inode Burst + Sibling Isolation) ---
    const now = Date.now()
    if (now - lastAbuseAt > (smokeMode ? 45_000 : 5 * 60_000)) {
      let hostile = null
      let sibling = null
      try {
        [hostile, sibling] = await Promise.all([
          createWithCapRetry('python', { timeoutMs: 120_000 }),
          createWithCapRetry('base', { timeoutMs: 120_000 }),
        ])
        if (hostile && sibling) {
          lastAbuseAt = Date.now()
          // 1. Trigger Guest OOM killer inside hostile VM (should kill python process, NOT crash host/sibling)
          await hostile.commands.run(
            `python3 -c 'a=[]; [a.append(bytearray(16*1024*1024)) for _ in range(60)]' 2>&1 || echo OOM_HANDLED`,
            { timeoutMs: 30_000 }
          ).catch(() => {})
          // 2. Bounded 80-process fork storm + 5,000 small-file inode burst
          await hostile.commands.run(
            `python3 -c 'import os; os.makedirs("/tmp/ino", exist_ok=True); [open(f"/tmp/ino/f{i}", "w").close() for i in range(5000)]' && for i in $(seq 1 60); do sleep 0.3 & done; wait; echo ABUSE_DONE`,
            { timeoutMs: 30_000 }
          ).catch(() => {})
          // Sibling MUST remain 100% healthy and responsive
          const sibChk = await sibling.commands.run('echo sibling-alive-after-abuse', { timeoutMs: 15_000 })
          assert.equal(sibChk.stdout.trim(), 'sibling-alive-after-abuse', 'sibling impacted by hostile guest OOM/inode/fork storm!')
          stats.guestAbuseRuns++
        }
      } catch (e) {
        recordErr('trackF-abuse', 'guest-abuse', e)
      } finally {
        if (hostile) { await hostile.kill().catch(() => {}); stats.kills++ }
        if (sibling) { await sibling.kill().catch(() => {}); stats.kills++ }
      }
    }
    await sleep(smokeMode ? 400 : 1200)
  }
}

// =========================================================================
// TRACK E: Scheduled Chaos & Fault Injection (ENOSPC, CPU, Burst, Restart, SIGKILL)
// =========================================================================
async function chaosDiskEnospc() {
  let victim = null, sibling = null
  try {
    [victim, sibling] = await Promise.all([
      createWithCapRetry('base', { timeoutMs: 120_000 }),
      createWithCapRetry('base', { timeoutMs: 120_000 }),
    ])
    if (!victim || !sibling) return
    const fill = await victim.commands.run('dd if=/dev/zero of=/tmp/fill.bin bs=1048576 count=1500 2>&1 || echo ENOSPC_HIT', { timeoutMs: 45_000 })
    assert.ok(/No space left|ENOSPC_HIT/i.test(fill.stdout + fill.stderr), 'victim did not hit disk bound')
    const sibRes = await sibling.commands.run('echo sibling-ok > /tmp/ok.txt && cat /tmp/ok.txt', { timeoutMs: 15_000 })
    assert.equal(sibRes.stdout.trim(), 'sibling-ok', 'sibling impacted by victim ENOSPC')
    stats.chaosDiskTests++
  } catch (e) {
    recordErr('trackE-disk', 'enospc', e)
  } finally {
    if (victim) { await victim.kill().catch(() => {}); stats.kills++ }
    if (sibling) { await sibling.kill().catch(() => {}); stats.kills++ }
  }
}

async function chaosCpuBurn() {
  let victim = null, sibling = null
  try {
    [victim, sibling] = await Promise.all([
      createWithCapRetry('base', { timeoutMs: 120_000 }),
      createWithCapRetry('base', { timeoutMs: 120_000 }),
    ])
    if (!victim || !sibling) return
    const burn = await victim.commands.run('yes >/dev/null & yes >/dev/null & sleep 6; kill %1 %2 2>/dev/null || true', { background: true, timeoutMs: 30_000 })
    await sleep(1000)
    const sibRes = await sibling.commands.run('echo cpu-iso-ok', { timeoutMs: 15_000 })
    assert.equal(sibRes.stdout.trim(), 'cpu-iso-ok')
    await burn.wait().catch(() => {})
    stats.chaosCpuTests++
  } catch (e) {
    recordErr('trackE-cpu', 'cpu-burn', e)
  } finally {
    if (victim) { await victim.kill().catch(() => {}); stats.kills++ }
    if (sibling) { await sibling.kill().catch(() => {}); stats.kills++ }
  }
}

async function chaosCapacityBurst() {
  const created = []
  try {
    const burstN = maxInstances + 10
    const results = await Promise.allSettled(
      Array.from({ length: burstN }, () => client.Sandbox.create('base', { timeoutMs: 45_000, retries: 0 }))
    )
    for (const r of results) {
      if (r.status === 'fulfilled') {
        created.push(r.value)
        stats.creates++
        stats.createsBase++
      } else {
        const msg = r.reason?.message || String(r.reason)
        if (/\b500\b|internal server error/i.test(msg)) {
          stats.http500Count++
          recordErr('trackE-burst', 'burst-500', r.reason)
        } else {
          stats.expected503Count++
        }
      }
    }
    stats.chaosBurstTests++
  } finally {
    await Promise.allSettled(created.map((s) => s.kill().then(() => { stats.kills++ })))
  }
}

async function chaosRestart(signalName) {
  inRestartWindow = true
  try {
    const cmd = `set -euo pipefail
      PID=$(pgrep -xo cellglen || cat ${deployDir}/controller.pid 2>/dev/null || true)
      if [ -n "$PID" ]; then
        kill -${signalName} "$PID" 2>/dev/null || true
        for i in $(seq 1 250); do kill -0 "$PID" 2>/dev/null || break; sleep 0.2; done
        if kill -0 "$PID" 2>/dev/null; then
          kill -9 "$PID" 2>/dev/null || true
          sleep 1
        fi
      fi
      setsid ${cellglenBin} serve controller -config ${deployDir}/config/sandboxd.json >> ${deployDir}/controller.log 2>&1 </dev/null &
      sleep 1
      pgrep -xo cellglen > ${deployDir}/controller.pid || true
    `
    await execFileAsync('ssh', [sshTarget, cmd], { timeout: 65_000 })
    const ok = await waitControllerHealthy(65_000)
    assert.ok(ok, `controller failed to recover after ${signalName}`)
    await execFileAsync('ssh', [sshTarget, `pgrep -xo cellglen > ${deployDir}/controller.pid || true`], { timeout: 10_000 }).catch(() => {})
    if (signalName === 'KILL') stats.chaosSigkillRestarts++
    else stats.chaosGracefulRestarts++
  } catch (e) {
    inRestartWindow = false
    recordErr('trackE-restart', signalName, e)
  } finally {
    await sleep(3000)
    inRestartWindow = false
  }
}

async function runTrackEChaos() {
  if (smokeMode) {
    await sleep(25_000); if (keepRunning()) await chaosDiskEnospc()
    await sleep(15_000); if (keepRunning()) await chaosCpuBurn()
    await sleep(15_000); if (keepRunning()) await chaosCapacityBurst()
    await sleep(15_000); if (keepRunning()) await chaosRestart('TERM')
    return
  }
  const schedule = [
    { h: 2, fn: chaosDiskEnospc },
    { h: 3, fn: chaosCpuBurn },
    { h: 4, fn: chaosCapacityBurst },
    { h: 6, fn: () => chaosRestart('TERM') },
    { h: 8, fn: chaosDiskEnospc },
    { h: 9, fn: chaosCpuBurn },
    { h: 10, fn: chaosCapacityBurst },
    { h: 12, fn: () => chaosRestart('KILL') },
    { h: 12.2, fn: chaosCapacityBurst },
    { h: 14, fn: chaosDiskEnospc },
    { h: 15, fn: chaosCpuBurn },
    { h: 18, fn: () => chaosRestart('TERM') },
    { h: 20, fn: chaosDiskEnospc },
    { h: 20.5, fn: chaosCapacityBurst },
    { h: 21, fn: chaosCpuBurn },
  ]
  for (const item of schedule) {
    const targetMs = startMs + item.h * 3600_000
    while (keepRunning() && Date.now() < targetMs) await sleep(5_000)
    if (!keepRunning()) break
    console.log(`[CHAOS H${item.h}] starting`)
    await item.fn()
    console.log(`[CHAOS H${item.h}] done`)
  }
}

// =========================================================================
// Live Status & Hourly Summary Reporter
// =========================================================================
function buildSnapshot() {
  const elapsedSec = Math.round((Date.now() - startMs) / 1000)
  return {
    ts: new Date().toISOString(),
    elapsedSec,
    remainingSec: Math.max(0, Math.round((endMs - Date.now()) / 1000)),
    maxInstances,
    creates: stats.creates,
    createsBase: stats.createsBase,
    createsPython: stats.createsPython,
    kills: stats.kills,
    naturalExpiries: stats.naturalExpiries,
    execs: stats.execs,
    fileOps: stats.fileOps,
    metricsCalls: stats.metricsCalls,
    listCalls: stats.listCalls,
    streamCutoffs: stats.streamCutoffs,
    sameSidRaces: stats.sameSidRaces,
    nonBrokerDnsBursts: stats.nonBrokerDnsBursts,
    nonBrokerHttpsReqs: stats.nonBrokerHttpsReqs,
    staticBrokerReqs: stats.staticBrokerReqs,
    dynamicBrokerReqs: stats.dynamicBrokerReqs,
    wildcardSubdomainsTested: stats.wildcardSubdomainsTested,
    netUpdates: stats.netUpdates,
    secretOps: stats.secretOps,
    securityProbeRounds: stats.securityProbeRounds,
    securityProbeFailures: stats.securityProbeFailures,
    pauses: stats.pauses,
    resumes: stats.resumes,
    snapshots: stats.snapshots,
    forks: stats.forks,
    hibernates: stats.hibernates,
    trackF: {
      midCreateAborts: stats.midCreateAborts,
      shortTtlEdgeRuns: stats.shortTtlEdgeRuns,
      heavyMetaRuns: stats.heavyMetaRuns,
      kitchenSinkRuns: stats.kitchenSinkRuns,
      idempotencyStorms: stats.idempotencyStorms,
      negativeFuzzChecks: stats.negativeFuzzChecks,
      lifecycleRaceGrinds: stats.lifecycleRaceGrinds,
      guestAbuseRuns: stats.guestAbuseRuns,
      appPortProxyReqs: stats.appPortProxyReqs,
    },
    chaos: {
      disk: stats.chaosDiskTests,
      cpu: stats.chaosCpuTests,
      burst: stats.chaosBurstTests,
      sigterm: stats.chaosGracefulRestarts,
      sigkill: stats.chaosSigkillRestarts,
    },
    http500Count: stats.http500Count,
    expected503Count: stats.expected503Count,
    unexpectedErrors: stats.unexpectedErrors,
    latMs: {
      createP50: pct(stats.lat.create, 50),
      createP95: pct(stats.lat.create, 95),
      netUpdateP50: pct(stats.lat.netUpdate, 50),
      netUpdateP95: pct(stats.lat.netUpdate, 95),
      pauseP50: pct(stats.lat.pause, 50),
      pauseP95: pct(stats.lat.pause, 95),
      resumeP50: pct(stats.lat.resume, 50),
      resumeP95: pct(stats.lat.resume, 95),
      forkP50: pct(stats.lat.fork, 50),
      forkP95: pct(stats.lat.fork, 95),
      streamCutoffP50: pct(stats.lat.streamCutoff, 50),
      streamCutoffP95: pct(stats.lat.streamCutoff, 95),
      appPortProxyP50: pct(stats.lat.appPortProxy, 50),
      appPortProxyP95: pct(stats.lat.appPortProxy, 95),
    },
    recentErrors: stats.recentErrors.slice(-10),
  }
}

async function runReporter() {
  let nextHourMark = startMs + 3600_000
  while (keepRunning()) {
    await sleep(smokeMode ? 15_000 : 60_000)
    const snap = buildSnapshot()
    try {
      fs.writeFileSync(statusPath, JSON.stringify(snap, null, 2))
    } catch {}
    if (smokeMode || Date.now() >= nextHourMark) {
      if (!smokeMode) {
        stats.hourly.push(snap)
        nextHourMark += 3600_000
      }
      console.log('[SOAK_SUMMARY]', JSON.stringify(snap))
    }
  }
}

async function main() {
  console.log(`[SOAK24H] starting durationSec=${durationSec} smoke=${smokeMode} maxInstances=${maxInstances} apiUrl=${apiUrl}`)
  const tasks = [
    // Track A: 9 workers in full mode (2 in smoke)
    ...Array.from({ length: smokeMode ? 2 : 9 }, (_, i) => runTrackAWorker(i)),
    // Track B: 3 long-lived sandboxes (1 in smoke) + cutoff/race worker
    ...Array.from({ length: smokeMode ? 1 : 3 }, (_, i) => runTrackBLongLived(i)),
    runTrackBCutoffAndRaces(),
    // Track C: 3 non-broker DNS workers (1 in smoke) + 2 broker/wildcard workers (1 in smoke) + security probe
    ...Array.from({ length: smokeMode ? 1 : 3 }, (_, i) => runTrackCNonBrokerDNS(i)),
    ...Array.from({ length: smokeMode ? 1 : 2 }, (_, i) => runTrackCBrokerAndWildcard(i)),
    runTrackCSecurityProbes(),
    // Track D: 3 pause/snapshot/fork/hibernate workers (1 in smoke)
    ...Array.from({ length: smokeMode ? 1 : 3 }, (_, i) => runTrackDWorker(i)),
    // Track F: 4 extreme / tricky / adversarial workers (all 4 active in both smoke & full!)
    runTrackFMidAbortAndShortTTL(),
    runTrackFHeavyMetaAndKitchenSink(),
    runTrackFIdempotencyAndFuzz(),
    runTrackFRaceGrinderAndAppPort(),
    // Track E: Scheduled chaos
    runTrackEChaos(),
    // Live reporter
    runReporter(),
  ]
  await Promise.all(tasks)
  const finalSnap = buildSnapshot()
  finalSnap.hourly = stats.hourly
  fs.writeFileSync(statusPath, JSON.stringify(finalSnap, null, 2))
  console.log('[SOAK24H_FINAL]', JSON.stringify(finalSnap, null, 2))
  if (finalSnap.http500Count > 0 || finalSnap.securityProbeFailures > 0) {
    process.exit(1)
  }
}

main().catch((err) => {
  console.error('[SOAK24H_FATAL]', err)
  process.exit(1)
})
