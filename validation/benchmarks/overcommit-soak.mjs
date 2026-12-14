import assert from 'node:assert/strict'
import fs from 'node:fs'
import { execFileSync } from 'node:child_process'
import { performance } from 'node:perf_hooks'
import { E2B, Secret } from '../sdk/node_modules/e2b/dist/index.mjs'

const apiUrl = process.env.CELLGLEN_API_URL
const apiKey = process.env.CELLGLEN_API_KEY
const mockCaPath = process.env.MOCK_CA_PATH
const sshTarget = process.env.BENCH_SSH_TARGET || process.env.SOAK_SSH_TARGET || ''
const deployDir = process.env.BENCH_DEPLOY_DIR || process.env.SOAK_DEPLOY_DIR || '/var/lib/cellglen'
const cellglenBin = process.env.BENCH_CELLGLEN_BIN || '/usr/local/bin/cellglen'
const statusPath = process.env.SOAK_STATUS_PATH || '/tmp/cellglen-overcommit400-status.json'
const durationSec = Number(process.env.SOAK_DURATION_SEC || 7200)
const rampTarget = Number(process.env.RAMP_TARGET || 400)
const residentTarget = Number(process.env.RESIDENT_TARGET || 320)
const guestTouchMB = Number(process.env.GUEST_TOUCH_MB || 44)

// Force HTTP/1.1 to avoid Node 26 undici HTTP/2 pool wedge under extreme concurrency.
const client = new E2B({ apiUrl, sandboxUrl: apiUrl, apiKey, retries: 0, httpVersion: '1.1' })
const apiOpts = { apiUrl, apiKey, httpVersion: '1.1' }
const _mockCaPem = fs.readFileSync(mockCaPath, 'utf8')

const startMs = Date.now()
const endMs = startMs + durationSec * 1000
let stopRequested = false
let inRestartWindow = false

function keepRunning() {
  return !stopRequested && Date.now() < endMs
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function ssh(cmd, timeoutMs = 240_000) {
  return execFileSync('ssh', [sshTarget, 'bash -s'], { input: cmd, encoding: 'utf8', timeout: timeoutMs })
}

function getHeaderCI(headers, name) {
  if (!headers || typeof headers !== 'object') return undefined
  const want = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === want) return v
  }
  return undefined
}

function isCapacity503(err) {
  const m = err?.message || String(err || '')
  return /503|429|capacity|busy|insufficient|overloaded|node_capacity|resource/i.test(m)
}

function isHttp500(err) {
  const m = err?.message || String(err || '')
  return /\b500\b|internal server error/i.test(m)
}

function pct(arr, p) {
  if (!arr.length) return 0
  const s = [...arr].sort((a, b) => a - b)
  return Math.round(s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)] * 10) / 10
}

function pushLat(arr, ms) {
  arr.push(ms)
  if (arr.length > 4000) arr.splice(0, arr.length - 2000)
}

const stats = {
  ramp: null,
  creates: 0,
  kills: 0,
  execs: 0,
  fileOps: 0,
  listCalls: 0,
  metricsCalls: 0,
  brokerReqs: 0,
  wildcardReqs: 0,
  netUpdates: 0,
  secretOps: 0,
  securityProbeRounds: 0,
  securityAssertionFailures: 0,
  securityInfraErrors: 0,
  pauses: 0,
  resumes: 0,
  snapshots: 0,
  forks: 0,
  hibernates: 0,
  midCreateAborts: 0,
  lifecycleRaceGrinds: 0,
  appPortProxyReqs: 0,
  memBursts: 0,
  memSpike503s: 0,
  residentLive: 0,
  residentRotations: 0,
  chaos: { memSpike: 0, sigterm: 0, sigkill: 0 },
  chaosEvents: [],
  http500Count: 0,
  expected503Count: 0,
  unexpectedErrors: 0,
  lat: {
    create: [],
    exec: [],
    netUpdate: [],
    pause: [],
    resume: [],
    fork: [],
    appPortProxy: [],
  },
  recentErrors: [],
  quiescent: null,
}

function recordErr(track, op, err) {
  const msg = (err?.message || String(err || '')).slice(0, 260)
  if (isHttp500(err)) stats.http500Count++
  if (isCapacity503(err)) {
    stats.expected503Count++
    return
  }
  if (inRestartWindow) return
  stats.unexpectedErrors++
  stats.recentErrors.push({ ts: new Date().toISOString(), track, op, msg })
  if (stats.recentErrors.length > 20) stats.recentErrors.shift()
}

async function rawAPI(method, path, body, signal) {
  const res = await fetch(`${apiUrl}${path}`, {
    method,
    headers: {
      'X-API-Key': apiKey,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    ...(signal ? { signal } : {}),
  })
  const text = await res.text()
  if (res.status === 500) stats.http500Count++
  return { status: res.status, text }
}

function buildSnapshot() {
  const elapsedSec = Math.round((Date.now() - startMs) / 1000)
  return {
    ts: new Date().toISOString(),
    elapsedSec,
    remainingSec: Math.max(0, durationSec - elapsedSec),
    rampTarget,
    residentTarget,
    residentLive: stats.residentLive,
    residentRotations: stats.residentRotations,
    ramp: stats.ramp,
    creates: stats.creates,
    kills: stats.kills,
    execs: stats.execs,
    fileOps: stats.fileOps,
    listCalls: stats.listCalls,
    metricsCalls: stats.metricsCalls,
    brokerReqs: stats.brokerReqs,
    wildcardReqs: stats.wildcardReqs,
    netUpdates: stats.netUpdates,
    secretOps: stats.secretOps,
    securityProbeRounds: stats.securityProbeRounds,
    securityAssertionFailures: stats.securityAssertionFailures,
    securityInfraErrors: stats.securityInfraErrors,
    pauses: stats.pauses,
    resumes: stats.resumes,
    snapshots: stats.snapshots,
    forks: stats.forks,
    hibernates: stats.hibernates,
    midCreateAborts: stats.midCreateAborts,
    lifecycleRaceGrinds: stats.lifecycleRaceGrinds,
    appPortProxyReqs: stats.appPortProxyReqs,
    memBursts: stats.memBursts,
    memSpike503s: stats.memSpike503s,
    chaos: { ...stats.chaos },
    chaosEvents: stats.chaosEvents,
    http500Count: stats.http500Count,
    expected503Count: stats.expected503Count,
    unexpectedErrors: stats.unexpectedErrors,
    latMs: {
      createP50: pct(stats.lat.create, 50),
      createP95: pct(stats.lat.create, 95),
      execP50: pct(stats.lat.exec, 50),
      execP95: pct(stats.lat.exec, 95),
      netUpdateP50: pct(stats.lat.netUpdate, 50),
      netUpdateP95: pct(stats.lat.netUpdate, 95),
      pauseP50: pct(stats.lat.pause, 50),
      pauseP95: pct(stats.lat.pause, 95),
      resumeP50: pct(stats.lat.resume, 50),
      resumeP95: pct(stats.lat.resume, 95),
      forkP50: pct(stats.lat.fork, 50),
      forkP95: pct(stats.lat.fork, 95),
      appPortProxyP50: pct(stats.lat.appPortProxy, 50),
      appPortProxyP95: pct(stats.lat.appPortProxy, 95),
    },
    recentErrors: stats.recentErrors.slice(-10),
    quiescent: stats.quiescent,
  }
}

function hostSnapshotCmd() {
  return ssh(`free -m | awk '/Mem:/{printf "ram_used=%dMiB ram_avail=%dMiB ", $3, $7}'; echo "fc=$(pgrep -xc firecracker || true) nft_chains=$(sudo nft list table inet cellglen_vmm 2>/dev/null | grep -c 'chain ' || true) vmnat_elems=$(sudo nft list set inet cellglen_vmm vmnat_ifaces 2>/dev/null | grep -o 'cgv[0-9]*' | wc -l || true) dmesg_today=$(dmesg -T -l err,crit,alert,emerg 2>/dev/null | grep -c 'Dec 1[01]' || true)"`).trim()
}

// =========================================================================
// STAGE 1: 0 -> 400 Concurrent VM Step Ramp & O(1) nftables Benchmark
// =========================================================================
const residentPool = [] // { sbx, tpl, createdAt }

async function touchGuestMemory(sbx, mb) {
  const r = await sbx.commands.run(
    `dd if=/dev/urandom of=/tmp/seed bs=1M count=1 2>/dev/null && rm -f /tmp/mempad && i=0; while [ $i -lt ${mb} ]; do cat /tmp/seed >> /tmp/mempad; i=$((i+1)); done && rm -f /tmp/seed && cat /tmp/mempad >/dev/null && stat -c %s /tmp/mempad`,
    { timeoutMs: 45_000 }
  )
  stats.execs++
  return Number(r.stdout.trim()) >= mb * 1024 * 1024
}

async function runStage1Ramp() {
  console.log(`[OC400] Stage 1: 0 -> ${rampTarget} concurrent VM ramp (wave=16, O(1) vmnat_ifaces benchmark)`)
  const created = []
  const waveStats = []
  const tStart = performance.now()
  let capRefusals = 0
  let rampErrors = 0

  while (created.length < rampTarget) {
    const batchN = Math.min(16, rampTarget - created.length)
    const waveLats = []
    const tW = performance.now()
    const res = await Promise.allSettled(
      Array.from({ length: batchN }, async (_, idx) => {
        const tpl = (created.length + idx) % 4 === 0 ? 'python' : 'base'
        const t0 = performance.now()
        const sbx = await client.Sandbox.create(tpl, {
          timeoutMs: 1200_000,
          retries: 0,
          metadata: { role: 'ramp400', idx: String(created.length + idx) },
        })
        const dt = performance.now() - t0
        waveLats.push(dt)
        pushLat(stats.lat.create, dt)
        stats.creates++
        return { sbx, tpl, createdAt: Date.now() }
      })
    )
    let waveOk = 0
    for (const r of res) {
      if (r.status === 'fulfilled') {
        created.push(r.value)
        waveOk++
      } else if (isCapacity503(r.reason)) {
        capRefusals++
        stats.expected503Count++
      } else {
        rampErrors++
        recordErr('stage1-ramp', 'create', r.reason)
      }
    }
    const w = {
      live: created.length,
      waveOk,
      waveSec: Math.round((performance.now() - tW) / 100) / 10,
      p50ms: pct(waveLats, 50),
      p95ms: pct(waveLats, 95),
    }
    waveStats.push(w)
    console.log('[OC400_RAMP_WAVE]', JSON.stringify(w))
    if (waveOk === 0) break
  }

  const rampSec = Math.round((performance.now() - tStart) / 100) / 10

  // Verify Sandbox.list pagination at peak density
  const tList = performance.now()
  const listed = []
  const pag = client.Sandbox.list({ limit: 100 })
  while (pag.hasNext) {
    const items = await pag.nextItems()
    listed.push(...items)
  }
  const listMs = Math.round(performance.now() - tList)
  stats.listCalls++

  // 50-way concurrent exec across 400-VM fleet
  const step = Math.max(1, Math.floor(created.length / 50))
  const targets = []
  for (let i = 0; i < created.length && targets.length < 50; i += step) targets.push(created[i])
  const execLats = []
  let exec50Ok = 0
  let exec50Errors = 0
  await Promise.allSettled(
    targets.map(async ({ sbx }) => {
      try {
        const t0 = performance.now()
        const r = await sbx.commands.run('echo oc400-ok', { timeoutMs: 30_000 })
        const dt = performance.now() - t0
        execLats.push(dt)
        pushLat(stats.lat.exec, dt)
        stats.execs++
        assert.equal(r.stdout.trim(), 'oc400-ok')
        exec50Ok++
      } catch (e) {
        exec50Errors++
        recordErr('stage1-exec50', 'exec', e)
      }
    })
  )

  const hostAtPeak = hostSnapshotCmd()

  // Keep `residentTarget` VMs and touch real guest RAM on them to push host RAM to ~25-27 GiB / 31.8 GiB
  const toKeep = created.slice(0, residentTarget)
  const toDrop = created.slice(residentTarget)
  for (let i = 0; i < toDrop.length; i += 24) {
    await Promise.allSettled(toDrop.slice(i, i + 24).map(async ({ sbx }) => {
      await sbx.kill().catch(() => {})
      stats.kills++
    }))
  }

  console.log(`[OC400] Touching ${guestTouchMB} MiB real guest RAM across ${toKeep.length} resident VMs (batch=20)...`)
  for (let i = 0; i < toKeep.length; i += 20) {
    await Promise.allSettled(
      toKeep.slice(i, i + 20).map(async (entry) => {
        try {
          await touchGuestMemory(entry.sbx, guestTouchMB)
          residentPool.push(entry)
        } catch (e) {
          recordErr('stage1-touch', 'mempad', e)
          await entry.sbx.kill().catch(() => {})
          stats.kills++
        }
      })
    )
  }
  stats.residentLive = residentPool.length
  const hostAfterTouch = hostSnapshotCmd()

  stats.ramp = {
    target: rampTarget,
    peakLive: created.length,
    listedCount: listed.length,
    listMs,
    rampSec,
    exec50Ok,
    exec50Errors,
    exec50P50ms: pct(execLats, 50),
    exec50P95ms: pct(execLats, 95),
    capRefusals,
    rampErrors,
    hostAtPeak,
    hostAfterTouch,
    waveStats,
  }
  console.log('[OC400_STAGE1_COMPLETE]', JSON.stringify(stats.ramp))
}

// =========================================================================
// STAGE 2A: Resident 320-VM Pool Maintainer (~25-27 GiB real RAM + Rotation)
// =========================================================================
async function runResidentPoolMaintainer() {
  let cursor = 0
  while (keepRunning()) {
    try {
      const deficit = Math.min(8, residentTarget - residentPool.length)
      if (deficit > 0 && !inRestartWindow) {
        const res = await Promise.allSettled(
          Array.from({ length: deficit }, async (_, idx) => {
            const tpl = (cursor + idx) % 4 === 0 ? 'python' : 'base'
            const t0 = performance.now()
            const sbx = await client.Sandbox.create(tpl, {
              timeoutMs: 1200_000,
              retries: 0,
              metadata: { role: 'resident', seq: String(cursor + idx) },
            })
            pushLat(stats.lat.create, performance.now() - t0)
            stats.creates++
            await touchGuestMemory(sbx, guestTouchMB)
            return { sbx, tpl, createdAt: Date.now() }
          })
        )
        for (const r of res) {
          if (r.status === 'fulfilled') residentPool.push(r.value)
          else recordErr('resident-topup', 'create', r.reason)
        }
      }

      if (residentPool.length > 0 && !inRestartWindow) {
        const probeBatch = []
        for (let k = 0; k < Math.min(8, residentPool.length); k++) {
          probeBatch.push(residentPool[(cursor + k) % residentPool.length])
        }
        cursor = (cursor + 8) % Math.max(1, residentPool.length)

        await Promise.allSettled(
          probeBatch.map(async (entry) => {
            try {
              const t0 = performance.now()
              const r = await entry.sbx.commands.run('head -c 64 /tmp/mempad | wc -c', { timeoutMs: 25_000 })
              pushLat(stats.lat.exec, performance.now() - t0)
              stats.execs++
              assert.equal(r.stdout.trim(), '64')
              await entry.sbx.setTimeout(1200_000)
              await entry.sbx.files.write('/tmp/heartbeat.txt', `hb-${Date.now()}`)
              stats.fileOps++
              await entry.sbx.getMetrics()
              stats.metricsCalls++
            } catch (e) {
              const idx = residentPool.indexOf(entry)
              if (idx >= 0) residentPool.splice(idx, 1)
              await entry.sbx.kill().catch(() => {})
              stats.kills++
              recordErr('resident-probe', 'heartbeat', e)
            }
          })
        )

        let rotated = 0
        while (rotated < 3 && residentPool.length > 0 && Date.now() - residentPool[0].createdAt > 240_000) {
          const old = residentPool.shift()
          await old.sbx.kill().catch(() => {})
          stats.kills++
          stats.residentRotations++
          rotated++
        }
      }
      stats.residentLive = residentPool.length
    } catch (e) {
      recordErr('resident-mgr', 'loop', e)
    }
    await sleep(5000)
  }
}

// =========================================================================
// STAGE 2B: Track A — 6 High-Churn Lifecycle Workers
// =========================================================================
async function runTrackAWorker(wIdx) {
  let iter = 0
  while (keepRunning()) {
    iter++
    let sbx = null
    try {
      const tpl = iter % 3 === 0 ? 'python' : 'base'
      const t0 = performance.now()
      sbx = await client.Sandbox.create(tpl, {
        timeoutMs: 120_000,
        retries: 0,
        metadata: { track: 'A', w: String(wIdx), iter: String(iter) },
      })
      pushLat(stats.lat.create, performance.now() - t0)
      stats.creates++

      const payload = `trackA-${wIdx}-${iter}-${Date.now()}`
      await sbx.files.write('/tmp/probe.txt', payload)
      const back = await sbx.files.read('/tmp/probe.txt')
      stats.fileOps += 2
      assert.equal(back, payload)

      const tE = performance.now()
      const cmd = tpl === 'python'
        ? `python3 -c "print(sum(range(1000)))"`
        : `echo "${payload}"`
      const r = await sbx.commands.run(cmd, { timeoutMs: 25_000 })
      pushLat(stats.lat.exec, performance.now() - tE)
      stats.execs++
      assert.equal(r.exitCode, 0)

      if (iter % 10 === 0) {
        await sbx.getMetrics()
        stats.metricsCalls++
      }
      await sbx.kill()
      stats.kills++
      sbx = null
    } catch (e) {
      recordErr(`trackA-w${wIdx}`, 'cycle', e)
      await sleep(isCapacity503(e) ? 1000 : 1500)
    } finally {
      if (sbx) { await sbx.kill().catch(() => {}); stats.kills++ }
    }
  }
}

// =========================================================================
// STAGE 2C: Track C — Dynamic Wildcard Broker + Online updateNetwork + Security Probes
// =========================================================================
async function runTrackCBrokerWorker(wIdx) {
  let iter = 0
  while (keepRunning()) {
    iter++
    const sec1 = `oc400_s1_${wIdx}_${iter}`
    const sec2 = `oc400_s2_${wIdx}_${iter}`
    const val1 = `tokA_${wIdx}_${iter}_${Math.random().toString(36).slice(2)}`
    const val2 = `tokB_${wIdx}_${iter}_${Math.random().toString(36).slice(2)}`
    let sbx = null
    try {
      await Secret.create(sec1, val1, apiOpts)
      await Secret.create(sec2, val2, apiOpts)
      stats.secretOps += 2

      const sub1 = `sub-${String((iter % 90) + 1).padStart(3, '0')}.mock.test`
      const sub2 = `sub-${String(((iter + 37) % 90) + 1).padStart(3, '0')}.mock.test`

      const t0 = performance.now()
      sbx = await client.Sandbox.create('base', {
        timeoutMs: 180_000,
        retries: 0,
        allowInternetAccess: true,
        network: {
          allowOut: ['*.mock.test'],
          rules: {
            '*.mock.test': [{ transform: { headers: { 'X-Dyn-Token': `Key ${Secret.fill(sec1)}` } } }],
          },
        },
      })
      pushLat(stats.lat.create, performance.now() - t0)
      stats.creates++

      const r1 = await sbx.commands.run(
        `curl -fsS --max-time 10 https://${sub1}/echo`,
        { timeoutMs: 25_000 }
      )
      stats.execs++
      stats.brokerReqs++
      stats.wildcardReqs++
      const j1 = JSON.parse(r1.stdout)
      assert.equal(getHeaderCI(j1.headers, 'x-dyn-token'), `Key ${val1}`)

      const tNet = performance.now()
      await sbx.updateNetwork({
        allowOut: ['*.mock.test'],
        rules: {
          '*.mock.test': [{ transform: { headers: { 'X-Dyn-Token': `Key ${Secret.fill(sec2)}` } } }],
        },
      })
      pushLat(stats.lat.netUpdate, performance.now() - tNet)
      stats.netUpdates++

      const r2 = await sbx.commands.run(
        `curl -fsS --max-time 10 https://${sub2}/echo`,
        { timeoutMs: 25_000 }
      )
      stats.execs++
      stats.brokerReqs++
      stats.wildcardReqs++
      const j2 = JSON.parse(r2.stdout)
      assert.equal(getHeaderCI(j2.headers, 'x-dyn-token'), `Key ${val2}`)

      await sbx.kill()
      stats.kills++
      sbx = null
    } catch (e) {
      recordErr(`trackC-broker${wIdx}`, 'broker-wildcard', e)
      await sleep(isCapacity503(e) ? 1000 : 2000)
    } finally {
      if (sbx) { await sbx.kill().catch(() => {}); stats.kills++ }
      await Secret.destroy(sec1, apiOpts).catch(() => {})
      await Secret.destroy(sec2, apiOpts).catch(() => {})
      stats.secretOps += 2
    }
  }
}

async function runTrackCSecurityProbes() {
  let round = 0
  while (keepRunning()) {
    round++
    const secName = `oc400_sec_${round}`
    const secVal = `SUPERSECRET_${round}_${Math.random().toString(36).slice(2)}`
    let sbx = null
    try {
      await Secret.create(secName, secVal, apiOpts)
      stats.secretOps++
      sbx = await client.Sandbox.create('base', {
        timeoutMs: 120_000,
        retries: 0,
        allowInternetAccess: true,
        network: {
          allowOut: ['api.mock.test'],
          rules: {
            'api.mock.test': [{ transform: { headers: { 'X-Secret': `Bearer ${Secret.fill(secName)}` } } }],
          },
        },
      })
      stats.creates++

      const probeScript = `
        set -u
        FAIL=0
        ok=$(curl -fsS --max-time 10 https://api.mock.test/echo 2>/dev/null || echo ERR)
        echo "$ok" | grep -Fq "Bearer ${secVal}" || { echo "FAIL:missing_injected_secret"; FAIL=1; }
        evil=$(curl -sS --max-time 5 https://evil.mock.test/echo 2>&1 || true)
        if echo "$evil" | grep -Fq "${secVal}"; then echo "FAIL:secret_leaked_to_evil"; FAIL=1; fi
        rc302=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 https://api.mock.test/redirect || echo 000)
        if [ "$rc302" != "302" ]; then echo "FAIL:redirect_code=$rc302"; FAIL=1; fi
        if env | grep -Fq "${secVal}"; then echo "FAIL:secret_in_env"; FAIL=1; fi
        [ "$FAIL" -eq 0 ] && echo "ALL_PROBES_PASS"
      `
      const r = await sbx.commands.run(probeScript, { timeoutMs: 30_000 })
      stats.execs++
      stats.securityProbeRounds++
      if (!r.stdout.includes('ALL_PROBES_PASS')) {
        stats.securityAssertionFailures++
        recordErr('trackC-security', 'assertion', new Error(`probe failed: ${r.stdout} ${r.stderr}`))
      }
      await sbx.kill()
      stats.kills++
      sbx = null
    } catch (e) {
      if (!inRestartWindow && !isCapacity503(e)) {
        stats.securityInfraErrors++
      }
      recordErr('trackC-security', 'infra', e)
    } finally {
      if (sbx) { await sbx.kill().catch(() => {}); stats.kills++ }
      await Secret.destroy(secName, apiOpts).catch(() => {})
      stats.secretOps++
    }
    await sleep(45_000)
  }
}

// =========================================================================
// STAGE 2D: Track D — Pause/Resume + Snapshot + Fork + Hibernate
// =========================================================================
async function runTrackDWorker(wIdx) {
  let iter = 0
  while (keepRunning()) {
    iter++
    let sbx = null
    let forked = null
    let snapId = null
    try {
      const t0 = performance.now()
      sbx = await client.Sandbox.create('base', { timeoutMs: 180_000, retries: 0 })
      pushLat(stats.lat.create, performance.now() - t0)
      stats.creates++

      const marker = `snap-${wIdx}-${iter}-${Date.now()}`
      await sbx.files.write('/tmp/state.txt', marker)
      stats.fileOps++

      const tP = performance.now()
      await sbx.betaPause()
      pushLat(stats.lat.pause, performance.now() - tP)
      stats.pauses++

      const tR = performance.now()
      await sbx.connect()
      pushLat(stats.lat.resume, performance.now() - tR)
      stats.resumes++

      const afterResume = await sbx.files.read('/tmp/state.txt')
      stats.fileOps++
      assert.equal(afterResume, marker)

      if (iter % 2 === 0) {
        const snapRes = await rawAPI('POST', `/sandboxes/${encodeURIComponent(sbx.sandboxId)}/snapshots`, {})
        if (snapRes.status === 201) {
          const sj = JSON.parse(snapRes.text)
          snapId = sj.snapshotID || sj.id
          stats.snapshots++

          const tF = performance.now()
          forked = await client.Sandbox.create(snapId, { timeoutMs: 120_000, retries: 0 })
          pushLat(stats.lat.fork, performance.now() - tF)
          stats.forks++
          stats.creates++

          const forkData = await forked.files.read('/tmp/state.txt')
          stats.fileOps++
          assert.equal(forkData, marker)

          await forked.kill()
          stats.kills++
          forked = null
        } else if (snapRes.status === 503) {
          stats.expected503Count++
        } else if (!inRestartWindow) {
          recordErr(`trackD-w${wIdx}`, 'snapshot', new Error(`HTTP ${snapRes.status}: ${snapRes.text}`))
        }
      }

      if (iter % 12 === 0) {
        const hRes = await rawAPI('POST', `/v1/sandboxes/${encodeURIComponent(sbx.sandboxId)}/suspend`, {
          level: 'hibernate',
          operationID: `hib-${wIdx}-${iter}-${Math.random().toString(36).slice(2, 8)}`,
        })
        if (hRes.status === 200 || hRes.status === 204) {
          stats.hibernates++
          await sbx.connect()
          stats.resumes++
          const afterHib = await sbx.files.read('/tmp/state.txt')
          stats.fileOps++
          assert.equal(afterHib, marker)
        } else if (hRes.status === 503) {
          stats.expected503Count++
        }
      }

      await sbx.kill()
      stats.kills++
      sbx = null
    } catch (e) {
      recordErr(`trackD-w${wIdx}`, 'lifecycle', e)
      await sleep(isCapacity503(e) ? 1000 : 2000)
    } finally {
      if (forked) { await forked.kill().catch(() => {}); stats.kills++ }
      if (sbx) { await sbx.kill().catch(() => {}); stats.kills++ }
      if (snapId) { await rawAPI('DELETE', `/v1/snapshots/${encodeURIComponent(snapId)}`).catch(() => {}) }
    }
  }
}

// =========================================================================
// STAGE 2F: Track F — Real Mid-Create Aborts + Lifecycle Race Grinder + App Port Proxy
// =========================================================================
async function runTrackFMidAbortAndRace() {
  let iter = 0
  while (keepRunning()) {
    iter++
    // 1. Real mid-create client abort against POST /v2/sandboxes
    try {
      const ac = new AbortController()
      const abortMs = 150 + (iter % 6) * 80
      const t = setTimeout(() => ac.abort(), abortMs)
      try {
        const res = await rawAPI('POST', '/v2/sandboxes', { templateID: 'base', timeout: 60 }, ac.signal)
        if (res.status === 201) {
          const j = JSON.parse(res.text)
          if (j.sandboxID) {
            await rawAPI('DELETE', `/sandboxes/${encodeURIComponent(j.sandboxID)}`).catch(() => {})
            stats.kills++
          }
        } else if (res.status === 503) {
          stats.expected503Count++
        }
      } finally {
        clearTimeout(t)
      }
    } catch {
      stats.midCreateAborts++
    }

    // 2. Lifecycle race: pause/hibernate vs DELETE
    let sbx = null
    try {
      sbx = await client.Sandbox.create('base', { timeoutMs: 60_000, retries: 0 })
      stats.creates++
      const mode = iter % 3 === 0 ? 'hibernate' : 'resident'
      await Promise.allSettled([
        rawAPI('POST', `/v1/sandboxes/${encodeURIComponent(sbx.sandboxId)}/suspend`, {
          level: mode,
          operationID: `race-${iter}-${Math.random().toString(36).slice(2, 8)}`,
        }),
        (async () => { await sleep(15); await rawAPI('DELETE', `/sandboxes/${encodeURIComponent(sbx.sandboxId)}`) })(),
      ])
      await rawAPI('DELETE', `/sandboxes/${encodeURIComponent(sbx.sandboxId)}`).catch(() => {})
      stats.kills++
      stats.lifecycleRaceGrinds++
      sbx = null
    } catch (e) {
      recordErr('trackF-race', 'grind', e)
    } finally {
      if (sbx) { await sbx.kill().catch(() => {}); stats.kills++ }
    }
    await sleep(400)
  }
}

async function runTrackFAppPortProxy() {
  let iter = 0
  while (keepRunning()) {
    iter++
    let sbx = null
    try {
      sbx = await client.Sandbox.create('python', { timeoutMs: 120_000, retries: 0 })
      stats.creates++
      await sbx.commands.run(
        `nohup python3 -m http.server 8080 --directory /tmp >/dev/null 2>&1 & sleep 0.5`,
        { timeoutMs: 20_000 }
      )
      stats.execs++
      const host = sbx.getHost(8080)
      for (let k = 0; k < 5; k++) {
        const t0 = performance.now()
        const r = await fetch(`https://${host}/`, { headers: { 'X-API-Key': apiKey } })
        await r.text()
        pushLat(stats.lat.appPortProxy, performance.now() - t0)
        stats.appPortProxyReqs++
      }
      await sbx.kill()
      stats.kills++
      sbx = null
    } catch (e) {
      recordErr('trackF-proxy', 'http8080', e)
      await sleep(isCapacity503(e) ? 1000 : 2000)
    } finally {
      if (sbx) { await sbx.kill().catch(() => {}); stats.kills++ }
    }
    await sleep(2500)
  }
}

// =========================================================================
// STAGE 2E: Scheduled Chaos under 320-400 VM Overcommit (2h schedule)
//   H1 (30m): 16x 180MiB Real Guest RAM Spike (+2.88 GiB burst -> verify measured-headroom 503 before OOM!)
//   H2 (60m): SIGTERM graceful restart under 320+ VMs (up to 180s recovery wait)
//   H3 (90m): SIGKILL hard crash under 320+ VMs + 155s auto-reap zero-starting check
// =========================================================================
async function waitUntilElapsed(sec) {
  while (keepRunning() && (Date.now() - startMs) / 1000 < sec) {
    await sleep(2000)
  }
  return keepRunning()
}

async function restartController(sig) {
  inRestartWindow = true
  const t0 = performance.now()
  try {
    const out = ssh(`set -e
P=$(cat ${deployDir}/controller.pid)
kill -${sig} "$P" 2>/dev/null || true
for i in $(seq 1 80); do kill -0 "$P" 2>/dev/null || break; sleep 0.25; done
kill -9 "$P" 2>/dev/null || true
setsid ${cellglenBin} serve controller -config ${deployDir}/config/sandboxd.json >> ${deployDir}/controller.log 2>&1 </dev/null &
echo $! > ${deployDir}/controller.pid
for i in $(seq 1 360); do
  if curl -fsS --cacert ${deployDir}/tls/ca.crt https://127.0.0.1:18443/readyz >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
curl -fsS --cacert ${deployDir}/tls/ca.crt https://127.0.0.1:18443/readyz
`, 240_000).trim()
    const recoverSec = Math.round((performance.now() - t0) / 100) / 10
    return { recoverSec, readyz: out }
  } finally {
    await sleep(5000)
    inRestartWindow = false
  }
}

async function runTrackEChaos() {
  // H1 (30m): Guest Memory Spike (+2.88 GiB burst on top of ~25.5-26.5 GiB baseline -> test measured-headroom 503!)
  if (await waitUntilElapsed(1800)) {
    console.log('[OC400_CHAOS H1] Launching 16x 180MiB real guest RAM spike (+2.88 GiB burst)...')
    try {
      const before = hostSnapshotCmd()
      const pre503 = stats.expected503Count
      const spikeTargets = residentPool.slice(0, 16)
      await Promise.allSettled(
        spikeTargets.map(async (entry) => {
          await entry.sbx.commands.run(
            `dd if=/dev/urandom of=/tmp/s1 bs=1M count=1 2>/dev/null && rm -f /tmp/spike && i=0; while [ $i -lt 180 ]; do cat /tmp/s1 >> /tmp/spike; i=$((i+1)); done && rm -f /tmp/s1 && cat /tmp/spike >/dev/null`,
            { timeoutMs: 60_000 }
          )
          stats.execs++
          stats.memBursts++
        })
      )
      // Hold peak RAM for 20s and fire 10 concurrent probe creates to verify measured-headroom 503 gate!
      const atPeak = hostSnapshotCmd()
      const probeRes = await Promise.allSettled(
        Array.from({ length: 10 }, async () => {
          const s = await client.Sandbox.create('base', { timeoutMs: 60_000, retries: 0 })
          await s.kill().catch(() => {})
          return 'created'
        })
      )
      let probe503 = 0
      let probeOk = 0
      for (const r of probeRes) {
        if (r.status === 'fulfilled') probeOk++
        else if (isCapacity503(r.reason)) { probe503++; stats.expected503Count++ }
      }
      await sleep(15_000)
      await Promise.allSettled(
        spikeTargets.map((entry) => entry.sbx.commands.run('rm -f /tmp/spike', { timeoutMs: 20_000 }).catch(() => {}))
      )
      await sleep(5_000)
      const after = hostSnapshotCmd()
      const delta503 = stats.expected503Count - pre503
      stats.memSpike503s += delta503
      stats.chaos.memSpike++
      const ev = { kind: 'H1_memSpike', ts: new Date().toISOString(), before, atPeak, after, probeOk, probe503, totalDelta503: delta503 }
      stats.chaosEvents.push(ev)
      console.log('[OC400_CHAOS H1] Completed:', JSON.stringify(ev))
    } catch (e) {
      recordErr('chaos-H1', 'memSpike', e)
    }
  }

  // H2 (60m): SIGTERM graceful restart under 320+ VMs
  if (await waitUntilElapsed(3600)) {
    console.log('[OC400_CHAOS H2] Sending SIGTERM under 320+ VM load...')
    try {
      const before = hostSnapshotCmd()
      const r = await restartController('TERM')
      const after = hostSnapshotCmd()
      stats.chaos.sigterm++
      const ev = { kind: 'H2_sigterm', ts: new Date().toISOString(), ...r, before, after }
      stats.chaosEvents.push(ev)
      console.log('[OC400_CHAOS H2] SIGTERM recovered:', JSON.stringify(ev))
    } catch (e) {
      recordErr('chaos-H2', 'sigterm', e)
    }
  }

  // H3 (90m): SIGKILL hard crash + 155s abandoned starting auto-reap check
  if (await waitUntilElapsed(5400)) {
    console.log('[OC400_CHAOS H3] Sending SIGKILL under 320+ VM load...')
    try {
      const before = hostSnapshotCmd()
      const r = await restartController('KILL')
      stats.chaos.sigkill++
      const preCheck = ssh(`python3 -c 'import sqlite3; c=sqlite3.connect("file:${deployDir}/data/execution/agent.sqlite?mode=ro", uri=True); print(c.execute("SELECT kind, phase, COUNT(*) FROM bindings WHERE phase=\\"starting\\" GROUP BY kind, phase").fetchall())'`).trim()
      console.log('[OC400_CHAOS H3] Right after SIGKILL restart, starting=', preCheck)
      await sleep(155_000)
      const postCheck = ssh(`python3 -c 'import sqlite3; c=sqlite3.connect("file:${deployDir}/data/execution/agent.sqlite?mode=ro", uri=True); print(c.execute("SELECT kind, phase, COUNT(*) FROM bindings WHERE phase=\\"starting\\" GROUP BY kind, phase").fetchall())'; grep -c "reaped abandoned starting binding" ${deployDir}/controller.log || true`).trim()
      const after = hostSnapshotCmd()
      const ev = { kind: 'H3_sigkill', ts: new Date().toISOString(), ...r, preCheck, postCheck, before, after }
      stats.chaosEvents.push(ev)
      console.log('[OC400_CHAOS H3] After 155s auto-reap:', JSON.stringify(ev))
    } catch (e) {
      recordErr('chaos-H3', 'sigkill', e)
    }
  }
}

async function runReporter() {
  let nextLogAt = Date.now() + 300_000
  while (keepRunning()) {
    const snap = buildSnapshot()
    fs.writeFileSync(statusPath, JSON.stringify(snap, null, 2))
    if (Date.now() >= nextLogAt) {
      console.log('[OC400_SUMMARY]', JSON.stringify(snap))
      nextLogAt = Date.now() + 300_000
    }
    await sleep(30_000)
  }
}

async function main() {
  console.log(`[OC400] starting durationSec=${durationSec} rampTarget=${rampTarget} residentTarget=${residentTarget} guestTouchMB=${guestTouchMB}`)
  await runStage1Ramp()
  fs.writeFileSync(statusPath, JSON.stringify(buildSnapshot(), null, 2))

  const workers = [
    runReporter(),
    runResidentPoolMaintainer(),
    ...Array.from({ length: 6 }, (_, i) => runTrackAWorker(i)),
    ...Array.from({ length: 2 }, (_, i) => runTrackCBrokerWorker(i)),
    runTrackCSecurityProbes(),
    ...Array.from({ length: 3 }, (_, i) => runTrackDWorker(i)),
    runTrackFMidAbortAndRace(),
    runTrackFAppPortProxy(),
    runTrackEChaos(),
  ]
  await Promise.allSettled(workers)

  // Stage 3: Quiescent cleanup of resident pool & zero-leak verification
  console.log(`[OC400] Stage 3: Draining ${residentPool.length} resident VMs for quiescent zero-leak audit...`)
  while (residentPool.length > 0) {
    const batch = residentPool.splice(0, 24)
    await Promise.allSettled(batch.map(async ({ sbx }) => {
      await sbx.kill().catch(() => {})
      stats.kills++
    }))
  }
  stats.residentLive = 0
  await sleep(10_000)
  stats.quiescent = {
    host: hostSnapshotCmd(),
    sqlite: ssh(`python3 -c 'import sqlite3; c=sqlite3.connect("file:${deployDir}/data/execution/agent.sqlite?mode=ro", uri=True); print(c.execute("SELECT kind, phase, COUNT(*) FROM bindings WHERE phase!=\\"removed\\" GROUP BY kind, phase").fetchall())'`).trim(),
  }

  const finalSnap = buildSnapshot()
  fs.writeFileSync(statusPath, JSON.stringify(finalSnap, null, 2))
  console.log('[OC400_FINAL]', JSON.stringify(finalSnap))
}

process.on('SIGTERM', () => { stopRequested = true })
process.on('SIGINT', () => { stopRequested = true })

main().catch((err) => {
  console.error('[OC400_FATAL]', err)
  process.exit(1)
})
