import fs from 'node:fs'
import https from 'node:https'
import http from 'node:http'
import crypto from 'node:crypto'
import { execFileSync, spawn } from 'node:child_process'
import { performance } from 'node:perf_hooks'
import { E2B, Secret } from '../sdk/node_modules/e2b/dist/index.mjs'

const BASE = process.env.HA_BASE_DIR || '/tmp/cellglen-ha-chaos'
const PGDATA = process.env.HA_PGDATA || `${BASE}/pgdata`
const PGLOG = process.env.HA_PGLOG || `${BASE}/pg.log`
const CG = `${BASE}/bin/cellglen`
const CA_PEM = fs.readFileSync(`${BASE}/combined-ca.crt`, 'utf8')
const API_KEY = fs.readFileSync(`${BASE}/ctrl-1/client/api-key`, 'utf8').trim()
const PG_DSN = fs.readFileSync(`${BASE}/secrets/pg.dsn`, 'utf8').trim()
const SSH_TARGET = process.env.HA_SSH_TARGET || ''
const CTRL_HOST = process.env.HA_CTRL_HOST || '127.0.0.1'
const NODE_DIR = process.env.HA_NODE_DIR || `${BASE}/node-1`
const NODE_BIN = process.env.HA_NODE_BIN || '/usr/local/bin/cellglen'
const CGROUP_ROOT = process.env.HA_CGROUP_ROOT || '/sys/fs/cgroup/cellglen-workload'

const CTRLS = [
  { name: 'ctrl-1', port: 19443, url: `https://${CTRL_HOST}:19443`, cfg: `${BASE}/ctrl-1/config/controller.json`, pidFile: `${BASE}/ctrl-1/controller.pid`, logFile: `${BASE}/ctrl-1/controller.log` },
  { name: 'ctrl-2', port: 19444, url: `https://${CTRL_HOST}:19444`, cfg: `${BASE}/ctrl-2/config/controller.json`, pidFile: `${BASE}/ctrl-2/controller.pid`, logFile: `${BASE}/ctrl-2/controller.log` },
  { name: 'ctrl-3', port: 19447, url: `https://${CTRL_HOST}:19447`, cfg: `${BASE}/ctrl-3/config/controller.json`, pidFile: `${BASE}/ctrl-3/controller.pid`, logFile: `${BASE}/ctrl-3/controller.log` },
  { name: 'ctrl-4', port: 19448, url: `https://${CTRL_HOST}:19448`, cfg: `${BASE}/ctrl-4/config/controller.json`, pidFile: `${BASE}/ctrl-4/controller.pid`, logFile: `${BASE}/ctrl-4/controller.log` },
]
const GWS = [
  { name: 'gw-1', port: 19445, url: `https://${CTRL_HOST}:19445`, cfg: `${BASE}/gw-1/config/data-gateway.json`, pidFile: `${BASE}/gw-1/gateway.pid`, logFile: `${BASE}/gw-1/gateway.log` },
  { name: 'gw-2', port: 19449, url: `https://${CTRL_HOST}:19449`, cfg: `${BASE}/gw-2/config/data-gateway.json`, pidFile: `${BASE}/gw-2/gateway.pid`, logFile: `${BASE}/gw-2/gateway.log` },
]
const CTRL_LB_URL = process.env.HA_CTRL_LB_URL || `https://${CTRL_HOST}:19440`
const GW_LB_URL = process.env.HA_GW_LB_URL || `https://${CTRL_HOST}:19441`
const LB_STATUS_URL = process.env.HA_LB_STATUS_URL || 'http://127.0.0.1:19499/status'

const RESIDENT_TARGET = Number(process.env.RESIDENT_TARGET || 360)
const CHURN_TARGET = Number(process.env.CHURN_TARGET || 40)
const DIRTY_MB = Number(process.env.DIRTY_MB || 24)
const DURATION_SEC = Number(process.env.DURATION_SEC || 1200)
const REPORT_PATH = process.env.REPORT_PATH || '/tmp/cellglen-ha-chaos-report.json'

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const nowIso = () => new Date().toISOString()

function makeClient(apiUrl, sandboxUrl = GW_LB_URL) {
  return new E2B({ apiUrl, sandboxUrl, apiKey: API_KEY, retries: 0, httpVersion: '1.1' })
}

function pct(arr, p) {
  if (!arr.length) return 0
  const s = [...arr].sort((a, b) => a - b)
  const idx = Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1))
  return Number(s[idx].toFixed(1))
}

function latSummary(arr) {
  if (!arr.length) return { count: 0, p50: 0, p95: 0, p99: 0, max: 0 }
  return { count: arr.length, p50: pct(arr, 50), p95: pct(arr, 95), p99: pct(arr, 99), max: pct(arr, 100) }
}

function pushSample(arr, v, cap = 50000) {
  if (arr.length < cap) arr.push(v)
  else arr[Math.floor(Math.random() * cap)] = v
}

function ssh(cmd, timeoutMs = 180_000) {
  return execFileSync('ssh', ['-o', 'BatchMode=yes', SSH_TARGET, 'bash -s'], {
    input: cmd,
    encoding: 'utf8',
    timeout: timeoutMs,
  }).trim()
}

function rawHttps(urlStr, method = 'GET', headers = {}, body = null, timeoutMs = 15_000, signal = undefined) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr)
    const payload = body == null ? null : (typeof body === 'string' ? body : JSON.stringify(body))
    const hdrs = { Connection: 'close', ...headers }
    if (payload != null) {
      hdrs['Content-Type'] = hdrs['Content-Type'] || 'application/json'
      hdrs['Content-Length'] = Buffer.byteLength(payload)
    }
    const req = https.request(
      { hostname: u.hostname, port: Number(u.port), path: u.pathname + u.search, method, headers: hdrs, ca: CA_PEM, timeout: timeoutMs, signal },
      (res) => {
        const chunks = []
        res.on('data', (d) => chunks.push(d))
        res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }))
      }
    )
    req.on('timeout', () => req.destroy(new Error('timeout')))
    req.on('error', reject)
    if (payload != null) req.write(payload)
    req.end()
  })
}

function rawHttpJson(urlStr) {
  return new Promise((resolve, reject) => {
    http.get(urlStr, { timeout: 5000 }, (res) => {
      const chunks = []
      res.on('data', (d) => chunks.push(d))
      res.on('end', () => {
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))) }
        catch (e) { reject(e) }
      })
    }).on('error', reject)
  })
}

async function mapLimit(items, limit, fn) {
  const out = new Array(items.length)
  let next = 0
  async function worker() {
    while (next < items.length) {
      const i = next++
      out[i] = await fn(items[i], i)
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return out
}

// =========================================================================
// Live Daemon & Fault State
// =========================================================================
const state = {
  phase: 'init',
  aliveCtrls: new Set(CTRLS.map((c) => c.name)),
  aliveGws: new Set(GWS.map((g) => g.name)),
  pgDown: false,
  nodeDown: false,
  running: false,
  startMs: 0,
  endMs: 0,
}

function ctrlByName(name) { return CTRLS.find((c) => c.name === name) }
function gwByName(name) { return GWS.find((g) => g.name === name) }

function pickAliveCtrl(excludeName = null) {
  const pool = CTRLS.filter((c) => state.aliveCtrls.has(c.name) && c.name !== excludeName)
  if (!pool.length) {
    const anyAlive = CTRLS.filter((c) => state.aliveCtrls.has(c.name))
    if (anyAlive.length) return anyAlive[Math.floor(Math.random() * anyAlive.length)]
    return CTRLS[Math.floor(Math.random() * CTRLS.length)]
  }
  return pool[Math.floor(Math.random() * pool.length)]
}

function killLocalDaemon(d, sig = 'SIGKILL') {
  if (!fs.existsSync(d.pidFile)) return false
  const pid = Number(fs.readFileSync(d.pidFile, 'utf8').trim())
  try { process.kill(pid, sig); return true } catch { return false }
}

function isPidAlive(pidFile) {
  if (!fs.existsSync(pidFile)) return false
  const pid = Number(fs.readFileSync(pidFile, 'utf8').trim())
  try { process.kill(pid, 0); return true } catch { return false }
}

async function startLocalDaemon(d, subcmd, readyPath) {
  const out = fs.openSync(d.logFile, 'a')
  const child = spawn(CG, ['serve', subcmd, '-config', d.cfg], { detached: true, stdio: ['ignore', out, out] })
  child.unref()
  fs.closeSync(out)
  fs.writeFileSync(d.pidFile, `${child.pid}\n`)
  const t0 = performance.now()
  for (let i = 0; i < 200; i++) {
    try {
      const r = await rawHttps(`${d.url}${readyPath}`, 'GET', {}, null, 2000)
      if (r.status === 200 || r.status === 204) {
        return { pid: child.pid, readyMs: Math.round(performance.now() - t0), body: r.text }
      }
    } catch {}
    await sleep(200)
  }
  throw new Error(`${d.name} failed readiness at ${d.url}${readyPath}`)
}

async function waitCtrlAdmitting(c, timeoutMs = 45_000) {
  const t0 = performance.now()
  while (performance.now() - t0 < timeoutMs) {
    try {
      const r = await rawHttps(`${c.url}/readyz`, 'GET', {}, null, 2000)
      if (r.status === 200) {
        const j = JSON.parse(r.text)
        if (j.ready && j.admitting && j.eligibleNodes >= 1) {
          return Math.round(performance.now() - t0)
        }
      }
    } catch {}
    await sleep(300)
  }
  return -1
}

function extractHttpStatus(e) {
  if (!e) return 0
  if (typeof e.statusCode === 'number') return e.statusCode
  if (typeof e.status === 'number') return e.status
  const m = String(e.message || e).match(/\b(4\d\d|5\d\d)\b/)
  return m ? Number(m[1]) : 0
}

function isExpectedControlFailure() {
  return state.aliveCtrls.size === 0 || state.pgDown || state.nodeDown
}

// =========================================================================
// Telemetry & Metrics
// =========================================================================
const stats = {
  phase0: {},
  gatewaySweep: {},
  dataPlane: {
    exec: { total: 0, ok: 0, err: 0, http500: 0, http503: 0, byPhase: {}, lats: [] },
    file: { total: 0, ok: 0, err: 0, mismatches: 0, http500: 0, http503: 0, byPhase: {}, lats: [] },
  },
  controlPlane: {
    creates: 0,
    deletes: 0,
    pauses: 0,
    resumes: 0,
    lists: 0,
    secretsCreated: 0,
    networkUpdates: 0,
    snapshots: 0,
    forks: 0,
    midAborts: 0,
    http500: 0,
    http503: 0,
    expectedFaultAborts: 0,
    unexpectedErrors: [],
    listLats: [],
    createLats: [],
  },
  chaosEvents: [],
  telemetry: [],
}

function bumpPhase(bucket, phase, isOk, errMsg = null) {
  if (!bucket.byPhase[phase]) bucket.byPhase[phase] = { total: 0, ok: 0, err: 0, samples: [] }
  const b = bucket.byPhase[phase]
  b.total++
  if (isOk) b.ok++
  else {
    b.err++
    if (errMsg && b.samples.length < 10) b.samples.push(`${nowIso()} ${errMsg}`)
  }
}

function recordControlErr(track, op, ctrlName, err) {
  const st = extractHttpStatus(err)
  const msg = String(err?.message || err).slice(0, 220)
  if (st === 500) {
    stats.controlPlane.http500++
    stats.controlPlane.unexpectedErrors.push({ ts: nowIso(), phase: state.phase, track, op, ctrl: ctrlName, status: 500, msg })
    console.error(`[HTTP_500!!] ${track}/${op} (${ctrlName}) phase=${state.phase}: ${msg}`)
    return
  }
  if (st === 503) {
    stats.controlPlane.http503++
    return
  }
  const ctrlWasKilled = ctrlName && ctrlName !== 'ctrl-lb' && !state.aliveCtrls.has(ctrlName)
  if (isExpectedControlFailure() || ctrlWasKilled || /ECONNRESET|ECONNREFUSED|socket hang up|terminated|fetch failed|other side closed|502|504|404/i.test(msg)) {
    stats.controlPlane.expectedFaultAborts++
    return
  }
  if (stats.controlPlane.unexpectedErrors.length < 100) {
    stats.controlPlane.unexpectedErrors.push({ ts: nowIso(), phase: state.phase, track, op, ctrl: ctrlName, status: st, msg })
  }
  console.warn(`[CTRL_UNEXPECTED] ${track}/${op} (${ctrlName}) phase=${state.phase} st=${st}: ${msg}`)
}

function localProcStats(pidFile) {
  if (!fs.existsSync(pidFile)) return { alive: false, rssMiB: 0, fds: 0 }
  const pid = Number(fs.readFileSync(pidFile, 'utf8').trim())
  try {
    process.kill(pid, 0)
    const statusTxt = fs.readFileSync(`/proc/${pid}/status`, 'utf8')
    const m = statusTxt.match(/VmRSS:\s+(\d+)\s+kB/)
    const rssMiB = m ? Number((Number(m[1]) / 1024).toFixed(1)) : 0
    const fds = fs.readdirSync(`/proc/${pid}/fd`).length
    return { alive: true, pid, rssMiB, fds }
  } catch {
    return { alive: false, rssMiB: 0, fds: 0 }
  }
}

function remoteHostMetrics() {
  const out = ssh(`
    echo "FC=$(pgrep -xc firecracker || true)"
    echo "HELPERS=$(pgrep -fc 'vmm-helper (proxy|net-audit)' || true)"
    echo "NETNS=$(sudo ip netns list 2>/dev/null | grep -c '^cgvm-' || true)"
    echo "CGV=$(ip -o link show | grep -c 'cgv' || true)"
    echo "NAT_ELEMS=$(sudo nft list set inet cellglen_vmm vmnat_ifaces 2>/dev/null | grep -o '"cgv[0-9]*"' | wc -l || true)"
    echo "CGROUPS=$(find ${CGROUP_ROOT} -mindepth 1 -maxdepth 2 -type d 2>/dev/null | wc -l || true)"
    echo "VM_DIRS=$(ls -1 ${NODE_DIR}/home/vms 2>/dev/null | wc -l || true)"
    echo "RAM_AVAIL_MIB=$(awk '/MemAvailable:/ {printf "%.0f", $2/1024}' /proc/meminfo)"
    P=$(cat ${NODE_DIR}/node-agent.pid 2>/dev/null || true)
    if [ -n "$P" ] && kill -0 "$P" 2>/dev/null; then
      echo "NODE_FDS=$(ls /proc/$P/fd 2>/dev/null | wc -l || true)"
      echo "NODE_RSS_MIB=$(awk '/VmRSS:/ {printf "%.1f", $2/1024}' /proc/$P/status 2>/dev/null || true)"
    else
      echo "NODE_FDS=0"
      echo "NODE_RSS_MIB=0"
    fi
    python3 - <<'PY'
import sqlite3
c = sqlite3.connect("file:${NODE_DIR}/state/agent.sqlite?mode=ro", uri=True)
print("BINDINGS=" + str(c.execute("SELECT kind, phase, COUNT(*) FROM bindings GROUP BY kind, phase ORDER BY kind, phase").fetchall()))
c.close()
PY
  `)
  const kv = {}
  for (const line of out.split('\n')) {
    const idx = line.indexOf('=')
    if (idx > 0) kv[line.slice(0, idx)] = line.slice(idx + 1)
  }
  return kv
}

async function listAllVia(apiUrl) {
  const client = makeClient(apiUrl, GW_LB_URL)
  const items = []
  const pag = client.Sandbox.list({ limit: 100 })
  while (pag.hasNext) {
    const batch = await pag.nextItems()
    items.push(...batch)
  }
  return items
}

// =========================================================================
// Phase 0: Gateway Sweep
// =========================================================================
async function runGatewaySweep(residentSandboxes) {
  console.log('\n=== PHASE 0B: Standalone Data-Gateway Concurrency Sweep (gw-1 + gw-2 via LB) ===')
  const sweep = { exec: [], file64k: [] }

  for (const conc of [32, 64, 128]) {
    const lats = []
    let ok = 0, s503 = 0, s500 = 0, other = 0
    const t0 = performance.now()
    await Promise.all(
      Array.from({ length: conc }, async (_, i) => {
        const sbx = residentSandboxes[i % residentSandboxes.length]
        const st0 = performance.now()
        try {
          const r = await sbx.commands.run('echo ok', { timeoutMs: 20_000 })
          if (r.stdout.trim() === 'ok') {
            ok++
            lats.push(performance.now() - st0)
          } else other++
        } catch (e) {
          const st = extractHttpStatus(e)
          if (st === 503) s503++
          else if (st === 500) s500++
          else other++
        }
      })
    )
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(3))
    const opsPerSec = Number((ok / wallSec).toFixed(1))
    const row = { concurrency: conc, ok, http503: s503, http500: s500, other, wallSec, opsPerSec, lat: latSummary(lats) }
    sweep.exec.push(row)
    console.log(`[GW_SWEEP exec c=${conc}]`, JSON.stringify(row))
    await sleep(1000)
  }

  const blob = crypto.randomBytes(49152).toString('base64') // 65,536 bytes exact
  for (const conc of [32, 64]) {
    const lats = []
    let ok = 0, s503 = 0, s500 = 0, other = 0
    const t0 = performance.now()
    await Promise.all(
      Array.from({ length: conc }, async (_, i) => {
        const sbx = residentSandboxes[(i * 3) % residentSandboxes.length]
        const p = `/tmp/sweep-${conc}-${i}.dat`
        const st0 = performance.now()
        try {
          await sbx.files.write(p, blob)
          const rb = await sbx.files.read(p)
          if (rb === blob) {
            ok++
            lats.push(performance.now() - st0)
          } else other++
        } catch (e) {
          const st = extractHttpStatus(e)
          if (st === 503) s503++
          else if (st === 500) s500++
          else other++
        }
      })
    )
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(3))
    const opsPerSec = Number((ok / wallSec).toFixed(1))
    const row = { concurrency: conc, ok, http503: s503, http500: s500, other, wallSec, opsPerSec, lat: latSummary(lats) }
    sweep.file64k.push(row)
    console.log(`[GW_SWEEP file64k c=${conc}]`, JSON.stringify(row))
    await sleep(1000)
  }

  stats.gatewaySweep = sweep
}

// =========================================================================
// Continuous Load Tracks
// =========================================================================
function startDataPlaneExecTrack(residentSandboxes, workers = 28) {
  return Promise.all(
    Array.from({ length: workers }, async (_, wIdx) => {
      let iter = 0
      while (state.running) {
        const sbx = residentSandboxes[(wIdx * 13 + iter++) % residentSandboxes.length]
        const ph = state.phase
        const t0 = performance.now()
        stats.dataPlane.exec.total++
        try {
          const r = await sbx.commands.run('echo ok', { timeoutMs: 20_000 })
          if (r.stdout.trim() === 'ok') {
            stats.dataPlane.exec.ok++
            pushSample(stats.dataPlane.exec.lats, performance.now() - t0)
            bumpPhase(stats.dataPlane.exec, ph, true)
          } else {
            stats.dataPlane.exec.err++
            bumpPhase(stats.dataPlane.exec, ph, false, `bad stdout: ${r.stdout}`)
          }
        } catch (e) {
          const st = extractHttpStatus(e)
          if (st === 500) stats.dataPlane.exec.http500++
          if (st === 503) stats.dataPlane.exec.http503++
          stats.dataPlane.exec.err++
          bumpPhase(stats.dataPlane.exec, ph, false, `st=${st} ${String(e.message || e).slice(0, 120)}`)
          await sleep(st === 503 ? 150 : 300)
        }
      }
    })
  )
}

function startDataPlaneFileTrack(residentSandboxes, workers = 12) {
  return Promise.all(
    Array.from({ length: workers }, async (_, wIdx) => {
      let iter = 0
      while (state.running) {
        const sbx = residentSandboxes[(wIdx * 29 + iter++) % residentSandboxes.length]
        const ph = state.phase
        const payload = crypto.randomBytes(49152).toString('base64') // exact 64 KiB
        const path = `/tmp/io-${wIdx}.dat`
        const t0 = performance.now()
        stats.dataPlane.file.total++
        try {
          await sbx.files.write(path, payload)
          const back = await sbx.files.read(path)
          if (back === payload) {
            stats.dataPlane.file.ok++
            pushSample(stats.dataPlane.file.lats, performance.now() - t0)
            bumpPhase(stats.dataPlane.file, ph, true)
          } else {
            stats.dataPlane.file.mismatches++
            stats.dataPlane.file.err++
            bumpPhase(stats.dataPlane.file, ph, false, 'payload mismatch')
          }
        } catch (e) {
          const st = extractHttpStatus(e)
          if (st === 500) stats.dataPlane.file.http500++
          if (st === 503) stats.dataPlane.file.http503++
          stats.dataPlane.file.err++
          bumpPhase(stats.dataPlane.file, ph, false, `st=${st} ${String(e.message || e).slice(0, 120)}`)
          await sleep(st === 503 ? 200 : 350)
        }
      }
    })
  )
}

function startControlChurnTrack(churnPool, workers = 8) {
  return Promise.all(
    Array.from({ length: workers }, async (_, wIdx) => {
      let iter = 0
      while (state.running) {
        iter++
        if (state.aliveCtrls.size === 0 || state.nodeDown) {
          // Still send occasional probe through LB during blackout to verify clean non-500 failure
          if (wIdx === 0) {
            try {
              await rawHttps(`${CTRL_LB_URL}/v2/sandboxes?limit=10`, 'GET', { 'X-API-Key': API_KEY }, null, 3000)
            } catch (e) {
              recordControlErr('churn', 'blackout-probe', 'ctrl-lb', e)
            }
          }
          await sleep(800)
          continue
        }
        // Maintain ~CHURN_TARGET live churn VMs: if above target, delete oldest; else create + lifecycle
        if (churnPool.length >= CHURN_TARGET) {
          const victim = churnPool.shift()
          if (victim) {
            const delCtrl = pickAliveCtrl()
            try {
              const r = await rawHttps(`${delCtrl.url}/sandboxes/${encodeURIComponent(victim.id)}`, 'DELETE', { 'X-API-Key': API_KEY }, null, 20_000)
              if (r.status === 204 || r.status === 200 || r.status === 404) stats.controlPlane.deletes++
              else if (r.status === 500) recordControlErr('churn', 'delete', delCtrl.name, { status: 500, message: r.text })
              else if (r.status === 503) stats.controlPlane.http503++
            } catch (e) {
              recordControlErr('churn', 'delete', delCtrl.name, e)
              churnPool.push(victim) // retry later
            }
          }
          await sleep(100)
          continue
        }

        const createCtrl = iter % 2 === 0 ? { name: 'ctrl-lb', url: CTRL_LB_URL } : pickAliveCtrl()
        const tpl = (wIdx + iter) % 2 === 0 ? 'base' : 'python'
        const client = makeClient(createCtrl.url, GW_LB_URL)
        const t0 = performance.now()
        try {
          const sbx = await client.Sandbox.create(tpl, { timeoutMs: 900_000, retries: 0 })
          stats.controlPlane.creates++
          pushSample(stats.controlPlane.createLats, performance.now() - t0)

          // Cross-controller pause -> resume on DIFFERENT surviving controllers (every 3rd create)
          if (iter % 3 === 0 && state.aliveCtrls.size >= 1 && !state.pgDown && !state.nodeDown) {
            const pauseCtrl = pickAliveCtrl(createCtrl.name)
            const pr = await rawHttps(`${pauseCtrl.url}/sandboxes/${encodeURIComponent(sbx.sandboxId)}/pause`, 'POST', { 'X-API-Key': API_KEY }, {}, 20_000)
            if (pr.status === 204) {
              stats.controlPlane.pauses++
              const resumeCtrl = pickAliveCtrl(pauseCtrl.name)
              const resumed = await makeClient(resumeCtrl.url, GW_LB_URL).Sandbox.connect(sbx.sandboxId, { timeoutMs: 900_000 })
              const out = await resumed.commands.run('echo resumed', { timeoutMs: 15_000 })
              if (out.stdout.trim() === 'resumed') stats.controlPlane.resumes++
            } else if (pr.status === 500) {
              recordControlErr('churn', 'pause', pauseCtrl.name, { status: 500, message: pr.text })
            }
          }
          churnPool.push({ id: sbx.sandboxId })
        } catch (e) {
          recordControlErr('churn', 'create-lifecycle', createCtrl.name, e)
          await sleep(500)
        }
      }
    })
  )
}

function startCrossControllerVaultTrack(workers = 3) {
  return Promise.all(
    Array.from({ length: workers }, async (_, wIdx) => {
      let iter = 0
      while (state.running) {
        iter++
        if (state.aliveCtrls.size === 0 || state.pgDown || state.nodeDown) {
          await sleep(1000)
          continue
        }
        const secName = `chaos_sec_${wIdx}_${iter % 16}`
        const secVal = `v-${wIdx}-${iter}-${crypto.randomBytes(6).toString('hex')}`
        const cA = pickAliveCtrl()
        const cB = pickAliveCtrl(cA.name)
        let sbxId = null
        let forkId = null
        try {
          const optsA = { apiUrl: cA.url, apiKey: API_KEY, httpVersion: '1.1' }
          const optsB = { apiUrl: cB.url, apiKey: API_KEY, httpVersion: '1.1' }
          await Secret.destroy(secName, optsA).catch(() => {})
          await Secret.create(secName, secVal, optsA)
          stats.controlPlane.secretsCreated++

          const sbx = await makeClient(cB.url, GW_LB_URL).Sandbox.create('base', { timeoutMs: 300_000, retries: 0 })
          sbxId = sbx.sandboxId
          stats.controlPlane.creates++

          // Live updateNetwork from controller A referencing secret created on A / sandbox created on B
          const cC = pickAliveCtrl(cB.name)
          const sbxC = await makeClient(cC.url, GW_LB_URL).Sandbox.connect(sbxId, { timeoutMs: 300_000 })
          await sbxC.updateNetwork({
            allowPublicTraffic: false,
            allowOut: ['sub-002.mock.test'],
            rules: { 'sub-002.mock.test': [{ transform: { headers: { Authorization: `Bearer ${Secret.fill(secName)}` } } }] },
          })
          stats.controlPlane.networkUpdates++

          // Snapshot on C -> Fork on D
          const snapR = await rawHttps(`${cC.url}/sandboxes/${encodeURIComponent(sbxId)}/snapshots`, 'POST', { 'X-API-Key': API_KEY }, {}, 25_000)
          if (snapR.status === 201) {
            stats.controlPlane.snapshots++
            const cD = pickAliveCtrl(cC.name)
            const forkR = await rawHttps(`${cD.url}/sandboxes/${encodeURIComponent(sbxId)}/fork`, 'POST', { 'X-API-Key': API_KEY }, {}, 25_000)
            if (forkR.status === 201) {
              stats.controlPlane.forks++
              const parsed = JSON.parse(forkR.text)
              forkId = Array.isArray(parsed) ? (parsed[0]?.sandbox?.sandboxID || parsed[0]?.sandboxID) : (parsed?.sandbox?.sandboxID || parsed.sandboxID)
              if (forkId) {
                const fsbx = await makeClient(cD.url, GW_LB_URL).Sandbox.connect(forkId, { timeoutMs: 180_000 })
                await fsbx.commands.run('echo fork-ok', { timeoutMs: 15_000 })
              }
            } else if (forkR.status === 500) {
              recordControlErr('vault', 'fork', cD.name, { status: 500, message: forkR.text })
            }
          } else if (snapR.status === 500) {
            recordControlErr('vault', 'snapshot', cC.name, { status: 500, message: snapR.text })
          }
          await Secret.destroy(secName, optsB).catch(() => {})
        } catch (e) {
          recordControlErr('vault', 'cross-ctrl-flow', cA.name, e)
          await sleep(800)
        } finally {
          const delC = pickAliveCtrl()
          for (const id of [forkId, sbxId]) {
            if (id) {
              await rawHttps(`${delC.url}/sandboxes/${encodeURIComponent(id)}`, 'DELETE', { 'X-API-Key': API_KEY }, null, 15_000)
                .then((r) => { if (r.status === 204 || r.status === 200) stats.controlPlane.deletes++ })
                .catch(() => {})
            }
          }
        }
        await sleep(1200)
      }
    })
  )
}

function startMidAbortTrack(workers = 2) {
  return Promise.all(
    Array.from({ length: workers }, async (_, wIdx) => {
      let iter = 0
      while (state.running) {
        iter++
        if (state.aliveCtrls.size === 0 || state.nodeDown) {
          await sleep(1000)
          continue
        }
        const ac = new AbortController()
        const abortMs = 150 + ((wIdx * 3 + iter) % 5) * 75
        const t = setTimeout(() => ac.abort(), abortMs)
        try {
          const r = await rawHttps(`${CTRL_LB_URL}/v2/sandboxes`, 'POST', { 'X-API-Key': API_KEY }, { templateID: 'base', timeout: 120 }, 15_000, ac.signal)
          if (r.status === 201) {
            const j = JSON.parse(r.text)
            if (j.sandboxID) {
              await rawHttps(`${CTRL_LB_URL}/sandboxes/${encodeURIComponent(j.sandboxID)}`, 'DELETE', { 'X-API-Key': API_KEY }, null, 15_000).catch(() => {})
              stats.controlPlane.deletes++
            }
          } else if (r.status === 500) {
            recordControlErr('mid-abort', 'create', 'ctrl-lb', { status: 500, message: r.text })
          }
        } catch {
          stats.controlPlane.midAborts++
        } finally {
          clearTimeout(t)
        }
        await sleep(1800)
      }
    })
  )
}

async function startTelemetryTrack() {
  while (state.running) {
    const elapsedSec = Math.round((performance.now() - state.startMs) / 1000)
    let listCount = -1
    let listMs = -1
    if (state.aliveCtrls.size > 0 && !state.nodeDown) {
      const c = pickAliveCtrl()
      const t0 = performance.now()
      try {
        const items = await listAllVia(c.url)
        listCount = items.length
        listMs = Math.round(performance.now() - t0)
        stats.controlPlane.lists++
        pushSample(stats.controlPlane.listLats, listMs)
      } catch (e) {
        recordControlErr('telemetry', 'list', c.name, e)
      }
    }
    let lbStatus = null
    try { lbStatus = await rawHttpJson(LB_STATUS_URL) } catch {}
    let host = null
    try { host = remoteHostMetrics() } catch {}
    const snap = {
      ts: nowIso(),
      elapsedSec,
      phase: state.phase,
      aliveCtrls: [...state.aliveCtrls],
      aliveGws: [...state.aliveGws],
      pgDown: state.pgDown,
      nodeDown: state.nodeDown,
      listCount,
      listMs,
      execOk: stats.dataPlane.exec.ok,
      execErr: stats.dataPlane.exec.err,
      fileOk: stats.dataPlane.file.ok,
      fileErr: stats.dataPlane.file.err,
      ctrlCreates: stats.controlPlane.creates,
      ctrlHttp500: stats.controlPlane.http500,
      daemons: {
        ctrls: Object.fromEntries(CTRLS.map((c) => [c.name, localProcStats(c.pidFile)])),
        gws: Object.fromEntries(GWS.map((g) => [g.name, localProcStats(g.pidFile)])),
      },
      lbHealthy: lbStatus ? { ctrl: lbStatus.ctrl.healthy, gw: lbStatus.gw.healthy, ctrlRetries: lbStatus.ctrl.retries, gwRetries: lbStatus.gw.retries } : null,
      host: host ? { fc: Number(host.FC), ramAvailMiB: Number(host.RAM_AVAIL_MIB), nodeRssMiB: Number(host.NODE_RSS_MIB), nodeFds: Number(host.NODE_FDS) } : null,
    }
    stats.telemetry.push(snap)
    console.log(`[TEL T+${elapsedSec}s phase=${state.phase}] list=${listCount}(${listMs}ms) FC=${snap.host?.fc} RAM=${snap.host?.ramAvailMiB}MiB exec=${snap.execOk}/${snap.execErr}err file=${snap.fileOk}/${snap.fileErr}err creates=${snap.ctrlCreates} 500s=${snap.ctrlHttp500} lb=${JSON.stringify(snap.lbHealthy)}`)
    await sleep(25_000)
  }
}

// =========================================================================
// 12-Round Escalating 20-Minute Chaos Director
// =========================================================================
async function waitUntilSec(targetSec) {
  while (state.running && (performance.now() - state.startMs) / 1000 < targetSec) {
    await sleep(500)
  }
  return state.running
}

async function killAndReviveControllers(roundName, ctrlNames, downSec) {
  const preExecErr = stats.dataPlane.exec.err
  const preFileErr = stats.dataPlane.file.err
  const preExecOk = stats.dataPlane.exec.ok
  const preFileOk = stats.dataPlane.file.ok
  const pre500 = stats.controlPlane.http500

  state.phase = roundName
  console.log(`\n>>> [CHAOS ${roundName}] SIGKILL ${ctrlNames.join(',')} for ${downSec}s (surviving=${4 - ctrlNames.length}/4)`)
  for (const name of ctrlNames) {
    state.aliveCtrls.delete(name)
    killLocalDaemon(ctrlByName(name), 'SIGKILL')
  }

  await sleep(downSec * 1000)

  const midExecOk = stats.dataPlane.exec.ok - preExecOk
  const midFileOk = stats.dataPlane.file.ok - preFileOk
  const midExecErr = stats.dataPlane.exec.err - preExecErr
  const midFileErr = stats.dataPlane.file.err - preFileErr
  const mid500 = stats.controlPlane.http500 - pre500

  console.log(`<<< [CHAOS ${roundName}] Reviving ${ctrlNames.join(',')}... (during outage: execOk=${midExecOk} err=${midExecErr}, fileOk=${midFileOk} err=${midFileErr}, ctrl500=${mid500})`)
  const reviveRes = {}
  await Promise.all(
    ctrlNames.map(async (name) => {
      const c = ctrlByName(name)
      const r = await startLocalDaemon(c, 'controller', '/readyz')
      const admitMs = await waitCtrlAdmitting(c, 45_000)
      state.aliveCtrls.add(name)
      reviveRes[name] = { readyMs: r.readyMs, admitMs }
    })
  )
  state.phase = 'steady'
  const ev = {
    round: roundName,
    ts: nowIso(),
    killed: ctrlNames,
    downSec,
    duringOutage: { execOk: midExecOk, execErr: midExecErr, fileOk: midFileOk, fileErr: midFileErr, ctrlHttp500: mid500 },
    revive: reviveRes,
  }
  stats.chaosEvents.push(ev)
  console.log(`[CHAOS_DONE ${roundName}]`, JSON.stringify(ev))
}

async function runChaosDirector() {
  state.phase = 'steady'

  // Round 1 (0:45): Single controller SIGKILL for 45s
  if (await waitUntilSec(45)) await killAndReviveControllers('R1_kill1_ctrl1_45s', ['ctrl-1'], 45)

  // Round 2 (2:00): Double controller SIGKILL (50% down) for 50s
  if (await waitUntilSec(120)) await killAndReviveControllers('R2_kill2_ctrl2_ctrl4_50s', ['ctrl-2', 'ctrl-4'], 50)

  // Round 3 (3:25): Opposite double controller SIGKILL (50% down) for 55s
  if (await waitUntilSec(205)) await killAndReviveControllers('R3_kill2_ctrl1_ctrl3_55s', ['ctrl-1', 'ctrl-3'], 55)

  // Round 4 (4:50): Cascading 1 -> 2 -> 3 controller SIGKILL (total 65s degraded!)
  if (await waitUntilSec(290)) {
    const preExecOk = stats.dataPlane.exec.ok, preExecErr = stats.dataPlane.exec.err
    const preFileOk = stats.dataPlane.file.ok, preFileErr = stats.dataPlane.file.err
    const pre500 = stats.controlPlane.http500
    state.phase = 'R4_cascade_1_2_3_65s'
    console.log('\n>>> [CHAOS R4_cascade] Cascading kill: ctrl-2 (t=0) -> ctrl-3 (t+15s) -> ctrl-4 (t+30s), hold 35s (only ctrl-1 survives!)')
    for (const [name, waitS] of [['ctrl-2', 15], ['ctrl-3', 15], ['ctrl-4', 35]]) {
      state.aliveCtrls.delete(name)
      killLocalDaemon(ctrlByName(name), 'SIGKILL')
      await sleep(waitS * 1000)
    }
    const during = {
      execOk: stats.dataPlane.exec.ok - preExecOk, execErr: stats.dataPlane.exec.err - preExecErr,
      fileOk: stats.dataPlane.file.ok - preFileOk, fileErr: stats.dataPlane.file.err - preFileErr,
      ctrlHttp500: stats.controlPlane.http500 - pre500,
    }
    const revive = {}
    await Promise.all(['ctrl-2', 'ctrl-3', 'ctrl-4'].map(async (name) => {
      const c = ctrlByName(name)
      const r = await startLocalDaemon(c, 'controller', '/readyz')
      const admitMs = await waitCtrlAdmitting(c, 45_000)
      state.aliveCtrls.add(name)
      revive[name] = { readyMs: r.readyMs, admitMs }
    }))
    state.phase = 'steady'
    const ev = { round: 'R4_cascade_1_2_3_65s', ts: nowIso(), downSec: 65, duringOutage: during, revive }
    stats.chaosEvents.push(ev)
    console.log('[CHAOS_DONE R4_cascade]', JSON.stringify(ev))
  }

  // Round 5 (6:30): 3 controllers dead simultaneously (75% down) for 60 full seconds!
  if (await waitUntilSec(390)) await killAndReviveControllers('R5_kill3_only_ctrl3_survives_60s', ['ctrl-1', 'ctrl-2', 'ctrl-4'], 60)

  // Round 6 (8:05): Rolling 100% control-plane replacement (kill 1+2 -> revive -> kill 3+4 -> revive)
  if (await waitUntilSec(485)) {
    await killAndReviveControllers('R6a_rolling_ctrl1_ctrl2_35s', ['ctrl-1', 'ctrl-2'], 35)
    await sleep(5000)
    await killAndReviveControllers('R6b_rolling_ctrl3_ctrl4_45s', ['ctrl-3', 'ctrl-4'], 45)
  }

  // Round 7 (10:15): Standalone data-gateway gw-1 SIGKILL for 45s (failover onto gw-2 via LB!)
  if (await waitUntilSec(615)) {
    const preExecOk = stats.dataPlane.exec.ok, preExecErr = stats.dataPlane.exec.err
    const preFileOk = stats.dataPlane.file.ok, preFileErr = stats.dataPlane.file.err
    state.phase = 'R7_gw1_sigkill_45s'
    console.log('\n>>> [CHAOS R7_gw1_sigkill] SIGKILL gw-1 for 45s (gw-2 carries 100% of 400-VM gateway traffic!)')
    state.aliveGws.delete('gw-1')
    killLocalDaemon(gwByName('gw-1'), 'SIGKILL')
    await sleep(2000) // settle past exact kill instant
    const postKillExecOk = stats.dataPlane.exec.ok, postKillExecErr = stats.dataPlane.exec.err
    const postKillFileOk = stats.dataPlane.file.ok, postKillFileErr = stats.dataPlane.file.err
    await sleep(43_000)
    const sustainedDuringGwDown = {
      execOk: stats.dataPlane.exec.ok - postKillExecOk,
      execErr: stats.dataPlane.exec.err - postKillExecErr,
      fileOk: stats.dataPlane.file.ok - postKillFileOk,
      fileErr: stats.dataPlane.file.err - postKillFileErr,
    }
    const r = await startLocalDaemon(gwByName('gw-1'), 'gateway', '/healthz')
    state.aliveGws.add('gw-1')
    state.phase = 'steady'
    const ev = {
      round: 'R7_gw1_sigkill_45s',
      ts: nowIso(),
      downSec: 45,
      killInstantErrs: { execErr: postKillExecErr - preExecErr, fileErr: postKillFileErr - preFileErr },
      sustainedOnGw2: sustainedDuringGwDown,
      totalWindow: {
        execOk: stats.dataPlane.exec.ok - preExecOk, execErr: stats.dataPlane.exec.err - preExecErr,
        fileOk: stats.dataPlane.file.ok - preFileOk, fileErr: stats.dataPlane.file.err - preFileErr,
      },
      gw1ReviveMs: r.readyMs,
    }
    stats.chaosEvents.push(ev)
    console.log('[CHAOS_DONE R7_gw1_sigkill]', JSON.stringify(ev))
  }

  // Round 8 (11:45): TOTAL Control-Plane Blackout — ALL 4 controllers dead for 45 full seconds!
  if (await waitUntilSec(705)) await killAndReviveControllers('R8_ALL4_CTRL_BLACKOUT_45s', ['ctrl-1', 'ctrl-2', 'ctrl-3', 'ctrl-4'], 45)

  // Round 9 (13:30): PostgreSQL 16 HARD CRASH (pg_ctl stop -m immediate) for 35 full seconds!
  if (await waitUntilSec(810)) {
    const preExecOk = stats.dataPlane.exec.ok, preExecErr = stats.dataPlane.exec.err
    const preFileOk = stats.dataPlane.file.ok, preFileErr = stats.dataPlane.file.err
    const pre500 = stats.controlPlane.http500
    state.phase = 'R9_pg16_immediate_crash_35s'
    state.pgDown = true
    console.log('\n>>> [CHAOS R9_pg16_crash] Crashing PostgreSQL 16 with `pg_ctl stop -m immediate` for 35s (NO controller restarts!)')
    execFileSync('pg_ctl', ['-D', PGDATA, 'stop', '-m', 'immediate'], { encoding: 'utf8' })
    await sleep(35_000)

    const ctrlsStillAliveDuringPgCrash = CTRLS.map((c) => ({ name: c.name, alive: isPidAlive(c.pidFile) }))
    const duringPgDown = {
      execOk: stats.dataPlane.exec.ok - preExecOk, execErr: stats.dataPlane.exec.err - preExecErr,
      fileOk: stats.dataPlane.file.ok - preFileOk, fileErr: stats.dataPlane.file.err - preFileErr,
      ctrlHttp500: stats.controlPlane.http500 - pre500,
    }

    console.log('<<< [CHAOS R9_pg16_crash] Restarting PostgreSQL 16 (WAL crash recovery) and measuring zero-restart controller self-healing...')
    const tPg0 = performance.now()
    execFileSync('pg_ctl', ['-D', PGDATA, '-l', PGLOG, 'start'], { encoding: 'utf8' })
    const pgStartMs = Math.round(performance.now() - tPg0)
    state.pgDown = false

    // Verify all 4 controllers self-heal WITHOUT restarting any controller, and secret write succeeds!
    const selfHeal = {}
    await Promise.all(CTRLS.map(async (c) => {
      selfHeal[c.name] = { stillAlive: isPidAlive(c.pidFile), admitMs: await waitCtrlAdmitting(c, 45_000) }
    }))
    let postPgSecretOk = false
    try {
      const opts = { apiUrl: CTRL_LB_URL, apiKey: API_KEY, httpVersion: '1.1' }
      await Secret.destroy('pg_recovery_canary', opts).catch(() => {})
      await Secret.create('pg_recovery_canary', 'ok-after-crash', opts)
      await Secret.destroy('pg_recovery_canary', opts)
      postPgSecretOk = true
    } catch (e) {
      console.error('postPgSecretOk failed:', e.message)
    }

    state.phase = 'steady'
    const ev = {
      round: 'R9_pg16_immediate_crash_35s',
      ts: nowIso(),
      downSec: 35,
      pgStartMs,
      ctrlsStillAliveDuringPgCrash,
      duringPgDown,
      selfHealNoRestart: selfHeal,
      postPgSecretOk,
    }
    stats.chaosEvents.push(ev)
    console.log('[CHAOS_DONE R9_pg16_crash]', JSON.stringify(ev))
  }

  // Round 10 (15:15): Compound Nightmare — SIGKILL 2 controllers + SIGKILL remote node-1 (~400 live VMs!) simultaneously!
  if (await waitUntilSec(915)) {
    state.phase = 'R10_compound_2ctrl_plus_node1_sigkill'
    state.nodeDown = true
    console.log('\n>>> [CHAOS R10_compound] Simultaneously SIGKILLing ctrl-2, ctrl-4 (45s) AND remote node-1 (~400 live VMs)!')
    for (const name of ['ctrl-2', 'ctrl-4']) {
      state.aliveCtrls.delete(name)
      killLocalDaemon(ctrlByName(name), 'SIGKILL')
    }
    const tKill0 = performance.now()
    const nodeRestartOut = ssh(`set -euo pipefail
P=$(cat ${NODE_DIR}/node-agent.pid)
T0=$(date +%s%3N)
kill -9 "$P" 2>/dev/null || true
for i in $(seq 1 40); do kill -0 "$P" 2>/dev/null || break; sleep 0.05; done
T1=$(date +%s%3N)
FC_DURING=$(pgrep -xc firecracker || true)
setsid ${NODE_BIN} serve node-agent -config ${NODE_DIR}/config/node-agent.json >> ${NODE_DIR}/node-agent.log 2>&1 </dev/null &
echo $! > ${NODE_DIR}/node-agent.pid
T2=$(date +%s%3N)
for i in $(seq 1 1200); do
  if ss -tln | grep -q ":19446 "; then break; fi
  sleep 0.1
done
T3=$(date +%s%3N)
echo "KILL_MS=$((T1 - T0))"
echo "NODE_LISTEN_MS=$((T3 - T2))"
echo "TOTAL_NODE_MS=$((T3 - T0))"
echo "FC_DURING=$FC_DURING"
`)
    state.nodeDown = false
    const ctrl1AdmitMs = await waitCtrlAdmitting(ctrlByName('ctrl-1'), 45_000)
    const ctrl3AdmitMs = await waitCtrlAdmitting(ctrlByName('ctrl-3'), 45_000)
    const elapsedSinceKill = (performance.now() - tKill0) / 1000
    if (elapsedSinceKill < 45) await sleep((45 - elapsedSinceKill) * 1000)

    const revive = {}
    await Promise.all(['ctrl-2', 'ctrl-4'].map(async (name) => {
      const c = ctrlByName(name)
      const r = await startLocalDaemon(c, 'controller', '/readyz')
      const admitMs = await waitCtrlAdmitting(c, 45_000)
      state.aliveCtrls.add(name)
      revive[name] = { readyMs: r.readyMs, admitMs }
    }))
    state.phase = 'steady'
    const ev = {
      round: 'R10_compound_2ctrl_plus_node1_sigkill',
      ts: nowIso(),
      nodeRestartOut: Object.fromEntries(nodeRestartOut.split('\n').map((l) => l.split('='))),
      survivingCtrlAdmitMs: { 'ctrl-1': ctrl1AdmitMs, 'ctrl-3': ctrl3AdmitMs },
      revive,
    }
    stats.chaosEvents.push(ev)
    console.log('[CHAOS_DONE R10_compound]', JSON.stringify(ev))
  }

  // Round 11 (17:15): Final double kill (35s)
  if (await waitUntilSec(1035)) await killAndReviveControllers('R11_kill2_ctrl1_ctrl4_35s', ['ctrl-1', 'ctrl-4'], 35)

  // Round 12 (18:30): Final double kill (30s)
  if (await waitUntilSec(1110)) await killAndReviveControllers('R12_kill2_ctrl2_ctrl3_30s', ['ctrl-2', 'ctrl-3'], 30)

  // Wait remaining seconds until DURATION_SEC
  await waitUntilSec(DURATION_SEC)
}

// =========================================================================
// Main Orchestrator
// =========================================================================
async function main() {
  console.log(`=== 20-MINUTE 4-CONTROLLER + 2-GATEWAY + PG16 + 400-VM CHAOS SOAK ===`)
  console.log(`Config: resident=${RESIDENT_TARGET} (${DIRTY_MB}MiB dirty), churn=${CHURN_TARGET}, duration=${DURATION_SEC}s`)

  // Verify all 4 controllers & 2 gateways are ready before Phase 0
  for (const c of CTRLS) {
    const r = await rawHttps(`${c.url}/readyz`, 'GET', {}, null, 5000)
    if (r.status !== 200) throw new Error(`${c.name} not ready: ${r.status} ${r.text}`)
  }
  for (const g of GWS) {
    const r = await rawHttps(`${g.url}/healthz`, 'GET', {}, null, 5000)
    if (r.status !== 200 && r.status !== 204) throw new Error(`${g.name} not healthy: ${r.status}`)
  }
  console.log('[PRECHECK] All 4 controllers & 2 gateways ready!')

  // Phase 0A: Ramp 360 resident VMs (24 MiB dirty RAM) + 40 churn VMs = 400 live VMs across ctrl-1..ctrl-4!
  const tRamp0 = performance.now()
  const residentSandboxes = []
  const churnPool = []
  let rampErrors = 0

  await mapLimit(Array.from({ length: RESIDENT_TARGET }, (_, i) => i), 16, async (i) => {
    const ctrl = CTRLS[i % CTRLS.length]
    const tpl = i % 2 === 0 ? 'base' : 'python'
    try {
      const sbx = await makeClient(ctrl.url, GW_LB_URL).Sandbox.create(tpl, { timeoutMs: 3_600_000, retries: 0 })
      await sbx.commands.run(
        `dd if=/dev/urandom of=/tmp/d1 bs=1M count=1 2>/dev/null && i=0; while [ $i -lt ${DIRTY_MB} ]; do cat /tmp/d1 >> /tmp/dirty; i=$((i+1)); done && rm -f /tmp/d1 && cat /tmp/dirty >/dev/null`,
        { timeoutMs: 45_000 }
      )
      residentSandboxes.push(sbx)
    } catch (e) {
      rampErrors++
      console.error(`resident ramp err #${i} (${ctrl.name}):`, e.message)
    }
  })

  await mapLimit(Array.from({ length: CHURN_TARGET }, (_, i) => i), 16, async (i) => {
    const ctrl = CTRLS[i % CTRLS.length]
    const tpl = i % 2 === 0 ? 'base' : 'python'
    try {
      const sbx = await makeClient(ctrl.url, GW_LB_URL).Sandbox.create(tpl, { timeoutMs: 900_000, retries: 0 })
      churnPool.push({ id: sbx.sandboxId })
    } catch (e) {
      rampErrors++
      console.error(`churn ramp err #${i} (${ctrl.name}):`, e.message)
    }
  })

  const rampSec = Number(((performance.now() - tRamp0) / 1000).toFixed(1))
  const preCounts = {}
  for (const c of CTRLS) {
    const items = await listAllVia(c.url)
    preCounts[c.name] = items.length
  }
  const hostAfterRamp = remoteHostMetrics()
  stats.phase0 = {
    residentLive: residentSandboxes.length,
    churnLive: churnPool.length,
    totalLive: residentSandboxes.length + churnPool.length,
    rampErrors,
    rampSec,
    perControllerCounts: preCounts,
    hostAfterRamp,
  }
  console.log('\n[PHASE 0A DONE]', JSON.stringify(stats.phase0))
  if (residentSandboxes.length < Math.floor(RESIDENT_TARGET * 0.95)) {
    throw new Error(`Too few resident VMs created: ${residentSandboxes.length}/${RESIDENT_TARGET}`)
  }

  // Phase 0B: Gateway concurrency sweep at 400-VM fleet scale!
  await runGatewaySweep(residentSandboxes)

  // Phase 1: Start all 6 continuous tracks + 12-round 20-minute chaos director!
  console.log(`\n=== PHASE 1: Starting ${DURATION_SEC}s Continuous 4-Controller + 2-Gateway + PG16 + 400-VM Chaos Soak ===`)
  state.running = true
  state.startMs = performance.now()
  state.endMs = state.startMs + DURATION_SEC * 1000

  const tracksPromise = Promise.all([
    startDataPlaneExecTrack(residentSandboxes, 28),
    startDataPlaneFileTrack(residentSandboxes, 12),
    startControlChurnTrack(churnPool, 8),
    startCrossControllerVaultTrack(3),
    startMidAbortTrack(2),
    startTelemetryTrack(),
  ])

  try {
    await runChaosDirector()
  } finally {
    state.running = false
  }
  await tracksPromise
  const actualDurationSec = Number(((performance.now() - state.startMs) / 1000).toFixed(1))
  console.log(`\n=== PHASE 1 COMPLETE (actual=${actualDurationSec}s) ===`)

  // Phase 2: Post-Chaos Convergence, Abandoned Reap Check, PG16 Zero-Sandbox-Row Audit, Teardown & Zero-Residue Check
  console.log('\n=== PHASE 2: Post-Chaos Verification, PG16 Table Audit & Zero-Residue Teardown ===')
  // Ensure all 4 controllers see identical sandbox counts & check abandoned starting records
  let abandonedRemaining = -1
  for (let w = 0; w < 30; w++) {
    const out = ssh(`python3 -c 'import sqlite3; c=sqlite3.connect("file:${NODE_DIR}/state/agent.sqlite?mode=ro",uri=True); print(c.execute("SELECT COUNT(*) FROM bindings WHERE phase IN (\\"starting\\",\\"unknown\\")").fetchone()[0])'`)
    abandonedRemaining = Number(out)
    console.log(`POST_CHAOS_ABANDONED_CHECK_${w * 5}s: non_ready=${abandonedRemaining}`)
    if (abandonedRemaining === 0) break
    await sleep(5000)
  }
  const reapedLogCount = Number(ssh(`grep -c "reaped abandoned starting binding" ${NODE_DIR}/node-agent.log 2>/dev/null || true`))

  const postCounts = {}
  for (const c of CTRLS) {
    const r = await rawHttps(`${c.url}/readyz`, 'GET', {}, null, 5000)
    const items = await listAllVia(c.url)
    postCounts[c.name] = { readyz: r.status, count: items.length }
  }

  // Probe 50 resident VMs through gw-lb after 20 minutes of chaos
  let finalProbeOk = 0
  const finalProbeLats = []
  const sample50 = residentSandboxes.filter((_, idx) => idx % Math.max(1, Math.floor(residentSandboxes.length / 50)) === 0).slice(0, 50)
  await mapLimit(sample50, 16, async (sbx) => {
    const t0 = performance.now()
    try {
      const r = await sbx.commands.run('echo post-chaos-ok', { timeoutMs: 20_000 })
      if (r.stdout.trim() === 'post-chaos-ok') {
        finalProbeOk++
        finalProbeLats.push(performance.now() - t0)
      }
    } catch {}
  })

  // Direct PostgreSQL 16 table & row count audit WHILE ~400 VMs are still live!
  const pgAuditRaw = execFileSync('psql', [PG_DSN, '-At', '-F', '|', '-c', `
    SELECT n.nspname || '.' || c.relname,
           (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', n.nspname, c.relname), false, true, '')))[1]::text::int AS row_count
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND c.relkind = 'r'
    ORDER BY n.nspname, c.relname;
  `], { encoding: 'utf8' }).trim()
  const pgTables = Object.fromEntries(pgAuditRaw.split('\n').filter(Boolean).map((l) => {
    const [t, n] = l.split('|')
    return [t, Number(n)]
  }))
  console.log('[PG16 LIVE AUDIT AT ~400 VMS]', JSON.stringify(pgTables))

  // Full Teardown of ALL live sandboxes
  const allLive = await listAllVia(CTRL_LB_URL)
  console.log(`Tearing down all ${allLive.length} live sandboxes...`)
  const tDel0 = performance.now()
  await mapLimit(allLive, 16, async (item) => {
    const c = CTRLS[Math.floor(Math.random() * CTRLS.length)]
    await rawHttps(`${c.url}/sandboxes/${encodeURIComponent(item.sandboxId)}`, 'DELETE', { 'X-API-Key': API_KEY }, null, 30_000).catch(() => {})
  })
  const teardownSec = Number(((performance.now() - tDel0) / 1000).toFixed(1))
  await sleep(3000)

  const finalHost = remoteHostMetrics()
  const finalDaemons = {
    ctrls: Object.fromEntries(CTRLS.map((c) => [c.name, localProcStats(c.pidFile)])),
    gws: Object.fromEntries(GWS.map((g) => [g.name, localProcStats(g.pidFile)])),
  }
  let finalLb = null
  try { finalLb = await rawHttpJson(LB_STATUS_URL) } catch {}

  const report = {
    completedAt: nowIso(),
    actualDurationSec,
    phase0: stats.phase0,
    gatewaySweep: stats.gatewaySweep,
    dataPlane: {
      exec: {
        total: stats.dataPlane.exec.total,
        ok: stats.dataPlane.exec.ok,
        err: stats.dataPlane.exec.err,
        http500: stats.dataPlane.exec.http500,
        http503: stats.dataPlane.exec.http503,
        lat: latSummary(stats.dataPlane.exec.lats),
        byPhase: stats.dataPlane.exec.byPhase,
      },
      file64k: {
        total: stats.dataPlane.file.total,
        ok: stats.dataPlane.file.ok,
        err: stats.dataPlane.file.err,
        mismatches: stats.dataPlane.file.mismatches,
        http500: stats.dataPlane.file.http500,
        http503: stats.dataPlane.file.http503,
        lat: latSummary(stats.dataPlane.file.lats),
        byPhase: stats.dataPlane.file.byPhase,
      },
    },
    controlPlane: {
      ...stats.controlPlane,
      listLat: latSummary(stats.controlPlane.listLats),
      createLat: latSummary(stats.controlPlane.createLats),
      listLats: undefined,
      createLats: undefined,
    },
    chaosEvents: stats.chaosEvents,
    postChaos: {
      abandonedRemaining,
      reapedLogCount,
      postCounts,
      finalProbe: { ok: finalProbeOk, total: sample50.length, lat: latSummary(finalProbeLats) },
      pgTablesWhile400Live: pgTables,
      teardownDeleted: allLive.length,
      teardownSec,
      finalHost,
      finalDaemons,
      finalLb,
    },
    telemetrySamples: stats.telemetry.length,
    telemetry: stats.telemetry,
  }

  fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2))
  console.log(`\n=== REPORT WRITTEN TO ${REPORT_PATH} ===`)
  console.log(JSON.stringify({ ...report, telemetry: `[${report.telemetry.length} samples]` }, null, 2))
}

main().catch((e) => {
  console.error('HA_CHAOS_FATAL:', e)
  process.exit(1)
})
