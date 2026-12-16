import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { performance } from 'node:perf_hooks'
import { E2B } from '../sdk/node_modules/e2b/dist/index.mjs'

const BASE = process.env.CLUSTER_BASE_DIR || '/tmp/cellglen-2node'
const PGDATA = `${BASE}/pgdata`
const PGLOG = `${BASE}/pg.log`
const PGSOCK = `${BASE}/pgsock`
const PG_PORT = process.env.PG_PORT || '55432'
const PG_DB = process.env.PG_DB || 'cellglen_2node'
const CG = `${BASE}/bin/cellglen`
const CLIENT_CFG = `${BASE}/ctrl-1/client/config.json`
const CA_PATH = `${BASE}/combined-ca.crt`
const CA_PEM = fs.readFileSync(CA_PATH, 'utf8')
const API_KEY = fs.readFileSync(`${BASE}/ctrl-1/client/api-key`, 'utf8').trim()
const CTRL_HOST = process.env.CTRL_HOST || '127.0.0.1'
const CTRL_LB = `https://${CTRL_HOST}:19440`
const GW_LB = `https://${CTRL_HOST}:19441`
const LB_STATUS_URL = 'http://127.0.0.1:19499/status'
const REPORT_PATH = process.env.REPORT_PATH || '/tmp/cellglen-2node-chaos-eviction-report.json'

const CTRLS = [
  { name: 'ctrl-1', port: 19443, dir: `${BASE}/ctrl-1`, cfg: `${BASE}/ctrl-1/config/controller.json`, pidFile: `${BASE}/ctrl-1/controller.pid`, logFile: `${BASE}/ctrl-1/controller.log` },
  { name: 'ctrl-2', port: 19444, dir: `${BASE}/ctrl-2`, cfg: `${BASE}/ctrl-2/config/controller.json`, pidFile: `${BASE}/ctrl-2/controller.pid`, logFile: `${BASE}/ctrl-2/controller.log` },
  { name: 'ctrl-3', port: 19447, dir: `${BASE}/ctrl-3`, cfg: `${BASE}/ctrl-3/config/controller.json`, pidFile: `${BASE}/ctrl-3/controller.pid`, logFile: `${BASE}/ctrl-3/controller.log` },
  { name: 'ctrl-4', port: 19448, dir: `${BASE}/ctrl-4`, cfg: `${BASE}/ctrl-4/config/controller.json`, pidFile: `${BASE}/ctrl-4/controller.pid`, logFile: `${BASE}/ctrl-4/controller.log` },
]
const GWS = [
  { name: 'gw-1', port: 19445, dir: `${BASE}/gw-1`, cfg: `${BASE}/gw-1/config/data-gateway.json`, pidFile: `${BASE}/gw-1/gateway.pid`, logFile: `${BASE}/gw-1/gateway.log` },
  { name: 'gw-2', port: 19449, dir: `${BASE}/gw-2`, cfg: `${BASE}/gw-2/config/data-gateway.json`, pidFile: `${BASE}/gw-2/gateway.pid`, logFile: `${BASE}/gw-2/gateway.log` },
]
const WORKERS = {
  'node-1': {
    id: 'node-1',
    ssh: process.env.NODE1_SSH || '',
    rootMode: process.env.NODE1_ROOT_MODE || 'sudo',
    rootSsh: process.env.NODE1_ROOT_SSH || process.env.NODE1_SSH || '',
    bin: process.env.NODE1_BIN || '/usr/local/bin/cellglen',
    dir: process.env.NODE1_DIR || '/tmp/cellglen-2node/node-1',
    cfg: process.env.NODE1_CFG || '/tmp/cellglen-2node/node-1/config/node-agent.json',
    pidFile: process.env.NODE1_PID || '/tmp/cellglen-2node/node-1/node-agent.pid',
    logFile: process.env.NODE1_LOG || '/tmp/cellglen-2node/node-1/node-agent.log',
  },
  'node-2': {
    id: 'node-2',
    ssh: process.env.NODE2_SSH || '',
    rootMode: process.env.NODE2_ROOT_MODE || 'ssh',
    rootSsh: process.env.NODE2_ROOT_SSH || process.env.NODE2_SSH || '',
    bin: process.env.NODE2_BIN || '/usr/local/bin/cellglen',
    dir: process.env.NODE2_DIR || '/tmp/cellglen-2node/node-2',
    cfg: process.env.NODE2_CFG || '/tmp/cellglen-2node/node-2/config/node-agent.json',
    pidFile: process.env.NODE2_PID || '/tmp/cellglen-2node/node-2/node-agent.pid',
    logFile: process.env.NODE2_LOG || '/tmp/cellglen-2node/node-2/node-agent.log',
  },
}

const onlyArg = (process.argv.find((a) => a.startsWith('--only=')) || '').slice('--only='.length)
const selected = new Set(onlyArg ? onlyArg.split(',').map((s) => s.trim()).filter(Boolean) : ['chaos', 'eviction'])

const RESIDENT_TARGET = Number(process.env.CHAOS_RESIDENT_TARGET || 500)
const DIRTY_MB = Number(process.env.CHAOS_DIRTY_MB || 24)

const pooledAgent = new https.Agent({ keepAlive: true, maxSockets: 256, ca: CA_PEM })
const freshAgent = new https.Agent({ keepAlive: false, maxSockets: 256, ca: CA_PEM })
const client = new E2B({ apiUrl: CTRL_LB, sandboxUrl: GW_LB, apiKey: API_KEY, retries: 0, httpVersion: '1.1' })

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const nowIso = () => new Date().toISOString()

function pct(arr, p) {
  if (!arr.length) return 0
  const s = [...arr].sort((a, b) => a - b)
  const idx = Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1))
  return Number(s[idx].toFixed(1))
}

function summarizeLat(arr) {
  if (!arr.length) return { count: 0, p50: 0, p95: 0, p99: 0, max: 0 }
  return { count: arr.length, p50: pct(arr, 50), p95: pct(arr, 95), p99: pct(arr, 99), max: pct(arr, 100) }
}

function pushCap(arr, val, cap = 25000) {
  if (arr.length < cap) arr.push(val)
  else arr[Math.floor(Math.random() * cap)] = val
}

function routeTagOf(id) {
  const i = id.indexOf('-')
  return i > 1 ? id.slice(1, i) : 'unknown'
}

const routeTagToNode = {}
function nodeOf(id) {
  return routeTagToNode[routeTagOf(id)] || routeTagOf(id)
}

function sshUser(w, cmd, timeoutMs = 120_000) {
  return execFileSync('ssh', ['-o', 'BatchMode=yes', w.ssh, 'bash -s'], { input: cmd, encoding: 'utf8', timeout: timeoutMs }).trim()
}

function sshRoot(w, cmd, timeoutMs = 120_000) {
  if (w.rootMode === 'sudo') {
    return execFileSync('ssh', ['-o', 'BatchMode=yes', w.rootSsh, 'sudo -n bash -s'], { input: cmd, encoding: 'utf8', timeout: timeoutMs }).trim()
  }
  return execFileSync('ssh', ['-o', 'BatchMode=yes', w.rootSsh, 'bash -s'], { input: cmd, encoding: 'utf8', timeout: timeoutMs }).trim()
}

function rawReq(urlStr, method = 'GET', bodyObj = null, agent = freshAgent, timeoutMs = 30_000) {
  return new Promise((resolve) => {
    const t0 = performance.now()
    const u = new URL(urlStr)
    const body = bodyObj != null ? JSON.stringify(bodyObj) : null
    const headers = { 'X-API-Key': API_KEY }
    if (body != null) {
      headers['Content-Type'] = 'application/json'
      headers['Content-Length'] = Buffer.byteLength(body)
    }
    const req = https.request(
      { hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search, method, headers, agent, timeout: timeoutMs },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => resolve({ status: res.statusCode, ms: Number((performance.now() - t0).toFixed(1)), text: Buffer.concat(chunks).toString('utf8'), error: null }))
      },
    )
    req.on('timeout', () => req.destroy(new Error('timeout')))
    req.on('error', (err) => resolve({ status: 0, ms: Number((performance.now() - t0).toFixed(1)), text: '', error: err.message }))
    if (body != null) req.write(body)
    req.end()
  })
}

async function runPool(items, concurrency, fn) {
  const results = new Array(items.length)
  let next = 0
  await Promise.all(
    Array.from({ length: Math.min(concurrency, items.length) }, async () => {
      while (true) {
        const i = next++
        if (i >= items.length) return
        results[i] = await fn(items[i], i)
      }
    }),
  )
  return results
}

async function deleteIds(ids, concurrency = 48) {
  let ok = 0
  await runPool(ids, concurrency, async (id) => {
    for (let a = 0; a < 3; a++) {
      const r = await rawReq(`${CTRL_LB}/sandboxes/${id}`, 'DELETE', null, pooledAgent, 60_000)
      if (r.status === 204 || r.status === 404) {
        ok++
        return
      }
      await sleep(250)
    }
  })
  return ok
}

function readPid(pidFile) {
  try {
    const p = Number(fs.readFileSync(pidFile, 'utf8').trim())
    return Number.isFinite(p) && p > 1 ? p : 0
  } catch {
    return 0
  }
}

function killLocalProc(proc, sig = 'SIGKILL') {
  const pid = readPid(proc.pidFile)
  if (pid > 1) {
    try {
      process.kill(pid, sig)
    } catch {}
  }
}

function startLocalProc(kind, proc) {
  const out = fs.openSync(proc.logFile, 'a')
  const args = kind === 'ctrl' ? ['serve', 'controller', '-config', proc.cfg] : ['serve', 'gateway', '-config', proc.cfg]
  const child = spawn(CG, args, { detached: true, stdio: ['ignore', out, out] })
  child.unref()
  fs.writeFileSync(proc.pidFile, `${child.pid}\n`)
  fs.closeSync(out)
  return child.pid
}

async function waitLocalReady(urlStr, timeoutSec = 30) {
  const t0 = performance.now()
  const deadline = Date.now() + timeoutSec * 1000
  while (Date.now() < deadline) {
    const r = await rawReq(urlStr, 'GET', null, freshAgent, 2500)
    if (r.status === 200 || r.status === 204) return Number(((performance.now() - t0) / 1000).toFixed(2))
    await sleep(250)
  }
  throw new Error(`Timed out waiting for ${urlStr}`)
}

async function waitLBHealthy(wantCtrl, wantGw, timeoutSec = 30) {
  const deadline = Date.now() + timeoutSec * 1000
  while (Date.now() < deadline) {
    try {
      const res = await fetch(LB_STATUS_URL)
      const st = await res.json()
      if (st.ctrl.healthy >= wantCtrl && st.gw.healthy >= wantGw) return st
    } catch {}
    await sleep(300)
  }
  throw new Error(`LB did not reach healthy ctrl>=${wantCtrl} gw>=${wantGw}`)
}

function killWorker(w, sig = 'KILL') {
  sshUser(w, `PID=$(cat ${w.pidFile} 2>/dev/null || pgrep -x cellglen | head -n1 || true); [ -n "$PID" ] && kill -${sig} "$PID" 2>/dev/null || true`)
}

function startWorker(w) {
  sshUser(w, `ulimit -n 65536; setsid ${w.bin} serve node-agent -config ${w.cfg} </dev/null >>${w.logFile} 2>&1 & echo $! > ${w.pidFile}`)
}

async function waitWorkerOnline(nodeId, timeoutSec = 180) {
  const t0 = performance.now()
  const deadline = Date.now() + timeoutSec * 1000
  while (Date.now() < deadline) {
    try {
      const out = execFileSync(CG, ['--config', CLIENT_CFG, 'node', 'list'], { encoding: 'utf8', timeout: 10_000 })
      const line = out.split('\n').find((l) => l.startsWith(nodeId + ' '))
      if (line && line.includes('online')) {
        return Number(((performance.now() - t0) / 1000).toFixed(2))
      }
    } catch {}
    await sleep(1000)
  }
  throw new Error(`Worker ${nodeId} did not return online within ${timeoutSec}s`)
}

function sampleWorkerCounts(w) {
  const out = sshRoot(
    w,
    `
MEM=$(free -m | awk '/Mem:/{printf "%d %d", $3, $7}')
FC=$(pgrep -xc firecracker 2>/dev/null || true)
VH=$(pgrep -xc vmm-helper 2>/dev/null || true)
NETNS=$(ip netns list 2>/dev/null | wc -l || echo 0)
CGV=$(ip -o link show 2>/dev/null | grep -c ' cgv' || true)
VMNAT=$(nft list set inet cellglen_vmm vmnat_ifaces 2>/dev/null | grep -oE 'cgv[0-9]+' | wc -l || true)
OOM=$(dmesg 2>/dev/null | grep -ciE 'out of memory|killed process' || true)
echo "$MEM \${FC:-0} \${VH:-0} \${NETNS:-0} \${CGV:-0} \${VMNAT:-0} \${OOM:-0}"
`,
  )
  const p = out.trim().split(/\s+/).map(Number)
  return { memUsedMiB: p[0], memAvailMiB: p[1], firecracker: p[2], vmmHelper: p[3], netns: p[4], cgv: p[5], vmnat: p[6], oomHits: p[7] }
}

async function initTagMap() {
  for (const w of Object.values(WORKERS)) {
    const tags = sshRoot(
      w,
      `python3 -c "import sqlite3; c=sqlite3.connect('${w.dir}/state/egress-audit.sqlite'); print(' '.join(set(r[0].split('-')[0][1:] for r in c.execute('SELECT DISTINCT sandbox FROM records'))))"`,
    )
      .split(/\s+/)
      .filter(Boolean)
    for (const t of tags) routeTagToNode[t] = w.id
  }
  console.log('[routeTagToNode]', routeTagToNode)
}

// =========================================================================
// PART A: 2-Worker Multi-Tier HA Chaos
// =========================================================================
async function runChaosPart() {
  console.log(`\n=== PART A: 2-Worker Multi-Tier HA Chaos (${RESIDENT_TARGET} dirty-RAM VMs, ${DIRTY_MB} MiB/VM) ===`)
  const residents = [] // { id, node, handle }
  const dirtyCmd =
    `python3 -c "import time; b=bytearray(${DIRTY_MB}*1024*1024); b[::4096]=b'\\\\x5a'*(len(b)//4096); open('/tmp/chaos_dirty','w').write('ok'); time.sleep(7200)" >/dev/null 2>&1 & ` +
    `for i in $(seq 1 80); do [ -f /tmp/chaos_dirty ] && echo READY && exit 0; sleep 0.05; done; exit 1`

  const tProv0 = performance.now()
  await runPool(Array.from({ length: RESIDENT_TARGET }), 32, async () => {
    const r = await rawReq(`${CTRL_LB}/v2/sandboxes`, 'POST', { templateID: 'python', timeout: 3600 }, freshAgent, 120_000)
    if (r.status === 201) {
      const id = JSON.parse(r.text).sandboxID
      const h = await client.Sandbox.connect(id)
      const dr = await h.commands.run(dirtyCmd)
      if (dr.exitCode === 0 && dr.stdout.includes('READY')) {
        residents.push({ id, node: nodeOf(id), handle: h })
      }
    }
  })
  const provSec = Number(((performance.now() - tProv0) / 1000).toFixed(2))
  const byNode = { 'node-1': residents.filter((r) => r.node === 'node-1'), 'node-2': residents.filter((r) => r.node === 'node-2') }
  console.log(`[chaos residents ready] total=${residents.length} node-1=${byNode['node-1'].length} node-2=${byNode['node-2'].length} in ${provSec}s`)
  assert(byNode['node-1'].length > 50 && byNode['node-2'].length > 50, 'Expected resident VMs spread across both workers')

  // Per-phase metrics tracker
  let currentPhase = 'baseline'
  let stopLoad = false
  const phases = {}
  const ensurePhase = (name) => {
    if (!phases[name]) {
      phases[name] = {
        name,
        startedAt: nowIso(),
        exec: { 'node-1': { ok: 0, err: 0, lat: [] }, 'node-2': { ok: 0, err: 0, lat: [] } },
        file64k: { 'node-1': { ok: 0, err: 0, lat: [] }, 'node-2': { ok: 0, err: 0, lat: [] } },
        churnCreate: { ok: 0, err: 0, byNode: {} },
        churnDelete: { ok: 0, err: 0 },
        list: { ok: 0, err: 0 },
        notes: {},
      }
    }
    return phases[name]
  }
  const setPhase = (name) => {
    currentPhase = name
    const p = ensurePhase(name)
    console.log(`\n--- [CHAOS PHASE] ${name} @ ${p.startedAt} ---`)
    return p
  }

  // Background worker pools
  const payload64k = crypto.randomBytes(64 * 1024)
  const expectedSha = crypto.createHash('sha256').update(payload64k).digest('hex')
  const churnAlive = new Set()

  const execWorkers = Array.from({ length: 16 }, async (_, wi) => {
    const targetNode = wi % 2 === 0 ? 'node-1' : 'node-2'
    const list = byNode[targetNode]
    while (!stopLoad) {
      const target = list[Math.floor(Math.random() * list.length)]
      const p = ensurePhase(currentPhase)
      const t0 = performance.now()
      try {
        const r = await target.handle.commands.run('echo ok')
        if (r.exitCode === 0 && r.stdout.trim() === 'ok') {
          p.exec[targetNode].ok++
          pushCap(p.exec[targetNode].lat, performance.now() - t0)
        } else {
          p.exec[targetNode].err++
        }
      } catch {
        p.exec[targetNode].err++
      }
      await sleep(25)
    }
  })

  const fileWorkers = Array.from({ length: 4 }, async (_, wi) => {
    const targetNode = wi % 2 === 0 ? 'node-1' : 'node-2'
    const list = byNode[targetNode]
    let seq = 0
    while (!stopLoad) {
      const target = list[Math.floor(Math.random() * list.length)]
      const p = ensurePhase(currentPhase)
      const path = `/tmp/ch_${wi}_${seq++ % 4}.bin`
      const t0 = performance.now()
      try {
        await target.handle.files.write(path, payload64k)
        const got = await target.handle.files.read(path, { format: 'bytes' })
        const sha = crypto.createHash('sha256').update(Buffer.from(got)).digest('hex')
        if (sha === expectedSha) {
          p.file64k[targetNode].ok++
          pushCap(p.file64k[targetNode].lat, performance.now() - t0)
        } else {
          p.file64k[targetNode].err++
        }
      } catch {
        p.file64k[targetNode].err++
      }
      await sleep(60)
    }
  })

  const churnWorkers = Array.from({ length: 4 }, async () => {
    while (!stopLoad) {
      const p = ensurePhase(currentPhase)
      const r = await rawReq(`${CTRL_LB}/v2/sandboxes`, 'POST', { templateID: 'base', timeout: 300 }, freshAgent, 20_000)
      if (r.status === 201) {
        const id = JSON.parse(r.text).sandboxID
        const nd = nodeOf(id)
        p.churnCreate.ok++
        p.churnCreate.byNode[nd] = (p.churnCreate.byNode[nd] || 0) + 1
        churnAlive.add(id)
        await sleep(300)
        const dr = await rawReq(`${CTRL_LB}/sandboxes/${id}`, 'DELETE', null, freshAgent, 20_000)
        if (dr.status === 204 || dr.status === 404) {
          p.churnDelete.ok++
          churnAlive.delete(id)
        } else {
          p.churnDelete.err++
        }
      } else {
        p.churnCreate.err++
        await sleep(500)
      }
    }
  })

  const listWorker = (async () => {
    while (!stopLoad) {
      const p = ensurePhase(currentPhase)
      const r = await rawReq(`${CTRL_LB}/v2/sandboxes`, 'GET', null, freshAgent, 15_000)
      if (r.status === 200) p.list.ok++
      else p.list.err++
      await sleep(1500)
    }
  })()

  try {
    // Phase 0: Healthy baseline
    setPhase('0_baseline')
    await sleep(45_000)

    // Phase 1: Kill 2-of-4 controllers
    const p1 = setPhase('1_ctrl_2of4_sigkill')
    killLocalProc(CTRLS[0], 'SIGKILL')
    killLocalProc(CTRLS[1], 'SIGKILL')
    await sleep(45_000)
    startLocalProc('ctrl', CTRLS[0])
    startLocalProc('ctrl', CTRLS[1])
    p1.notes.ctrl1RecoverSec = await waitLocalReady(`https://${CTRL_HOST}:${CTRLS[0].port}/readyz`)
    p1.notes.ctrl2RecoverSec = await waitLocalReady(`https://${CTRL_HOST}:${CTRLS[1].port}/readyz`)
    await waitLBHealthy(4, 2)

    // Phase 2: Kill 3-of-4 controllers (sole ctrl-1 survives)
    const p2 = setPhase('2_ctrl_3of4_sigkill')
    killLocalProc(CTRLS[1], 'SIGKILL')
    killLocalProc(CTRLS[2], 'SIGKILL')
    killLocalProc(CTRLS[3], 'SIGKILL')
    await sleep(45_000)
    startLocalProc('ctrl', CTRLS[1])
    startLocalProc('ctrl', CTRLS[2])
    startLocalProc('ctrl', CTRLS[3])
    await Promise.all([1, 2, 3].map((i) => waitLocalReady(`https://${CTRL_HOST}:${CTRLS[i].port}/readyz`)))
    await waitLBHealthy(4, 2)

    // Phase 3: Total 4-of-4 controller blackout (45s) -> BOTH workers data-plane via gateways MUST stay 100% error-free!
    const p3 = setPhase('3_ctrl_4of4_blackout_45s')
    for (const c of CTRLS) killLocalProc(c, 'SIGKILL')
    await sleep(45_000)
    const tRecCtrl0 = performance.now()
    for (const c of CTRLS) startLocalProc('ctrl', c)
    await Promise.all(CTRLS.map((c) => waitLocalReady(`https://${CTRL_HOST}:${c.port}/readyz`)))
    await waitLBHealthy(4, 2)
    p3.notes.allCtrlRecoverSec = Number(((performance.now() - tRecCtrl0) / 1000).toFixed(2))
    await sleep(10_000)

    // Phase 4: PG16 immediate crash (35s) -> zero gateway errors + zero-restart controller self-heal!
    const p4 = setPhase('4_pg16_crash_35s')
    execFileSync('pg_ctl', ['-D', PGDATA, '-m', 'immediate', 'stop'], { stdio: 'ignore' })
    await sleep(35_000)
    const tPg0 = performance.now()
    execFileSync('pg_ctl', ['-D', PGDATA, '-l', PGLOG, '-o', `-p ${PG_PORT} -h 127.0.0.1 -k ${PGSOCK} -c max_connections=200`, 'start'], { stdio: 'ignore' })
    await Promise.all(CTRLS.map((c) => waitLocalReady(`https://${CTRL_HOST}:${c.port}/readyz`, 45)))
    await waitLBHealthy(4, 2, 45)
    p4.notes.pgSelfHealSec = Number(((performance.now() - tPg0) / 1000).toFixed(2))
    await sleep(10_000)

    // Phase 5: Standalone gateway gw-1 SIGKILL (45s)
    const p5 = setPhase('5_gw1_sigkill_45s')
    killLocalProc(GWS[0], 'SIGKILL')
    await sleep(45_000)
    startLocalProc('gw', GWS[0])
    p5.notes.gw1RecoverSec = await waitLocalReady(`https://${CTRL_HOST}:${GWS[0].port}/healthz`)
    await waitLBHealthy(4, 2)
    await sleep(10_000)

    // Phase 6: Rolling worker SIGKILL — kill node-1 while node-2 stays 100% online & absorbs ALL new creates!
    const p6 = setPhase('6_worker_node1_sigkill')
    killWorker(WORKERS['node-1'], 'KILL')
    await sleep(25_000)
    p6.notes.node2DuringNode1Outage = {
      execOk: p6.exec['node-2'].ok,
      execErr: p6.exec['node-2'].err,
      fileOk: p6.file64k['node-2'].ok,
      fileErr: p6.file64k['node-2'].err,
      churnByNode: { ...p6.churnCreate.byNode },
    }
    const tN1Rec0 = performance.now()
    startWorker(WORKERS['node-1'])
    p6.notes.node1RecoverySec = await waitWorkerOnline('node-1', 180)
    p6.notes.node1RecoveryWallSec = Number(((performance.now() - tN1Rec0) / 1000).toFixed(2))
    console.log(`[node-1 recovered] online in ${p6.notes.node1RecoverySec}s; node-2 during outage=${JSON.stringify(p6.notes.node2DuringNode1Outage)}`)
    await sleep(15_000)

    // Phase 7: Rolling worker SIGKILL — kill node-2 while node-1 stays 100% online & absorbs ALL new creates!
    const p7 = setPhase('7_worker_node2_sigkill')
    killWorker(WORKERS['node-2'], 'KILL')
    await sleep(25_000)
    p7.notes.node1DuringNode2Outage = {
      execOk: p7.exec['node-1'].ok,
      execErr: p7.exec['node-1'].err,
      fileOk: p7.file64k['node-1'].ok,
      fileErr: p7.file64k['node-1'].err,
      churnByNode: { ...p7.churnCreate.byNode },
    }
    const tN2Rec0 = performance.now()
    startWorker(WORKERS['node-2'])
    p7.notes.node2RecoverySec = await waitWorkerOnline('node-2', 180)
    p7.notes.node2RecoveryWallSec = Number(((performance.now() - tN2Rec0) / 1000).toFixed(2))
    console.log(`[node-2 recovered] online in ${p7.notes.node2RecoverySec}s; node-1 during outage=${JSON.stringify(p7.notes.node1DuringNode2Outage)}`)
    await sleep(15_000)

    // Phase 8: Post-chaos recovery verification
    setPhase('8_post_chaos_steady')
    await sleep(20_000)
  } finally {
    stopLoad = true
    await Promise.allSettled([...execWorkers, ...fileWorkers, ...churnWorkers, listWorker])
  }

  // Verify ALL 500 resident VMs survived with dirty-RAM process intact!
  let survivedN1 = 0
  let survivedN2 = 0
  await runPool(residents, 48, async (res) => {
    try {
      const r = await res.handle.commands.run('test -f /tmp/chaos_dirty && pgrep -f bytearray >/dev/null && echo SURVIVED')
      if (r.exitCode === 0 && r.stdout.includes('SURVIVED')) {
        if (res.node === 'node-1') survivedN1++
        else survivedN2++
      }
    } catch {}
  })

  const hostN1 = sampleWorkerCounts(WORKERS['node-1'])
  const hostN2 = sampleWorkerCounts(WORKERS['node-2'])

  // Clean up all resident + any leftover churn VMs (bounded 16-way concurrency)
  const allToDelete = [...residents.map((r) => r.id), ...churnAlive]
  const deleted = await deleteIds(allToDelete, 16)
  await sleep(3000)
  const postN1 = sampleWorkerCounts(WORKERS['node-1'])
  const postN2 = sampleWorkerCounts(WORKERS['node-2'])

  // Summarize phases compactly
  const phaseSummary = {}
  for (const [k, p] of Object.entries(phases)) {
    phaseSummary[k] = {
      execNode1: { ok: p.exec['node-1'].ok, err: p.exec['node-1'].err, latMs: summarizeLat(p.exec['node-1'].lat) },
      execNode2: { ok: p.exec['node-2'].ok, err: p.exec['node-2'].err, latMs: summarizeLat(p.exec['node-2'].lat) },
      file64kNode1: { ok: p.file64k['node-1'].ok, err: p.file64k['node-1'].err, latMs: summarizeLat(p.file64k['node-1'].lat) },
      file64kNode2: { ok: p.file64k['node-2'].ok, err: p.file64k['node-2'].err, latMs: summarizeLat(p.file64k['node-2'].lat) },
      churnCreate: p.churnCreate,
      churnDelete: p.churnDelete,
      list: p.list,
      notes: p.notes,
    }
  }

  const out = {
    residentTarget: RESIDENT_TARGET,
    residentProvisioned: residents.length,
    residentSplit: { 'node-1': byNode['node-1'].length, 'node-2': byNode['node-2'].length },
    dirtyMiBPerVM: DIRTY_MB,
    provisionSec: provSec,
    residentSurvival: {
      node1: `${survivedN1}/${byNode['node-1'].length}`,
      node2: `${survivedN2}/${byNode['node-2'].length}`,
      total: `${survivedN1 + survivedN2}/${residents.length}`,
    },
    peakHosts: { node1: hostN1, node2: hostN2 },
    cleanupDeleted: `${deleted}/${allToDelete.length}`,
    postHosts: { node1: postN1, node2: postN2 },
    phases: phaseSummary,
  }
  console.log(`\n[PART A CHAOS COMPLETE] survival=${out.residentSurvival.total} oom=${hostN1.oomHits + hostN2.oomHits} postFC=${postN1.firecracker}/${postN2.firecracker}`)
  return out
}

// =========================================================================
// PART B: Real 2-Worker Live `--force-offline` Eviction Drill
// =========================================================================
async function runEvictionDrill() {
  console.log('\n=== PART B: Real 2-Worker Live --force-offline Eviction Drill ===')
  const steps = {}

  // Ensure both workers are online & ready before drill
  await waitWorkerOnline('node-1', 30)
  await waitWorkerOnline('node-2', 30)

  // 1. Provision 16 live sandboxes across node-1 & node-2
  const initialIds = []
  await runPool(Array.from({ length: 16 }), 16, async () => {
    const r = await rawReq(`${CTRL_LB}/v2/sandboxes`, 'POST', { templateID: 'base', timeout: 1200 }, freshAgent, 60_000)
    assert(r.status === 201, `Initial create failed: ${r.status}`)
    initialIds.push(JSON.parse(r.text).sandboxID)
  })
  const n1Live = initialIds.filter((id) => nodeOf(id) === 'node-1')
  const n2Live = initialIds.filter((id) => nodeOf(id) === 'node-2')
  assert(n1Live.length > 0 && n2Live.length > 0, `Expected sandboxes on both nodes, got n1=${n1Live.length} n2=${n2Live.length}`)
  steps.initialProvision = { total: initialIds.length, node1: n1Live.length, node2: n2Live.length }
  console.log('[eviction 1] initial sandboxes:', steps.initialProvision)

  // Start continuous background probe loop against node-1 live sandboxes throughout the ENTIRE eviction drill!
  const n1Handles = await runPool(n1Live, 8, (id) => client.Sandbox.connect(id))
  let stopProbe = false
  const n1Probe = { execOk: 0, execErr: 0, lat: [], errSamples: [] }
  const probeLoop = (async () => {
    let idx = 0
    while (!stopProbe) {
      const h = n1Handles[idx++ % n1Handles.length]
      const t0 = performance.now()
      try {
        const r = await h.commands.run('echo n1_alive')
        if (r.exitCode === 0 && r.stdout.trim() === 'n1_alive') {
          n1Probe.execOk++
          pushCap(n1Probe.lat, performance.now() - t0)
        } else {
          n1Probe.execErr++
          if (n1Probe.errSamples.length < 5) n1Probe.errSamples.push(`exit=${r.exitCode}`)
        }
      } catch (e) {
        n1Probe.execErr++
        if (n1Probe.errSamples.length < 5) n1Probe.errSamples.push(e.message)
      }
      await sleep(150)
    }
  })()

  const extraIds = []
  try {
    const runNodeRemove = (extraArgs) => {
      const res = spawnSync(CG, ['cluster', 'node-remove', '--cluster-dir', `${BASE}/ctrl-1`, ...extraArgs], {
        encoding: 'utf8',
        timeout: 60_000,
      })
      return { status: res.status, stdout: (res.stdout || '').trim(), stderr: (res.stderr || '').trim() }
    }

    // 2. Negative Guard 1: ErrForceOfflineNotDraining (stop node-2 WITHOUT draining first!)
    killWorker(WORKERS['node-2'], 'TERM')
    await sleep(2000)
    killLocalProc(CTRLS[0], 'SIGTERM')
    await sleep(1000)
    const guard1 = runNodeRemove(['--node-id', 'node-2', '--publish', '--force-offline'])
    startLocalProc('ctrl', CTRLS[0])
    startWorker(WORKERS['node-2'])
    await waitLocalReady(`https://${CTRL_HOST}:${CTRLS[0].port}/readyz`)
    await waitWorkerOnline('node-2', 60)
    await waitLBHealthy(4, 2)
    assert(guard1.status !== 0, `Guard 1 MUST reject force-offline on non-draining node! Got exit 0: ${guard1.stdout}`)
    steps.guard1NotDraining = { rejected: true, exitCode: guard1.status, output: (guard1.stderr || guard1.stdout).slice(0, 300) }
    console.log('[eviction 2] Guard 1 (not draining) PASSED:', steps.guard1NotDraining)

    // 3. Audited drain of node-2
    const drainOut = execFileSync(CG, ['--config', CLIENT_CFG, 'node', 'drain', 'node-2', '--reason', 'live-2worker-eviction-drill'], { encoding: 'utf8' }).trim()
    // Verify 6 new creates land 100% on node-1
    const afterDrainCreated = []
    for (let i = 0; i < 6; i++) {
      const r = await rawReq(`${CTRL_LB}/v2/sandboxes`, 'POST', { templateID: 'base', timeout: 600 }, freshAgent, 30_000)
      assert(r.status === 201, `Post-drain create failed: ${r.status}`)
      const id = JSON.parse(r.text).sandboxID
      afterDrainCreated.push(id)
      extraIds.push(id)
    }
    const drainedPlacement = { node1: afterDrainCreated.filter((id) => nodeOf(id) === 'node-1').length, node2: afterDrainCreated.filter((id) => nodeOf(id) === 'node-2').length }
    assert(drainedPlacement.node1 === 6 && drainedPlacement.node2 === 0, `Drained node-2 received new creates: ${JSON.stringify(drainedPlacement)}`)

    // Verify all existing node-2 sandboxes STILL reachable via gateways while draining
    let n2ReachableWhileDraining = 0
    for (const id of n2Live) {
      const h = await client.Sandbox.connect(id)
      const r = await h.commands.run('echo draining_ok')
      if (r.exitCode === 0 && r.stdout.trim() === 'draining_ok') n2ReachableWhileDraining++
    }
    assert(n2ReachableWhileDraining === n2Live.length, `Expected all ${n2Live.length} draining node-2 VMs reachable, got ${n2ReachableWhileDraining}`)
    steps.auditedDrain = { drainOutput: drainOut.slice(0, 200), newCreatesPlacement: drainedPlacement, existingNode2Reachable: `${n2ReachableWhileDraining}/${n2Live.length}` }
    console.log('[eviction 3] Audited drain PASSED:', steps.auditedDrain)

    // 4. Negative Guard 2: ErrForceOfflineNodeReachable (node-2 is draining BUT STILL ONLINE/REACHABLE!)
    killLocalProc(CTRLS[0], 'SIGTERM')
    await sleep(1000)
    const guard2 = runNodeRemove(['--node-id', 'node-2', '--publish', '--force-offline'])
    startLocalProc('ctrl', CTRLS[0])
    await waitLocalReady(`https://${CTRL_HOST}:${CTRLS[0].port}/readyz`)
    await waitLBHealthy(4, 2)
    assert(guard2.status !== 0, `Guard 2 MUST reject force-offline while drained node is still reachable! Got exit 0: ${guard2.stdout}`)
    steps.guard2NodeReachable = { rejected: true, exitCode: guard2.status, output: (guard2.stderr || guard2.stdout).slice(0, 300) }
    console.log('[eviction 4] Guard 2 (node still reachable) PASSED:', steps.guard2NodeReachable)

    // 5. Out-of-band fencing of node-2 (simulate dead fenced hardware) + LIVE --force-offline eviction!
    killWorker(WORKERS['node-2'], 'KILL')
    sshRoot(
      WORKERS['node-2'],
      `
pkill -9 -x firecracker 2>/dev/null || true
pkill -9 -x vmm-helper 2>/dev/null || true
sleep 0.5
for ns in $(ip netns list | awk '{print $1}'); do ip netns delete "$ns" 2>/dev/null || true; done
for link in $(ip -o link show | awk -F': ' '/cgv/{print $2}' | cut -d@ -f1); do ip link delete "$link" 2>/dev/null || true; done
nft flush set inet cellglen_vmm vmnat_ifaces 2>/dev/null || true
`,
    )
    await sleep(1500)

    // Verify ctrl-2..4 continue serving node-1 creates while ctrl-1 briefly stops to execute cluster node-remove --force-offline
    killLocalProc(CTRLS[0], 'SIGTERM')
    await sleep(1000)
    const duringEvictCreate = await rawReq(`${CTRL_LB}/v2/sandboxes`, 'POST', { templateID: 'base', timeout: 600 }, freshAgent, 30_000)
    assert(duringEvictCreate.status === 201, `Create during node-2 eviction failed: ${duringEvictCreate.status}`)
    const duringEvictId = JSON.parse(duringEvictCreate.text).sandboxID
    extraIds.push(duringEvictId)
    assert(nodeOf(duringEvictId) === 'node-1', `Expected create during eviction on node-1, got ${nodeOf(duringEvictId)}`)

    const evictRes = runNodeRemove(['--node-id', 'node-2', '--publish', '--force-offline'])
    assert(evictRes.status === 0, `Live --force-offline eviction failed (exit ${evictRes.status}): ${evictRes.stderr} ${evictRes.stdout}`)

    // Read updated ctrl-1/config/controller.json and verify node-2 is removed!
    const updatedCtrl1Cfg = JSON.parse(fs.readFileSync(CTRLS[0].cfg, 'utf8'))
    const remainingNodes = (updatedCtrl1Cfg.nodes || []).map((n) => n.id)
    assert(remainingNodes.length === 1 && remainingNodes[0] === 'node-1', `Expected only node-1 in controller.json, got ${JSON.stringify(remainingNodes)}`)

    // Start ctrl-1 (which now holds the newly published revision); verify stale ctrl-2 detects configuration_superseded!
    startLocalProc('ctrl', CTRLS[0])
    await waitLocalReady(`https://${CTRL_HOST}:${CTRLS[0].port}/readyz`)
    await waitLBHealthy(1, 2)
    const staleCtrl2 = await rawReq(`https://${CTRL_HOST}:${CTRLS[1].port}/readyz`, 'GET', null, freshAgent, 5000)
    assert(staleCtrl2.status === 503 && staleCtrl2.text.includes('configuration_superseded'), `Expected stale ctrl-2 to report configuration_superseded, got ${staleCtrl2.status} ${staleCtrl2.text}`)

    // Rolling-sync updated nodes list into ctrl-2..4 and gw-1..2 one-by-one (zero downtime!)
    for (const c of CTRLS.slice(1)) {
      const cfg = JSON.parse(fs.readFileSync(c.cfg, 'utf8'))
      cfg.nodes = updatedCtrl1Cfg.nodes
      fs.writeFileSync(c.cfg, JSON.stringify(cfg, null, 2))
      killLocalProc(c, 'SIGTERM')
      await sleep(500)
      startLocalProc('ctrl', c)
      await waitLocalReady(`https://${CTRL_HOST}:${c.port}/readyz`)
    }
    for (const g of GWS) {
      const cfg = JSON.parse(fs.readFileSync(g.cfg, 'utf8'))
      cfg.nodes = (cfg.nodes || []).filter((n) => n.id !== 'node-2')
      fs.writeFileSync(g.cfg, JSON.stringify(cfg, null, 2))
      killLocalProc(g, 'SIGTERM')
      await sleep(500)
      startLocalProc('gw', g)
      await waitLocalReady(`https://${CTRL_HOST}:${g.port}/healthz`)
      await waitLBHealthy(4, 2)
    }
    await waitLBHealthy(4, 2)

    const statusAfter = execFileSync(CG, ['cluster', 'status', '--dir', `${BASE}/ctrl-1`], { encoding: 'utf8' }).trim()
    const nodeListAfter = execFileSync(CG, ['--config', CLIENT_CFG, 'node', 'list'], { encoding: 'utf8' }).trim()
    const pgRev = execFileSync('psql', ['-h', '127.0.0.1', '-p', PG_PORT, '-U', 'cellglen', '-d', PG_DB, '-tAc', 'SELECT MAX(revision) FROM cellglen.configuration_publications;'], { encoding: 'utf8' }).trim()
    steps.liveForceOfflineEviction = {
      exitCode: evictRes.status,
      remainingNodes,
      pgPublicationRevision: Number(pgRev),
      createDuringEvictionSandboxId: duringEvictId,
      clusterStatus: statusAfter,
      nodeList: nodeListAfter,
    }
    console.log('[eviction 5] Live --force-offline eviction PASSED! PG rev=' + pgRev + ' remaining=' + JSON.stringify(remainingNodes))

    // 6. Negative Guard 3: cannot_remove_last_node (dry-run on sole remaining node-1 -> MUST exit 2!)
    const guard3 = runNodeRemove(['--node-id', 'node-1', '--publish', '--dry-run'])
    assert(guard3.status === 2, `Guard 3 MUST return exit 2 (cannot_remove_last_node), got ${guard3.status}: ${guard3.stderr} ${guard3.stdout}`)
    steps.guard3LastNode = { rejected: true, exitCode: guard3.status, output: (guard3.stderr || guard3.stdout).slice(0, 300) }
    console.log('[eviction 6] Guard 3 (cannot_remove_last_node exit 2) PASSED:', steps.guard3LastNode)

    // Post-eviction sanity: create + exec + delete on sole remaining node-1
    const postSbx = await client.Sandbox.create('base', { timeoutMs: 120_000 })
    extraIds.push(postSbx.sandboxId)
    const postExec = await postSbx.commands.run('echo post_eviction_ok')
    assert(postExec.exitCode === 0 && postExec.stdout.trim() === 'post_eviction_ok', 'Post-eviction sandbox exec failed')
    steps.postEvictionCreateAndExec = { sandboxId: postSbx.sandboxId, node: nodeOf(postSbx.sandboxId), ok: true }
  } finally {
    stopProbe = true
    await probeLoop
    await deleteIds([...n1Live, ...extraIds], 32)
  }

  steps.continuousNode1ServiceDuringDrill = {
    execOk: n1Probe.execOk,
    execErr: n1Probe.execErr,
    latMs: summarizeLat(n1Probe.lat),
    errSamples: n1Probe.errSamples,
  }
  assert(n1Probe.execErr === 0 && n1Probe.execOk > 20, `Expected ZERO node-1 data-plane errors during eviction drill! Got ok=${n1Probe.execOk} err=${n1Probe.execErr} samples=${JSON.stringify(n1Probe.errSamples)}`)
  console.log('[PART B EVICTION DRILL COMPLETE] continuous node-1 probes:', steps.continuousNode1ServiceDuringDrill)
  return steps
}

async function main() {
  const report = fs.existsSync(REPORT_PATH)
    ? JSON.parse(fs.readFileSync(REPORT_PATH, 'utf8'))
    : { startedAt: nowIso(), parts: {} }

  await initTagMap()
  report.routeTagToNode = routeTagToNode

  if (selected.has('chaos')) {
    report.parts.chaos = await runChaosPart()
    report.updatedAt = nowIso()
    fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2))
  }
  if (selected.has('eviction')) {
    report.parts.eviction = await runEvictionDrill()
    report.updatedAt = nowIso()
    fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2))
  }

  report.finishedAt = nowIso()
  fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2))
  console.log(`\nSaved 2-worker chaos & eviction report to ${REPORT_PATH}`)
}

main().catch((err) => {
  console.error('CHAOS/EVICTION FATAL:', err)
  process.exit(1)
})
