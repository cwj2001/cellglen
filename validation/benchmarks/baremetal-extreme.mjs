#!/usr/bin/env node
// Uncapped Single-Host Bare-Metal Benchmark Suite (v2) for CellGlen v0.1.0.
// Stages (selectable via --only=...):
//   1. single:           N=1 x 30 sequential snapshot-restore latency + steps_ms breakdown
//   2. burst:            Uncapped cold-start burst ladder (16..5000 until saturation/plateau) + 64/128/256-way DELETE
//   3. dataplane:        Uncapped data-plane concurrency ladder (64..8192) on 500 live VMs (exec + 64 KiB file RT)
//   4. active_suspend:   Uncapped 32 MiB/VM active dirty-page density ramp + in-place ~90%-density multi-tier
//                        suspension (resident pause/resume + hibernate/RAM-reclaim/overcommit/connect-restore)
//   5. idle:             Uncapped idle high-density ramp up to maxInstances (12,000) or physical ceiling
//
// Saves incremental JSON report after EVERY step to BENCH_OUT_PATH.

import crypto from 'node:crypto'
import fs from 'node:fs'
import https from 'node:https'
import { execSync } from 'node:child_process'
import { performance } from 'node:perf_hooks'

const DEPLOY_DIR = process.env.DEPLOY_DIR || '/srv/cellglen-bm/deploy'
const BASE_DIR = process.env.BASE_DIR || '/srv/cellglen-bm'
const LOG_PATH = process.env.CG_LOG_PATH || `${BASE_DIR}/controller.log`
const API_ORIGIN = process.env.CELLGLEN_ORIGIN || 'https://127.0.0.1:19443'
const API_KEY = fs.readFileSync(process.env.CELLGLEN_API_KEY_FILE || `${DEPLOY_DIR}/client/api-key`, 'utf8').trim()
const CA_PEM = fs.readFileSync(process.env.CELLGLEN_CA_FILE || `${DEPLOY_DIR}/tls/ca.crt`, 'utf8')
const OUT_PATH = process.env.BENCH_OUT_PATH || `${BASE_DIR}/baremetal-report.json`

const argVal = (prefix, fallback) => {
  const hit = process.argv.find((a) => a.startsWith(prefix))
  return hit ? hit.slice(prefix.length) : fallback
}
const onlyArg = argVal('--only=', 'single,burst')
const stages = new Set(onlyArg.split(',').map((s) => s.trim()).filter(Boolean))
const RESUME_ACTIVE = process.argv.includes('--resume-active')
const MAX_IDLE = Number(argVal('--max-idle=', '16000'))
const MAX_ACTIVE = Number(argVal('--max-active=', '16000'))
const DIRTY_MIB = Number(argVal('--dirty-mib=', '32'))
const DELETE_CONC = Number(argVal('--delete-conc=', '48'))
const CREATE_CONC = Number(argVal('--create-conc=', '40'))

process.stdout.on('error', () => {})
process.stderr.on('error', () => {})

const burstAgent = new https.Agent({ keepAlive: false, maxSockets: 8192, ca: CA_PEM })
const pooledAgent = new https.Agent({ keepAlive: true, maxSockets: 8192, maxFreeSockets: 2048, ca: CA_PEM })
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function pct(arr, p) {
  if (!arr.length) return 0
  const s = [...arr].sort((a, b) => a - b)
  const idx = Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1))
  return Number(s[idx].toFixed(1))
}

function summarize(arr) {
  if (!arr.length) return { count: 0, min: 0, p50: 0, p95: 0, p99: 0, max: 0 }
  const s = [...arr].sort((a, b) => a - b)
  return {
    count: s.length,
    min: Number(s[0].toFixed(1)),
    p50: pct(s, 50),
    p95: pct(s, 95),
    p99: pct(s, 99),
    max: Number(s[s.length - 1].toFixed(1)),
  }
}

function rawReq(urlStr, method, bodyObj = null, agent = burstAgent, extraHeaders = {}, timeoutMs = 180_000, binaryResp = false) {
  return new Promise((resolve) => {
    const t0 = performance.now()
    const u = new URL(urlStr)
    const body = bodyObj === null ? null : typeof bodyObj === 'string' || Buffer.isBuffer(bodyObj) ? bodyObj : JSON.stringify(bodyObj)
    const headers = { 'X-API-Key': API_KEY, ...extraHeaders }
    if (body !== null && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json'
    }
    if (body !== null) {
      headers['Content-Length'] = Buffer.byteLength(body)
    }
    const req = https.request(
      { hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search, method, headers, agent, timeout: timeoutMs },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => {
          const buf = Buffer.concat(chunks)
          resolve({
            status: res.statusCode,
            headers: res.headers,
            ms: Number((performance.now() - t0).toFixed(1)),
            text: binaryResp ? '' : buf.toString('utf8'),
            buf: binaryResp ? buf : null,
            error: null,
          })
        })
      },
    )
    req.on('timeout', () => req.destroy(new Error('request_timeout')))
    req.on('error', (err) => resolve({ status: 0, ms: Number((performance.now() - t0).toFixed(1)), text: '', buf: null, error: err.message }))
    if (body !== null) req.write(body)
    req.end()
  })
}

async function runPool(items, concurrency, fn) {
  const results = new Array(items.length)
  let next = 0
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (true) {
      const i = next++
      if (i >= items.length) return
      results[i] = await fn(items[i], i)
    }
  })
  await Promise.all(workers)
  return results
}

function runCmd(cmd) {
  try {
    return execSync(cmd, { encoding: 'utf8', timeout: 30_000 }).trim()
  } catch {
    return ''
  }
}

function dfFreeMiB(dirPath = BASE_DIR) {
  const out = runCmd(`df -m "${dirPath}" | tail -n1 | awk '{print $4}'`)
  return Number(out || 0)
}

function sampleHost(withPSS = false) {
  const mem = runCmd("free -m | awk '/Mem:/{printf \"%d %d %d\", $2, $3, $7}'").split(/\s+/).map(Number)
  const load1 = Number(fs.readFileSync('/proc/loadavg', 'utf8').trim().split(/\s+/)[0])
  const pid = runCmd('pgrep -xo cellglen')
  const rssKB = pid ? Number(runCmd(`ps -p ${pid} -o rss= | tr -d ' '`) || 0) : 0
  const fds = pid ? Number(runCmd(`ls /proc/${pid}/fd 2>/dev/null | wc -l`) || 0) : 0
  const fc = Number(runCmd('pgrep -xc firecracker') || 0)
  const vh = Number(runCmd('pgrep -xc vmm-helper') || 0)
  const netns = Number(runCmd('ip netns list 2>/dev/null | wc -l') || 0)
  const cgv = Number(runCmd("ip -o link show 2>/dev/null | grep -c ' cgv'") || 0)
  const vmnat = Number(runCmd("nft list set inet cellglen_vmm vmnat_ifaces 2>/dev/null | grep -oE 'cgv[0-9]+' | wc -l") || 0)
  const oom = Number(runCmd("dmesg 2>/dev/null | grep -ciE 'out of memory|killed process'") || 0)
  const cpuIdle = Number(runCmd("vmstat 1 2 | tail -n1 | awk '{print $15}'") || 0)
  const diskAvailMiB = dfFreeMiB(BASE_DIR)
  const out = {
    memTotalMiB: mem[0] || 0,
    memUsedMiB: mem[1] || 0,
    memAvailMiB: mem[2] || 0,
    diskAvailMiB,
    load1,
    cpuIdlePct: cpuIdle,
    controllerPid: pid ? Number(pid) : 0,
    controllerRssMiB: Number((rssKB / 1024).toFixed(1)),
    controllerFDs: fds,
    firecracker: fc,
    vmmHelper: vh,
    netns,
    cgv,
    vmnat,
    oom,
  }
  if (withPSS) {
    try {
      const pssJson = execSync(
        `python3 -c '
import glob, json
g = {"firecracker":[0,0],"vmm_helper_proxy":[0,0],"vmm_helper_audit":[0,0],"vmm_helper_other":[0,0],"cellglen":[0,0]}
for p in glob.glob("/proc/[0-9]*"):
    try:
        comm = open(p+"/comm").read().strip()
        cmd = open(p+"/cmdline").read().replace("\\x00"," ").strip()
    except Exception: continue
    if comm == "firecracker": k = "firecracker"
    elif comm == "vmm-helper":
        if " proxy" in cmd: k = "vmm_helper_proxy"
        elif " net-audit" in cmd: k = "vmm_helper_audit"
        else: k = "vmm_helper_other"
    elif comm == "cellglen": k = "cellglen"
    else: continue
    try:
        for l in open(p+"/smaps_rollup"):
            if l.startswith("Pss:"):
                g[k][0] += 1; g[k][1] += int(l.split()[1]); break
    except Exception: pass
print(json.dumps({k:{"count":c,"totalMiB":round(kb/1024,1),"avgMiB":round(kb/1024/c,2) if c else 0} for k,(c,kb) in g.items()}))
'`,
        { encoding: 'utf8', timeout: 120_000 },
      ).trim()
      out.pss = JSON.parse(pssJson)
    } catch {}
  }
  return out
}

function parseStepsFromLog(sinceOffset) {
  try {
    const fd = fs.openSync(LOG_PATH, 'r')
    const st = fs.fstatSync(fd)
    const len = Math.max(0, st.size - sinceOffset)
    const buf = Buffer.alloc(len)
    if (len > 0) fs.readSync(fd, buf, 0, len, sinceOffset)
    fs.closeSync(fd)
    const slice = buf.toString('utf8')
    const keys = ['total_ms', 'node_resources', 'native_restore', 'network', 'disk', 'vmm_restore', 'envd_health_wait', 'envd_initialization', 'envd_health']
    const vals = Object.fromEntries(keys.map((k) => [k, []]))
    const deltas = { network: [], disk: [], vmm_restore: [], envd_wait: [], envd_init: [], active_total: [] }
    for (const line of slice.split('\n')) {
      if (!line.includes('firecracker_startup') || !line.includes('outcome=ready')) continue
      const row = {}
      for (const k of keys) {
        const m = line.match(new RegExp(`${k}=(\\d+)`))
        if (m) {
          row[k] = Number(m[1])
          vals[k].push(row[k])
        }
      }
      if (row.network != null && row.native_restore != null) deltas.network.push(row.network - row.native_restore)
      if (row.disk != null && row.network != null) deltas.disk.push(row.disk - row.network)
      if (row.vmm_restore != null && row.disk != null) deltas.vmm_restore.push(row.vmm_restore - row.disk)
      if (row.envd_health_wait != null && row.vmm_restore != null) deltas.envd_wait.push(row.envd_health_wait - row.vmm_restore)
      if (row.envd_initialization != null && row.envd_health_wait != null) deltas.envd_init.push(row.envd_initialization - row.envd_health_wait)
      if (row.total_ms != null && row.node_resources != null) deltas.active_total.push(row.total_ms - row.node_resources)
    }
    return {
      readyCount: vals.total_ms.length,
      deltasMs: Object.fromEntries(Object.entries(deltas).map(([k, a]) => [k, summarize(a)])),
    }
  } catch {
    return null
  }
}

function logSize() {
  try {
    return fs.statSync(LOG_PATH).size
  } catch {
    return 0
  }
}

async function createSandbox(templateID = 'base', timeout = 3600, agent = burstAgent) {
  const r = await rawReq(`${API_ORIGIN}/v2/sandboxes`, 'POST', { templateID, timeout }, agent, {}, 180_000)
  if (r.status === 201) {
    try {
      const parsed = JSON.parse(r.text)
      return { ok: true, status: 201, ms: r.ms, id: parsed.sandboxID, token: parsed.envdAccessToken }
    } catch {}
  }
  return { ok: false, status: r.status, ms: r.ms, text: r.text.slice(0, 200), error: r.error }
}

async function pauseSandbox(id, level = 'resident', agent = pooledAgent) {
  const r = await rawReq(
    `${API_ORIGIN}/sandboxes/${id}/pause`,
    'POST',
    {},
    agent,
    { 'X-CellGlen-Suspend-Level': level },
    level === 'hibernate' ? 600_000 : 180_000,
  )
  return { ok: r.status === 204, status: r.status, ms: r.ms, text: r.text.slice(0, 200), error: r.error }
}

async function connectSandbox(id, timeout = null, agent = pooledAgent) {
  const body = timeout ? { timeout } : {}
  const r = await rawReq(`${API_ORIGIN}/v2/sandboxes/${id}/connect`, 'POST', body, agent, {}, 300_000)
  if (r.status === 200 || r.status === 201) {
    try {
      const parsed = JSON.parse(r.text)
      return { ok: true, status: r.status, ms: r.ms, id: parsed.sandboxID || id, token: parsed.envdAccessToken }
    } catch {}
  }
  return { ok: false, status: r.status, ms: r.ms, text: r.text.slice(0, 200), error: r.error }
}

function decodeConnectFrames(buf) {
  let off = 0
  let stdout = ''
  let exitCode = null
  while (off + 5 <= buf.length) {
    const flags = buf[off]
    const len = buf.readUInt32BE(off + 1)
    off += 5
    if (off + len > buf.length) break
    const chunk = buf.subarray(off, off + len).toString('utf8')
    off += len
    if (flags === 0) {
      try {
        const msg = JSON.parse(chunk)
        const ev = msg.event || {}
        if (ev.data?.stdout) stdout += Buffer.from(ev.data.stdout, 'base64').toString('utf8')
        if (ev.end) exitCode = ev.end.exitCode ?? 0
      } catch {}
    }
  }
  return { stdout: stdout.trim(), exitCode }
}

async function directEnvdExec(sandbox, cmd, args = [], timeoutMs = 45_000) {
  const url = `${API_ORIGIN}/process.Process/Start`
  const headers = {
    'E2b-Sandbox-Id': sandbox.id,
    'E2b-Sandbox-Port': '49983',
    'X-Access-Token': sandbox.token,
    'Content-Type': 'application/connect+json',
    'Connect-Protocol-Version': '1',
  }
  const payload = Buffer.from(JSON.stringify({ process: { cmd, args, envs: {} }, stdin: false }), 'utf8')
  const frame = Buffer.alloc(5 + payload.length)
  frame[0] = 0
  frame.writeUInt32BE(payload.length, 1)
  payload.copy(frame, 5)
  const r = await rawReq(url, 'POST', frame, pooledAgent, headers, timeoutMs, true)
  if (r.status !== 200 || !r.buf) {
    return { ok: false, status: r.status, ms: r.ms, out: '', error: r.error || `http_${r.status}` }
  }
  const decoded = decodeConnectFrames(r.buf)
  return { ok: decoded.exitCode === 0, status: r.status, ms: r.ms, out: decoded.stdout, error: decoded.exitCode === 0 ? null : `exit_${decoded.exitCode}` }
}

async function directEnvdFileRoundtrip(sandbox, pathStr, payloadBuf, timeoutMs = 45_000) {
  const t0 = performance.now()
  const qs = `path=${encodeURIComponent(pathStr)}&username=user`
  const baseHeaders = {
    'E2b-Sandbox-Id': sandbox.id,
    'E2b-Sandbox-Port': '49983',
    'X-Access-Token': sandbox.token,
  }
  const w = await rawReq(`${API_ORIGIN}/files?${qs}`, 'POST', payloadBuf, pooledAgent, { ...baseHeaders, 'Content-Type': 'application/octet-stream' }, timeoutMs, true)
  if (w.status < 200 || w.status >= 300) {
    return { ok: false, status: w.status, ms: Number((performance.now() - t0).toFixed(1)), error: w.error || `write_${w.status}` }
  }
  const g = await rawReq(`${API_ORIGIN}/files?${qs}`, 'GET', null, pooledAgent, baseHeaders, timeoutMs, true)
  const ok = g.status === 200 && g.buf && g.buf.equals(payloadBuf)
  return { ok, status: g.status, ms: Number((performance.now() - t0).toFixed(1)), error: ok ? null : g.error || `read_${g.status}_len_${g.buf?.length || 0}` }
}

async function deleteBatch(ids, concurrency = DELETE_CONC, retries = 5) {
  const t0 = performance.now()
  let ok = 0, notFound = 0, fail = 0
  const lats = []
  const firstPassStatuses = {}
  await runPool(ids, concurrency, async (id) => {
    for (let attempt = 0; attempt <= retries; attempt++) {
      const r = await rawReq(`${API_ORIGIN}/sandboxes/${id}`, 'DELETE', null, pooledAgent, {}, 120_000)
      if (attempt === 0) firstPassStatuses[r.status] = (firstPassStatuses[r.status] || 0) + 1
      if (r.status === 204) {
        ok++
        lats.push(r.ms)
        return
      }
      if (r.status === 404) {
        notFound++
        return
      }
      if (attempt < retries) await sleep(500 * (attempt + 1))
    }
    fail++
  })
  const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
  return {
    requested: ids.length,
    concurrency,
    ok,
    notFound,
    fail,
    firstPassStatuses,
    wallSec,
    deletesPerSec: wallSec > 0 ? Number((ok / wallSec).toFixed(2)) : 0,
    latMs: summarize(lats),
  }
}

async function listSandboxes() {
  const t0 = performance.now()
  const r = await rawReq(`${API_ORIGIN}/v2/sandboxes?limit=100`, 'GET', null, pooledAgent, {}, 60_000)
  let count = 0
  try {
    const arr = JSON.parse(r.text || '[]')
    if (Array.isArray(arr)) count = arr.length
  } catch {}
  const totalRunning = Number(r.headers?.['x-total-running'] || count)
  return { status: r.status, pageCount: count, totalRunning, listMs: Number((performance.now() - t0).toFixed(1)) }
}

async function listAllSandboxIDs() {
  const ids = []
  const seen = new Set()
  let nextToken = ''
  while (true) {
    const qs = nextToken ? `limit=1000&nextToken=${encodeURIComponent(nextToken)}` : 'limit=1000'
    const r = await rawReq(`${API_ORIGIN}/v2/sandboxes?${qs}`, 'GET', null, pooledAgent, {}, 60_000)
    if (r.status !== 200) break
    const arr = JSON.parse(r.text || '[]')
    if (!Array.isArray(arr) || arr.length === 0) break
    for (const item of arr) {
      const id = item.sandboxID || item.id
      if (id && !seen.has(id)) {
        seen.add(id)
        ids.push({ id, token: null, ok: true, status: 200 })
      }
    }
    const nt = r.headers?.['x-next-token'] || ''
    if (!nt) break
    nextToken = nt
  }
  return ids
}

async function ensureToken(sb) {
  if (sb.token) return sb
  const c = await connectSandbox(sb.id, null, pooledAgent)
  if (c.ok && c.token) sb.token = c.token
  return sb
}

const report = {
  startedAt: new Date().toISOString(),
  host: {
    hostname: runCmd('hostname'),
    kernel: runCmd('uname -r'),
    cpus: Number(runCmd('nproc') || 0),
    cpuModel: runCmd("awk -F: '/model name/{print $2; exit}' /proc/cpuinfo"),
    hypervisorFlags: Number(runCmd('grep -cw hypervisor /proc/cpuinfo') || 0),
    memTotalMiB: Number(runCmd("free -m | awk '/Mem:/{print $2}'") || 0),
    fs: runCmd(`df -T "${BASE_DIR}" | tail -n1`),
  },
  stages: {},
}

function saveReport() {
  report.updatedAt = new Date().toISOString()
  fs.writeFileSync(OUT_PATH, JSON.stringify(report, null, 2))
}

console.log('=== CellGlen Bare-Metal Benchmark v2 ===')
console.log(JSON.stringify(report.host, null, 2))

// =========================================================================
// STAGE 1: Sequential N=1 x 30 restore latency
// =========================================================================
if (stages.has('single')) {
  console.log('\n=== STAGE 1: Single-VM Sequential Snapshot Restore Latency (N=1 x 30) ===')
  for (let i = 0; i < 3; i++) {
    const c = await createSandbox('base', 300, pooledAgent)
    if (c.ok) await deleteBatch([c.id], 1, 2)
  }
  const off = logSize()
  const createLats = []
  const delLats = []
  let probeOk = 0
  for (let i = 0; i < 30; i++) {
    const c = await createSandbox('base', 300, pooledAgent)
    if (!c.ok) throw new Error(`single create failed at ${i}: ${JSON.stringify(c)}`)
    createLats.push(c.ms)
    if (i < 5) {
      const p = await directEnvdExec(c, '/bin/sh', ['-c', 'echo baremetal-ok'])
      if (p.ok && p.out.includes('baremetal-ok')) probeOk++
    }
    const d = await deleteBatch([c.id], 1, 2)
    delLats.push(d.latMs.max)
  }
  const steps = parseStepsFromLog(off)
  report.stages.single = {
    runs: 30,
    createLatMs: summarize(createLats),
    deleteLatMs: summarize(delLats),
    probes: `${probeOk}/5`,
    steps,
  }
  saveReport()
  console.log(`[single N=1 x 30] create min=${report.stages.single.createLatMs.min}ms p50=${report.stages.single.createLatMs.p50}ms p95=${report.stages.single.createLatMs.p95}ms p99=${report.stages.single.createLatMs.p99}ms | vmm_restore p50=${steps?.deltasMs?.vmm_restore?.p50}ms network p50=${steps?.deltasMs?.network?.p50}ms envd_init p50=${steps?.deltasMs?.envd_init?.p50}ms | del p50=${report.stages.single.deleteLatMs.p50}ms | probes=${probeOk}/5`)
}

// =========================================================================
// STAGE 2: Uncapped Single-Host Bare-Metal Burst Ladder
// =========================================================================
if (stages.has('burst')) {
  console.log('\n=== STAGE 2: Uncapped Bare-Metal Cold-Start Burst Ladder (N=16..5000) ===')
  const levels = [16, 32, 64, 128, 256, 512, 1000, 1500, 2000, 3000, 4000, 5000]
  const rows = []
  let consecutivePlateau = 0
  let peakCreated = 0
  for (const N of levels) {
    const off = logSize()
    const t0 = performance.now()
    const res = await Promise.all(Array.from({ length: N }, () => createSandbox('base', 600, burstAgent)))
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
    const okList = res.filter((r) => r.ok)
    const s503 = res.filter((r) => r.status === 503)
    const other = {}
    for (const r of res) {
      if (r.status !== 201 && r.status !== 503) other[r.status] = (other[r.status] || 0) + 1
    }
    const peak = sampleHost(false)
    const probeSample = okList.slice(0, Math.min(16, okList.length))
    const probeResults = await runPool(probeSample, 16, (s) => directEnvdExec(s, '/bin/sh', ['-c', 'echo ok']))
    const probeOk = probeResults.filter((p) => p.ok && p.out.includes('ok')).length
    // Simultaneous full-concurrency DELETE test on 64, 128, 256, 512 waves
    const delConc = [64, 128, 256, 512].includes(N) ? Math.min(N, Math.max(1, okList.length)) : DELETE_CONC
    const delRes = await deleteBatch(okList.map((s) => s.id), delConc, 5)
    await sleep(1000)
    const post = sampleHost(false)
    const steps = parseStepsFromLog(off)
    const row = {
      burstN: N,
      wallSec,
      created201: okList.length,
      backpressure503: s503.length,
      otherStatus: other,
      createsPerSec: wallSec > 0 ? Number((okList.length / wallSec).toFixed(2)) : 0,
      lat201Ms: summarize(okList.map((r) => r.ms)),
      lat503Ms: summarize(s503.map((r) => r.ms)),
      probes: `${probeOk}/${probeSample.length}`,
      peak,
      cleanup: delRes,
      postResidueZero: post.firecracker === 0 && post.netns === 0 && post.cgv === 0 && post.vmnat === 0,
      steps,
    }
    rows.push(row)
    report.stages.burst = { levelsAttempted: rows.map((r) => r.burstN), peakCreated: Math.max(peakCreated, row.created201), rows }
    saveReport()
    console.log(
      `[burst N=${N}] 201=${row.created201} 503=${row.backpressure503} other=${JSON.stringify(other)} wall=${wallSec}s rate=${row.createsPerSec}/s p50=${row.lat201Ms.p50}ms p95=${row.lat201Ms.p95}ms p99=${row.lat201Ms.p99}ms | del(${delConc}w)=${JSON.stringify(delRes.firstPassStatuses)} ${delRes.wallSec}s (${delRes.deletesPerSec}/s) clean=${row.postResidueZero}`,
    )
    if (row.created201 > peakCreated) {
      peakCreated = row.created201
      consecutivePlateau = 0
    } else if (N >= 2000 && row.backpressure503 > row.created201) {
      consecutivePlateau++
    }
    if (N >= 3000 && consecutivePlateau >= 2) {
      console.log(`[burst] Clean saturation plateau confirmed past N=3000 (peakCreated=${peakCreated}).`)
      break
    }
  }
}

// =========================================================================
// STAGE 3: Uncapped Data-Plane Concurrency Ladder (500 live VMs)
// =========================================================================
if (stages.has('dataplane')) {
  console.log('\n=== STAGE 3: Uncapped Data-Plane Concurrency Ladder (500 live VMs, 64..8192) ===')
  const vmTarget = Number(argVal('--dp-vms=', '500'))
  const tBoot = performance.now()
  const created = await runPool(Array.from({ length: vmTarget }), CREATE_CONC, () => createSandbox('base', 3600, burstAgent))
  const live = created.filter((r) => r.ok)
  console.log(`[dataplane] Booted ${live.length}/${vmTarget} VMs in ${((performance.now() - tBoot) / 1000).toFixed(2)}s`)

  // Warmup exec
  await runPool(live.slice(0, 64), 64, (s) => directEnvdExec(s, '/bin/sh', ['-c', 'echo w']))

  const execLadder = [64, 128, 256, 512, 1024, 2048, 4096, 8192]
  const execRows = []
  let peakExecOps = 0
  for (const conc of execLadder) {
    const totalOps = Math.min(16384, Math.max(2048, conc * 4))
    const items = Array.from({ length: totalOps }, (_, i) => live[i % live.length])
    const t0 = performance.now()
    const res = await runPool(items, conc, (s) => directEnvdExec(s, '/bin/sh', ['-c', 'echo dp-ok'], 60_000))
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
    const ok = res.filter((r) => r.ok && r.out.includes('dp-ok'))
    const errs = {}
    for (const r of res) {
      if (!r.ok) errs[r.error || r.status] = (errs[r.error || r.status] || 0) + 1
    }
    const host = sampleHost(false)
    const opsPerSec = wallSec > 0 ? Number((ok.length / wallSec).toFixed(2)) : 0
    const errPct = Number((((totalOps - ok.length) / totalOps) * 100).toFixed(2))
    const row = {
      concurrency: conc,
      total: totalOps,
      ok: ok.length,
      errPct,
      errors: errs,
      wallSec,
      opsPerSec,
      latMs: summarize(ok.map((r) => r.ms)),
      host: { load1: host.load1, cpuIdlePct: host.cpuIdlePct, rssMiB: host.controllerRssMiB, fds: host.controllerFDs, memAvailMiB: host.memAvailMiB, oom: host.oom },
    }
    execRows.push(row)
    if (opsPerSec > peakExecOps) peakExecOps = opsPerSec
    report.stages.dataplane = { vms: live.length, execLadder: execRows, fileLadder: [] }
    saveReport()
    console.log(`[dp-exec conc=${conc}] ok=${ok.length}/${totalOps} (err=${errPct}%) ${opsPerSec} ops/s p50=${row.latMs.p50}ms p95=${row.latMs.p95}ms p99=${row.latMs.p99}ms cpuIdle=${host.cpuIdlePct}% load1=${host.load1} errs=${JSON.stringify(errs)}`)
    if (errPct > 25 || (conc >= 4096 && opsPerSec < peakExecOps * 0.5)) {
      console.log(`[dp-exec] Reached saturation/backpressure inflection at conc=${conc} (peak=${peakExecOps} ops/s).`)
      break
    }
  }

  // 64 KiB file write+read roundtrip ladder
  const payload64K = crypto.randomBytes(65536)
  const fileLadder = [64, 128, 256, 512, 1024, 2048, 4096]
  const fileRows = []
  let peakFileOps = 0
  for (const conc of fileLadder) {
    const totalOps = Math.min(8192, Math.max(1024, conc * 2))
    const items = Array.from({ length: totalOps }, (_, i) => ({ s: live[i % live.length], idx: i % 64 }))
    const t0 = performance.now()
    const res = await runPool(items, conc, ({ s, idx }) => directEnvdFileRoundtrip(s, `/tmp/bm-${idx}.bin`, payload64K, 60_000))
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
    const ok = res.filter((r) => r.ok)
    const errs = {}
    for (const r of res) {
      if (!r.ok) errs[r.error || r.status] = (errs[r.error || r.status] || 0) + 1
    }
    const host = sampleHost(false)
    const rtPerSec = wallSec > 0 ? Number((ok.length / wallSec).toFixed(2)) : 0
    // Each roundtrip transfers 64 KiB write + 64 KiB read = 128 KiB payload
    const mibPerSec = Number(((rtPerSec * 128) / 1024).toFixed(1))
    const errPct = Number((((totalOps - ok.length) / totalOps) * 100).toFixed(2))
    const row = {
      concurrency: conc,
      total: totalOps,
      ok: ok.length,
      errPct,
      errors: errs,
      wallSec,
      roundtripsPerSec: rtPerSec,
      aggregatePayloadMiBPerSec: mibPerSec,
      latMs: summarize(ok.map((r) => r.ms)),
      host: { load1: host.load1, cpuIdlePct: host.cpuIdlePct, rssMiB: host.controllerRssMiB, fds: host.controllerFDs, memAvailMiB: host.memAvailMiB, oom: host.oom },
    }
    fileRows.push(row)
    if (rtPerSec > peakFileOps) peakFileOps = rtPerSec
    report.stages.dataplane = { vms: live.length, execLadder: execRows, fileLadder: fileRows }
    saveReport()
    console.log(`[dp-file64K conc=${conc}] ok=${ok.length}/${totalOps} (err=${errPct}%) ${rtPerSec} rt/s (${mibPerSec} MiB/s) p50=${row.latMs.p50}ms p95=${row.latMs.p95}ms p99=${row.latMs.p99}ms cpuIdle=${host.cpuIdlePct}% load1=${host.load1} errs=${JSON.stringify(errs)}`)
    if (errPct > 25 || (conc >= 2048 && rtPerSec < peakFileOps * 0.5)) {
      console.log(`[dp-file64K] Reached saturation/backpressure inflection at conc=${conc} (peak=${peakFileOps} rt/s).`)
      break
    }
  }

  const delRes = await deleteBatch(live.map((s) => s.id), DELETE_CONC, 5)
  await sleep(1500)
  const post = sampleHost(false)
  report.stages.dataplane = {
    vms: live.length,
    peakExecOpsPerSec: peakExecOps,
    peakFile64KiBRtPerSec: peakFileOps,
    execLadder: execRows,
    fileLadder: fileRows,
    cleanup: delRes,
    postResidueZero: post.firecracker === 0 && post.netns === 0 && post.cgv === 0 && post.vmnat === 0 && post.oom === 0,
  }
  saveReport()
  console.log(`[dataplane cleanup] ${delRes.ok}/${live.length} in ${delRes.wallSec}s (${delRes.deletesPerSec}/s) clean=${report.stages.dataplane.postResidueZero}`)
}

// =========================================================================
// STAGE 4: Uncapped Active Dirty-Page Density + In-Place ~90%-Density Multi-Tier Suspension
// =========================================================================
if (stages.has('active_suspend')) {
  console.log(`\n=== STAGE 4A: Uncapped Active Dirty-Page Density (${DIRTY_MIB} MiB/VM, target up to ${MAX_ACTIVE}, resume=${RESUME_ACTIVE}) ===`)
  const live = []
  const steps = []
  if (RESUME_ACTIVE) {
    try {
      const prev = JSON.parse(fs.readFileSync(OUT_PATH, 'utf8'))
      if (Array.isArray(prev?.stages?.active?.steps)) steps.push(...prev.stages.active.steps)
    } catch {}
    const existing = await listAllSandboxIDs()
    live.push(...existing)
    console.log(`[active resume] Recovered ${live.length} live sandboxes from API and ${steps.length} prior steps from ${OUT_PATH}`)
  }
  const batchSize = 500
  let stopReason = 'reached_target'
  const dirtyPy = `import os, time
b = bytearray(${DIRTY_MIB} * 1024 * 1024)
for i in range(0, len(b), 4096):
    b[i] = 1
pid = os.fork()
if pid == 0:
    os.setsid()
    open("/tmp/dirty_holder.pid", "w").write(str(os.getpid()))
    while True:
        time.sleep(3600)
print("DIRTY_OK")`

  while (live.length < MAX_ACTIVE) {
    const hBefore = sampleHost(false)
    if (hBefore.memAvailMiB < 14336) {
      stopReason = `low_host_mem_safety_floor (${hBefore.memAvailMiB} MiB avail)`
      break
    }
    const need = Math.min(batchSize, MAX_ACTIVE - live.length)
    const t0 = performance.now()
    const batch = await runPool(Array.from({ length: need }), CREATE_CONC, async () => {
      const c = await createSandbox('python', 14400, burstAgent)
      if (!c.ok) return { ok: false, status: c.status }
      const d = await directEnvdExec(c, 'python3', ['-c', dirtyPy], 90_000)
      return { ok: d.ok && d.out.includes('DIRTY_OK'), id: c.id, token: c.token, status: c.status, dirtyErr: d.error }
    })
    const createdBatch = batch.filter((x) => x.id)
    const dirtyOk = batch.filter((x) => x.ok)
    const createStatuses = {}
    for (const x of batch) {
      if (!x.id) createStatuses[x.status] = (createStatuses[x.status] || 0) + 1
    }
    live.push(...createdBatch)
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
    const snap = sampleHost(true)
    const listRes = await listSandboxes()
    const probeIds = live.filter((_, idx) => idx % Math.max(1, Math.floor(live.length / 32)) === 0).slice(0, 32)
    const probes = await runPool(probeIds, 16, async (s) => {
      await ensureToken(s)
      return directEnvdExec(s, '/bin/sh', ['-c', 'echo ok'])
    })
    const probeOk = probes.filter((p) => p.ok && p.out.includes('ok')).length
    const row = {
      count: live.length,
      batchRequested: need,
      batchCreated: createdBatch.length,
      batchDirtyOk: dirtyOk.length,
      batchCreateFailures: createStatuses,
      batchWallSec: wallSec,
      batchRatePerSec: wallSec > 0 ? Number((dirtyOk.length / wallSec).toFixed(2)) : 0,
      listMs: listRes.listMs,
      probes: `${probeOk}/${probeIds.length}`,
      host: snap,
    }
    steps.push(row)
    report.stages.active = { dirtyMiB: DIRTY_MIB, maxReached: live.length, stopReason, steps }
    saveReport()
    console.log(
      `[active=${live.length}] dirtyOk=${dirtyOk.length}/${need} fail=${JSON.stringify(createStatuses)} (${wallSec}s, ${row.batchRatePerSec}/s) memUsed=${snap.memUsedMiB}MiB avail=${snap.memAvailMiB}MiB idle=${snap.cpuIdlePct}% fcPSS=${snap.pss?.firecracker?.avgMiB}MiB/vm cgRSS=${snap.controllerRssMiB}MiB fds=${snap.controllerFDs} list=${listRes.listMs}ms probes=${probeOk}/${probeIds.length} oom=${snap.oom}`,
    )
    if (createdBatch.length < need || dirtyOk.length < createdBatch.length * 0.9 || snap.oom > 0 || probeOk < probeIds.length * 0.9) {
      stopReason = `saturation_or_backpressure (created=${createdBatch.length}/${need}, dirty=${dirtyOk.length}, fail=${JSON.stringify(createStatuses)}, oom=${snap.oom}, probes=${probeOk}/${probeIds.length})`
      break
    }
  }

  const maxActiveReached = live.length
  report.stages.active.stopReason = stopReason
  saveReport()

  // -------------------------------------------------------------------------
  // STAGE 4B: Multi-Tier Suspension & Instant Resume AT ~90% OF MAX DENSITY!
  // -------------------------------------------------------------------------
  const targetBg = Math.max(100, Math.floor(maxActiveReached * 0.9))
  let trimmedCount = 0
  if (live.length > targetBg) {
    const toTrim = live.splice(targetBg)
    trimmedCount = toTrim.length
    console.log(`\n=== STAGE 4B: Trimming ${trimmedCount} VMs (${maxActiveReached} -> ${live.length} = ~90% max active density) before multi-tier suspension ===`)
    await deleteBatch(toTrim.map((s) => s.id), DELETE_CONC, 5)
    await sleep(2000)
  }

  const bgSnap = sampleHost(true)
  console.log(`\n=== STAGE 4B: Multi-Tier Suspension & Instant Resume AT ${live.length} ACTIVE DIRTY VMs (~90% of ${maxActiveReached} ceiling) ===`)
  console.log(`[bg @ 90%] firecracker=${bgSnap.firecracker} memUsed=${bgSnap.memUsedMiB}MiB memAvail=${bgSnap.memAvailMiB}MiB diskAvail=${bgSnap.diskAvailMiB}MiB`)

  const suspendReport = {
    maxActiveCeiling: maxActiveReached,
    backgroundActiveVMs: live.length,
    backgroundPctOfMax: maxActiveReached > 0 ? Number(((live.length / maxActiveReached) * 100).toFixed(1)) : 0,
    backgroundHostBefore: bgSnap,
    residentWaves: [],
    residentRepeatedCycles: null,
    hibernateProbe1VM: null,
    hibernateWaves: [],
    overcommitInReclaimedRAM: null,
  }

  const verifyDirtyAlive = async (sb) => {
    await ensureToken(sb)
    const p = await directEnvdExec(sb, '/bin/sh', ['-c', 'pid=$(cat /tmp/dirty_holder.pid 2>/dev/null); [ -n "$pid" ] && kill -0 "$pid" && echo ALIVE'])
    return p.ok && p.out.includes('ALIVE')
  }

  // 1) Resident Pause -> Instant Resume (connect) Ladder: 1, 16, 64, 128, 256
  const residentWaveSizes = [1, 16, 64, 128, 256].filter((w) => w <= live.length)
  for (const W of residentWaveSizes) {
    const targets = live.slice(0, W)
    const tp0 = performance.now()
    const pRes = await runPool(targets, W, (s) => pauseSandbox(s.id, 'resident', pooledAgent))
    const pWallSec = Number(((performance.now() - tp0) / 1000).toFixed(2))
    const pOk = pRes.filter((r) => r.ok)
    const pStatuses = {}
    for (const r of pRes) pStatuses[r.status] = (pStatuses[r.status] || 0) + 1

    const tr0 = performance.now()
    const rRes = await runPool(targets, W, (s) => connectSandbox(s.id, null, pooledAgent))
    const rWallSec = Number(((performance.now() - tr0) / 1000).toFixed(2))
    const rOk = rRes.filter((r) => r.ok)
    const rStatuses = {}
    for (const r of rRes) rStatuses[r.status] = (rStatuses[r.status] || 0) + 1
    // Update tokens in place
    for (let i = 0; i < targets.length; i++) {
      if (rRes[i].ok && rRes[i].token) targets[i].token = rRes[i].token
    }
    const verifyTargets = targets.slice(0, Math.min(16, W))
    const aliveChecks = await runPool(verifyTargets, 16, verifyDirtyAlive)
    const aliveOk = aliveChecks.filter(Boolean).length

    const row = {
      waveSize: W,
      pause: { ok: pOk.length, statuses: pStatuses, wallSec: pWallSec, opsPerSec: pWallSec > 0 ? Number((pOk.length / pWallSec).toFixed(2)) : 0, latMs: summarize(pOk.map((r) => r.ms)) },
      resume: { ok: rOk.length, statuses: rStatuses, wallSec: rWallSec, opsPerSec: rWallSec > 0 ? Number((rOk.length / rWallSec).toFixed(2)) : 0, latMs: summarize(rOk.map((r) => r.ms)) },
      dirtyProcessPreserved: `${aliveOk}/${verifyTargets.length}`,
    }
    suspendReport.residentWaves.push(row)
    report.stages.suspend = suspendReport
    saveReport()
    console.log(`[suspend resident W=${W} @ ${live.length} VMs] pause=${pOk.length}/${W} p50=${row.pause.latMs.p50}ms p99=${row.pause.latMs.p99}ms (${row.pause.opsPerSec}/s) | resume=${rOk.length}/${W} p50=${row.resume.latMs.p50}ms p99=${row.resume.latMs.p99}ms (${row.resume.opsPerSec}/s) | dirtyAlive=${aliveOk}/${verifyTargets.length}`)
  }

  // 2) Repeated Rapid Resident Pause->Resume Cycles (3 cycles x 64 VMs)
  if (live.length >= 64) {
    const cycleTargets = live.slice(0, 64)
    const cycleRows = []
    for (let c = 1; c <= 3; c++) {
      const tp0 = performance.now()
      const pr = await runPool(cycleTargets, 64, (s) => pauseSandbox(s.id, 'resident', pooledAgent))
      const pWall = Number(((performance.now() - tp0) / 1000).toFixed(2))
      const tr0 = performance.now()
      const rr = await runPool(cycleTargets, 64, (s) => connectSandbox(s.id, null, pooledAgent))
      const rWall = Number(((performance.now() - tr0) / 1000).toFixed(2))
      for (let i = 0; i < cycleTargets.length; i++) {
        if (rr[i].ok && rr[i].token) cycleTargets[i].token = rr[i].token
      }
      cycleRows.push({
        cycle: c,
        pauseOk: pr.filter((x) => x.ok).length,
        pauseP50Ms: summarize(pr.filter((x) => x.ok).map((x) => x.ms)).p50,
        pauseWallSec: pWall,
        resumeOk: rr.filter((x) => x.ok).length,
        resumeP50Ms: summarize(rr.filter((x) => x.ok).map((x) => x.ms)).p50,
        resumeWallSec: rWall,
      })
    }
    const aliveAfter = (await runPool(cycleTargets.slice(0, 16), 16, verifyDirtyAlive)).filter(Boolean).length
    suspendReport.residentRepeatedCycles = { waveSize: 64, cycles: cycleRows, dirtyProcessPreserved: `${aliveAfter}/16` }
    report.stages.suspend = suspendReport
    saveReport()
    console.log(`[suspend resident 3x64 cycles] ${JSON.stringify(cycleRows)} dirtyAlive=${aliveAfter}/16`)
  }

  // 3) Hibernate (Disk Snapshot + RAM Reclaim) -> Instant Restore (connect) Ladder
  // First measure 1-VM disk delta so we size max hibernate wave safely within XFS free space!
  if (live.length >= 1) {
    const diskBefore1 = dfFreeMiB(BASE_DIR)
    const memBefore1 = sampleHost(false)
    const h1 = await pauseSandbox(live[0].id, 'hibernate', pooledAgent)
    const diskAfter1 = dfFreeMiB(BASE_DIR)
    const memAfter1 = sampleHost(false)
    const diskDeltaPerVM = Math.max(1, diskBefore1 - diskAfter1)
    const c1 = await connectSandbox(live[0].id, null, pooledAgent)
    if (c1.ok && c1.token) live[0].token = c1.token
    const alive1 = c1.ok ? await verifyDirtyAlive(live[0]) : false
    suspendReport.hibernateProbe1VM = {
      hibernateOk: h1.ok,
      hibernateStatus: h1.status,
      hibernateMs: h1.ms,
      diskUsedMiB: diskDeltaPerVM,
      memReclaimedMiB: memAfter1.memAvailMiB - memBefore1.memAvailMiB,
      connectOk: c1.ok,
      connectStatus: c1.status,
      connectMs: c1.ms,
      dirtyProcessPreserved: alive1,
    }
    report.stages.suspend = suspendReport
    saveReport()
    console.log(`[hibernate 1-VM probe @ ${live.length} VMs] hib=${h1.status} ${h1.ms}ms diskDelta=${diskDeltaPerVM}MiB | connect=${c1.status} ${c1.ms}ms dirtyAlive=${alive1}`)

    // Determine safe hibernate waves based on available disk (leave >= 16 GiB XFS free!)
    // Use disjoint slices per wave so backing snapshots never collide or overflow XFS.
    const hibCandidates = [16, 64, 128, 256]
    const hibWaveSizes = []
    let remDiskMiB = Math.max(0, dfFreeMiB(BASE_DIR) - 16384)
    let hibOffset = 1
    for (const w of hibCandidates) {
      const needMiB = w * Math.max(diskDeltaPerVM, 512)
      if (hibOffset + w <= live.length && needMiB <= remDiskMiB) {
        hibWaveSizes.push(w)
        remDiskMiB -= needMiB
        hibOffset += w
      }
    }
    console.log(`[hibernate ladder] diskAvail=${dfFreeMiB(BASE_DIR)}MiB estPerVM=${diskDeltaPerVM}MiB plannedWaves=${JSON.stringify(hibWaveSizes)}`)

    let sliceCursor = 1
    for (let wi = 0; wi < hibWaveSizes.length; wi++) {
      const W = hibWaveSizes[wi]
      const curFree = dfFreeMiB(BASE_DIR)
      if (curFree - W * Math.max(diskDeltaPerVM, 512) < 12288) {
        console.log(`[hibernate] Skipping wave W=${W} to protect XFS headroom (free=${curFree}MiB)`)
        break
      }
      const targets = live.slice(sliceCursor, sliceCursor + W)
      sliceCursor += W
      const before = sampleHost(false)
      const tp0 = performance.now()
      const hRes = await runPool(targets, Math.min(W, 16), (s) => pauseSandbox(s.id, 'hibernate', pooledAgent))
      const hWallSec = Number(((performance.now() - tp0) / 1000).toFixed(2))
      await sleep(1500)
      const afterHib = sampleHost(false)
      const hOk = hRes.filter((r) => r.ok)
      const hStatuses = {}
      for (const r of hRes) hStatuses[r.status] = (hStatuses[r.status] || 0) + 1

      // On the LARGEST hibernate wave, prove overcommit: burst-create 64 new VMs into reclaimed RAM!
      let overcommitRes = null
      if (wi === hibWaveSizes.length - 1 && hOk.length >= 32) {
        const burstN = Math.min(64, hOk.length)
        const tb0 = performance.now()
        const burstCreated = await runPool(Array.from({ length: burstN }), 20, () => createSandbox('base', 600, burstAgent))
        const bWallSec = Number(((performance.now() - tb0) / 1000).toFixed(2))
        const bOk = burstCreated.filter((x) => x.ok)
        const bProbes = await runPool(bOk.slice(0, 10), 10, (s) => directEnvdExec(s, '/bin/sh', ['-c', 'echo overcommit-ok']))
        const bProbeOk = bProbes.filter((p) => p.ok && p.out.includes('overcommit-ok')).length
        const bDel = await deleteBatch(bOk.map((s) => s.id), 20, 5)
        overcommitRes = {
          burstRequested: burstN,
          created201: bOk.length,
          wallSec: bWallSec,
          latMs: summarize(bOk.map((x) => x.ms)),
          probes: `${bProbeOk}/${Math.min(10, bOk.length)}`,
          cleanupOk: bDel.ok,
        }
        suspendReport.overcommitInReclaimedRAM = overcommitRes
        console.log(`[hibernate overcommit proof] created ${bOk.length}/${burstN} new VMs into reclaimed RAM in ${bWallSec}s (p50=${overcommitRes.latMs.p50}ms, probes=${overcommitRes.probes})`)
      }

      // Now instant-restore all hibernated VMs via POST /v2/sandboxes/{id}/connect
      const tr0 = performance.now()
      const cRes = await runPool(targets, Math.min(W, 20), (s) => connectSandbox(s.id, null, pooledAgent))
      const cWallSec = Number(((performance.now() - tr0) / 1000).toFixed(2))
      const cOk = cRes.filter((r) => r.ok)
      const cStatuses = {}
      for (const r of cRes) cStatuses[r.status] = (cStatuses[r.status] || 0) + 1
      for (let i = 0; i < targets.length; i++) {
        if (cRes[i].ok && cRes[i].token) targets[i].token = cRes[i].token
      }
      const restoredTargets = targets.filter((_, i) => cRes[i]?.ok)
      const verifyTargets = restoredTargets.slice(0, Math.min(16, restoredTargets.length))
      const aliveChecks = await runPool(verifyTargets, 16, verifyDirtyAlive)
      const aliveOk = aliveChecks.filter(Boolean).length

      const row = {
        waveSize: W,
        hibernate: {
          ok: hOk.length,
          statuses: hStatuses,
          wallSec: hWallSec,
          opsPerSec: hWallSec > 0 ? Number((hOk.length / hWallSec).toFixed(2)) : 0,
          latMs: summarize(hOk.map((r) => r.ms)),
        },
        ramReclaimedMiB: afterHib.memAvailMiB - before.memAvailMiB,
        firecrackerDrop: before.firecracker - afterHib.firecracker,
        diskConsumedMiB: before.diskAvailMiB - afterHib.diskAvailMiB,
        connectRestore: {
          ok: cOk.length,
          statuses: cStatuses,
          wallSec: cWallSec,
          opsPerSec: cWallSec > 0 ? Number((cOk.length / cWallSec).toFixed(2)) : 0,
          latMs: summarize(cOk.map((r) => r.ms)),
        },
        dirtyProcessPreserved: `${aliveOk}/${verifyTargets.length}`,
      }
      suspendReport.hibernateWaves.push(row)
      report.stages.suspend = suspendReport
      saveReport()
      console.log(`[hibernate W=${W} @ ${live.length} VMs] hib=${hOk.length}/${W} p50=${row.hibernate.latMs.p50}ms p99=${row.hibernate.latMs.p99}ms (${row.hibernate.opsPerSec}/s) RAM_reclaimed=${row.ramReclaimedMiB}MiB fcDrop=${row.firecrackerDrop} disk=${row.diskConsumedMiB}MiB | restore=${cOk.length}/${W} p50=${row.connectRestore.latMs.p50}ms p99=${row.connectRestore.latMs.p99}ms (${row.connectRestore.opsPerSec}/s) | dirtyAlive=${aliveOk}/${verifyTargets.length}`)
    }
  }

  // Teardown all active VMs
  console.log(`\n=== STAGE 4C: Clean Teardown of ${live.length} Active VMs ===`)
  const delRes = await deleteBatch(live.map((s) => s.id), DELETE_CONC, 5)
  await sleep(3000)
  const post = sampleHost(false)
  report.stages.active = {
    dirtyMiB: DIRTY_MIB,
    maxReached: maxActiveReached,
    stopReason,
    steps,
    cleanupRemaining: delRes,
    post,
    postResidueZero: post.firecracker === 0 && post.netns === 0 && post.cgv === 0 && post.vmnat === 0 && post.oom === 0,
  }
  saveReport()
  console.log(`[active cleanup] ${delRes.ok}/${live.length} in ${delRes.wallSec}s (${delRes.deletesPerSec}/s) clean=${report.stages.active.postResidueZero}`)
}

// =========================================================================
// STAGE 5: Uncapped Idle High-Density Ramp (Smashing 1,001 Cliff to Physical Ceiling)
// =========================================================================
if (stages.has('idle')) {
  console.log(`\n=== STAGE 5: Uncapped Bare-Metal Idle High-Density Ramp (target up to ${MAX_IDLE}) ===`)
  const live = []
  const steps = []
  const batchSize = 500
  let stopReason = 'reached_target'
  while (live.length < MAX_IDLE) {
    const hBefore = sampleHost(false)
    if (hBefore.memAvailMiB < 12288) {
      stopReason = `low_host_mem_safety_floor (${hBefore.memAvailMiB} MiB avail)`
      break
    }
    const need = Math.min(batchSize, MAX_IDLE - live.length)
    const t0 = performance.now()
    const batch = await runPool(Array.from({ length: need }), CREATE_CONC, () => createSandbox('base', 14400, burstAgent))
    const okBatch = batch.filter((x) => x.ok)
    const failStatuses = {}
    for (const x of batch) {
      if (!x.ok) failStatuses[x.status] = (failStatuses[x.status] || 0) + 1
    }
    live.push(...okBatch)
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
    const snap = sampleHost(true)
    const listRes = await listSandboxes()
    const probeIds = live.filter((_, idx) => idx % Math.max(1, Math.floor(live.length / 50)) === 0).slice(0, 50)
    const probes = await runPool(probeIds, 16, (s) => directEnvdExec(s, '/bin/sh', ['-c', 'echo ok']))
    const probeOk = probes.filter((p) => p.ok && p.out.includes('ok')).length
    const row = {
      count: live.length,
      batchRequested: need,
      batchCreated: okBatch.length,
      batchFailStatuses: failStatuses,
      batchWallSec: wallSec,
      batchCreatesPerSec: wallSec > 0 ? Number((okBatch.length / wallSec).toFixed(2)) : 0,
      listMs: listRes.listMs,
      probes: `${probeOk}/${probeIds.length}`,
      host: snap,
    }
    steps.push(row)
    report.stages.idle = { maxReached: live.length, stopReason, steps }
    saveReport()
    console.log(
      `[idle=${live.length}] +${okBatch.length}/${need} fail=${JSON.stringify(failStatuses)} (${wallSec}s, ${row.batchCreatesPerSec}/s) memUsed=${snap.memUsedMiB}MiB avail=${snap.memAvailMiB}MiB idleCPU=${snap.cpuIdlePct}% fcPSS=${snap.pss?.firecracker?.avgMiB}MiB/vm cgRSS=${snap.controllerRssMiB}MiB fds=${snap.controllerFDs} list=${listRes.listMs}ms probes=${probeOk}/${probeIds.length} oom=${snap.oom}`,
    )
    if (okBatch.length < need || snap.oom > 0 || probeOk < probeIds.length * 0.9) {
      stopReason = `saturation_or_backpressure (created=${okBatch.length}/${need}, fail=${JSON.stringify(failStatuses)}, oom=${snap.oom}, probes=${probeOk}/${probeIds.length})`
      break
    }
  }
  const delRes = await deleteBatch(live.map((s) => s.id), DELETE_CONC, 5)
  await sleep(3000)
  const post = sampleHost(false)
  report.stages.idle = {
    maxReached: live.length,
    stopReason,
    steps,
    cleanup: delRes,
    post,
    postResidueZero: post.firecracker === 0 && post.netns === 0 && post.cgv === 0 && post.vmnat === 0 && post.oom === 0,
  }
  saveReport()
  console.log(`[idle cleanup] ${delRes.ok}/${live.length} in ${delRes.wallSec}s (${delRes.deletesPerSec}/s) clean=${report.stages.idle.postResidueZero}`)
}

console.log(`\nSaved bare-metal report to ${OUT_PATH}`)
