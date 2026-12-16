import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import https from 'node:https'
import { execFileSync } from 'node:child_process'
import { performance } from 'node:perf_hooks'
import { E2B, Secret } from '../sdk/node_modules/e2b/dist/index.mjs'

const CTRL_HOST = process.env.CTRL_HOST || '127.0.0.1'
const CTRL_LB = process.env.CELLGLEN_CTRL_LB || `https://${CTRL_HOST}:19440`
const GW_LB = process.env.CELLGLEN_GW_LB || `https://${CTRL_HOST}:19441`
const LB_STATUS_URL = process.env.CELLGLEN_LB_STATUS_URL || 'http://127.0.0.1:19499/status'
const API_KEY = process.env.CELLGLEN_API_KEY || fs.readFileSync(process.env.CELLGLEN_API_KEY_FILE || '/tmp/cellglen-2node/ctrl-1/client/api-key', 'utf8').trim()
const CA_PATH = process.env.NODE_EXTRA_CA_CERTS || '/tmp/cellglen-2node/combined-ca.crt'
const CG_BIN = process.env.CELLGLEN_BIN || '/tmp/cellglen-2node/bin/cellglen'
const CLIENT_CFG = process.env.CELLGLEN_CLIENT_CFG || '/tmp/cellglen-2node/ctrl-1/client/config.json'
const OUT_PATH = process.env.BENCH_OUT_PATH || '/tmp/cellglen-2node-scale-report.json'
const STATIC_SECRET = process.env.MOCK_STATIC_SECRET || fs.readFileSync('/tmp/cellglen-2node/mock/mockstatic.secret', 'utf8').trim()

const NODE1 = {
  id: 'node-1',
  ssh: process.env.NODE1_SSH || '',
  rootMode: process.env.NODE1_ROOT_MODE || 'sudo',
  rootSsh: process.env.NODE1_ROOT_SSH || process.env.NODE1_SSH || '',
  dir: process.env.NODE1_DIR || '/tmp/cellglen-2node/node-1',
}
const NODE2 = {
  id: 'node-2',
  ssh: process.env.NODE2_SSH || '',
  rootMode: process.env.NODE2_ROOT_MODE || 'ssh',
  rootSsh: process.env.NODE2_ROOT_SSH || process.env.NODE2_SSH || '',
  dir: process.env.NODE2_DIR || '/tmp/cellglen-2node/node-2',
}

const onlyArg = (process.argv.find((a) => a.startsWith('--only=')) || '').slice('--only='.length)
const selectedStages = new Set(onlyArg ? onlyArg.split(',').map((s) => s.trim()).filter(Boolean) : ['burst', 'dataplane', 'ops', 'active', 'idle'])

const caPem = fs.readFileSync(CA_PATH, 'utf8')
const burstAgent = new https.Agent({ keepAlive: false, maxSockets: 2048, ca: caPem })
const pooledAgent = new https.Agent({ keepAlive: true, maxSockets: 512, ca: caPem })

const client = new E2B({ apiUrl: CTRL_LB, sandboxUrl: GW_LB, apiKey: API_KEY, retries: 0, httpVersion: '1.1' })

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function pct(arr, p) {
  if (!arr.length) return 0
  const s = [...arr].sort((a, b) => a - b)
  const idx = Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1))
  return Number(s[idx].toFixed(1))
}

function summarizeLat(arr) {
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

function routeTagOf(sandboxId) {
  const idx = sandboxId.indexOf('-')
  return idx > 1 ? sandboxId.slice(1, idx) : 'unknown'
}

function loadRouteTagMap() {
  // Derive tag -> nodeId deterministically from gateway config if available, else fill dynamically.
  const map = {}
  try {
    const gwCfg = JSON.parse(fs.readFileSync('/tmp/cellglen-2node/gw-1/config/gateway.json', 'utf8'))
    for (const n of gwCfg.nodes || []) {
      if (n.routeTag && n.id) map[n.routeTag] = n.id
    }
  } catch {}
  return map
}
const routeTagToNode = loadRouteTagMap()

function labelNode(sandboxId) {
  const tag = routeTagOf(sandboxId)
  return routeTagToNode[tag] || tag
}

function splitByNode(ids) {
  const counts = {}
  for (const id of ids) {
    const k = labelNode(id)
    counts[k] = (counts[k] || 0) + 1
  }
  return counts
}

function rawReq(urlStr, method, bodyObj = null, agent = burstAgent, timeoutMs = 120_000) {
  return new Promise((resolve) => {
    const t0 = performance.now()
    const u = new URL(urlStr)
    const body = bodyObj !== null ? JSON.stringify(bodyObj) : null
    const headers = { 'X-API-Key': API_KEY }
    if (body !== null) {
      headers['Content-Type'] = 'application/json'
      headers['Content-Length'] = Buffer.byteLength(body)
    }
    const req = https.request(
      {
        hostname: u.hostname,
        port: u.port || 443,
        path: u.pathname + u.search,
        method,
        headers,
        agent,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            ms: Number((performance.now() - t0).toFixed(1)),
            text: Buffer.concat(chunks).toString('utf8'),
            error: null,
          })
        })
      },
    )
    req.on('timeout', () => req.destroy(new Error('request_timeout')))
    req.on('error', (err) => {
      resolve({ status: 0, ms: Number((performance.now() - t0).toFixed(1)), text: '', error: err.message })
    })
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

async function listAllSandboxes() {
  const t0 = performance.now()
  const r = await rawReq(`${CTRL_LB}/v2/sandboxes?limit=5000`, 'GET', null, pooledAgent, 60_000)
  const listMs = Number((performance.now() - t0).toFixed(1))
  let count = 0
  try {
    const arr = JSON.parse(r.text || '[]')
    count = Array.isArray(arr) ? arr.length : 0
  } catch {}
  return { status: r.status, count, listMs }
}

async function deleteBatch(ids, concurrency = 16) {
  const t0 = performance.now()
  let ok = 0
  let notFound = 0
  let fail = 0
  await runPool(ids, concurrency, async (id) => {
    for (let attempt = 0; attempt < 5; attempt++) {
      const r = await rawReq(`${CTRL_LB}/sandboxes/${id}`, 'DELETE', null, pooledAgent, 120_000)
      if (r.status === 204) {
        ok++
        return
      }
      if (r.status === 404) {
        notFound++
        return
      }
      await sleep(500 * (attempt + 1))
    }
    fail++
  })
  const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
  return { requested: ids.length, ok, notFound, fail, wallSec, deletesPerSec: wallSec > 0 ? Number((ok / wallSec).toFixed(2)) : 0 }
}

function sshRoot(node, script, timeoutMs = 120_000) {
  if (node.rootMode === 'sudo') {
    return execFileSync('ssh', [node.rootSsh, 'sudo -n bash -s'], { input: script, encoding: 'utf8', timeout: timeoutMs })
  }
  return execFileSync('ssh', [node.rootSsh, 'bash -s'], { input: script, encoding: 'utf8', timeout: timeoutMs })
}

function sampleWorker(node, withPSS = false) {
  const pssBlock = withPSS
    ? `
python3 - <<'PY'
import glob, json
groups = {"firecracker": [0,0], "vmm_helper_proxy": [0,0], "vmm_helper_audit": [0,0], "vmm_helper_other": [0,0], "cellglen": [0,0]}
for p in glob.glob("/proc/[0-9]*"):
    try:
        comm = open(p + "/comm").read().strip()
        cmd = open(p + "/cmdline").read().replace("\\x00", " ").strip()
    except Exception:
        continue
    if comm == "firecracker":
        key = "firecracker"
    elif comm == "vmm-helper":
        if " proxy " in cmd or cmd.endswith(" proxy"):
            key = "vmm_helper_proxy"
        elif " net-audit " in cmd:
            key = "vmm_helper_audit"
        else:
            key = "vmm_helper_other"
    elif comm == "cellglen":
        key = "cellglen"
    else:
        continue
    try:
        for line in open(p + "/smaps_rollup"):
            if line.startswith("Pss:"):
                kb = int(line.split()[1])
                groups[key][0] += 1
                groups[key][1] += kb
                break
    except Exception:
        pass
out = {}
for k, (cnt, kb) in groups.items():
    out[k] = {"count": cnt, "totalMiB": round(kb/1024, 1), "avgMiB": round(kb/1024/cnt, 2) if cnt else 0}
print("PSS_JSON=" + json.dumps(out))
PY`
    : ''

  const out = sshRoot(
    node,
    `
PID=$(cat ${node.dir}/node-agent.pid 2>/dev/null || pgrep -x cellglen | head -n1 || echo 0)
MEM=$(free -m | awk '/Mem:/{printf "%d %d %d", $2, $3, $7}')
LOAD1=$(awk '{print $1}' /proc/loadavg)
RSS_KB=$(ps -p "$PID" -o rss= 2>/dev/null | tr -d ' ' || echo 0)
FDS=$(ls /proc/$PID/fd 2>/dev/null | wc -l || echo 0)
FC=$(pgrep -xc firecracker 2>/dev/null || true)
VH=$(pgrep -xc vmm-helper 2>/dev/null || true)
NETNS=$(ip netns list 2>/dev/null | wc -l || echo 0)
CGV=$(ip -o link show 2>/dev/null | grep -c ' cgv' || true)
VMNAT=$(nft list set inet cellglen_vmm vmnat_ifaces 2>/dev/null | grep -oE 'cgv[0-9]+' | wc -l || true)
OOM=$(dmesg 2>/dev/null | grep -ciE 'out of memory|killed process' || true)
ARP=$(ip -4 neigh show 2>/dev/null | wc -l || echo 0)
echo "BASIC=$MEM $LOAD1 \${RSS_KB:-0} \${FDS:-0} \${FC:-0} \${VH:-0} \${NETNS:-0} \${CGV:-0} \${VMNAT:-0} \${OOM:-0} \${ARP:-0}"
${pssBlock}
`,
  )
  const basic = (out.match(/^BASIC=(.*)$/m)?.[1] || '').trim().split(/\s+/)
  const m = {
    id: node.id,
    memTotalMiB: Number(basic[0] || 0),
    memUsedMiB: Number(basic[1] || 0),
    memAvailMiB: Number(basic[2] || 0),
    load1: Number(basic[3] || 0),
    cellglenRssMiB: Number((Number(basic[4] || 0) / 1024).toFixed(1)),
    cellglenFds: Number(basic[5] || 0),
    firecracker: Number(basic[6] || 0),
    vmmHelper: Number(basic[7] || 0),
    netns: Number(basic[8] || 0),
    cgv: Number(basic[9] || 0),
    vmnat: Number(basic[10] || 0),
    oomHits: Number(basic[11] || 0),
    arpEntries: Number(basic[12] || 0),
  }
  const pssLine = out.match(/^PSS_JSON=(.*)$/m)?.[1]
  if (pssLine) m.pss = JSON.parse(pssLine)
  return m
}

async function sampleCluster(withPSS = false) {
  const n1 = sampleWorker(NODE1, withPSS)
  const n2 = sampleWorker(NODE2, withPSS)
  let lb = null
  try {
    const res = await fetch(LB_STATUS_URL)
    lb = await res.json()
  } catch {}
  return {
    at: new Date().toISOString(),
    totalFirecracker: n1.firecracker + n2.firecracker,
    totalMemUsedMiB: n1.memUsedMiB + n2.memUsedMiB,
    totalMemAvailMiB: n1.memAvailMiB + n2.memAvailMiB,
    totalOOMHits: n1.oomHits + n2.oomHits,
    node1: n1,
    node2: n2,
    lb,
  }
}

async function waitZeroWorkers(timeoutSec = 60) {
  const deadline = Date.now() + timeoutSec * 1000
  while (Date.now() < deadline) {
    const n1 = sampleWorker(NODE1, false)
    const n2 = sampleWorker(NODE2, false)
    if (n1.firecracker === 0 && n2.firecracker === 0 && n1.netns === 0 && n2.netns === 0 && n1.cgv === 0 && n2.cgv === 0) {
      return { clean: true, node1: n1, node2: n2 }
    }
    await sleep(1000)
  }
  return { clean: false, node1: sampleWorker(NODE1, false), node2: sampleWorker(NODE2, false) }
}

function loadOrInitReport() {
  if (fs.existsSync(OUT_PATH)) {
    try {
      return JSON.parse(fs.readFileSync(OUT_PATH, 'utf8'))
    } catch {}
  }
  return {
    startedAt: new Date().toISOString(),
    topology: {
      controlHost: `${CTRL_HOST} (PG 16 + 4 controllers + 2 standalone gateways + L4 LB)`,
      node1: process.env.NODE1_DESC || 'node-1 (remote KVM worker)',
      node2: process.env.NODE2_DESC || 'node-2 (remote KVM worker)',
    },
    stages: {},
  }
}

function saveReport(rep) {
  rep.updatedAt = new Date().toISOString()
  fs.writeFileSync(OUT_PATH, JSON.stringify(rep, null, 2))
}

async function ensureTagMap() {
  if (Object.keys(routeTagToNode).length >= 2) return
  // Create 6 small sandboxes and cross-reference node list / audit if needed, or inspect node incarnations.
  const out = execFileSync(CG_BIN, ['--config', CLIENT_CFG, 'node', 'list'], { encoding: 'utf8' })
  console.log('[cluster nodes]\n' + out.trim())
  // Known mapping check via gw-1 config or tiny probe
  const ids = []
  for (let i = 0; i < 4; i++) {
    const r = await rawReq(`${CTRL_LB}/v2/sandboxes`, 'POST', { templateID: 'base', timeout: 60 }, burstAgent)
    if (r.status === 201) ids.push(JSON.parse(r.text).sandboxID)
  }
  // Check which node owns which tag from node-1 sqlite
  const n1Tags = sshRoot(
    NODE1,
    `python3 -c "import sqlite3; c=sqlite3.connect('${NODE1.dir}/state/egress-audit.sqlite'); print(' '.join(set(r[0].split('-')[0][1:] for r in c.execute('SELECT DISTINCT sandbox FROM records'))))"`,
  ).trim().split(/\s+/).filter(Boolean)
  const n2Tags = sshRoot(
    NODE2,
    `python3 -c "import sqlite3; c=sqlite3.connect('${NODE2.dir}/state/egress-audit.sqlite'); print(' '.join(set(r[0].split('-')[0][1:] for r in c.execute('SELECT DISTINCT sandbox FROM records'))))"`,
  ).trim().split(/\s+/).filter(Boolean)
  for (const t of n1Tags) routeTagToNode[t] = 'node-1'
  for (const t of n2Tags) routeTagToNode[t] = 'node-2'
  await deleteBatch(ids, 16)
  await waitZeroWorkers(20)
  console.log('[routeTagToNode]', routeTagToNode)
}

// =========================================================================
// STAGE 1: Extreme Concurrent Cold-Start Burst Ladder across 2 KVM Workers
// =========================================================================
async function runBurstStage() {
  console.log('\n=== STAGE 1: 2-Worker Concurrent Cold-Start Burst Ladder ===')
  const levels = (process.env.BURST_LEVELS || '16,32,64,128,256,512,1000,1500')
    .split(',')
    .map((x) => Number(x.trim()))
    .filter((x) => x > 0)

  const rows = []
  for (const n of levels) {
    const t0 = performance.now()
    const responses = await Promise.all(
      Array.from({ length: n }, () =>
        rawReq(`${CTRL_LB}/v2/sandboxes`, 'POST', { templateID: 'base', timeout: 300 }, burstAgent, 180_000),
      ),
    )
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
    const statusCounts = {}
    const okIds = []
    const okLat = []
    const err503Lat = []
    const otherErrors = []
    for (const r of responses) {
      statusCounts[r.status] = (statusCounts[r.status] || 0) + 1
      if (r.status === 201) {
        okLat.push(r.ms)
        try {
          okIds.push(JSON.parse(r.text).sandboxID)
        } catch {}
      } else if (r.status === 503) {
        err503Lat.push(r.ms)
      } else {
        otherErrors.push({ status: r.status, err: r.error, body: r.text.slice(0, 120) })
      }
    }

    // Live gateway exec probes across BOTH workers (up to 10 random VMs)
    const probeSample = []
    const n1Ids = okIds.filter((id) => labelNode(id) === 'node-1')
    const n2Ids = okIds.filter((id) => labelNode(id) === 'node-2')
    for (const arr of [n1Ids, n2Ids]) {
      for (let i = 0; i < Math.min(5, arr.length); i++) probeSample.push(arr[Math.floor((i * arr.length) / Math.min(5, arr.length))])
    }
    let probeOk = 0
    await runPool(probeSample, 10, async (id) => {
      try {
        const s = await client.Sandbox.connect(id)
        const r = await s.commands.run('echo ok')
        if (r.exitCode === 0 && r.stdout.trim() === 'ok') probeOk++
      } catch {}
    })

    const snap = await sampleCluster(false)
    const cleanup = await deleteBatch(okIds, 64)
    const post = await waitZeroWorkers(60)

    const row = {
      burstN: n,
      wallSec,
      created201: okIds.length,
      backpressure503: statusCounts[503] || 0,
      otherStatus: Object.fromEntries(Object.entries(statusCounts).filter(([k]) => k !== '201' && k !== '503')),
      createsPerSec: wallSec > 0 ? Number((okIds.length / wallSec).toFixed(2)) : 0,
      splitByNode: splitByNode(okIds),
      lat201Ms: summarizeLat(okLat),
      lat503Ms: summarizeLat(err503Lat),
      liveProbes: `${probeOk}/${probeSample.length}`,
      peakNode1: { fc: snap.node1.firecracker, memUsedMiB: snap.node1.memUsedMiB, memAvailMiB: snap.node1.memAvailMiB, load1: snap.node1.load1, oom: snap.node1.oomHits },
      peakNode2: { fc: snap.node2.firecracker, memUsedMiB: snap.node2.memUsedMiB, memAvailMiB: snap.node2.memAvailMiB, load1: snap.node2.load1, oom: snap.node2.oomHits },
      cleanup,
      postClean: post.clean,
      sampleOtherErrors: otherErrors.slice(0, 5),
    }
    rows.push(row)
    console.log(
      `[burst N=${n}] 201=${row.created201} 503=${row.backpressure503} wall=${wallSec}s throughput=${row.createsPerSec}/s ` +
        `p50=${row.lat201Ms.p50}ms p95=${row.lat201Ms.p95}ms split=${JSON.stringify(row.splitByNode)} ` +
        `probes=${row.liveProbes} clean=${row.postClean} (${cleanup.wallSec}s)`,
    )
  }
  return { levels, rows }
}

// =========================================================================
// STAGE 2 + 3: 200-VM Dual-Gateway Data-Plane + 64-Way Lifecycle Ops
// =========================================================================
async function runDataPlaneAndOpsStage(doDataPlane, doOps) {
  console.log('\n=== STAGE 2/3: 200-VM Dual-Gateway Data-Plane & 64-Way Lifecycle Ops ===')
  const poolSize = Number(process.env.DP_POOL_SIZE || 200)
  const tCreate0 = performance.now()
  const created = []
  await runPool(Array.from({ length: poolSize }), 32, async () => {
    const r = await rawReq(
      `${CTRL_LB}/v2/sandboxes`,
      'POST',
      {
        templateID: 'python',
        timeout: 900,
        egress: { mode: 'deny', credentialRoutes: ['mockstatic'] },
      },
      burstAgent,
      120_000,
    )
    if (r.status === 201) {
      const id = JSON.parse(r.text).sandboxID
      created.push(id)
    }
  })
  const createWallSec = Number(((performance.now() - tCreate0) / 1000).toFixed(2))
  assert(created.length === poolSize, `Expected ${poolSize} VMs for dataplane pool, got ${created.length}`)
  const poolSplit = splitByNode(created)
  console.log(`[pool ready] ${created.length} python VMs in ${createWallSec}s split=${JSON.stringify(poolSplit)}`)

  // Connect handles
  const handles = await runPool(created, 32, (id) => client.Sandbox.connect(id))
  const out = { poolSize: created.length, createWallSec, poolSplit }

  try {
    if (doDataPlane) {
      // 2a. commands.run scaling through dual gateways (:19441)
      const execLevels = [64, 128, 256, 400, 600]
      out.execBench = []
      for (const conc of execLevels) {
        const totalOps = Math.max(conc, 256)
        const lat = []
        let ok = 0
        let fail = 0
        const t0 = performance.now()
        await runPool(Array.from({ length: totalOps }, (_, i) => i), conc, async (i) => {
          const s = handles[i % handles.length]
          const op0 = performance.now()
          try {
            const r = await s.commands.run('echo ok')
            if (r.exitCode === 0 && r.stdout.trim() === 'ok') {
              ok++
              lat.push(performance.now() - op0)
            } else {
              fail++
            }
          } catch {
            fail++
          }
        })
        const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
        const row = {
          concurrency: conc,
          totalOps,
          ok,
          fail,
          wallSec,
          opsPerSec: wallSec > 0 ? Number((ok / wallSec).toFixed(1)) : 0,
          latMs: summarizeLat(lat),
        }
        out.execBench.push(row)
        console.log(`[dp exec conc=${conc}] ok=${ok}/${totalOps} ${row.opsPerSec} ops/s p50=${row.latMs.p50}ms p95=${row.latMs.p95}ms p99=${row.latMs.p99}ms`)
      }

      // 2b. 64 KiB file write + read + SHA-256 verify round trips
      const payload64k = crypto.randomBytes(64 * 1024)
      const expectedSha = crypto.createHash('sha256').update(payload64k).digest('hex')
      const fileLevels = [64, 128, 200, 400]
      out.file64kBench = []
      for (const conc of fileLevels) {
        const totalOps = Math.max(conc, 200)
        const lat = []
        let ok = 0
        let fail = 0
        const t0 = performance.now()
        await runPool(Array.from({ length: totalOps }, (_, i) => i), conc, async (i) => {
          const s = handles[i % handles.length]
          const p = `/tmp/dp_${conc}_${i}.bin`
          const op0 = performance.now()
          try {
            await s.files.write(p, payload64k)
            const got = await s.files.read(p, { format: 'bytes' })
            const sha = crypto.createHash('sha256').update(Buffer.from(got)).digest('hex')
            if (sha === expectedSha) {
              ok++
              lat.push(performance.now() - op0)
            } else {
              fail++
            }
          } catch {
            fail++
          }
        })
        const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
        const row = {
          concurrency: conc,
          totalOps,
          ok,
          fail,
          wallSec,
          opsPerSec: wallSec > 0 ? Number((ok / wallSec).toFixed(1)) : 0,
          latMs: summarizeLat(lat),
        }
        out.file64kBench.push(row)
        console.log(`[dp file64k conc=${conc}] ok=${ok}/${totalOps} ${row.opsPerSec} rt/s p50=${row.latMs.p50}ms p95=${row.latMs.p95}ms`)
      }

      // 2c. Brokered HTTPS (64-way and 128-way across 2 workers -> proves 2x broker concurrency!)
      const brokerLevels = [64, 128]
      out.brokerHttpsBench = []
      // Pick balanced subset across node-1 and node-2
      const n1H = handles.filter((h) => labelNode(h.sandboxId) === 'node-1')
      const n2H = handles.filter((h) => labelNode(h.sandboxId) === 'node-2')
      const interleaved = []
      for (let i = 0; i < Math.max(n1H.length, n2H.length); i++) {
        if (i < n1H.length) interleaved.push(n1H[i])
        if (i < n2H.length) interleaved.push(n2H[i])
      }
      for (const conc of brokerLevels) {
        const subset = interleaved.slice(0, conc)
        const lat = []
        let ok = 0
        let fail = 0
        let failSamples = []
        const t0 = performance.now()
        await runPool(subset, conc, async (s) => {
          const op0 = performance.now()
          try {
            const r = await s.commands.run(
              `python3 -c "import urllib.request,ssl,os; req=urllib.request.Request('https://static.mock.test/echo', headers={'Authorization':'Bearer '+os.environ['MOCK_STATIC_KEY']}); body=urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=10).read().decode(); assert '${STATIC_SECRET}' in body; print('BROKER_OK')"`,
            )
            if (r.exitCode === 0 && r.stdout.includes('BROKER_OK')) {
              ok++
              lat.push(performance.now() - op0)
            } else {
              fail++
              if (failSamples.length < 3) failSamples.push(`${s.sandboxId}: ${r.stderr.slice(0, 120)}`)
            }
          } catch (e) {
            fail++
            if (failSamples.length < 3) failSamples.push(`${s.sandboxId}: ${e.message}`)
          }
        })
        const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
        const row = {
          concurrency: conc,
          split: splitByNode(subset.map((h) => h.sandboxId)),
          ok,
          fail,
          wallSec,
          opsPerSec: wallSec > 0 ? Number((ok / wallSec).toFixed(1)) : 0,
          latMs: summarizeLat(lat),
          failSamples,
        }
        out.brokerHttpsBench.push(row)
        console.log(`[dp broker HTTPS conc=${conc}] ok=${ok}/${conc} split=${JSON.stringify(row.split)} ${row.opsPerSec} ops/s p50=${row.latMs.p50}ms p95=${row.latMs.p95}ms`)
      }
      out.clusterAtDataPlanePeak = await sampleCluster(false)
    }

    if (doOps) {
      // 3. 64-way Pause -> Resume -> Exec -> Dynamic updateNetwork across BOTH workers
      const opsCount = 64
      const n1H = handles.filter((h) => labelNode(h.sandboxId) === 'node-1')
      const n2H = handles.filter((h) => labelNode(h.sandboxId) === 'node-2')
      const opsSubset = [...n1H.slice(0, 32), ...n2H.slice(0, 32)]
      const opsSplit = splitByNode(opsSubset.map((h) => h.sandboxId))

      // Write marker file before pause
      await runPool(opsSubset, 32, (s, idx) => s.files.write('/tmp/ops_marker.txt', `marker-${idx}`))

      // 64-way pause
      const pauseLat = []
      let pauseOk = 0
      const tP0 = performance.now()
      await runPool(opsSubset, opsCount, async (s) => {
        const op0 = performance.now()
        try {
          await s.betaPause()
          pauseOk++
          pauseLat.push(performance.now() - op0)
        } catch {}
      })
      const pauseWallSec = Number(((performance.now() - tP0) / 1000).toFixed(2))

      // 64-way resume (same ID)
      const resumeLat = []
      let resumeOk = 0
      const tR0 = performance.now()
      await runPool(opsSubset, opsCount, async (s) => {
        const op0 = performance.now()
        try {
          await client.Sandbox.connect(s.sandboxId)
          const r = await s.commands.run('cat /tmp/ops_marker.txt')
          if (r.exitCode === 0 && r.stdout.startsWith('marker-')) {
            resumeOk++
            resumeLat.push(performance.now() - op0)
          }
        } catch {}
      })
      const resumeWallSec = Number(((performance.now() - tR0) / 1000).toFixed(2))

      // 64-way updateNetwork with shared PG16 secret
      const secName = `scale_dyn_${Date.now()}`
      const secVal = `cg_scale_dyn_${crypto.randomBytes(8).toString('hex')}`
      await client.Secret.create(secName, secVal)
      const netLat = []
      let netOk = 0
      const tN0 = performance.now()
      await runPool(opsSubset, opsCount, async (s) => {
        const op0 = performance.now()
        try {
          await s.updateNetwork({
            allowPublicTraffic: false,
            allowOut: ['dyn.mock.test'],
            rules: {
              'dyn.mock.test': [{ transform: { headers: { 'X-Scale-Dyn': Secret.fill(secName) } } }],
            },
          })
          netOk++
          netLat.push(performance.now() - op0)
        } catch {}
      })
      const netWallSec = Number(((performance.now() - tN0) / 1000).toFixed(2))

      // Spot-check 8 VMs (4 node-1 + 4 node-2) actually inject secVal to dyn.mock.test
      const verifySubset = [...opsSubset.slice(0, 4), ...opsSubset.slice(-4)]
      let netVerifyOk = 0
      await runPool(verifySubset, 8, async (s) => {
        try {
          const r = await s.commands.run(
            `python3 -c "import urllib.request,ssl; body=urllib.request.urlopen('https://dyn.mock.test/echo', context=ssl.create_default_context(), timeout=5).read().decode(); assert '${secVal}' in body; print('DYN_OK')"`,
          )
          if (r.exitCode === 0 && r.stdout.includes('DYN_OK')) netVerifyOk++
        } catch {}
      })
      try {
        await client.Secret.destroy(secName)
      } catch {}

      out.ops64 = {
        count: opsSubset.length,
        split: opsSplit,
        pause: { ok: pauseOk, wallSec: pauseWallSec, opsPerSec: Number((pauseOk / pauseWallSec).toFixed(2)), latMs: summarizeLat(pauseLat) },
        resumeAndVerify: { ok: resumeOk, wallSec: resumeWallSec, opsPerSec: Number((resumeOk / resumeWallSec).toFixed(2)), latMs: summarizeLat(resumeLat) },
        updateNetwork: { ok: netOk, wallSec: netWallSec, opsPerSec: Number((netOk / netWallSec).toFixed(2)), latMs: summarizeLat(netLat), brokerVerify: `${netVerifyOk}/${verifySubset.length}` },
      }
      console.log(
        `[ops64] pause=${pauseOk}/${opsSubset.length} (${pauseWallSec}s p50=${out.ops64.pause.latMs.p50}ms) ` +
          `resume=${resumeOk}/${opsSubset.length} (${resumeWallSec}s p50=${out.ops64.resumeAndVerify.latMs.p50}ms) ` +
          `updateNet=${netOk}/${opsSubset.length} (${netWallSec}s p50=${out.ops64.updateNetwork.latMs.p50}ms verify=${netVerifyOk}/${verifySubset.length})`,
      )
    }
  } finally {
    out.cleanup = await deleteBatch(created, 64)
    out.postClean = (await waitZeroWorkers(60)).clean
  }
  return out
}

// =========================================================================
// STAGE 4: 2-Worker Active Working-Set Density Ceiling (32 MiB Dirty RAM/VM)
// =========================================================================
async function runActiveDensityStage() {
  console.log('\n=== STAGE 4: 2-Worker Active Working-Set Density Ceiling (32 MiB dirty RAM / VM) ===')
  const dirtyMiB = Number(process.env.ACTIVE_DIRTY_MIB || 32)
  const maxTarget = Number(process.env.ACTIVE_MAX || 2000)
  const waveSize = Number(process.env.ACTIVE_WAVE || 100)
  const conc = Number(process.env.ACTIVE_CONC || 32)
  const liveIds = []
  const waves = []
  let stopReason = 'max_target'

  const dirtyScript =
    `python3 -c "import time; b=bytearray(${dirtyMiB}*1024*1024); b[::4096]=b'\\\\x5a'*(len(b)//4096); open('/tmp/dirty_ok','w').write('1'); time.sleep(3600)" >/dev/null 2>&1 & ` +
    `for i in $(seq 1 80); do [ -f /tmp/dirty_ok ] && echo DIRTY_READY && exit 0; sleep 0.05; done; exit 1`

  try {
    let waveIdx = 0
    while (liveIds.length < maxTarget) {
      waveIdx++
      const batchN = Math.min(waveSize, maxTarget - liveIds.length)
      const t0 = performance.now()
      let ok = 0
      let bp503 = 0
      let dirtyFail = 0
      let otherFail = 0
      const batchIds = []
      await runPool(Array.from({ length: batchN }), conc, async () => {
        const r = await rawReq(`${CTRL_LB}/v2/sandboxes`, 'POST', { templateID: 'python', timeout: 3600 }, burstAgent, 120_000)
        if (r.status === 201) {
          const id = JSON.parse(r.text).sandboxID
          liveIds.push(id)
          batchIds.push(id)
          try {
            const s = await client.Sandbox.connect(id)
            const dr = await s.commands.run(dirtyScript)
            if (dr.exitCode === 0 && dr.stdout.includes('DIRTY_READY')) {
              ok++
            } else {
              dirtyFail++
            }
          } catch {
            dirtyFail++
          }
        } else if (r.status === 503) {
          bp503++
        } else {
          otherFail++
        }
      })
      const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
      const snap = await sampleCluster(false)
      const wRow = {
        wave: waveIdx,
        requested: batchN,
        createdAndDirtied: ok,
        backpressure503: bp503,
        dirtyFail,
        otherFail,
        totalLive: liveIds.length,
        split: splitByNode(liveIds),
        wallSec,
        node1: { fc: snap.node1.firecracker, memUsedMiB: snap.node1.memUsedMiB, memAvailMiB: snap.node1.memAvailMiB, load1: snap.node1.load1, oom: snap.node1.oomHits },
        node2: { fc: snap.node2.firecracker, memUsedMiB: snap.node2.memUsedMiB, memAvailMiB: snap.node2.memAvailMiB, load1: snap.node2.load1, oom: snap.node2.oomHits },
      }
      waves.push(wRow)
      console.log(
        `[active wave ${waveIdx}] total=${liveIds.length} (split=${JSON.stringify(wRow.split)}) +${ok} 503=${bp503} ` +
          `n1_avail=${snap.node1.memAvailMiB}MiB n2_avail=${snap.node2.memAvailMiB}MiB oom=${snap.totalOOMHits} (${wallSec}s)`,
      )
      if (snap.totalOOMHits > 0) {
        stopReason = 'oom_detected'
        break
      }
      if (bp503 > 0 && ok === 0) {
        stopReason = 'cluster_503_headroom_ceiling'
        break
      }
      if (bp503 >= Math.ceil(batchN * 0.8)) {
        // Do one final small top-up wave of 32 to find exact ceiling, then stop
        if (batchN <= 32) {
          stopReason = 'cluster_503_headroom_ceiling'
          break
        }
      }
    }

    // Peak probes + PSS breakdown + Sandbox.list timing
    const peakCluster = await sampleCluster(true)
    const tList0 = performance.now()
    const listed = await client.Sandbox.list()
    const listMs = Number((performance.now() - tList0).toFixed(1))

    // Probe 64 VMs (32 from node-1, 32 from node-2)
    const n1Ids = liveIds.filter((id) => labelNode(id) === 'node-1')
    const n2Ids = liveIds.filter((id) => labelNode(id) === 'node-2')
    const sampleIds = []
    for (const arr of [n1Ids, n2Ids]) {
      const k = Math.min(32, arr.length)
      for (let i = 0; i < k; i++) sampleIds.push(arr[Math.floor((i * arr.length) / k)])
    }
    const probeLat = []
    let probeOk = 0
    await runPool(sampleIds, 32, async (id) => {
      const op0 = performance.now()
      try {
        const s = await client.Sandbox.connect(id)
        const r = await s.commands.run('test -f /tmp/dirty_ok && pgrep -f bytearray >/dev/null && echo ALIVE_DIRTY')
        if (r.exitCode === 0 && r.stdout.includes('ALIVE_DIRTY')) {
          probeOk++
          probeLat.push(performance.now() - op0)
        }
      } catch {}
    })

    const cleanup = await deleteBatch(liveIds, 64)
    const post = await waitZeroWorkers(120)

    const result = {
      dirtyMiBPerVM: dirtyMiB,
      peakLiveVMs: liveIds.length,
      peakSplit: splitByNode(liveIds),
      stopReason,
      listCount: listed.length,
      listMs,
      peakProbes: { ok: probeOk, total: sampleIds.length, latMs: summarizeLat(probeLat) },
      peakCluster,
      cleanup,
      postClean: post.clean,
      waves,
    }
    console.log(
      `[ACTIVE PEAK] live=${result.peakLiveVMs} split=${JSON.stringify(result.peakSplit)} stop=${stopReason} ` +
        `probes=${probeOk}/${sampleIds.length} list=${listed.length} (${listMs}ms) oom=${peakCluster.totalOOMHits} ` +
        `cleanup=${cleanup.wallSec}s postClean=${post.clean}`,
    )
    return result
  } catch (err) {
    await deleteBatch(liveIds, 64)
    throw err
  }
}

// =========================================================================
// STAGE 5: 2-Worker Idle / Light High-Density Ceiling (Target: 3,000-4,000 VMs!)
// =========================================================================
async function runIdleDensityStage() {
  console.log('\n=== STAGE 5: 2-Worker Idle/Light High-Density Ceiling (Target: 3,000-4,000 VMs) ===')
  const maxTarget = Number(process.env.IDLE_MAX || 4500)
  const waveSize = Number(process.env.IDLE_WAVE || 200)
  const conc = Number(process.env.IDLE_CONC || 32)
  const liveIds = []
  const waves = []
  let stopReason = 'max_target'

  try {
    let waveIdx = 0
    let consecutiveFullBackpressure = 0
    while (liveIds.length < maxTarget) {
      waveIdx++
      const batchN = Math.min(waveSize, maxTarget - liveIds.length)
      const t0 = performance.now()
      let ok = 0
      let bp503 = 0
      let otherFail = 0
      const otherSamples = []
      const okLat = []
      await runPool(Array.from({ length: batchN }), conc, async () => {
        const r = await rawReq(`${CTRL_LB}/v2/sandboxes`, 'POST', { templateID: 'base', timeout: 3600 }, burstAgent, 120_000)
        if (r.status === 201) {
          ok++
          okLat.push(r.ms)
          liveIds.push(JSON.parse(r.text).sandboxID)
        } else if (r.status === 503) {
          bp503++
        } else {
          otherFail++
          if (otherSamples.length < 3) otherSamples.push({ status: r.status, err: r.error, body: r.text.slice(0, 100) })
        }
      })
      const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
      const withPSS = liveIds.length % 1000 < batchN
      const snap = await sampleCluster(withPSS)
      const wRow = {
        wave: waveIdx,
        requested: batchN,
        created: ok,
        backpressure503: bp503,
        otherFail,
        otherSamples,
        totalLive: liveIds.length,
        split: splitByNode(liveIds),
        wallSec,
        createsPerSec: wallSec > 0 ? Number((ok / wallSec).toFixed(2)) : 0,
        lat201Ms: summarizeLat(okLat),
        node1: { fc: snap.node1.firecracker, memUsedMiB: snap.node1.memUsedMiB, memAvailMiB: snap.node1.memAvailMiB, load1: snap.node1.load1, cellglenRssMiB: snap.node1.cellglenRssMiB, oom: snap.node1.oomHits },
        node2: { fc: snap.node2.firecracker, memUsedMiB: snap.node2.memUsedMiB, memAvailMiB: snap.node2.memAvailMiB, load1: snap.node2.load1, cellglenRssMiB: snap.node2.cellglenRssMiB, oom: snap.node2.oomHits },
      }
      if (withPSS) {
        wRow.node1.pss = snap.node1.pss
        wRow.node2.pss = snap.node2.pss
      }
      waves.push(wRow)
      console.log(
        `[idle wave ${waveIdx}] total=${liveIds.length} (split=${JSON.stringify(wRow.split)}) +${ok} 503=${bp503} other=${otherFail} ` +
          `${wRow.createsPerSec}/s n1_avail=${snap.node1.memAvailMiB}MiB n2_avail=${snap.node2.memAvailMiB}MiB ` +
          `load=${snap.node1.load1}/${snap.node2.load1} oom=${snap.totalOOMHits} (${wallSec}s)`,
      )
      if (snap.totalOOMHits > 0) {
        stopReason = 'oom_detected'
        break
      }
      if (otherFail >= Math.ceil(batchN * 0.25)) {
        stopReason = `unexpected_errors_${otherFail}`
        break
      }
      if (ok === 0 && bp503 > 0) {
        consecutiveFullBackpressure++
        if (consecutiveFullBackpressure >= 1) {
          stopReason = 'cluster_503_headroom_ceiling'
          break
        }
      } else {
        consecutiveFullBackpressure = 0
      }
    }

    // Peak PSS + Sandbox.list + 100-way live gateway exec probes across BOTH workers
    const peakCluster = await sampleCluster(true)
    const listed = await listAllSandboxes()
    const listMs = listed.listMs

    const n1Ids = liveIds.filter((id) => labelNode(id) === 'node-1')
    const n2Ids = liveIds.filter((id) => labelNode(id) === 'node-2')
    const probeIds = []
    for (const arr of [n1Ids, n2Ids]) {
      const k = Math.min(50, arr.length)
      for (let i = 0; i < k; i++) probeIds.push(arr[Math.floor((i * arr.length) / k)])
    }
    const probeLat = []
    let probeOk = 0
    let probeFail = 0
    await runPool(probeIds, 50, async (id) => {
      const op0 = performance.now()
      try {
        const s = await client.Sandbox.connect(id)
        const r = await s.commands.run('echo ok')
        if (r.exitCode === 0 && r.stdout.trim() === 'ok') {
          probeOk++
          probeLat.push(performance.now() - op0)
        } else {
          probeFail++
        }
      } catch {
        probeFail++
      }
    })

    console.log(
      `[IDLE PEAK REACHED] live=${liveIds.length} split=${JSON.stringify(splitByNode(liveIds))} stop=${stopReason} ` +
        `list=${listed.count} (${listMs}ms) probes=${probeOk}/${probeIds.length} (p50=${summarizeLat(probeLat).p50}ms p95=${summarizeLat(probeLat).p95}ms) ` +
        `n1=${peakCluster.node1.firecracker}fc/${peakCluster.node1.memUsedMiB}MiB used (${peakCluster.node1.memAvailMiB}MiB avail) ` +
        `n2=${peakCluster.node2.firecracker}fc/${peakCluster.node2.memUsedMiB}MiB used (${peakCluster.node2.memAvailMiB}MiB avail) oom=${peakCluster.totalOOMHits}`,
    )

    // Full teardown (16-way bounded concurrency to avoid nf_tables commit_mutex convoy!)
    const cleanup = await deleteBatch(liveIds, 16)
    const post = await waitZeroWorkers(180)
    console.log(
      `[IDLE CLEANUP] deleted=${cleanup.ok}/${cleanup.requested} fail=${cleanup.fail} in ${cleanup.wallSec}s (${cleanup.deletesPerSec}/s) ` +
        `postClean=${post.clean} n1(fc=${post.node1.firecracker},netns=${post.node1.netns},cgv=${post.node1.cgv},vmnat=${post.node1.vmnat}) ` +
        `n2(fc=${post.node2.firecracker},netns=${post.node2.netns},cgv=${post.node2.cgv},vmnat=${post.node2.vmnat})`,
    )

    return {
      peakLiveVMs: liveIds.length,
      peakSplit: splitByNode(liveIds),
      stopReason,
      listCount: listed.count,
      listMs,
      peakProbes: { ok: probeOk, fail: probeFail, total: probeIds.length, latMs: summarizeLat(probeLat) },
      peakCluster,
      cleanup,
      postClean: post.clean,
      postNode1: post.node1,
      postNode2: post.node2,
      waves,
    }
  } catch (err) {
    await deleteBatch(liveIds, 64)
    throw err
  }
}

async function main() {
  const report = loadOrInitReport()
  await ensureTagMap()
  report.routeTagToNode = routeTagToNode

  if (selectedStages.has('burst')) {
    report.stages.burst = await runBurstStage()
    saveReport(report)
  }
  if (selectedStages.has('dataplane') || selectedStages.has('ops')) {
    const dpOps = await runDataPlaneAndOpsStage(selectedStages.has('dataplane'), selectedStages.has('ops'))
    if (selectedStages.has('dataplane')) report.stages.dataplane = dpOps
    if (selectedStages.has('ops')) report.stages.ops = dpOps.ops64
    saveReport(report)
  }
  if (selectedStages.has('active')) {
    report.stages.active = await runActiveDensityStage()
    saveReport(report)
  }
  if (selectedStages.has('idle')) {
    report.stages.idle = await runIdleDensityStage()
    saveReport(report)
  }

  saveReport(report)
  console.log(`\nSaved 2-worker scaling report to ${OUT_PATH}`)
}

main().catch((err) => {
  console.error('BENCH FATAL:', err)
  process.exit(1)
})
