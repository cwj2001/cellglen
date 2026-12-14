import assert from 'node:assert/strict'
import fs from 'node:fs'
import https from 'node:https'
import { execFileSync } from 'node:child_process'
import { performance } from 'node:perf_hooks'
import { E2B, Secret } from '../sdk/node_modules/e2b/dist/index.mjs'

const apiUrl = process.env.CELLGLEN_API_URL
const apiKey = process.env.CELLGLEN_API_KEY
const caPath = process.env.NODE_EXTRA_CA_CERTS
const sshTarget = process.env.BENCH_SSH_TARGET || process.env.SOAK_SSH_TARGET || ''
const deployDir = process.env.BENCH_DEPLOY_DIR || process.env.SOAK_DEPLOY_DIR || '/var/lib/cellglen'
const localReadyzUrl = process.env.BENCH_LOCAL_READYZ_URL || 'https://127.0.0.1:18443/readyz'
const outPath = process.env.BENCH_OUT_PATH || '/tmp/cellglen-extreme-bench.json'
const onlyArg = (process.argv.find((a) => a.startsWith('--only=')) || '').slice('--only='.length)

const caPem = fs.readFileSync(caPath, 'utf8')
const parsedUrl = new URL(apiUrl)
const burstAgent = new https.Agent({
  keepAlive: false,
  maxSockets: 2048,
  ca: caPem,
})

const client = new E2B({ apiUrl, sandboxUrl: apiUrl, apiKey, retries: 0, httpVersion: '1.1' })
const apiOpts = { apiUrl, apiKey, httpVersion: '1.1' }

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

function getHeaderCI(headers, name) {
  const target = name.toLowerCase()
  for (const [k, v] of Object.entries(headers || {})) {
    if (k.toLowerCase() === target) return Array.isArray(v) ? v[0] : v
  }
  return undefined
}

function ssh(cmd, timeoutMs = 180_000) {
  return execFileSync('ssh', [sshTarget, 'bash -s'], { input: cmd, encoding: 'utf8', timeout: timeoutMs })
}

function hostMetrics(withPSS = false) {
  const pssBlock = withPSS ? `
sudo python3 - <<'PY'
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
PY` : ''

  const out = ssh(`
PID=$(cat ${deployDir}/controller.pid 2>/dev/null || pgrep -f 'cellglen serve' | head -n1)
MEM=$(free -m | awk '/Mem:/{printf "%d %d", $3, $7}')
LOAD1=$(awk '{print $1}' /proc/loadavg)
RSS_KB=$(ps -p "$PID" -o rss= 2>/dev/null | tr -d ' ' || echo 0)
NLWP=$(ps -p "$PID" -o nlwp= 2>/dev/null | tr -d ' ' || echo 0)
FDS=$(ls /proc/$PID/fd 2>/dev/null | wc -l || echo 0)
FC=$(pgrep -xc firecracker || true)
VH=$(pgrep -xc vmm-helper || true)
NETNS=$(ip netns list 2>/dev/null | wc -l || echo 0)
CGV=$(ip -o link show 2>/dev/null | grep -c ' cgv' || true)
NFT_CHAINS=$(sudo nft list table inet cellglen_vmm 2>/dev/null | grep -c 'chain ' || true)
VMNAT=$(sudo nft list set inet cellglen_vmm vmnat_ifaces 2>/dev/null | grep -oE 'cgv[0-9]+' | wc -l || true)
DMESG_ERR=$(dmesg -T -l err,crit,alert,emerg 2>/dev/null | grep -v 'arp_cache: neighbor table overflow' | grep -c "$(date '+%b %e')" || true)
ARP_NOW=$(ip -4 neigh show 2>/dev/null | wc -l || echo 0)
READYZ=$(curl -fsS --max-time 3 --cacert ${deployDir}/tls/ca.crt ${localReadyzUrl} 2>/dev/null || echo '{"ready":false}')
WARN_CNT=$(grep -vc '"level":"INFO"' ${deployDir}/controller.log 2>/dev/null || true)
echo "BASIC=$MEM $LOAD1 $RSS_KB $NLWP $FDS $FC $VH $NETNS $CGV $NFT_CHAINS $VMNAT $DMESG_ERR $ARP_NOW $WARN_CNT"
echo "READYZ=$READYZ"
${pssBlock}
`)
  const m = {}
  for (const line of out.split('\n')) {
    if (line.startsWith('BASIC=')) {
      const p = line.slice(6).trim().split(/\s+/)
      m.ramUsedMiB = Number(p[0])
      m.ramAvailMiB = Number(p[1])
      m.load1 = Number(p[2])
      m.ctrlRssMiB = Number((Number(p[3]) / 1024).toFixed(1))
      m.ctrlThreads = Number(p[4])
      m.ctrlFds = Number(p[5])
      m.fc = Number(p[6])
      m.vmmHelper = Number(p[7])
      m.netns = Number(p[8])
      m.cgv = Number(p[9])
      m.nftChains = Number(p[10])
      m.vmnatElems = Number(p[11])
      m.dmesgErr = Number(p[12])
      m.arpEntries = Number(p[13])
      m.ctrlWarnCount = Number(p[14])
    } else if (line.startsWith('READYZ=')) {
      try { m.readyz = JSON.parse(line.slice(7)) } catch { m.readyz = line.slice(7) }
    } else if (line.startsWith('PSS_JSON=')) {
      try { m.pss = JSON.parse(line.slice(9)) } catch {}
    }
  }
  return m
}

function rawHttpsRequest(method, path, bodyObj, timeoutMs = 180_000) {
  return new Promise((resolve) => {
    const t0 = performance.now()
    const payload = bodyObj ? JSON.stringify(bodyObj) : null
    const headers = {
      'X-API-KEY': apiKey,
      'Connection': 'close',
    }
    if (payload) {
      headers['Content-Type'] = 'application/json'
      headers['Content-Length'] = Buffer.byteLength(payload)
    }
    const req = https.request(
      {
        hostname: parsedUrl.hostname,
        port: Number(parsedUrl.port || 443),
        path,
        method,
        headers,
        agent: burstAgent,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = []
        res.on('data', (d) => chunks.push(d))
        res.on('end', () => {
          const ms = performance.now() - t0
          const text = Buffer.concat(chunks).toString('utf8')
          resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, ms, text, errCode: null })
        })
      }
    )
    req.on('timeout', () => {
      req.destroy(Object.assign(new Error('client_timeout'), { code: 'CLIENT_TIMEOUT' }))
    })
    req.on('error', (err) => {
      const ms = performance.now() - t0
      resolve({ ok: false, status: 0, ms, text: err.message, errCode: err.code || err.message })
    })
    if (payload) req.write(payload)
    req.end()
  })
}

async function listAllSandboxIDs() {
  const ids = []
  const pag = client.Sandbox.list({ limit: 100 })
  while (pag.hasNext) {
    const items = await pag.nextItems()
    for (const it of items) ids.push(it.sandboxId)
  }
  return ids
}

async function drainAllAndVerifyZero(knownIds = [], label = 'drain') {
  const t0 = performance.now()
  const listed = await listAllSandboxIDs().catch(() => [])
  const idSet = new Set([...knownIds, ...listed])
  const all = [...idSet]
  for (let i = 0; i < all.length; i += 48) {
    await Promise.allSettled(
      all.slice(i, i + 48).map((id) => rawHttpsRequest('DELETE', `/sandboxes/${encodeURIComponent(id)}`, null, 60_000))
    )
  }
  // Wait for server and host to drain cleanly to fc=0, netns=0, vmnat=0 (up to 120s)
  let host = hostMetrics(false)
  const deadline = Date.now() + 120_000
  while ((host.fc > 0 || host.netns > 0 || host.vmnatElems > 0) && Date.now() < deadline) {
    // Re-check if any late-finishing creates materialized after our initial list
    const stray = await listAllSandboxIDs().catch(() => [])
    if (stray.length > 0) {
      await Promise.allSettled(stray.map((id) => rawHttpsRequest('DELETE', `/sandboxes/${encodeURIComponent(id)}`, null, 30_000)))
    }
    await sleep(2000)
    host = hostMetrics(false)
  }
  const drainSec = Number(((performance.now() - t0) / 1000).toFixed(1))
  console.log(`[DRAIN:${label}] deleted=${all.length} drainSec=${drainSec}s fc=${host.fc} netns=${host.netns} cgv=${host.cgv} vmnat=${host.vmnatElems} ram_used=${host.ramUsedMiB}MiB ctrl_fds=${host.ctrlFds}`)
  return { deletedCount: all.length, drainSec, host }
}

async function probeExecSample(ids, sampleN = 20) {
  const picked = ids.slice(0, sampleN)
  const lats = []
  let ok = 0
  let errs = 0
  const t0 = performance.now()
  await Promise.all(
    picked.map(async (id) => {
      const s0 = performance.now()
      try {
        const sbx = await client.Sandbox.connect(id, { timeoutMs: 180_000 })
        const r = await sbx.commands.run('echo ok', { timeoutMs: 20_000 })
        if (r.stdout.trim() === 'ok') {
          ok++
          lats.push(performance.now() - s0)
        } else {
          errs++
        }
      } catch {
        errs++
      }
    })
  )
  return {
    sampled: picked.length,
    ok,
    errs,
    wallMs: Number((performance.now() - t0).toFixed(1)),
    latMs: summarizeLat(lats),
  }
}

async function touchGuestMemory(sbx, mb) {
  const r = await sbx.commands.run(
    `dd if=/dev/urandom of=/tmp/seed bs=1M count=1 2>/dev/null && rm -f /tmp/mempad && i=0; while [ $i -lt ${mb} ]; do cat /tmp/seed >> /tmp/mempad; i=$((i+1)); done && rm -f /tmp/seed && cat /tmp/mempad >/dev/null && stat -c %s /tmp/mempad`,
    { timeoutMs: 60_000 }
  )
  return Number(r.stdout.trim()) >= mb * 1024 * 1024
}

function loadOrInitReport() {
  try {
    return JSON.parse(fs.readFileSync(outPath, 'utf8'))
  } catch {
    return {
      meta: {
        startedAt: new Date().toISOString(),
        host: sshTarget,
        spec: '16 vCPU / 31.8 GiB RAM / Swap=0',
        commit: '9721fcc4',
      },
      bench1: null,
      bench2: null,
      bench3: null,
    }
  }
}

function saveReport(rep) {
  rep.meta.updatedAt = new Date().toISOString()
  fs.writeFileSync(outPath, JSON.stringify(rep, null, 2))
}

// =========================================================================
// BENCH 1: Extreme Burst Create Concurrency (16 -> 1000 Stampede) + Lifecycle Bursts
// =========================================================================
async function runBench1(rep) {
  console.log('\n================ BENCH 1: EXTREME BURST CONCURRENCY & STAMPEDE ================')
  await drainAllAndVerifyZero([], 'bench1-pre')
  const tiers = [16, 32, 64, 128, 256, 512, 800, 1000]
  const createTiers = []

  for (const c of tiers) {
    const before = hostMetrics(false)
    console.log(`\n[BENCH1_CREATE C=${c}] Firing ${c} simultaneous POST /v2/sandboxes...`)
    const t0 = performance.now()
    const results = await Promise.all(
      Array.from({ length: c }, () => rawHttpsRequest('POST', '/v2/sandboxes', { templateID: 'base', timeout: 300 }, 180_000))
    )
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
    const atPeak = hostMetrics(false)

    const statusCounts = {}
    const netErrors = {}
    const okLats = []
    const rejectLats = []
    const createdIds = []
    const sampleErrMsgs = []

    for (const r of results) {
      if (r.status > 0) {
        statusCounts[r.status] = (statusCounts[r.status] || 0) + 1
      } else {
        netErrors[r.errCode || 'unknown'] = (netErrors[r.errCode || 'unknown'] || 0) + 1
      }
      if (r.status === 201) {
        okLats.push(r.ms)
        try {
          const j = JSON.parse(r.text)
          if (j.sandboxID) createdIds.push(j.sandboxID)
        } catch {}
      } else {
        rejectLats.push(r.ms)
        if (sampleErrMsgs.length < 5) {
          sampleErrMsgs.push({ status: r.status, errCode: r.errCode, body: (r.text || '').slice(0, 160) })
        }
      }
    }

    const ok201 = statusCounts[201] || 0
    const http503 = statusCounts[503] || 0
    const http429 = statusCounts[429] || 0
    const http502 = statusCounts[502] || 0
    const http500 = statusCounts[500] || 0
    const throughput = wallSec > 0 ? Number((ok201 / wallSec).toFixed(2)) : 0

    // Verify admitted sandboxes are actually healthy & executable!
    const probe = createdIds.length > 0 ? await probeExecSample(createdIds, Math.min(20, createdIds.length)) : null

    // Drain cleanly and verify zero leak + post-stampede self-healing
    const drain = await drainAllAndVerifyZero(createdIds, `C=${c}`)
    let postHealOk = true
    if (c >= 256) {
      const healRes = await rawHttpsRequest('POST', '/v2/sandboxes', { templateID: 'base', timeout: 60 }, 30_000)
      if (healRes.status === 201) {
        const sid = JSON.parse(healRes.text).sandboxID
        const p = await probeExecSample([sid], 1)
        postHealOk = p.ok === 1
        await rawHttpsRequest('DELETE', `/sandboxes/${encodeURIComponent(sid)}`, null, 30_000)
        await sleep(1000)
      } else {
        postHealOk = false
      }
    }

    const row = {
      concurrency: c,
      wallSec,
      throughputVMsPerSec: throughput,
      ok201,
      http503,
      http429,
      http502,
      http500,
      statusCounts,
      netErrors,
      okLatMs: summarizeLat(okLats),
      rejectLatMs: summarizeLat(rejectLats),
      sampleErrMsgs,
      probeAfterBurst: probe,
      hostBefore: before,
      hostAtPeak: atPeak,
      drainSec: drain.drainSec,
      hostAfterDrain: drain.host,
      postHealOk,
    }
    createTiers.push(row)
    console.log(
      `[BENCH1_CREATE C=${c}] ok201=${ok201} 503=${http503} 429=${http429} 502=${http502} 500=${http500} netErr=${Object.keys(netErrors).length} wall=${wallSec}s rps=${throughput}/s okP50=${row.okLatMs.p50}ms okP95=${row.okLatMs.p95}ms probe=${probe ? `${probe.ok}/${probe.sampled}` : 'n/a'} postHeal=${postHealOk} peakRAM=${atPeak.ramUsedMiB}MiB avail=${atPeak.ramAvailMiB}MiB dmesg=${atPeak.dmesgErr} warnDelta=${atPeak.ctrlWarnCount - before.ctrlWarnCount}`
    )
    rep.bench1 = { createTiers, lifecycleBursts: rep.bench1?.lifecycleBursts || {} }
    saveReport(rep)
    await sleep(3000)
  }

  // Lifecycle Burst 1: 64-way Concurrent Fork from single Snapshot
  console.log('\n[BENCH1_FORK64] Creating seed sandbox + snapshot, then 64 concurrent forks...')
  const seed = await client.Sandbox.create('base', { timeoutMs: 300_000, retries: 0 })
  await seed.files.write('/tmp/fork-marker.txt', 'cellglen-fork-64')
  const snapRes = await rawHttpsRequest('POST', `/sandboxes/${encodeURIComponent(seed.sandboxId)}/snapshots`, {}, 60_000)
  assert.equal(snapRes.status, 201, `snapshot create failed: ${snapRes.status} ${snapRes.text}`)
  const sj = JSON.parse(snapRes.text)
  const snapId = sj.snapshotID || sj.id
  await seed.kill()

  const tFork = performance.now()
  const forkLats = []
  const forkIds = []
  let forkErrs = 0
  await Promise.all(
    Array.from({ length: 64 }, async () => {
      const s0 = performance.now()
      const r = await rawHttpsRequest('POST', '/v2/sandboxes', { templateID: snapId, timeout: 180 }, 180_000)
      if (r.status === 201) {
        forkLats.push(performance.now() - s0)
        forkIds.push(JSON.parse(r.text).sandboxID)
      } else {
        forkErrs++
      }
    })
  )
  const forkWallSec = Number(((performance.now() - tFork) / 1000).toFixed(2))
  const forkProbe = await probeExecSample(forkIds, 16)
  await drainAllAndVerifyZero(forkIds, 'fork64')
  await rawHttpsRequest('DELETE', `/v1/snapshots/${encodeURIComponent(snapId)}`, null, 30_000)
  const fork64 = {
    concurrency: 64,
    ok: forkIds.length,
    errs: forkErrs,
    wallSec: forkWallSec,
    throughputPerSec: Number((forkIds.length / forkWallSec).toFixed(2)),
    latMs: summarizeLat(forkLats),
    probe: forkProbe,
  }
  console.log(`[BENCH1_FORK64] ok=${fork64.ok}/64 wall=${forkWallSec}s rps=${fork64.throughputPerSec}/s P50=${fork64.latMs.p50}ms P95=${fork64.latMs.p95}ms probe=${forkProbe.ok}/${forkProbe.sampled}`)

  // Lifecycle Burst 2: 64-way Concurrent Pause + 64-way Concurrent Resume
  console.log('\n[BENCH1_PAUSE_RESUME64] Spinning up 64 sandboxes, then 64-way pause & 64-way resume...')
  const prPool = []
  for (let i = 0; i < 64; i += 16) {
    const batch = await Promise.all(
      Array.from({ length: 16 }, () => client.Sandbox.create('base', { timeoutMs: 300_000, retries: 0 }))
    )
    prPool.push(...batch)
  }
  const tPause = performance.now()
  const pauseLats = []
  let pauseErrs = 0
  await Promise.all(
    prPool.map(async (sbx) => {
      const s0 = performance.now()
      try {
        await sbx.betaPause()
        pauseLats.push(performance.now() - s0)
      } catch {
        pauseErrs++
      }
    })
  )
  const pauseWallSec = Number(((performance.now() - tPause) / 1000).toFixed(2))

  const tRes = performance.now()
  const resumeLats = []
  let resumeErrs = 0
  await Promise.all(
    prPool.map(async (sbx) => {
      const s0 = performance.now()
      try {
        await client.Sandbox.connect(sbx.sandboxId, { timeoutMs: 300_000 })
        resumeLats.push(performance.now() - s0)
      } catch {
        resumeErrs++
      }
    })
  )
  const resumeWallSec = Number(((performance.now() - tRes) / 1000).toFixed(2))
  const prProbe = await probeExecSample(prPool.map((s) => s.sandboxId), 16)
  await drainAllAndVerifyZero(prPool.map((s) => s.sandboxId), 'pause-resume64')
  const pauseResume64 = {
    concurrency: 64,
    pause: { ok: pauseLats.length, errs: pauseErrs, wallSec: pauseWallSec, opsPerSec: Number((pauseLats.length / pauseWallSec).toFixed(2)), latMs: summarizeLat(pauseLats) },
    resume: { ok: resumeLats.length, errs: resumeErrs, wallSec: resumeWallSec, opsPerSec: Number((resumeLats.length / resumeWallSec).toFixed(2)), latMs: summarizeLat(resumeLats) },
    probeAfterResume: prProbe,
  }
  console.log(`[BENCH1_PAUSE_RESUME64] pause=${pauseLats.length}/64 (${pauseWallSec}s P95=${pauseResume64.pause.latMs.p95}ms) resume=${resumeLats.length}/64 (${resumeWallSec}s P95=${pauseResume64.resume.latMs.p95}ms) probe=${prProbe.ok}/${prProbe.sampled}`)

  // Lifecycle Burst 3: 64-way Concurrent Dynamic Broker updateNetwork (Verifies 578ea17f DropConnections Fix!)
  console.log('\n[BENCH1_UPDATENET64] Verifying 578ea17f fix with 64-way concurrent broker updateNetwork...')
  const warnBeforeUpd = hostMetrics(false).ctrlWarnCount
  const secA = 'bench_updn_a'
  const secB = 'bench_updn_b'
  await Secret.destroy(secA, apiOpts).catch(() => {})
  await Secret.destroy(secB, apiOpts).catch(() => {})
  await Secret.create(secA, 'tok_before_578ea17f', apiOpts)
  await Secret.create(secB, 'tok_after_578ea17f', apiOpts)

  const updPool = []
  for (let i = 0; i < 64; i += 16) {
    const batch = await Promise.all(
      Array.from({ length: 16 }, () =>
        client.Sandbox.create('base', {
          timeoutMs: 300_000,
          retries: 0,
          allowInternetAccess: true,
          network: {
            allowOut: ['*.mock.test'],
            rules: { '*.mock.test': [{ transform: { headers: { 'X-Bench-Token': `Key ${Secret.fill(secA)}` } } }] },
          },
        })
      )
    )
    updPool.push(...batch)
  }

  // Run 3 rounds of 64-way concurrent updateNetwork = 192 concurrent broker re-policies!
  const updLats = []
  let updErrs = 0
  const tUpd = performance.now()
  for (let round = 0; round < 3; round++) {
    const targetSec = round % 2 === 0 ? secB : secA
    await Promise.all(
      updPool.map(async (sbx) => {
        const s0 = performance.now()
        try {
          await sbx.updateNetwork({
            allowOut: ['*.mock.test'],
            rules: { '*.mock.test': [{ transform: { headers: { 'X-Bench-Token': `Key ${Secret.fill(targetSec)}` } } }] },
          })
          updLats.push(performance.now() - s0)
        } catch (e) {
          updErrs++
          console.error('[BENCH1_UPDATENET64_ERR]', e.message || e)
        }
      })
    )
  }
  const updWallSec = Number(((performance.now() - tUpd) / 1000).toFixed(2))
  // Verify actual post-update header injection across 16 sandboxes (last round used secB -> tok_after_578ea17f)
  let verifyOk = 0
  await Promise.all(
    updPool.slice(0, 16).map(async (sbx, idx) => {
      try {
        const r = await sbx.commands.run(`curl -fsS --max-time 10 https://sub-${String(idx + 1).padStart(3, '0')}.mock.test/echo`, { timeoutMs: 20_000 })
        const j = JSON.parse(r.stdout)
        if (getHeaderCI(j.headers, 'x-bench-token') === 'Key tok_after_578ea17f') verifyOk++
      } catch {}
    })
  )
  const warnAfterUpd = hostMetrics(false).ctrlWarnCount
  await drainAllAndVerifyZero(updPool.map((s) => s.sandboxId), 'updatenet64')
  await Secret.destroy(secA, apiOpts).catch(() => {})
  await Secret.destroy(secB, apiOpts).catch(() => {})

  const updateNet64 = {
    concurrency: 64,
    rounds: 3,
    totalOps: 192,
    ok: updLats.length,
    errs: updErrs,
    wallSec: updWallSec,
    opsPerSec: Number((updLats.length / updWallSec).toFixed(2)),
    latMs: summarizeLat(updLats),
    postUpdateBrokerVerify: `${verifyOk}/16`,
    controllerWarnDelta: warnAfterUpd - warnBeforeUpd,
  }
  console.log(`[BENCH1_UPDATENET64] ok=${updateNet64.ok}/192 errs=${updErrs} wall=${updWallSec}s P50=${updateNet64.latMs.p50}ms P95=${updateNet64.latMs.p95}ms verify=${verifyOk}/16 ctrlWarnDelta=${updateNet64.controllerWarnDelta}`)

  rep.bench1 = { createTiers, lifecycleBursts: { fork64, pauseResume64, updateNet64 } }
  saveReport(rep)
}

// =========================================================================
// BENCH 2: Extreme Data-Plane Concurrency (100-VM Pool: exec / file / broker)
// =========================================================================
async function runBench2(rep) {
  console.log('\n================ BENCH 2: EXTREME DATA-PLANE CONCURRENCY ================')
  await drainAllAndVerifyZero([], 'bench2-pre')

  const secName = 'bench2_broker_sec'
  const secVal = 'bench2_token_xyz_998877'
  await Secret.destroy(secName, apiOpts).catch(() => {})
  await Secret.create(secName, secVal, apiOpts)

  console.log('[BENCH2] Spinning up 100 broker-enabled sandboxes...')
  const pool = []
  for (let i = 0; i < 100; i += 16) {
    const n = Math.min(16, 100 - i)
    const batch = await Promise.all(
      Array.from({ length: n }, () =>
        client.Sandbox.create('base', {
          timeoutMs: 600_000,
          retries: 0,
          allowInternetAccess: true,
          network: {
            allowOut: ['*.mock.test'],
            rules: { '*.mock.test': [{ transform: { headers: { 'X-Bench2-Key': `Bearer ${Secret.fill(secName)}` } } }] },
          },
        })
      )
    )
    pool.push(...batch)
  }
  console.log(`[BENCH2] Pool ready: ${pool.length} sandboxes.`)

  // 2A: commands.run at C = 50, 100, 200, 400
  const execResults = []
  for (const c of [50, 100, 200, 400]) {
    const lats = []
    let errs = 0
    const t0 = performance.now()
    await Promise.all(
      Array.from({ length: c }, async (_, idx) => {
        const sbx = pool[idx % pool.length]
        const s0 = performance.now()
        try {
          const r = await sbx.commands.run('echo ok', { timeoutMs: 30_000 })
          if (r.stdout.trim() === 'ok') lats.push(performance.now() - s0)
          else errs++
        } catch {
          errs++
        }
      })
    )
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
    const host = hostMetrics(false)
    const row = { concurrency: c, ok: lats.length, errs, wallSec, opsPerSec: Number((lats.length / wallSec).toFixed(1)), latMs: summarizeLat(lats), ctrlRssMiB: host.ctrlRssMiB, ctrlFds: host.ctrlFds, load1: host.load1 }
    execResults.push(row)
    console.log(`[BENCH2_EXEC C=${c}] ok=${row.ok}/${c} wall=${wallSec}s ops/s=${row.opsPerSec} P50=${row.latMs.p50}ms P95=${row.latMs.p95}ms P99=${row.latMs.p99}ms`)
  }

  // 2B: files.write + files.read (64 KiB) at C = 50, 100, 200
  const payload64k = 'A'.repeat(65536)
  const fileResults = []
  for (const c of [50, 100, 200]) {
    const lats = []
    let errs = 0
    const t0 = performance.now()
    await Promise.all(
      Array.from({ length: c }, async (_, idx) => {
        const sbx = pool[idx % pool.length]
        const path = `/tmp/bench2_${c}_${idx}.bin`
        const s0 = performance.now()
        try {
          await sbx.files.write(path, payload64k)
          const got = await sbx.files.read(path)
          if (got.length === payload64k.length) lats.push(performance.now() - s0)
          else errs++
        } catch {
          errs++
        }
      })
    )
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
    const row = { concurrency: c, payloadBytes: 65536, ok: lats.length, errs, wallSec, roundTripsPerSec: Number((lats.length / wallSec).toFixed(1)), latMs: summarizeLat(lats) }
    fileResults.push(row)
    console.log(`[BENCH2_FILE64K C=${c}] ok=${row.ok}/${c} wall=${wallSec}s rt/s=${row.roundTripsPerSec} P50=${row.latMs.p50}ms P95=${row.latMs.p95}ms P99=${row.latMs.p99}ms`)
  }

  // 2C: Transparent TLS Credential Broker HTTPS injection at C = 32, 64, 128
  const brokerResults = []
  for (const c of [32, 64, 128]) {
    const lats = []
    let errs = 0
    const errSamples = []
    const t0 = performance.now()
    await Promise.all(
      Array.from({ length: c }, async (_, idx) => {
        const sbx = pool[idx % pool.length]
        const sub = `sub-${String((idx % 90) + 1).padStart(3, '0')}.mock.test`
        const s0 = performance.now()
        try {
          const r = await sbx.commands.run(`curl -fsS --max-time 15 https://${sub}/echo`, { timeoutMs: 30_000 })
          const j = JSON.parse(r.stdout)
          if (getHeaderCI(j.headers, 'x-bench2-key') === `Bearer ${secVal}`) {
            lats.push(performance.now() - s0)
          } else {
            errs++
            if (errSamples.length < 5) errSamples.push(`header_mismatch:${JSON.stringify(j.headers)}`)
          }
        } catch (e) {
          errs++
          if (errSamples.length < 5) errSamples.push(String(e?.message || e).slice(0, 180))
        }
      })
    )
    const wallSec = Number(((performance.now() - t0) / 1000).toFixed(2))
    const row = { concurrency: c, ok: lats.length, errs, wallSec, opsPerSec: Number((lats.length / wallSec).toFixed(1)), latMs: summarizeLat(lats), errSamples }
    brokerResults.push(row)
    console.log(`[BENCH2_BROKER C=${c}] ok=${row.ok}/${c} wall=${wallSec}s ops/s=${row.opsPerSec} P50=${row.latMs.p50}ms P95=${row.latMs.p95}ms P99=${row.latMs.p99}ms${errSamples.length ? ' errs=' + JSON.stringify(errSamples.slice(0, 2)) : ''}`)
  }

  const drain = await drainAllAndVerifyZero(pool.map((s) => s.sandboxId), 'bench2')
  await Secret.destroy(secName, apiOpts).catch(() => {})

  rep.bench2 = { poolSize: pool.length, execResults, fileResults, brokerResults, drain }
  saveReport(rep)
}

// =========================================================================
// BENCH 3: Step-Climb Max Stable Sandbox Density (Profile A: Idle/Light + Profile B: 32MiB Active)
// =========================================================================
async function runDensityProfile({ name, stepSize, maxTarget, guestTouchMB, holdMinutes }) {
  console.log(`\n================ BENCH 3 (${name}): step=${stepSize} max=${maxTarget} touch=${guestTouchMB}MiB ================`)
  await drainAllAndVerifyZero([], `bench3-${name}-pre`)

  const live = []
  const steps = []
  let stopReason = 'reached_max_target'
  let maxStableCount = 0

  for (let target = stepSize; target <= maxTarget; target += stepSize) {
    const stepLats = []
    let cap503 = 0
    let transient503 = 0
    let otherErrs = 0
    const errSamples = []
    const tStep = performance.now()
    let waveSize = 16
    let consecutiveAllCapWaves = 0

    while (live.length < target) {
      const waveN = Math.min(waveSize, target - live.length)
      const res = await Promise.allSettled(
        Array.from({ length: waveN }, async () => {
          const s0 = performance.now()
          const sbx = await client.Sandbox.create('base', { timeoutMs: 3600_000, retries: 0 })
          const ms = performance.now() - s0
          if (guestTouchMB > 0) {
            await touchGuestMemory(sbx, guestTouchMB)
          }
          return { sbx, ms }
        })
      )
      let waveOk = 0
      let wave503 = 0
      for (const r of res) {
        if (r.status === 'fulfilled') {
          live.push(r.value.sbx)
          stepLats.push(r.value.ms)
          waveOk++
        } else {
          const msg = String(r.reason?.message || r.reason)
          if (errSamples.length < 5) errSamples.push(msg.slice(0, 160))
          if (/503|capacity|overloaded|headroom|unavailable|memory/i.test(msg)) wave503++
          else otherErrs++
        }
      }
      if (otherErrs >= 4) break
      if (wave503 > 0) {
        // Distinguish transient CPU-busy burst throttling (back off waveSize 16->8->4 and retry)
        // from true persistent capacity/memory ceiling (even waveSize=4 fails 2 waves in a row).
        if (waveSize > 4) {
          transient503 += wave503
          waveSize = Math.max(4, Math.floor(waveSize / 2))
          console.log(`[BENCH3:${name}] Transient 503 (${wave503}/${waveN}) at live=${live.length}; backing off waveSize=${waveSize} and cooling 3s...`)
          await sleep(3000)
          continue
        }
        if (waveOk === 0) {
          consecutiveAllCapWaves++
          cap503 += wave503
          if (consecutiveAllCapWaves >= 2) break
          console.log(`[BENCH3:${name}] Persistent 503 (${wave503}/${waveN}) at live=${live.length}, waveSize=4; re-checking once after 4s...`)
          await sleep(4000)
        } else {
          transient503 += wave503
          consecutiveAllCapWaves = 0
          await sleep(2000)
        }
      } else {
        consecutiveAllCapWaves = 0
      }
    }
    const stepWallSec = Number(((performance.now() - tStep) / 1000).toFixed(1))

    // Sandbox.list latency across full fleet
    const tList = performance.now()
    const listedIds = await listAllSandboxIDs().catch(() => [])
    const listMs = Number((performance.now() - tList).toFixed(1))

    // 50-way random concurrent exec across the full live fleet
    const sampleIndices = []
    for (let k = 0; k < Math.min(50, live.length); k++) {
      sampleIndices.push(Math.floor((k * live.length) / Math.min(50, live.length)))
    }
    const execLats = []
    let execOk = 0
    let execErrs = 0
    await Promise.all(
      sampleIndices.map(async (idx) => {
        const sbx = live[idx]
        const s0 = performance.now()
        try {
          const r = await sbx.commands.run('echo ok', { timeoutMs: 25_000 })
          if (r.stdout.trim() === 'ok') {
            execOk++
            execLats.push(performance.now() - s0)
          } else {
            execErrs++
          }
        } catch {
          execErrs++
        }
      })
    )

    const host = hostMetrics(true)
    const execSummary = summarizeLat(execLats)
    const stepHealthy = cap503 === 0 && otherErrs <= 2 && execErrs === 0 && execSummary.p95 <= 5000 && host.dmesgErr === 0

    const row = {
      target,
      liveCount: live.length,
      stepAdded: stepLats.length,
      stepWallSec,
      stepVMsPerSec: stepWallSec > 0 ? Number((stepLats.length / stepWallSec).toFixed(2)) : 0,
      createLatMs: summarizeLat(stepLats),
      cap503,
      transient503,
      otherErrs,
      errSamples,
      listedCount: listedIds.length,
      listMs,
      exec50: { sampled: sampleIndices.length, ok: execOk, errs: execErrs, latMs: execSummary },
      host,
      healthy: stepHealthy,
    }
    steps.push(row)
    console.log(
      `[BENCH3:${name} live=${live.length}/${target}] added=${stepLats.length} (${stepWallSec}s, ${row.stepVMsPerSec}/s, P95=${row.createLatMs.p95}ms) cap503=${cap503} trans503=${transient503} err=${otherErrs} list=${listedIds.length}(${listMs}ms) exec50=${execOk}/${sampleIndices.length}(P50=${execSummary.p50}ms,P95=${execSummary.p95}ms) RAM=${host.ramUsedMiB}MiB avail=${host.ramAvailMiB}MiB fcPSS=${host.pss?.firecracker?.totalMiB}MiB(${host.pss?.firecracker?.avgMiB}) vhProxy=${host.pss?.vmm_helper_proxy?.totalMiB}MiB vhAudit=${host.pss?.vmm_helper_audit?.totalMiB}MiB dmesg=${host.dmesgErr}${errSamples.length ? ' sampleErr=' + JSON.stringify(errSamples[0]) : ''}`
    )

    if (stepHealthy) {
      maxStableCount = live.length
    }
    if (cap503 > 0) {
      stopReason = `measured_headroom_503_gate_at_${live.length}`
      break
    }
    if (otherErrs >= 4) {
      stopReason = `create_error_at_${live.length}`
      break
    }
    if (execErrs > 0 || execSummary.p95 > 5000) {
      stopReason = `exec_slo_breach_at_${live.length}`
      break
    }
    if (host.ramAvailMiB < 4300) {
      stopReason = `ram_avail_safety_floor_at_${live.length}_avail_${host.ramAvailMiB}MiB`
      break
    }
    // Brief cooldown after exec50 before starting next +100 ramp wave
    await sleep(3000)
  }

  // Steady-state soak hold at peak stable density
  const holdSamples = []
  console.log(`[BENCH3:${name}] Holding ${live.length} VMs steady for ${holdMinutes} min with 30-way periodic probes...`)
  const rounds = holdMinutes * 2
  for (let r = 0; r < rounds; r++) {
    await sleep(30_000)
    const sample = []
    for (let k = 0; k < Math.min(30, live.length); k++) {
      sample.push(live[(r * 31 + k * 7) % live.length])
    }
    const lats = []
    let ok = 0
    let errs = 0
    await Promise.all(
      sample.map(async (sbx) => {
        const s0 = performance.now()
        try {
          const out = await sbx.commands.run('echo ok', { timeoutMs: 25_000 })
          if (out.stdout.trim() === 'ok') { ok++; lats.push(performance.now() - s0) }
          else errs++
        } catch {
          errs++
        }
      })
    )
    const h = hostMetrics(false)
    holdSamples.push({ round: r + 1, ok, errs, latMs: summarizeLat(lats), ramUsedMiB: h.ramUsedMiB, ramAvailMiB: h.ramAvailMiB, fc: h.fc, ctrlRssMiB: h.ctrlRssMiB, ctrlFds: h.ctrlFds, dmesgErr: h.dmesgErr })
    console.log(`[BENCH3:${name}_HOLD ${r + 1}/${rounds}] probe=${ok}/${sample.length} P95=${summarizeLat(lats).p95}ms RAM=${h.ramUsedMiB}MiB avail=${h.ramAvailMiB}MiB fc=${h.fc} dmesg=${h.dmesgErr}`)
  }

  const drain = await drainAllAndVerifyZero(live.map((s) => s.sandboxId), `bench3-${name}`)
  return { name, stepSize, guestTouchMB, maxStableCount, peakLiveCount: live.length, stopReason, steps, holdSamples, drain }
}

async function runBench3(rep) {
  const idleProfile = await runDensityProfile({
    name: 'idle_light',
    stepSize: 100,
    maxTarget: 1000,
    guestTouchMB: 0,
    holdMinutes: 3,
  })
  rep.bench3 = { idleProfile, active32MBProfile: null }
  saveReport(rep)

  const active32MBProfile = await runDensityProfile({
    name: 'active_32mib',
    stepSize: 50,
    maxTarget: 600,
    guestTouchMB: 32,
    holdMinutes: 2,
  })
  rep.bench3 = { idleProfile, active32MBProfile }
  saveReport(rep)
}

async function main() {
  const rep = loadOrInitReport()
  if (!onlyArg || onlyArg === 'bench1') await runBench1(rep)
  if (!onlyArg || onlyArg === 'bench2') await runBench2(rep)
  if (!onlyArg || onlyArg === 'bench3') await runBench3(rep)
  if (onlyArg === 'bench3_idle') {
    const idleProfile = await runDensityProfile({
      name: 'idle_light',
      stepSize: 100,
      maxTarget: 1000,
      guestTouchMB: 0,
      holdMinutes: 3,
    })
    rep.bench3 = { ...(rep.bench3 || {}), idleProfile }
    saveReport(rep)
  }
  console.log('\n[EXTREME_BENCH_COMPLETE]', outPath)
}

main().catch((err) => {
  console.error('[EXTREME_BENCH_FATAL]', err)
  process.exit(1)
})
