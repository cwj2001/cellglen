import { execFileSync } from 'node:child_process'
import { performance } from 'node:perf_hooks'
import { E2B } from '../sdk/node_modules/e2b/dist/index.mjs'

const apiUrl = process.env.CELLGLEN_API_URL
const apiKey = process.env.CELLGLEN_API_KEY
const sshTarget = process.env.BENCH_SSH_TARGET || process.env.SOAK_SSH_TARGET || ''
const deployDir = process.env.BENCH_DEPLOY_DIR || process.env.SOAK_DEPLOY_DIR || '/var/lib/cellglen'
const cellglenBin = process.env.BENCH_CELLGLEN_BIN || '/usr/local/bin/cellglen'
const localReadyzUrl = process.env.BENCH_LOCAL_READYZ_URL || 'https://127.0.0.1:18443/readyz'
const targetVMs = Number(process.env.TARGET_VMS || 300)
const dirtyMB = Number(process.env.DIRTY_MB || 44)
const concurrency = Number(process.env.CONCURRENCY || 16)

const client = new E2B({ apiUrl, sandboxUrl: apiUrl, apiKey, retries: 0, httpVersion: '1.1' })

function ssh(cmd, timeoutMs = 240_000) {
  return execFileSync('ssh', ['-o', 'BatchMode=yes', sshTarget, 'bash -s'], {
    input: cmd,
    encoding: 'utf8',
    timeout: timeoutMs,
  }).trim()
}

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length)
  let next = 0
  async function worker() {
    while (next < items.length) {
      const idx = next++
      results[idx] = await fn(items[idx], idx)
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return results
}

function hostMetrics(label) {
  const out = ssh(`
    echo "FC=$(pgrep -xc firecracker || true)"
    echo "HELPERS=$(pgrep -fc 'vmm-helper (proxy|net-audit)' || true)"
    echo "NETNS=$(sudo ip netns list 2>/dev/null | grep -c '^cgvm-' || true)"
    echo "CGV=$(ip -o link show | grep -c 'cgv' || true)"
    echo "NAT_ELEMS=$(sudo nft list set inet cellglen_vmm vmnat_ifaces 2>/dev/null | grep -o '"cgv[0-9]*"' | wc -l || true)"
    echo "VM_DIRS=$(ls -1 ${deployDir}/home/vms 2>/dev/null | wc -l || true)"
    echo "RAM_AVAIL_MIB=$(awk '/MemAvailable:/ {printf "%.0f", $2/1024}' /proc/meminfo)"
    P=$(cat ${deployDir}/controller.pid 2>/dev/null || true)
    if [ -n "$P" ] && kill -0 "$P" 2>/dev/null; then
      echo "CTRL_FDS=$(ls /proc/$P/fd 2>/dev/null | wc -l || true)"
      echo "CTRL_RSS_MIB=$(awk '/VmRSS:/ {printf "%.1f", $2/1024}' /proc/$P/status 2>/dev/null || true)"
    fi
    python3 - <<'PY'
import sqlite3
c = sqlite3.connect("file:${deployDir}/data/execution/agent.sqlite?mode=ro", uri=True)
print("BINDINGS=" + str(c.execute("SELECT kind, phase, COUNT(*) FROM bindings GROUP BY kind, phase ORDER BY kind, phase").fetchall()))
c.close()
PY
  `)
  console.log(`\n=== ${label} ===\n${out}`)
  return out
}

async function restartAndMeasure(signal) {
  const out = ssh(`set -euo pipefail
P=$(cat ${deployDir}/controller.pid)
T_STOP0=$(date +%s%3N)
kill -${signal} "$P" 2>/dev/null || true
for i in $(seq 1 120); do kill -0 "$P" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$P" 2>/dev/null; then kill -9 "$P" 2>/dev/null || true; sleep 0.2; fi
T_STOP1=$(date +%s%3N)
FC_DURING=$(pgrep -xc firecracker || true)
setsid ${cellglenBin} serve controller -config ${deployDir}/config/sandboxd.json >> ${deployDir}/controller.log 2>&1 </dev/null &
echo $! > ${deployDir}/controller.pid
T_START0=$(date +%s%3N)
for i in $(seq 1 600); do
  if curl -fsS --cacert ${deployDir}/tls/ca.crt ${localReadyzUrl} >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
T_START1=$(date +%s%3N)
READYZ=$(curl -fsS --cacert ${deployDir}/tls/ca.crt ${localReadyzUrl})
echo "STOP_MS=$((T_STOP1 - T_STOP0))"
echo "BOOT_READY_MS=$((T_START1 - T_START0))"
echo "TOTAL_MS=$((T_START1 - T_STOP0))"
echo "FC_DURING=$FC_DURING"
echo "READYZ=$READYZ"
`)
  console.log(`\n=== RESTART (${signal}) ===\n${out}`)
  return out
}

async function probeSampleByIds(ids, count = 30) {
  const step = Math.max(1, Math.floor(ids.length / count))
  const sample = []
  for (let i = 0; i < ids.length && sample.length < count; i += step) {
    sample.push(ids[i])
  }
  let ok = 0
  const lats = []
  await mapLimit(sample, 16, async (id) => {
    const t0 = performance.now()
    const sbx = await client.Sandbox.connect(id, { timeoutMs: 1_800_000 })
    const r = await sbx.commands.run('echo ok', { timeoutMs: 20_000 })
    if (r.stdout.trim() === 'ok') ok++
    lats.push(performance.now() - t0)
  })
  lats.sort((a, b) => a - b)
  const p95 = Math.round(lats[Math.min(lats.length - 1, Math.ceil(0.95 * lats.length) - 1)])
  console.log(`PROBE_SAMPLE: ${ok}/${sample.length} passed, P95=${p95}ms`)
  if (ok !== sample.length) throw new Error(`Probe sample failed: ${ok}/${sample.length}`)
}

async function listAll() {
  const items = []
  const pag = client.Sandbox.list({ limit: 100 })
  while (pag.hasNext) {
    const batch = await pag.nextItems()
    items.push(...batch)
  }
  return items
}

async function main() {
  const skipRamp = process.env.SKIP_RAMP === '1'
  let sandboxIds = []

  if (!skipRamp) {
    console.log(`Starting 300-VM restart recovery benchmark: target=${targetVMs}, dirtyMB=${dirtyMB}, concurrency=${concurrency}`)
    const tRamp0 = performance.now()
    const indices = Array.from({ length: targetVMs }, (_, i) => i)
    let createErrors = 0

    await mapLimit(indices, concurrency, async (i) => {
      const tpl = i % 2 === 0 ? 'base' : 'python'
      try {
        const sbx = await client.Sandbox.create(tpl, { timeoutMs: 1_800_000, retries: 0 })
        await sbx.commands.run(
          `dd if=/dev/urandom of=/tmp/d1 bs=1M count=1 2>/dev/null && i=0; while [ $i -lt ${dirtyMB} ]; do cat /tmp/d1 >> /tmp/dirty; i=$((i+1)); done && rm -f /tmp/d1 && cat /tmp/dirty >/dev/null`,
          { timeoutMs: 45_000 }
        )
        sandboxIds.push(sbx.sandboxId)
      } catch (e) {
        createErrors++
        console.error(`create/dirty err #${i}:`, e.message)
      }
    })

    const rampSec = ((performance.now() - tRamp0) / 1000).toFixed(1)
    console.log(`\nRAMP_DONE: live=${sandboxIds.length}/${targetVMs}, errors=${createErrors}, wall=${rampSec}s`)
    if (sandboxIds.length < targetVMs) throw new Error(`Expected ${targetVMs} live VMs, got ${sandboxIds.length}`)

    hostMetrics('BEFORE SIGTERM (300 LIVE VMS)')
    await probeSampleByIds(sandboxIds, 30)

    // TEST 1: SIGTERM graceful restart
    await restartAndMeasure('TERM')
  }

  const afterTerm = await listAll()
  console.log(`AFTER_SIGTERM_LIST_COUNT=${afterTerm.length}`)
  sandboxIds = afterTerm.map((x) => x.sandboxId)
  hostMetrics('AFTER SIGTERM RECOVERY')
  await probeSampleByIds(sandboxIds, 30)

  // TEST 2: SIGKILL with 8 concurrent in-flight creates
  console.log('\nLaunching 8 concurrent in-flight creates before SIGKILL...')
  const inFlight = Array.from({ length: 8 }, (_, idx) =>
    client.Sandbox.create(idx % 2 === 0 ? 'base' : 'python', { timeoutMs: 1_800_000, retries: 0 })
      .then((s) => ({ ok: true, sbx: s }))
      .catch((e) => ({ ok: false, err: e.message }))
  )
  await new Promise((r) => setTimeout(r, 350))
  await restartAndMeasure('KILL')
  const inFlightRes = await Promise.all(inFlight)
  const extraCreated = inFlightRes.filter((x) => x.ok).map((x) => x.sbx)
  console.log(`INFLIGHT_OUTCOMES: completed=${extraCreated.length}, aborted=${inFlightRes.length - extraCreated.length}`)

  const afterKill = await listAll()
  console.log(`AFTER_SIGKILL_LIST_COUNT=${afterKill.length}`)
  hostMetrics('IMMEDIATELY AFTER SIGKILL RECOVERY')
  await probeSampleByIds(sandboxIds, 30)

  // Wait up to 180s for any abandoned starting records to be reaped by background GC if present
  for (let wait = 0; wait < 36; wait++) {
    const b = ssh(`python3 -c 'import sqlite3; c=sqlite3.connect("file:${deployDir}/data/execution/agent.sqlite?mode=ro",uri=True); print(c.execute("SELECT COUNT(*) FROM bindings WHERE phase IN (\\"starting\\",\\"unknown\\")").fetchone()[0])'`)
    const reaped = ssh(`grep -c "reaped abandoned starting binding" ${deployDir}/controller.log 2>/dev/null || true`)
    console.log(`ABANDONED_CHECK_${wait * 5}s: non_ready_starting_unknown=${b}, reaped_log_hits=${reaped}`)
    if (b === '0') break
    await new Promise((r) => setTimeout(r, 5000))
  }

  // Cleanup ALL sandboxes
  console.log('\nCleaning up all sandboxes...')
  const allLive = await listAll()
  const tDel0 = performance.now()
  await mapLimit(allLive, 16, async (item) => {
    const id = item.sandboxId
    await fetch(`${apiUrl}/sandboxes/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'X-API-Key': apiKey },
    }).catch(() => {})
  })
  const delSec = ((performance.now() - tDel0) / 1000).toFixed(1)
  console.log(`TEARDOWN_DONE: deleted=${allLive.length}, wall=${delSec}s`)
  await new Promise((r) => setTimeout(r, 2000))
  hostMetrics('FINAL ZERO-RESIDUE CHECK')
}

main().catch((e) => {
  console.error('BENCH_FAILED:', e)
  process.exit(1)
})
