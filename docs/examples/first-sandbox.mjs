// Node.js 22+ and the official E2B JavaScript SDK (v2). Run from your client project, not from a guest.
import { E2B, SandboxNotFoundError } from 'e2b'
import { randomUUID } from 'node:crypto'
import { mkdir, lstat, open, readFile, rename } from 'node:fs/promises'

const lifetimeSeconds = 300
const payload = Buffer.from('Hello from CellGlen\n', 'utf8') // Exactly 20 bytes.
const statePath = 'private/run.json'
const resultPath = 'private/result.txt'
const requireFact = value => { if (!value) throw new Error('Guard refused') }
const safeID = value => typeof value === 'string' && /^[A-Za-z0-9._~-]+$/.test(value)

function httpsOrigin(value) {
  const url = new URL(value)
  requireFact(url.protocol === 'https:' && !url.username && !url.password &&
    url.pathname === '/' && !url.search && !url.hash)
  return url.origin
}

try {
  requireFact(process.argv.length === 2 ||
    (process.argv.length === 3 && process.argv[2] === '--cleanup'))
  const cleanupOnly = process.argv[2] === '--cleanup'
  await mkdir('private', { recursive: true, mode: 0o700 })
  const directory = await lstat('private')
  requireFact(directory.isDirectory() && (directory.mode & 0o077) === 0)
  const input = JSON.parse(await readFile('private/client.json', 'utf8'))
  const apiUrl = httpsOrigin(input.apiUrl)
  const sandboxUrl = httpsOrigin(input.sandboxUrl)
  requireFact(typeof input.apiKey === 'string' && input.apiKey.length > 0 &&
    typeof input.templateID === 'string' && input.templateID.length > 0)
  // Tutorial input only: storageMode is NOT an SDK create option.
  const storageMode = input.storageMode === undefined ? 'default' : input.storageMode
  requireFact(storageMode === 'none' || storageMode === 'default')
  const sdk = new E2B({
    apiUrl, sandboxUrl, apiKey: input.apiKey,
    debug: false, retries: 0, requestTimeoutMs: 30_000,
  })

  let state
  if (cleanupOnly) {
    // Never create, reconnect, renew a lifetime, or search a global list here.
    state = JSON.parse(await readFile(statePath, 'utf8'))
    requireFact(state.version === 1 && safeID(state.sandboxID) &&
      typeof state.metadata?.cellglenQuickstartRun === 'string' &&
      state.metadata.cellglenQuickstartRun.length > 0 &&
      state.apiUrl === apiUrl && state.sandboxUrl === sandboxUrl &&
      typeof state.templateID === 'string' &&
      state.requestedLifetimeSeconds === lifetimeSeconds)
  } else {
    state = {
      version: 1,
      metadata: { cellglenQuickstartRun: randomUUID() },
      storageMode, templateID: input.templateID, apiUrl, sandboxUrl,
      requestedLifetimeSeconds: lifetimeSeconds,
      intentRecordedAt: new Date().toISOString(),
      phase: 'create-intent',
    }
    // A rerun stops at wx BEFORE any remote effect, including after a lost reply.
    const intentFile = await open(statePath, 'wx', 0o600)
    try { await intentFile.writeFile(JSON.stringify(state, null, 2) + '\n') }
    finally { await intentFile.close() }
  }
  const guestPath = `/tmp/cellglen-${state.metadata.cellglenQuickstartRun}.txt`

  async function saveState(phase) {
    state.phase = phase
    // A failed update leaves the last complete run.json in place. An incomplete
    // staging file may remain as private evidence; it is never a create guard.
    // No fsync or machine-crash durability guarantee is claimed.
    const stagedPath = `${statePath}.${randomUUID()}.tmp`
    const stagedFile = await open(stagedPath, 'wx', 0o600)
    try { await stagedFile.writeFile(JSON.stringify(state, null, 2) + '\n') }
    finally { await stagedFile.close() }
    await rename(stagedPath, statePath)
  }

  async function checkOwner() {
    const info = await sdk.Sandbox.getInfo(state.sandboxID)
    requireFact(info.sandboxId === state.sandboxID &&
      info.templateId === state.templateID &&
      info.metadata?.cellglenQuickstartRun === state.metadata.cellglenQuickstartRun)
    requireFact(Number.isFinite(info.endAt.getTime()))
    if (!state.originalExpiresAt) {
      state.originalExpiresAt = info.endAt.toISOString()
      await saveState('ownership-confirmed')
    }
  }

  async function removeKnownSandbox() {
    try {
      // Recheck even if work already checked ownership; cleanup uses this too.
      await checkOwner()
    } catch (error) {
      if (!(error instanceof SandboxNotFoundError)) throw error
      console.log(`API absence confirmed: ${state.sandboxID}`)
      await saveState('api-absent')
      return
    }
    const acknowledged = await sdk.Sandbox.kill(state.sandboxID)
    console.log(acknowledged
      ? `Deletion acknowledged: ${state.sandboxID}`
      : `API absence confirmed: ${state.sandboxID}`)
    await saveState(acknowledged ? 'deletion-acknowledged' : 'api-absent')
  }

  if (cleanupOnly) {
    await removeKnownSandbox()
  } else {
    let sandbox
    if (storageMode === 'none') {
      // Existing CellGlen REST extension; exactly one POST, with no retry.
      const response = await fetch(`${apiUrl}/v2/sandboxes`, {
        method: 'POST', redirect: 'error',
        headers: { 'X-API-KEY': input.apiKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          templateID: state.templateID, storageMode: 'none',
          timeout: lifetimeSeconds, metadata: state.metadata,
        }),
        signal: AbortSignal.timeout(30_000),
      })
      requireFact(response.status === 201)
      const created = await response.json()
      requireFact(safeID(created.sandboxID))
      state.sandboxID = created.sandboxID
      await saveState('sandbox-known')
      await checkOwner()
      // No timeoutMs here: connect must not extend/change the original lifetime.
      sandbox = await sdk.Sandbox.connect(state.sandboxID)
    } else {
      // Omitting storage selectors preserves the operator's default binding.
      sandbox = await sdk.Sandbox.create(state.templateID, {
        timeoutMs: lifetimeSeconds * 1000, metadata: state.metadata, retries: 0,
      })
      requireFact(safeID(sandbox.sandboxId))
      state.sandboxID = sandbox.sandboxId
      await saveState('sandbox-known')
      await checkOwner()
    }
    requireFact(sandbox.sandboxId === state.sandboxID)
    console.log(`Sandbox created: ${state.sandboxID}`)

    const command = await sandbox.commands.run("printf 'CellGlen command OK\\n'; id -u", {
      timeoutMs: 30_000, requestTimeoutMs: 30_000,
    })
    requireFact(command.exitCode === 0 && command.stderr === '' &&
      command.stdout === 'CellGlen command OK\n1000\n')
    console.log(command.stdout.slice(0, -1))
    await saveState('command-complete')
    await sandbox.files.write(guestPath, payload, { requestTimeoutMs: 30_000 })
    const readback = Buffer.from(await sandbox.files.read(guestPath, {
      format: 'bytes', requestTimeoutMs: 30_000,
    }))
    requireFact(readback.equals(payload)) // Full bytes, including the final LF.
    await saveState('guest-bytes-matched')
    // wx refuses an existing result rather than overwriting unrelated output.
    const result = await open(resultPath, 'wx', 0o600)
    try { await result.writeFile(readback) } finally { await result.close() }
    requireFact((await readFile(resultPath)).equals(payload))
    await saveState('result-saved')
    console.log(`Result saved: ${resultPath}`)
    await removeKnownSandbox()
  }
} catch {
  // SDK/API errors may contain credentials, capabilities, or guest output.
  console.error('Run stopped safely. Keep private/run.json and any private/result.txt; use the recovery guide before another create. --cleanup only acts on a saved, owned sandbox ID.')
  process.exitCode = 1
}
