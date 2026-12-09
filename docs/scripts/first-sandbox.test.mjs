// Protocol/client regressions, not a VM or deployment qualification.
// Every invocation imports the installed e2b package; no SDK/fetch injection.
import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:https'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { mkdtemp, mkdir, readFile, writeFile, chmod, stat, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const execute = promisify(execFile)
const example = fileURLToPath(new URL('../examples/first-sandbox.mjs', import.meta.url))
const expectedFile = Buffer.from('Hello from CellGlen\n')
const sandboxID = 'sabcdefg-aaaaaaaaaaaaaaaaaaaaaaaaaa'
const apiKey = 'fixture-private-deployment-key'
const token = 'fixture-private-envd-capability'
let certificateRoot, certificate, key, caPath

before(async () => {
  certificateRoot = await mkdtemp(path.join(tmpdir(), 'cellglen-client-ca-'))
  caPath = path.join(certificateRoot, 'ca.pem')
  const keyPath = path.join(certificateRoot, 'key.pem')
  // Existing openssl is the sole external test prerequisite; no install/service.
  await execute('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', caPath, '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-days', '1'])
  await chmod(keyPath, 0o600)
  certificate = await readFile(caPath)
  key = await readFile(keyPath)
})
after(async () => {
  if (certificateRoot) await rm(certificateRoot, { recursive: true, force: true })
})

// One owned HTTPS listener and one sandbox per case. File reads come from the
// stored upload bytes; the mismatch fault mutates them, not an SDK return value.
async function fixture(t, options = {}) {
  const root = await mkdtemp(path.join(tmpdir(), 'cellglen-first-sandbox-'))
  await mkdir(path.join(root, 'private'), { mode: 0o700 })
  const effects = { creates: 0, connects: 0, commands: 0, deletes: 0, reads: 0, info: 0 }
  const files = new Map()
  const errors = []
  let instance
  let guestPath
  let beforeDeletion
  let origin
  const runState = async () => JSON.parse(await readFile(path.join(root, 'private/run.json'), 'utf8'))
  const json = (res, status, body) => {
    res.writeHead(status, { 'Content-Type': 'application/json', Connection: 'close' })
    res.end(JSON.stringify(body))
  }
  const creation = () => ({
    clientID: 'fixture-cluster', sandboxID, templateID: 'fixture-template',
    envdVersion: '0.10.0-rotation.local', envdAccessToken: token,
  })
  const server = createServer({ key, cert: certificate }, async (req, res) => {
    try {
      const url = new URL(req.url, origin)
      const chunks = []
      for await (const chunk of req) chunks.push(chunk)
      const body = Buffer.concat(chunks)
      const isData = url.pathname === '/files' || url.pathname === '/process.Process/Start'
      if (isData) {
        assert.equal(req.headers['e2b-sandbox-id'], sandboxID)
        assert.equal(req.headers['e2b-sandbox-port'], '49983')
        assert.equal(req.headers['x-access-token'], token)
      } else {
        assert.equal(req.headers['x-api-key'], apiKey)
      }
      if (req.method === 'POST' && url.pathname === '/v2/sandboxes') {
        const request = JSON.parse(body)
        // Check the actual pre-effect record, not source text or SDK wiring.
        const intent = await runState()
        assert.equal(intent.phase, 'create-intent')
        assert.equal(intent.sandboxID, undefined)
        assert.deepEqual(request.metadata, intent.metadata)
        assert.equal(request.templateID, 'fixture-template')
        assert.equal(request.timeout, 300)
        assert.equal(request.storageMode, options.storageMode === 'none' ? 'none' : undefined)
        assert.equal(request.storageBindingID, undefined)
        assert.equal(request.autoPause, undefined)
        assert.equal(request.autoResume, undefined)
        assert.equal(request.network, undefined)
        assert.equal(JSON.stringify(intent).includes(apiKey), false)
        effects.creates++
        assert.equal(instance, undefined, 'a second create must never be accepted')
        const startedAt = new Date()
        instance = {
          ...creation(), metadata: request.metadata, state: 'running',
          cpuCount: 1, memoryMB: 128, startedAt: startedAt.toISOString(),
          endAt: new Date(startedAt.getTime() + request.timeout * 1000).toISOString(),
        }
        guestPath = `/tmp/cellglen-${request.metadata.cellglenQuickstartRun}.txt`
        if (options.dropCreateReply) {
          req.socket.destroy() // Accepted, but no response reaches the consumer.
          return
        }
        json(res, 201, creation())
        return
      }
      if (!instance || instance.state === 'deleted') {
        json(res, 404, { code: 404, message: 'Sandbox not found' })
        return
      }
      if (req.method === 'GET' && url.pathname === `/sandboxes/${sandboxID}`) {
        effects.info++
        if (options.failInfo) {
          json(res, 500, { code: 500, message: `${apiKey} ${token} private raw failure` })
          return
        }
        const metadata = options.wrongOwnerAt === effects.info
          ? { cellglenQuickstartRun: 'different-owner' } : instance.metadata
        json(res, 200, { ...instance, metadata })
        return
      }
      if (req.method === 'POST' && url.pathname === `/v2/sandboxes/${sandboxID}/connect`) {
        assert.deepEqual(JSON.parse(body), {}, 'connect must not renew timeout')
        assert.equal((await runState()).sandboxID, sandboxID)
        effects.connects++
        json(res, 200, creation())
        return
      }
      if (req.method === 'POST' && url.pathname === '/process.Process/Start') {
        // Official E2B v2 uses Connect JSON server-streaming: flag byte + BE uint32.
        assert.match(req.headers['content-type'], /^application\/connect\+json/)
        assert.equal(body[0], 0)
        assert.equal(body.readUInt32BE(1), body.length - 5)
        const request = JSON.parse(body.subarray(5))
        assert.equal(request.process.cmd, '/bin/bash')
        assert.deepEqual(request.process.args, ['-l', '-c', "printf 'CellGlen command OK\\n'; id -u"])
        effects.commands++
        const frame = (value, flags = 0) => {
          const data = Buffer.from(JSON.stringify(value))
          const header = Buffer.alloc(5)
          header[0] = flags
          header.writeUInt32BE(data.length, 1)
          return Buffer.concat([header, data])
        }
        res.writeHead(200, { 'Content-Type': 'application/connect+json', Connection: 'close' })
        // Literal workload result, including a split stdout event, decoded by SDK.
        res.end(Buffer.concat([
          frame({ event: { start: { pid: 1701 } } }),
          frame({ event: { data: { stdout: Buffer.from('CellGlen command ').toString('base64') } } }),
          frame({ event: { data: { stdout: Buffer.from('OK\n1000\n').toString('base64') } } }),
          frame({ event: { end: { exitCode: 0, exited: true, status: 'exited' } } }),
          frame({}, 2), // Connect EndStreamResponse, not a process event.
        ]))
        return
      }
      if (req.method === 'POST' && url.pathname === '/files') {
        assert.equal(url.searchParams.get('path'), guestPath)
        const multipart = new Request(origin + req.url, {
          method: 'POST', headers: { 'Content-Type': req.headers['content-type'] }, body,
        })
        const form = await multipart.formData()
        const upload = form.get('file')
        assert.ok(upload && typeof upload.arrayBuffer === 'function')
        const bytes = Buffer.from(await upload.arrayBuffer())
        assert.deepEqual(bytes, expectedFile)
        files.set(guestPath, options.mismatchedBytes ? Buffer.from(options.mismatchedBytes) : bytes)
        json(res, 200, [{ name: path.basename(guestPath), path: guestPath, type: 'file', size: bytes.length }])
        return
      }
      if (req.method === 'GET' && url.pathname === '/files') {
        assert.equal(url.searchParams.get('path'), guestPath)
        assert.ok(files.has(guestPath))
        effects.reads++
        const bytes = files.get(guestPath)
        res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': bytes.length, Connection: 'close' })
        res.end(bytes)
        return
      }
      if (req.method === 'DELETE' && url.pathname === `/sandboxes/${sandboxID}`) {
        effects.deletes++
        if (!options.explicitCleanup) {
          // The unique host output must already exist with all 20 bytes.
          assert.deepEqual(await readFile(path.join(root, 'private/result.txt')), expectedFile)
          assert.equal((await runState()).phase, 'result-saved')
        }
        if (options.failStateAfterDelete) {
          beforeDeletion = await readFile(path.join(root, 'private/run.json'))
          await chmod(path.join(root, 'private'), 0o500)
        }
        instance.state = 'deleted'
        if (options.dropDeleteReply) {
          req.socket.destroy()
          return
        }
        res.writeHead(204, { Connection: 'close' })
        res.end()
        return
      }
      assert.fail(`Unexpected fixture route: ${req.method} ${url.pathname}`)
    } catch (error) {
      errors.push(error)
      if (!res.headersSent) json(res, 500, { code: 500, message: `${apiKey} ${token} private raw failure` })
      else res.destroy()
    }
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const address = server.address()
  assert.equal(address.address, '127.0.0.1')
  origin = `https://127.0.0.1:${address.port}`
  const config = { apiUrl: origin, sandboxUrl: origin, apiKey, templateID: 'fixture-template' }
  if (options.storageMode !== undefined) config.storageMode = options.storageMode
  const configPath = path.join(root, 'private/client.json')
  await writeFile(configPath, JSON.stringify(config), { mode: 0o600 })
  t.after(async () => {
    server.closeAllConnections()
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
    await chmod(path.join(root, 'private'), 0o700)
    await rm(root, { recursive: true, force: true })
    assert.deepEqual(errors, [], 'the real SDK must satisfy the HTTPS protocol fixture')
  })
  return {
    root, config, configPath, effects, files, runState,
    instance: () => instance,
    guestPath: () => guestPath,
    beforeDeletion: () => beforeDeletion,
    run: async (...args) => {
      const env = {
        ...process.env, NODE_EXTRA_CA_CERTS: caPath,
        HTTP_PROXY: '', HTTPS_PROXY: '', ALL_PROXY: '',
        http_proxy: '', https_proxy: '', all_proxy: '', NO_PROXY: '*', no_proxy: '*',
      }
      delete env.NODE_TLS_REJECT_UNAUTHORIZED
      delete env.NODE_OPTIONS
      let result
      try {
        result = { ...await execute(process.execPath, [example, ...args], { cwd: root, env, timeout: 20_000 }), code: 0 }
      } catch (error) {
        assert.equal(error.killed, false, 'the finite client must exit without a child timeout')
        assert.equal(typeof error.code, 'number')
        result = { stdout: error.stdout, stderr: error.stderr, code: error.code }
      }
      assert.doesNotMatch(result.stdout + result.stderr, new RegExp(`${apiKey}|${token}|private raw failure`))
      return result
    },
  }
}

for (const storageMode of [undefined, 'default', 'none']) {
  test(`exports exact bytes before acknowledged deletion (${storageMode ?? 'omitted default'})`, async t => {
    const f = await fixture(t, { storageMode })
    const result = await f.run()
    assert.equal(result.code, 0)
    assert.equal(result.stderr, '')
    assert.equal(result.stdout, `Sandbox created: ${sandboxID}\nCellGlen command OK\n1000\nResult saved: private/result.txt\nDeletion acknowledged: ${sandboxID}\n`)
    assert.deepEqual(await readFile(path.join(f.root, 'private/result.txt')), expectedFile)
    assert.equal((await stat(path.join(f.root, 'private/result.txt'))).mode & 0o777, 0o600)
    assert.equal((await stat(path.join(f.root, 'private/run.json'))).mode & 0o777, 0o600)
    const state = await f.runState()
    assert.equal(state.phase, 'deletion-acknowledged')
    assert.equal(state.sandboxID, sandboxID)
    assert.equal(state.storageMode, storageMode ?? 'default')
    assert.equal(state.requestedLifetimeSeconds, 300)
    assert.equal(state.originalExpiresAt, f.instance().endAt)
    assert.equal(state.metadata.cellglenQuickstartRun, f.instance().metadata.cellglenQuickstartRun)
    assert.deepEqual(f.files.get(f.guestPath()), expectedFile)
    assert.equal(f.guestPath(), `/tmp/cellglen-${state.metadata.cellglenQuickstartRun}.txt`)
    assert.equal(JSON.stringify(state).includes(token), false)
    assert.equal(JSON.stringify(state).includes(apiKey), false)
    assert.deepEqual(f.effects, { creates: 1, connects: storageMode === 'none' ? 1 : 0, commands: 1, deletes: 1, reads: 1, info: 2 })
    assert.equal(f.instance().state, 'deleted')
    const rerun = await f.run()
    assert.notEqual(rerun.code, 0)
    assert.equal(f.effects.creates, 1)
    const cleanup = await f.run('--cleanup')
    assert.equal(cleanup.code, 0)
    assert.equal(cleanup.stdout, `API absence confirmed: ${sandboxID}\n`)
    assert.equal(f.effects.creates, 1)
    assert.equal(f.effects.deletes, 1)
    assert.equal((await f.runState()).originalExpiresAt, state.originalExpiresAt)
  })
}

for (const storageMode of ['default', 'none']) {
  test(`lost create reply retains original intent and rerun cannot create (${storageMode})`, async t => {
    const f = await fixture(t, { storageMode, dropCreateReply: true })
    const first = await f.run()
    assert.notEqual(first.code, 0)
    assert.equal(first.stdout, '')
    const retained = await readFile(path.join(f.root, 'private/run.json'))
    const state = JSON.parse(retained)
    assert.equal(state.phase, 'create-intent')
    assert.equal(state.sandboxID, undefined)
    assert.equal(state.requestedLifetimeSeconds, 300)
    assert.equal(state.metadata.cellglenQuickstartRun, f.instance().metadata.cellglenQuickstartRun)
    assert.equal(f.instance().state, 'running')
    assert.equal((await f.run()).code, 1)
    assert.equal((await f.run('--cleanup')).code, 1)
    assert.deepEqual(await readFile(path.join(f.root, 'private/run.json')), retained)
    assert.deepEqual(f.effects, { creates: 1, connects: 0, commands: 0, deletes: 0, reads: 0, info: 0 })
  })
}

for (const mismatchedBytes of ['Hello from CellGlen', 'Hello from CellGlen\n\n', 'Hello from Cellglen\n']) {
  test(`mismatched guest bytes retain sandbox and never claim an exported result (${JSON.stringify(mismatchedBytes)})`, async t => {
    const f = await fixture(t, { storageMode: 'none', mismatchedBytes })
    const result = await f.run()
    assert.equal(result.code, 1)
    assert.doesNotMatch(result.stdout, /Result saved|Deletion acknowledged|verified/i)
    await assert.rejects(readFile(path.join(f.root, 'private/result.txt')), { code: 'ENOENT' })
    assert.deepEqual(f.files.get(f.guestPath()), Buffer.from(mismatchedBytes))
    assert.equal(f.instance().state, 'running')
    assert.equal(f.effects.deletes, 0)
    const state = await f.runState()
    assert.equal(state.sandboxID, sandboxID)
    assert.equal(state.phase, 'command-complete')
    assert.equal(state.originalExpiresAt, f.instance().endAt)
  })
}

test('existing host output is not overwritten and unique guest evidence is retained', async t => {
  const f = await fixture(t)
  const prior = Buffer.from('Unrelated application result\n')
  await writeFile(path.join(f.root, 'private/result.txt'), prior, { mode: 0o600 })
  const result = await f.run()
  assert.equal(result.code, 1)
  assert.doesNotMatch(result.stdout, /Result saved|Deletion acknowledged/)
  assert.deepEqual(await readFile(path.join(f.root, 'private/result.txt')), prior)
  assert.deepEqual(f.files.get(f.guestPath()), expectedFile)
  assert.equal(f.instance().state, 'running')
  assert.equal((await f.runState()).phase, 'guest-bytes-matched')
  assert.equal(f.effects.deletes, 0)
})

for (const storageMode of ['default', 'none']) {
  test(`wrong metadata owner refuses all guest use (${storageMode})`, async t => {
    const f = await fixture(t, { storageMode, wrongOwnerAt: 1 })
    const result = await f.run()
    assert.equal(result.code, 1)
    assert.equal(result.stdout, '')
    assert.equal(f.effects.commands, 0)
    assert.equal(f.effects.connects, 0)
    assert.equal(f.effects.deletes, 0)
    assert.equal(f.instance().state, 'running')
    assert.equal((await f.runState()).sandboxID, sandboxID)
  })
}

test('cleanup refuses changed metadata on the same saved ID without creating or guest work', async t => {
  const f = await fixture(t, { storageMode: 'none', mismatchedBytes: 'not the result', explicitCleanup: true })
  assert.equal((await f.run()).code, 1)
  const before = await f.runState()
  f.instance().metadata = { cellglenQuickstartRun: 'another-owner' }
  const effectsBefore = { ...f.effects }
  const cleanup = await f.run('--cleanup')
  assert.equal(cleanup.code, 1)
  assert.equal(cleanup.stdout, '')
  assert.equal(f.effects.creates, effectsBefore.creates)
  assert.equal(f.effects.commands, effectsBefore.commands)
  assert.equal(f.effects.connects, effectsBefore.connects)
  assert.equal(f.effects.deletes, 0)
  assert.equal(f.instance().state, 'running')
  assert.deepEqual(await f.runState(), before)
})

test('explicit cleanup removes only the retained owned ID and keeps its original lifetime', async t => {
  const f = await fixture(t, { storageMode: 'none', mismatchedBytes: 'not the result', explicitCleanup: true })
  assert.equal((await f.run()).code, 1)
  const before = await f.runState()
  const cleanup = await f.run('--cleanup')
  assert.equal(cleanup.code, 0)
  assert.equal(cleanup.stdout, `Deletion acknowledged: ${sandboxID}\n`)
  assert.equal(f.effects.creates, 1)
  assert.equal(f.effects.connects, 1)
  assert.equal(f.effects.commands, 1)
  assert.equal(f.effects.deletes, 1)
  const after = await f.runState()
  assert.equal(after.originalExpiresAt, before.originalExpiresAt)
  assert.equal(after.requestedLifetimeSeconds, before.requestedLifetimeSeconds)
  assert.equal(after.metadata.cellglenQuickstartRun, before.metadata.cellglenQuickstartRun)
  assert.equal(after.sandboxID, before.sandboxID)
  assert.equal(f.instance().state, 'deleted')
})

test('metadata is rechecked immediately before deletion, retaining an already saved result on refusal', async t => {
  const f = await fixture(t, { wrongOwnerAt: 2 })
  const result = await f.run()
  assert.equal(result.code, 1)
  assert.match(result.stdout, /Result saved: private\/result.txt/)
  assert.doesNotMatch(result.stdout, /Deletion acknowledged/)
  assert.deepEqual(await readFile(path.join(f.root, 'private/result.txt')), expectedFile)
  assert.equal(f.effects.deletes, 0)
  assert.equal(f.instance().state, 'running')
  assert.equal((await f.runState()).phase, 'result-saved')
})

test('cleanup without a state file refuses without a remote create', async t => {
  const f = await fixture(t)
  assert.equal((await f.run('--cleanup')).code, 1)
  assert.equal(f.effects.creates, 0)
  assert.equal(f.effects.deletes, 0)
})

test('non-HTTPS origins refuse before recording intent or any remote effect', async t => {
  const f = await fixture(t)
  await writeFile(f.configPath, JSON.stringify({ ...f.config, sandboxUrl: 'http://127.0.0.1' }))
  assert.equal((await f.run()).code, 1)
  await assert.rejects(readFile(path.join(f.root, 'private/run.json')), { code: 'ENOENT' })
  assert.equal(f.effects.creates, 0)
})

test('raw API error details never escape and the known sandbox evidence remains', async t => {
  const f = await fixture(t, { failInfo: true })
  const result = await f.run()
  assert.equal(result.code, 1)
  assert.equal(result.stdout, '')
  assert.match(result.stderr, /^Run stopped safely\./)
  assert.equal(f.effects.creates, 1)
  assert.equal(f.effects.commands, 0)
  assert.equal(f.effects.deletes, 0)
  assert.equal(f.instance().state, 'running')
  const state = await f.runState()
  assert.equal(state.sandboxID, sandboxID)
  assert.equal(state.phase, 'sandbox-known')
  assert.equal(JSON.stringify(state).includes(token), false)
  assert.equal(JSON.stringify(state).includes(apiKey), false)
})

test('a lost delete reply retains host result and does not report an acknowledgement', async t => {
  const f = await fixture(t, { dropDeleteReply: true })
  const result = await f.run()
  assert.equal(result.code, 1)
  assert.match(result.stdout, /Result saved: private\/result.txt/)
  assert.doesNotMatch(result.stdout, /Deletion acknowledged|API absence confirmed/)
  assert.deepEqual(await readFile(path.join(f.root, 'private/result.txt')), expectedFile)
  assert.equal((await f.runState()).phase, 'result-saved')
  assert.equal(f.effects.deletes, 1)
  const cleanup = await f.run('--cleanup')
  assert.equal(cleanup.code, 0)
  assert.equal(cleanup.stdout, `API absence confirmed: ${sandboxID}\n`)
  assert.equal(f.effects.deletes, 1)
  assert.equal(f.effects.creates, 1)
})

for (const storageMode of [null, '', 'binding', 'unknown']) {
  test(`invalid tutorial storage selection refuses without fallback (${JSON.stringify(storageMode)})`, async t => {
    const f = await fixture(t, { storageMode })
    assert.equal((await f.run()).code, 1)
    await assert.rejects(readFile(path.join(f.root, 'private/run.json')), { code: 'ENOENT' })
    assert.equal(f.effects.creates, 0)
  })
}

test('an acknowledged deletion remains visible when the derived local state update fails', async t => {
  const f = await fixture(t, { failStateAfterDelete: true })
  try {
    const result = await f.run()
    assert.equal(result.code, 1)
    assert.equal(result.stdout, `Sandbox created: ${sandboxID}\nCellGlen command OK\n1000\nResult saved: private/result.txt\nDeletion acknowledged: ${sandboxID}\n`)
    assert.match(result.stderr, /^Run stopped safely\./)
    assert.equal(f.instance().state, 'deleted')
    assert.equal(f.effects.creates, 1)
    assert.equal(f.effects.deletes, 1)
    assert.deepEqual(await readFile(path.join(f.root, 'private/result.txt')), expectedFile)
    assert.deepEqual(await readFile(path.join(f.root, 'private/run.json')), f.beforeDeletion())
    const state = await f.runState()
    assert.equal(state.phase, 'result-saved')
    assert.equal(state.sandboxID, sandboxID)
    assert.equal(state.metadata.cellglenQuickstartRun, f.instance().metadata.cellglenQuickstartRun)
    assert.equal(state.originalExpiresAt, f.instance().endAt)
  } finally {
    await chmod(path.join(f.root, 'private'), 0o700)
  }
  const cleanup = await f.run('--cleanup')
  assert.equal(cleanup.code, 0)
  assert.equal(cleanup.stdout, `API absence confirmed: ${sandboxID}\n`)
  assert.equal(f.effects.creates, 1)
  assert.equal(f.effects.deletes, 1)
})
