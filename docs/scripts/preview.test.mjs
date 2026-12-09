import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { startPreview } from './preview.mjs'

for (const base of ['/', '/cellglen/']) {
  test(`preview serves ${base} on an actual IPv4 loopback socket, never wildcard`, async (t) => {
    const root = mkdtempSync(path.join(tmpdir(), 'cellglen-doc-preview-'))
    mkdirSync(path.join(root, '.vitepress/dist'), { recursive: true })
    writeFileSync(path.join(root, '.vitepress/dist/index.html'), '<h1>Owned documentation preview</h1>')
    const server = await startPreview({ root, base, port: 0 })
    t.after(async () => {
      await new Promise((resolve, reject) => server.httpServer.close(error => error ? reject(error) : resolve()))
      rmSync(root, { recursive: true, force: true })
    })
    const address = server.httpServer.address()
    assert.equal(address.address, '127.0.0.1')
    assert.equal(address.family, 'IPv4')
    const response = await fetch(`http://127.0.0.1:${address.port}${base}`)
    assert.equal(response.status, 200)
    assert.equal(await response.text(), '<h1>Owned documentation preview</h1>')
  })
}
