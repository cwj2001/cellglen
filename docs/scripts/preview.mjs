import { preview } from 'vite'
import { parseArgs } from 'node:util'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export async function startPreview({ root = fileURLToPath(new URL('../', import.meta.url)), base = process.env.DOCS_BASE || '/', port = 4173 } = {}) {
  if (!base.startsWith('/') || !base.endsWith('/')) throw new Error('DOCS_BASE must be an absolute URL path ending in /')
  return preview({
    configFile: false,
    root,
    base,
    build: { outDir: '.vitepress/dist' },
    preview: { host: '127.0.0.1', port, strictPort: true },
    logLevel: 'warn'
  })
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({ options: { port: { type: 'string', default: '4173' } } })
  const port = Number(values.port)
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Use a port from 0 to 65535')
  const server = await startPreview({ port })
  server.printUrls()
  const address = server.httpServer.address()
  console.log(`Documentation preview: http://127.0.0.1:${address.port}${process.env.DOCS_BASE || '/'}`)
}
