import { createServer } from 'node:http'
import { readFile, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'

const { values } = parseArgs({ options: { 'tools-dir': { type: 'string' }, browser: { type: 'string' } } })
if (!values['tools-dir'] || !values.browser) {
  throw new Error('Usage: node docs/scripts/render-readme-architecture.mjs --tools-dir /path/to/node_modules --browser /path/to/chromium')
}
const diagrams = fileURLToPath(new URL('../diagrams/', import.meta.url))
const toolRequire = createRequire(path.resolve(values['tools-dir'], '../package.json'))
const mermaidDist = path.dirname(toolRequire.resolve('mermaid'))
const { default: puppeteer } = await import(pathToFileURL(toolRequire.resolve('puppeteer-core')).href)
const renderModule = `
import mermaid from '/mermaid/mermaid.esm.min.mjs';
import { iconPack } from '/icons.mjs';
const theme = new URLSearchParams(location.search).get('theme');
try {
  const [base, source] = await Promise.all([
    fetch('/theme/' + theme + '.json').then(r => r.json()),
    fetch('/architecture.mmd').then(r => r.text())
  ]);
  mermaid.registerIconPacks([{name:'cellglen',icons:iconPack(base.themeVariables)}]);
  mermaid.initialize({
    ...base, startOnLoad:false, layout:'dagre',
    deterministicIDSeed:'cellglen-icons-' + theme,
    fontFamily:'Segoe UI, Arial, sans-serif',
    flowchart:{...base.flowchart,nodeSpacing:54,rankSpacing:34,curve:'basis',padding:10},
    themeVariables:{...base.themeVariables,fontFamily:'Segoe UI, Arial, sans-serif',fontSize:'20px'},
    themeCSS:'.nodeLabel { font-weight: 500; } .flowchart-link { stroke-width: 1.65px; } .edgeLabel { font-size: 17px; }'
  });
  const {svg} = await mermaid.render('cellglen-icon-overview-' + theme, source);
  document.querySelector('main').innerHTML = svg;
  document.querySelector('main svg').style.backgroundColor = theme === 'light' ? '#ffffff' : 'transparent';
} catch (error) {
  document.querySelector('main').dataset.error = String(error);
}
`
const sourceFiles = new Map([
  ['/icons.mjs', ['readme-architecture-icons.mjs', 'text/javascript']],
  ['/architecture.mmd', ['readme-architecture.mmd', 'text/plain']],
  ['/theme/light.json', ['light.json', 'application/json']],
  ['/theme/dark.json', ['dark.json', 'application/json']]
])
const server = createServer(async (request, response) => {
  const pathname = new URL(request.url, 'http://127.0.0.1').pathname
  try {
    if (pathname === '/') {
      response.writeHead(200, { 'content-type': 'text/html' })
      response.end('<!doctype html><html><head><meta charset="utf-8"></head><body><main></main><script type="module" src="/render.mjs"></script></body></html>')
      return
    }
    if (pathname === '/render.mjs') {
      response.writeHead(200, { 'content-type': 'text/javascript' })
      response.end(renderModule)
      return
    }
    let filename, contentType
    if (sourceFiles.has(pathname)) {
      const source = sourceFiles.get(pathname)
      filename = path.join(diagrams, source[0])
      contentType = source[1]
    } else if (pathname.startsWith('/mermaid/') && pathname.endsWith('.mjs') && !pathname.includes('..')) {
      filename = path.join(mermaidDist, pathname.slice('/mermaid/'.length))
      contentType = 'text/javascript'
    } else {
      response.writeHead(404).end()
      return
    }
    const content = await readFile(filename)
    response.writeHead(200, { 'content-type': contentType })
    response.end(content)
  } catch (error) {
    console.error(error)
    response.writeHead(500).end()
  }
})
let browser
try {
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  browser = await puppeteer.launch({ executablePath: path.resolve(values.browser), headless: true })
  const page = await browser.newPage()
  await page.setViewport({ width: 1000, height: 900, deviceScaleFactor: 1 })
  for (const theme of ['light', 'dark']) {
    await page.goto(`http://127.0.0.1:${server.address().port}/?theme=${theme}`, { waitUntil: 'networkidle0' })
    await page.waitForFunction(() => document.querySelector('main svg[aria-labelledby]') || document.querySelector('main').dataset.error)
    const result = await page.evaluate(() => ({
      error: document.querySelector('main').dataset.error,
      svg: document.querySelector('main svg')?.outerHTML
    }))
    if (result.error) throw new Error(result.error)
    const filename = path.join(diagrams, `readme-architecture-${theme}.svg`)
    await writeFile(filename, result.svg + '\n')
    console.log(`Rendered ${path.basename(filename)}`)
  }
} finally {
  try {
    if (browser) await browser.close()
  } finally {
    await new Promise(resolve => server.close(resolve))
  }
}
