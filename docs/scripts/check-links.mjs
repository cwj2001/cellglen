import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

function filesUnder(root, extension) {
  return readdirSync(root, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name.startsWith('.') || entry.name === 'node_modules') return []
    const target = path.join(root, entry.name)
    return entry.isDirectory() ? filesUnder(target, extension) : target.endsWith(extension) ? [target] : []
  })
}

function withoutFences(text) {
  let fence = null
  return text.split('\n').map((line) => {
    const match = line.match(/^\s{0,3}(`{3,}|~{3,})/)
    if (match && !fence) { fence = match[1]; return '' }
    if (match && fence && match[1][0] === fence[0] && match[1].length >= fence.length) { fence = null; return '' }
    return fence ? '' : line
  }).join('\n')
}

function references(text, markdown) {
  const result = [...text.matchAll(/\b(?:href|src)=["']([^"']+)["']/g)].map((match) => match[1])
  for (const match of text.matchAll(/\bsrcset=["']([^"']+)["']/g)) {
    for (const candidate of match[1].split(',')) {
      const target = candidate.trim().split(/\s+/)[0]
      if (target) result.push(target)
    }
  }
  if (markdown) {
    for (const match of text.matchAll(/\]\(\s*(?:<([^>]+)>|([^\s)]+))/g)) result.push(match[1] || match[2])
  }
  return result
}

function isExternal(href) {
  return /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(href)
}

export function checkSourceLinks(repoRoot) {
  const docsRoot = path.join(repoRoot, 'docs')
  const examples = path.join(repoRoot, 'examples')
  const optionalRootDocs = [
    'README.zh-CN.md',
    'CHANGELOG.md',
    'ROADMAP.md',
    'SECURITY.md',
    'CODE_OF_CONDUCT.md',
    ...(existsSync(examples) ? readdirSync(examples, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => path.join('examples', entry.name, 'README.md')) : [])
  ].map((rel) => path.join(repoRoot, rel)).filter((file) => existsSync(file))
  const files = [path.join(repoRoot, 'README.md'), path.join(repoRoot, 'CONTRIBUTING.md'), ...optionalRootDocs, ...filesUnder(docsRoot, '.md')]
  const errors = []
  let checked = 0
  for (const file of files) {
    for (const href of references(withoutFences(readFileSync(file, 'utf8')), true)) {
      if (!href || href.startsWith('#') || isExternal(href)) continue
      const pathname = decodeURIComponent(href.split(/[?#]/)[0])
      if (!pathname) continue
      const target = pathname.startsWith('/') ? path.join(docsRoot, 'public', pathname) : path.resolve(path.dirname(file), pathname)
      checked++
      if (!existsSync(target)) errors.push(`${path.relative(repoRoot, file)}: missing source target ${href}`)
    }
  }
  return { files: files.length, checked, errors }
}

export function checkBuiltLinks(distRoot, base = '/') {
  if (!base.startsWith('/') || !base.endsWith('/') || base.includes('?') || base.includes('#')) throw new Error('DOCS_BASE must be an absolute URL path ending in /')
  const files = filesUnder(distRoot, '.html')
  if (!files.length) throw new Error('No built HTML pages found; build the documentation first')
  const errors = []
  const contents = new Map(files.map((file) => [file, readFileSync(file, 'utf8')]))
  let checked = 0
  for (const file of files) {
    const relative = path.relative(distRoot, file).split(path.sep).join('/')
    for (const href of references(contents.get(file), false)) {
      if (!href || isExternal(href)) continue
      const url = new URL(href.replaceAll('&amp;', '&'), `https://docs.invalid${base}${relative}`)
      const pathname = decodeURIComponent(url.pathname)
      checked++
      if (!pathname.startsWith(base)) { errors.push(`${relative}: link escapes site base ${href}`); continue }
      const local = path.resolve(distRoot, pathname.slice(base.length))
      const candidates = [local, `${local}.html`, path.join(local, 'index.html')]
      const target = candidates.find((candidate) => existsSync(candidate) && statSync(candidate).isFile())
      if (!target) { errors.push(`${relative}: missing built target ${href}`); continue }
      if (url.hash && target.endsWith('.html')) {
        const id = decodeURIComponent(url.hash.slice(1))
        const escaped = id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
        const html = contents.get(target) || readFileSync(target, 'utf8')
        if (!new RegExp(`\\bid=["']${escaped}["']`).test(html)) errors.push(`${relative}: missing anchor ${href}`)
      }
    }
  }
  return { files: files.length, checked, errors }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const repoRoot = fileURLToPath(new URL('../../', import.meta.url))
    const result = process.argv.includes('--built')
      ? checkBuiltLinks(path.join(repoRoot, 'docs/.vitepress/dist'), process.env.DOCS_BASE || '/')
      : checkSourceLinks(repoRoot)
    console.log(JSON.stringify(result, null, 2))
    if (result.errors.length) process.exitCode = 1
  } catch (error) {
    console.error(error.message)
    process.exitCode = 1
  }
}
