import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { checkBuiltLinks, checkSourceLinks } from './check-links.mjs'

function fixture(t) {
  const root = mkdtempSync(path.join(tmpdir(), 'cellglen-doc-links-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return { root, put(name, content) {
    const file = path.join(root, name)
    mkdirSync(path.dirname(file), { recursive: true })
    writeFileSync(file, content)
  } }
}

test('source links resolve from README and nested guides; fenced example links are not navigation', (t) => {
  const f = fixture(t)
  f.put('README.md', '[Start](docs/getting-started.md)')
  f.put('CONTRIBUTING.md', '[Docs](docs/getting-started.md)')
  f.put('docs/getting-started.md', '[Reference](reference/configuration.md)\n```md\n[Example](not-a-real-page.md)\n```')
  f.put('docs/reference/configuration.md', '[Back](../getting-started.md)')
  assert.deepEqual(checkSourceLinks(f.root), { files: 4, checked: 4, errors: [] })
})

test('source checks reject a renamed guide, missing README image, missing srcset asset, and broken CHANGELOG link', (t) => {
  const f = fixture(t)
  f.put('README.md', '[Start](docs/old-name.md)\n<picture><source srcset="docs/public/missing-dark.svg 1x"><img src="docs/public/missing.svg"></picture>')
  f.put('CONTRIBUTING.md', '# Contribute')
  f.put('CHANGELOG.md', '[Missing](docs/nope.md)')
  f.put('docs/renamed.md', '# Renamed')
  assert.deepEqual(checkSourceLinks(f.root).errors, [
    'README.md: missing source target docs/public/missing.svg',
    'README.md: missing source target docs/public/missing-dark.svg',
    'README.md: missing source target docs/old-name.md',
    'CHANGELOG.md: missing source target docs/nope.md'
  ])
})

test('translated and new example READMEs resolve links from their own directories', (t) => {
  const f = fixture(t)
  f.put('README.md', '# Project')
  f.put('CONTRIBUTING.md', '# Contribute')
  f.put('docs/index.md', '# Docs')
  f.put('README.zh-CN.md', '[Docs](docs/index.md) [Missing](missing.md)')
  f.put('examples/another-tool/README.md', '[Docs](../../docs/index.md) [Missing](missing.md)')
  assert.deepEqual(checkSourceLinks(f.root).errors, [
    'README.zh-CN.md: missing source target missing.md',
    'examples/another-tool/README.md: missing source target missing.md'
  ])
})

for (const base of ['/', '/cellglen/']) {
  test(`built clean URLs, fragments, and assets resolve under ${base}`, (t) => {
    const f = fixture(t)
    f.put('index.html', `<a href="${base}guide#setup">Guide</a><img src="${base}assets/mark.svg">`)
    f.put('guide.html', `<h1 id="setup">Setup</h1><a href="${base}">Home</a><a href="#setup">Section</a>`)
    f.put('assets/mark.svg', '<svg/>')
    assert.deepEqual(checkBuiltLinks(f.root, base), { files: 2, checked: 4, errors: [] })
  })
}

test('built checks reject broken fragments, missing assets, and root links in a subpath deployment', (t) => {
  const f = fixture(t)
  f.put('index.html', '<a href="/cellglen/guide#missing">Section</a><img src="/cellglen/assets/missing.svg"><a href="/guide">Wrong base</a>')
  f.put('guide.html', '<h1 id="setup">Setup</h1>')
  assert.deepEqual(checkBuiltLinks(f.root, '/cellglen/').errors, [
    'index.html: missing anchor /cellglen/guide#missing',
    'index.html: missing built target /cellglen/assets/missing.svg',
    'index.html: link escapes site base /guide'
  ])
})

test('an absent build is not reported as a successful zero-link check', (t) => {
  const f = fixture(t)
  assert.throws(() => checkBuiltLinks(f.root), /No built HTML pages found/)
})
