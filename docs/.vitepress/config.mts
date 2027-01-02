import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { defineConfig, type HeadConfig } from 'vitepress'
import { base, siteUrl } from '../scripts/site.mjs'
import { version } from './version'

const scenarios = [
  { text: 'Agent in a sandbox', link: '/scenarios/agent-in-sandbox' },
  { text: 'Agent uses a sandbox', link: '/scenarios/agent-use-sandbox' },
  { text: 'Agentic RL', link: '/scenarios/agentic-rl' }
]
const comparisons = { text: 'Comparisons', link: '/concepts/comparisons' }

export default defineConfig({
  title: 'CellGlen',
  description: 'Self-hosted, E2B-compatible Firecracker microVM sandboxes on Linux.',
  lang: 'en-US',
  base,
  sitemap: { hostname: siteUrl },
  transformHead({ page, title, description, pageData }) {
    const route = page.replace(/(^|\/)index\.md$/, '$1').replace(/\.md$/, '')
    const url = new URL(route, siteUrl).href
    const image = new URL('og-card.png', siteUrl).href
    const summary = pageData.description || `${pageData.title} — ${description}`
    const head: HeadConfig[] = [
      ['link', { rel: 'canonical', href: url }],
      ['meta', { property: 'og:type', content: route ? 'article' : 'website' }],
      ['meta', { property: 'og:url', content: url }],
      ['meta', { name: 'twitter:card', content: 'summary_large_image' }]
    ]
    for (const [key, content] of Object.entries({ title, description: summary, image })) {
      head.push(['meta', { property: `og:${key}`, content }], ['meta', { name: `twitter:${key}`, content }])
    }
    if (!route) {
      head.push(['script', { type: 'application/ld+json' }, JSON.stringify({
        '@context': 'https://schema.org',
        '@type': 'SoftwareSourceCode',
        name: 'CellGlen',
        url,
        description: summary,
        codeRepository: 'https://github.com/cwj2001/cellglen',
        license: 'https://spdx.org/licenses/Apache-2.0.html',
        runtimePlatform: 'Linux x86_64',
        version
      }).replaceAll('<', '\\u003c')])
    }
    return head
  },
  async buildEnd({ outDir }) {
    const file = join(outDir, 'robots.txt')
    const robots = await readFile(file, 'utf8')
    await writeFile(file, robots.replace(/^Sitemap: .*$/m, `Sitemap: ${siteUrl}sitemap.xml`))
  },
  cleanUrls: true,
  lastUpdated: false,
  srcExclude: ['node_modules/**', 'scripts/**'],
  head: [['meta', { name: 'theme-color', content: '#235cd7' }]],
  markdown: { lineNumbers: false },
  vite: {
    build: { assetsInlineLimit: 0 }
  },
  themeConfig: {
    siteTitle: 'CellGlen',
    logo: '/mark.svg',
    nav: [
      { text: 'Get started', link: '/getting-started/overview', activeMatch: '/getting-started/' },
      { text: 'Scenarios', items: scenarios, activeMatch: '/scenarios/' },
      comparisons,
      { text: 'Guides', link: '/guides/commands-and-files', activeMatch: '/guides/|/concepts/(?!comparisons)|/architecture/' },
      { text: 'Operations', link: '/operations/deployment', activeMatch: '/operations/' },
      { text: 'Reference', link: '/reference/api', activeMatch: '/reference/' }
    ],
    sidebar: [
      { text: 'Get started', items: [
        { text: 'Choose your path', link: '/getting-started/overview' },
        { text: 'Single-host install', link: '/getting-started/installation' },
        { text: 'Your first sandbox', link: '/getting-started/quickstart' },
        { text: 'Multi-node cluster', link: '/getting-started/cluster' },
        { text: 'Configuration walkthrough', link: '/getting-started/configuration' }
      ] },
      { text: 'Scenarios', items: scenarios },
      { text: 'Understand CellGlen', items: [
        comparisons,
        { text: 'Architecture', link: '/concepts/architecture' },
        { text: 'Firecracker runtime internals', link: '/architecture/firecracker-runtime' },
        { text: 'Lifecycle and outcomes', link: '/concepts/lifecycle' }
      ] },
      { text: 'Build an integration', items: [
        { text: 'Commands and files', link: '/guides/commands-and-files' },
        { text: 'Declared application HTTP', link: '/guides/application-http' },
        { text: 'Create intents', link: '/guides/create-intents' },
        { text: 'Templates', link: '/guides/templates' },
        { text: 'Storage bindings', link: '/guides/storage' },
        { text: 'Shared directories', link: '/guides/shared-directories' },
        { text: 'Checkpoints and restore', link: '/guides/checkpoints' },
        { text: 'Egress policy and DNS proxy', link: '/guides/egress' },
        { text: 'Credential brokering', link: '/guides/credentials' },
        { text: 'PTY and file watch', link: '/guides/pty-and-watch' }
      ] },
      { text: 'Operate a deployment', items: [
        { text: 'Deployment', link: '/operations/deployment' },
        { text: 'Day-two operations', link: '/operations/day-two' },
        { text: 'Observability', link: '/operations/observability' },
        { text: 'Benchmarks and sizing', link: '/operations/benchmarks' },
        { text: 'Troubleshooting', link: '/operations/troubleshooting' },
        { text: 'Backup and recovery', link: '/operations/backup-and-recovery' },
        { text: 'Upgrades', link: '/operations/upgrades' },
        { text: 'Security', link: '/operations/security' }
      ] },
      { text: 'Reference', items: [
        { text: 'CLI', link: '/reference/cli' },
        { text: 'HTTP API', link: '/reference/api' },
        { text: 'Configuration', link: '/reference/configuration' },
        { text: 'Compatibility', link: '/reference/compatibility' },
        { text: 'Project status', link: '/reference/limits' }
      ] },
      { text: 'Contribute', items: [
        { text: 'Development and verification', link: '/development/contributing' },
        { text: 'Write and preview documentation', link: '/development/documentation' },
        { text: 'Diagram visual style guide', link: '/development/diagram-style' }
      ] }
    ],
    search: { provider: 'local' },
    outline: { level: [2, 3], label: 'On this page' },
    socialLinks: [{ icon: 'github', link: 'https://github.com/cwj2001/cellglen' }],
    editLink: {
      pattern: 'https://github.com/cwj2001/cellglen/edit/main/docs/:path',
      text: 'Edit this page on GitHub'
    },
    footer: { message: 'CellGlen documentation · Apache-2.0' },
    docFooter: { prev: 'Previous', next: 'Next' }
  }
})
