import { defineConfig } from 'vitepress'

export default defineConfig({
  title: 'CellGlen',
  description: 'Self-hosted, E2B-compatible Firecracker microVM sandboxes on Linux.',
  lang: 'en-US',
  base: process.env.DOCS_BASE || '/',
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
      { text: 'Guides', link: '/guides/commands-and-files', activeMatch: '/guides/|/concepts/|/architecture/' },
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
      { text: 'Understand CellGlen', items: [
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
