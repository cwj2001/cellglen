import { readFileSync, writeFileSync } from 'node:fs'
import { siteUrl } from './site.mjs'

const docs = new URL('../', import.meta.url)
const read = (path) => readFileSync(new URL(path, docs), 'utf8')
// Early Node 22 releases cannot import TypeScript directly.
const version = read('.vitepress/version.ts').match(/^export const version = ['"](\d+\.\d+\.\d+)['"];?$/m)?.[1]
if (!version) throw new Error('Missing release label in .vitepress/version.ts')

const scenarios = [
  ['scenarios/agent-in-sandbox', 'Agent-in-Sandbox', 'Run the agent inside a VM with host-brokered credentials.'],
  ['scenarios/agent-use-sandbox', 'Agent-Uses-Sandbox', 'Keep the planner outside and isolate tool calls.'],
  ['scenarios/agentic-rl', 'Agentic RL', 'Rewind or fork a named step for evaluation and training rollouts.']
]
const guides = [
  ['getting-started/installation', 'Single-host installation'],
  ['getting-started/quickstart', 'First sandbox and trusted client profile'],
  ['concepts/comparisons', 'Alternatives and deployment trade-offs'],
  ['reference/compatibility', 'E2B compatibility matrix'],
  ['reference/api', 'HTTP contracts, tokens and failure handling'],
  ['reference/limits', 'Limits and non-goals'],
  ['guides/credentials', 'Credential brokering and redaction limits'],
  ['operations/benchmarks', 'Versioned measurements and hardware profiles']
]
function link([route, title, detail]) {
  return `- [${title}](${siteUrl}${route})${detail ? `: ${detail}` : ''}`
}
const index = `# CellGlen v${version}

> CellGlen is a self-hosted, E2B-compatible Firecracker microVM sandbox runtime for AI agents. Execution nodes require Linux x86_64 with /dev/kvm. Apache-2.0. Start with SQLite on one host or use PostgreSQL for a cluster. Kubernetes is optional.

## Scenarios

${scenarios.map(link).join('\n')}

## When NOT to choose CellGlen

Do not use it for native macOS or Windows execution, GPU guests, a Kubernetes-first CRD/CSI workflow, or a managed service with tenant billing. VM rewind does not undo external writes or API calls. Seeded initialization is not deterministic replay.

## Integration contracts

- Use the official E2B Python and JavaScript SDKs (2.55.0) for supported sandbox lifecycle, commands and files. For E2B creates without an Idempotency-Key, set retries=0 on the client and create call. Reconcile uncertain creates before retrying.
- E2B Python create with network requires allow_public_traffic=False inside network. Native network objects use the wire key allowPublicTraffic: false.
- Use trafficAccessToken in E2b-Traffic-Access-Token for the optional code-interpreter application on declared HTTP port 49999. For envd on 49983 use X-Access-Token with envdAccessToken only. envd always rejects E2b-Traffic-Access-Token with 401, even alongside a valid master token.
- Use the [native Python SDK (sdk/python)](https://github.com/cwj2001/cellglen/tree/main/sdk/python) for step, rewind, fork_step, scoped SpawnClient, vault and live policy operations. After rotating /secrets, call update_network() again with the complete policy for each affected sandbox. Rotation alone does not replace live grants.
- Keep management keys outside guests. Record created IDs privately and delete only those IDs, including surviving branches after partial failure.

## Documentation

${guides.map(link).join('\n')}
- [Scenario and comparison text](${siteUrl}llms-full.txt)
`
if (Buffer.byteLength(index) >= 8000) throw new Error('llms.txt must stay below 8 KB')

function article([route]) {
  const url = new URL(route, siteUrl)
  return read(`${route}.md`)
    .replace(/^---\n[\s\S]*?\n---\n/, '')
    .replace(/\]\(([\w./-]+)\.md(#[^)]+)?\)/g,
      (_, path, hash = '') => `](${new URL(path + hash, url).href})`)
    .trim()
}
const pages = [...scenarios, ...guides.filter(([route]) => route === 'concepts/comparisons')]
const full = [index.trimEnd(), ...pages.map(article)].join('\n\n---\n\n') + '\n'
writeFileSync(new URL('public/llms.txt', docs), index)
writeFileSync(new URL('public/llms-full.txt', docs), full)
