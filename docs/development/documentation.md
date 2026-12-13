# Write and preview documentation

The Markdown pages under `docs/` can be read on GitHub or built into the VitePress site. The site adds local search, page navigation, code copying, and light/dark themes.

## Requirements

- Node.js 22 or newer and npm.
- A source checkout. Building the docs does not require a running CellGlen deployment.
- Network access to install the locked documentation dependencies the first time.
- To run `check`: Linux as an unprivileged user, OpenSSL, and Node.js 22+. The directory-permission fault case must not run with root/CAP_DAC_OVERRIDE, which would bypass the intended failure.

## Install and preview

From the repository root:

```sh
npm --prefix docs ci --ignore-scripts
npm --prefix docs run dev
```

Open the local URL printed by the command. Development and preview servers bind to `127.0.0.1`; use a static host for a public site.

To build and preview the static site:

```sh
npm --prefix docs run check
npm --prefix docs run build
npm --prefix docs run check:built
npm --prefix docs run preview
```

The build writes the site to `docs/.vitepress/dist/`. Serve that directory with your chosen static web server or hosting service; deployment is configured separately.

## Hosting under a path prefix

The default base is `/`, suitable for a site at a domain root. For a project site under `/cellglen/`, build and check with the same prefix:

```sh
DOCS_BASE=/cellglen/ npm --prefix docs run build
DOCS_BASE=/cellglen/ npm --prefix docs run check:built
DOCS_BASE=/cellglen/ npm --prefix docs run preview
```

Build with the same path prefix that your host will serve, including the trailing slash in `DOCS_BASE`. A mismatch breaks navigation, search, and asset URLs.

## Toolchain notes

The documentation uses VitePress 1.6.4 and patched Vite 6.4.4. The npm override keeps both on the same Vite version. When updating them, keep the lockfile and check Vue-plugin compatibility and both hosting paths.

The supplied preview script binds to loopback. Its tests check the listening address and HTTP responses.

### Check the runnable client, not just the prose

`npm --prefix docs run check` includes `scripts/first-sandbox.test.mjs`. It launches the actual [guarded client](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.mjs) with the pinned `e2b` package against isolated loopback HTTPS and real private application files. Temporary certificates are trusted only by each child process; TLS verification is never disabled.

The tests cover lost create and delete replies, refusal to rerun or act on a sandbox the client does not own, byte-for-byte readback, and safe export to a new local file. They also check that a confirmed deletion is reported even if a later local state update fails. The loopback fixture tests the client without starting a VM. For changes to how the example uses CellGlen, see the [live verification options](contributing.md#run-the-repository-baseline).

`e2b` is a docs-development dependency for these checks, not a new CellGlen server dependency. OpenSSL and unprivileged permission-fault execution are test requirements; building static pages alone does not require them.

## Add or update a diagram

Diagram sources and their generated light/dark SVGs live together in `docs/diagrams/`. Articles use relative image paths, so the same pages work on GitHub and in VitePress. The published site displays static images; it does not load Mermaid or require Chromium.

Regeneration is optional. Install the tools into a temporary directory and use your installed Chromium with its sandbox enabled.

For the README architecture diagram, use `docs/scripts/render-readme-architecture.mjs`. It combines the Mermaid source with the local icon definitions in `docs/diagrams/readme-architecture-icons.mjs`. The README displays the generated SVGs using a `<picture>` element with a light fallback. From the repository root:

```sh
(
  set -eu
  tools=$(mktemp -d)
  trap 'rm -rf -- "$tools"' EXIT
  npm install --prefix "$tools" --ignore-scripts --no-audit --no-fund --no-package-lock \
    mermaid@11.12.0 puppeteer-core@23.11.1
  node docs/scripts/render-readme-architecture.mjs \
    --tools-dir "$tools/node_modules" --browser /usr/bin/chromium-browser
)
```

For ordinary article flow diagrams, install Mermaid CLI into an isolated temporary directory:

```sh
DIAGRAM_TOOLS="$(mktemp -d)"
PUPPETEER_SKIP_DOWNLOAD=true npm install --prefix "$DIAGRAM_TOOLS" \
  --ignore-scripts --no-audit --no-fund --save-exact \
  @mermaid-js/mermaid-cli@11.12.0 mermaid@11.12.0 puppeteer@23.11.1
MMDC="$DIAGRAM_TOOLS/node_modules/.bin/mmdc"
```

In that directory, create `puppeteer.json` pointing to your installed Chromium. For example:

```json
{
  "executablePath": "/usr/bin/chromium-browser",
  "headless": true
}
```

From the repository root, regenerate the changed source in both themes:

```sh
"$MMDC" -i docs/diagrams/configuration-map.mmd \
  -o docs/diagrams/configuration-map-light.svg \
  -c docs/diagrams/light.json -p "$DIAGRAM_TOOLS/puppeteer.json" \
  -b transparent -I cellglen-guide-light
"$MMDC" -i docs/diagrams/configuration-map.mmd \
  -o docs/diagrams/configuration-map-dark.svg \
  -c docs/diagrams/dark.json -p "$DIAGRAM_TOOLS/puppeteer.json" \
  -b transparent -I cellglen-guide-dark
```

Use your machine's executable path if it differs. Keep the `.mmd` source authoritative and regenerate the SVGs rather than editing their internals. Tool, browser, and font versions can affect SVG bytes, so review the resulting layout instead of assuming cross-host byte identity.

Give every source an `accTitle` and `accDescr`. Use short labels and one relationship or decision per figure. The shared rendering configs select plain SVG text, readable colors, and explicit image dimensions. For ordinary article flow diagrams, keep the source free of links, icons, animation directives, and arbitrary HTML; `<br/>` is available for a label line break. The README's documented first-party icon exception does not add a runtime icon dependency.

Wrap each article pair in a focusable `p.docs-diagram`, using the existing articles as examples. The `#gh-light-mode-only` and `#gh-dark-mode-only` fragments select the theme on both reading surfaces. The default wrapper lets wide diagrams scroll at their natural text size instead of shrinking the labels on a phone. Provide meaningful `alt` text for both images; the README instead uses its single `<picture>` fallback.

Use `docs-diagram-compact` for diagrams designed to fit a narrow column, such as the capture/restore timeline and the recovery diagram. Preview the labels at phone width; keep diagram references in `<img>` tags rather than raw `<a>` links to `docs/diagrams/*.svg`, because VitePress rewrites bundled `<img>` assets into hashed URLs during builds.

After generation, run the normal documentation checks and inspect the actual article in both themes and at a narrow width. Check titles/descriptions and image loading as well as text size. Keep essential safety instructions outside collapsed sections; long complete clients and advanced reference details may use `<details>`.

## Where content belongs

| Reader need | Location | Writing rule |
| --- | --- | --- |
| Understand the project | Root `README.md` | Introduce the project and link readers to the right task. |
| Complete a first interaction | `getting-started/` | Give one ordered path with prerequisites and expected results. |
| Complete a development task | `guides/` | Explain the workflow, examples, errors, and cleanup. |
| Understand the design | `concepts/` | Explain component responsibilities and the reasons behind them. |
| Maintain a deployment | `operations/` | Give ordered procedures, permissions, checks, and recovery steps. |
| Look up exact behavior | `reference/` | Document interfaces, configuration, and compatibility. |
| Contribute | `development/` | Explain build, verification, and contribution workflows. |

Keep each technical contract in one place under `docs/reference/` or `docs/operations/` and link to it from guides instead of maintaining duplicate tables or support matrices.

## Add a page

1. Choose one reader task and one home for it. Use an English sentence-case title.
2. Use relative `.md` links between documentation pages so they also work on GitHub.
3. Add the page to the sidebar in `.vitepress/config.mts`; connect it from a relevant existing guide.
4. Check examples against the current implementation. List the inputs readers need and label any illustrative output.
5. Try new or changed commands in a test setup that meets the guide's prerequisites.
6. Build the site, check its links, and preview the page at a narrow viewport, especially tables and code blocks.

VitePress supports raw HTML and Vue in Markdown. Put literal `<value>` syntax in code spans or fenced blocks, keep secrets out of examples, and give images descriptive alt text. Check that diagrams are readable in both themes.

## Write for the reader

A guide is complete when the reader can answer:

- Which version and environment does this apply to?
- What do I need before starting, and which steps need operator access?
- What should I do, and what result should I expect?
- What should I do if a step fails or a request times out?
- What needs to be cleaned up or retained afterward?

Lead with the task and normal workflow. Place a warning beside the step where the reader needs it. Link to [compatibility](../reference/compatibility.md) for version coverage and [project status](../reference/limits.md) for project-wide limits.

## Verification and releases

The documentation workflow checks links and builds the site for both root and project-prefix hosting. The repository regression workflow runs separately.

Before a release, review the docs against its exact source and runtime profile. Recheck setup instructions, examples, compatibility, upgrade steps, and distribution materials. Version labels should match the releases the project actually supports.
