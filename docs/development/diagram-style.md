# Diagram visual style guide

CellGlen documentation uses **static, native light/dark vector SVGs** across the root `README.md`, concept cards, and guide diagrams. The docs site never loads Mermaid or headless browsers at runtime, and avoids raster AI-generated bitmaps for text-and-box diagrams.

## Asset locations and wrappers

| Visual type | Location | Canvas (`viewBox`) | Markdown wrapper |
| --- | --- | --- | --- |
| Root README hero, architecture & benchmarks | `docs/public/readme/<name>-{light,dark}.svg` | `1000 × 284–316` | `<picture>` with `prefers-color-scheme: dark` `<source>` and light `<img>` fallback |
| Guide, concept & operations flow diagrams | `docs/public/diagrams/<name>-{light,dark}.svg` | `1000 × 296–346` | `<p class="docs-diagram docs-diagram-svg" tabindex="0">` with `#gh-light-mode-only` / `#gh-dark-mode-only` |
| Overview core-concept cards | `docs/public/concepts/<name>-{light,dark}.svg` | `360 × 160` | Inside `<section class="cg-concept">` with `#gh-light-mode-only` / `#gh-dark-mode-only` |

Keep image references as relative paths inside `<img>` / `<picture>` tags (for example `../public/diagrams/sandbox-request-path-light.svg#gh-light-mode-only`) so the same Markdown renders identically on GitHub and in VitePress (`DOCS_BASE=/` and `DOCS_BASE=/cellglen/`).

## Color tokens (light and dark)

All diagrams share the exact palette from `docs/public/readme/architecture-{light,dark}.svg`:

| Role | Light hex | Dark hex | Usage |
| --- | --- | --- | --- |
| Outer canvas (`rx=14`) | `#FFFFFF` | `#0F1724` | Outer diagram frame background |
| Outer & card border (`1 px`) | `#C9D8ED` | `#3B5272` | Thin crisp structural borders |
| Card surface (`rx=10`) | `#F5F8FF` | `#162235` | Standard component cards & concept grid bg |
| Subtle tint / pill (`rx=8`) | `#EDF3FF` | `#1D2F4A` | Icon fills, dashed policy stores, highlight chips |
| Inner card contrast | `#FFFFFF` | `#0F1724` | Nested boxes inside tinted swimlanes/panels |
| Primary text | `#142746` | `#E8F0FF` | Headings & primary body lines |
| Muted text | `#586C86` | `#ACBDD6` | Subtitles, secondary lines, footer takeaways |
| Primary accent (blue) | `#235CD7` | `#94BAFF` | Control plane, header category, primary flow |
| Secondary accent (slate) | `#536B8C` | `#8DA6C7` | Neutral/normal routes, secondary connectors |
| Positive / runtime accent (teal) | `#0E7C66` (`#ECF9F5` / `#A4DDD0`) | `#5EEAD4` (`#122B2D` / `#2A6660`) | Data plane, verified/allowed grants, runtime user |
| Caution / fence accent (amber) | `#B45309` (`#FFF7ED` / `#F2C69C`) | `#FDBA74` (`#2B2018` / `#7A4D2A`) | Untrusted guest, unknown outcomes, external fencing |
| Deny / ceiling accent (red) | `#B91C1C` (`#FEF2F2` / `#F1B5B5`) | `#FCA5A5` (`#2D191E` / `#7A3640`) | Root policy ceilings, `REFUSED`, `--force-offline` |

## Layout, typography, and iconography

- **Font stack**: `Segoe UI,-apple-system,Helvetica Neue,Arial,sans-serif` (system sans-serif only; no external web-font dependencies).
- **Header bar** (guide/architecture SVGs): uppercase category title at `x=28, y=34` (`13 px`, `font-weight="700"`, `letter-spacing="0.6"`, primary blue), right-aligned subtitle at `x=972, y=34` (`12 px`, muted), and a `1 px` divider line at `y=48`.
- **Footer takeaway**: single-line muted summary at `x=28, y=H-15` (`11.5 px`). Concept cards (`360 × 160`) omit internal footers because prose sits directly beneath the card in `overview.md`.
- **Cards**: `1 px` stroke (`1.25 px` for primary focal nodes), `rx="10"`, top `3.5 px` rounded accent bar (`rx="1.75"`), bold heading (`12–13.5 px`), concise body lines (`10.7–11.2 px`, 1–4 short lines max).
- **Icons**: minimal `18 × 18` linear SVGs (`stroke-width="1.5"`, `stroke-linecap="round"`, `stroke-linejoin="round"`).
- **Connectors**: orthogonal paths with `6 px` rounded corners (`Q` bends), `stroke-width="1.75"`, crisp `9 × 8.4` `<polygon>` arrowheads, and short centered edge labels (`10.5 px`, `font-weight="600"`).
- **Accessibility**: every SVG includes `role="img"`, `aria-labelledby="title description"`, `<title id="title">`, and `<desc id="description">`.

## Regenerating and inspecting diagrams

The 18 guide diagram pairs and 4 concept card pairs are generated with zero external dependencies (Python 3 standard library only):

```sh
python3 docs/scripts/generate-diagrams.py
python3 docs/scripts/generate-concepts.py
```

Before committing any new or updated diagram:

1. **Render PNG previews** of both `-light.svg` and `-dark.svg` (for example with `rsvg-convert -w 1200 <file>.svg -o /tmp/preview.png`) and visually inspect them.
2. **Check geometry and semantics**:
   - No text touches or clips a card border;
   - No connector wire crosses through a label or swimlane title;
   - Dead-end terminal branches (such as normal management routes or `REFUSED` outcomes) have no stray outgoing arrows;
   - Both light and dark themes maintain clear contrast without double borders or white boxes in dark mode.
3. **Run documentation verification**:
   ```sh
   npm --prefix docs run check
   DOCS_BASE=/ npm --prefix docs run build && DOCS_BASE=/ npm --prefix docs run check:built
   DOCS_BASE=/cellglen/ npm --prefix docs run build && DOCS_BASE=/cellglen/ npm --prefix docs run check:built
   ```
