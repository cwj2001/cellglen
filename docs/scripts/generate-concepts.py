#!/usr/bin/env python3
"""Generate 4 CellGlen core concept illustrations in README-matched light & dark SVG."""

from __future__ import annotations

from pathlib import Path
from typing import Dict

OUT_DIR = Path(__file__).resolve().parents[1] / "public" / "concepts"
FONT = "Segoe UI,-apple-system,Helvetica Neue,Arial,sans-serif"

THEMES: Dict[str, Dict[str, str]] = {
    "light": {
        "bg": "#F5F8FF",
        "card": "#FFFFFF",
        "tint": "#EDF3FF",
        "border": "#C9D8ED",
        "text": "#142746",
        "muted": "#586C86",
        "blue": "#235CD7",
        "blue_bg": "#EDF3FF",
        "blue_border": "#B9CEF2",
        "teal": "#0E7C66",
        "teal_bg": "#ECF9F5",
        "teal_border": "#A4DDD0",
        "amber": "#B45309",
        "amber_bg": "#FFF7ED",
        "amber_border": "#F2C69C",
        "grid": "#E4ECF7",
    },
    "dark": {
        "bg": "#162235",
        "card": "#0F1724",
        "tint": "#1D2F4A",
        "border": "#3B5272",
        "text": "#E8F0FF",
        "muted": "#ACBDD6",
        "blue": "#94BAFF",
        "blue_bg": "#1D2F4A",
        "blue_border": "#486898",
        "teal": "#5EEAD4",
        "teal_bg": "#122B2D",
        "teal_border": "#2A6660",
        "amber": "#FDBA74",
        "amber_bg": "#2B2018",
        "amber_border": "#7A4D2A",
        "grid": "#1E2D45",
    },
}


def frame(title: str, desc: str, body: str, t: Dict[str, str]) -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 360 160" role="img" aria-labelledby="title description">
  <title id="title">{title}</title>
  <desc id="description">{desc}</desc>
  <defs>
    <pattern id="cg-dots" width="16" height="16" patternUnits="userSpaceOnUse">
      <circle cx="8" cy="8" r="0.9" fill="{t['grid']}"/>
    </pattern>
  </defs>
  <rect x="0.5" y="0.5" width="359" height="159" rx="10" fill="{t['bg']}" stroke="{t['border']}"/>
  <rect x="1" y="1" width="358" height="158" rx="9.5" fill="url(#cg-dots)"/>
  <g font-family="{FONT}">
{body}
  </g>
</svg>
"""


def svg_image(t: Dict[str, str]) -> str:
    body = f"""    <!-- Stacked OCI/container image layers -->
    <g transform="translate(32, 26)">
      <rect x="0" y="76" width="174" height="32" rx="7" fill="{t['card']}" stroke="{t['border']}"/>
      <rect x="14" y="87" width="42" height="10" rx="3" fill="{t['tint']}"/>
      <text x="66" y="96" font-size="10.5" font-weight="600" fill="{t['muted']}">base OS layer</text>

      <rect x="0" y="38" width="174" height="32" rx="7" fill="{t['card']}" stroke="{t['border']}"/>
      <rect x="14" y="49" width="52" height="10" rx="3" fill="{t['blue_bg']}" stroke="{t['blue_border']}" stroke-width="0.8"/>
      <text x="76" y="58" font-size="10.5" font-weight="600" fill="{t['muted']}">runtime pkgs</text>

      <rect x="0" y="0" width="174" height="32" rx="7" fill="{t['card']}" stroke="{t['blue']}" stroke-width="1.25"/>
      <rect x="14" y="0" width="42" height="3" rx="1.5" fill="{t['blue']}"/>
      <text x="14" y="20.5" font-size="11" font-weight="700" fill="{t['text']}">Preset / OCI Image</text>
    </g>

    <!-- Arrow -->
    <line x1="212" y1="80" x2="236" y2="80" stroke="{t['blue']}" stroke-width="1.75" stroke-linecap="round"/>
    <polygon points="235,75.8 244,80 235,84.2" fill="{t['blue']}"/>

    <!-- Presets pill -->
    <g transform="translate(248, 34)">
      <rect width="80" height="92" rx="9" fill="{t['card']}" stroke="{t['blue_border']}" stroke-dasharray="4 3"/>
      <text x="40" y="24" font-size="9.5" font-weight="700" letter-spacing="0.6" text-anchor="middle" fill="{t['blue']}">PRESETS</text>
      <text x="40" y="46" font-size="11" font-weight="600" text-anchor="middle" fill="{t['text']}">base</text>
      <text x="40" y="63" font-size="11" font-weight="600" text-anchor="middle" fill="{t['text']}">python</text>
      <text x="40" y="80" font-size="11" font-weight="600" text-anchor="middle" fill="{t['text']}">node</text>
    </g>"""
    return frame("Base image concept", "Layered container image or built-in preset used as input to template build.", body, t)


def svg_template(t: Dict[str, str]) -> str:
    body = f"""    <!-- Outer immutable template package -->
    <g transform="translate(26, 22)">
      <rect width="308" height="116" rx="10" fill="{t['card']}" stroke="{t['blue']}" stroke-width="1.25"/>
      <rect x="16" y="0" width="54" height="3.5" rx="1.75" fill="{t['blue']}"/>
      <text x="16" y="25" font-size="11.5" font-weight="700" fill="{t['text']}">Prepared Template</text>
      <rect x="214" y="12" width="78" height="18" rx="9" fill="{t['blue_bg']}" stroke="{t['blue_border']}"/>
      <text x="253" y="24.5" font-size="9" font-weight="700" text-anchor="middle" fill="{t['blue']}">NO SECRETS</text>

      <!-- Left artifact: ext4 rootfs -->
      <g transform="translate(16, 42)">
        <rect width="132" height="58" rx="8" fill="{t['bg']}" stroke="{t['border']}"/>
        <g transform="translate(11, 11)" fill="none" stroke="{t['blue']}" stroke-width="1.4" stroke-linecap="round">
          <ellipse cx="7" cy="3.5" rx="5.5" ry="2" fill="{t['card']}"/>
          <path d="M1.5 3.5v8c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2v-8"/>
          <path d="M1.5 7.5c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2"/>
        </g>
        <text x="31" y="23" font-size="11" font-weight="700" fill="{t['text']}">ext4 rootfs</text>
        <text x="12" y="44" font-size="9.8" fill="{t['muted']}">Reflink-clonable</text>
      </g>

      <!-- Right artifact: Firecracker snapshot -->
      <g transform="translate(160, 42)">
        <rect width="132" height="58" rx="8" fill="{t['bg']}" stroke="{t['border']}"/>
        <g transform="translate(11, 12)" fill="none" stroke="{t['teal']}" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round">
          <rect x="1" y="2" width="14" height="10" rx="1.8" fill="{t['card']}"/>
          <path d="M4.5 5.5v3M8 5.5v3M11.5 5.5v3"/>
        </g>
        <text x="32" y="23" font-size="11" font-weight="700" fill="{t['text']}">VM snapshot</text>
        <text x="12" y="44" font-size="9.8" fill="{t['muted']}">Pre-booted RAM</text>
      </g>
    </g>"""
    return frame("Prepared template concept", "An immutable ext4 root filesystem and Firecracker snapshot with no embedded secrets.", body, t)


def svg_sandbox(t: Dict[str, str]) -> str:
    body = f"""    <!-- Isolated Firecracker microVM box -->
    <g transform="translate(22, 20)">
      <rect width="234" height="120" rx="10" fill="{t['card']}" stroke="{t['teal']}" stroke-width="1.35"/>
      <rect x="14" y="0" width="50" height="3.5" rx="1.75" fill="{t['teal']}"/>
      <circle cx="19" cy="21" r="3.5" fill="{t['teal']}"/>
      <text x="29" y="25" font-size="11.2" font-weight="700" fill="{t['text']}">Firecracker VM</text>
      <rect x="144" y="12" width="78" height="18" rx="9" fill="{t['teal_bg']}" stroke="{t['teal_border']}"/>
      <text x="183" y="24.2" font-size="8.8" font-weight="700" text-anchor="middle" fill="{t['teal']}">SID + TOKEN</text>

      <!-- Terminal envd box -->
      <g transform="translate(14, 40)">
        <rect width="100" height="66" rx="7" fill="{t['tint']}" stroke="{t['blue_border']}"/>
        <text x="10" y="21" font-size="10.8" font-weight="700" fill="{t['blue']}">&gt;_ envd</text>
        <text x="10" y="38" font-size="9.8" fill="{t['text']}">Commands</text>
        <text x="10" y="53" font-size="9.8" fill="{t['muted']}">Files &amp; PTY</text>
      </g>

      <!-- Private ext4 disk box -->
      <g transform="translate(122, 40)">
        <rect width="98" height="66" rx="7" fill="{t['bg']}" stroke="{t['border']}"/>
        <text x="10" y="21" font-size="10.5" font-weight="700" fill="{t['text']}">Private disk</text>
        <text x="10" y="38" font-size="9.8" fill="{t['muted']}">/home/user</text>
        <text x="10" y="53" font-size="9.8" fill="{t['muted']}">Finite TTL</text>
      </g>
    </g>

    <!-- Egress shield wall on right -->
    <line x1="256" y1="80" x2="274" y2="80" stroke="{t['teal']}" stroke-width="1.5" stroke-dasharray="3 2"/>
    <g transform="translate(276, 32)">
      <rect width="62" height="96" rx="8" fill="{t['teal_bg']}" stroke="{t['teal_border']}"/>
      <g transform="translate(22, 15)" fill="none" stroke="{t['teal']}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
        <path d="M9 1 16 3.8v4.8c0 4-2.8 6.4-7 7.6-4.2-1.2-7-3.6-7-7.6V3.8Z" fill="{t['card']}"/>
        <path d="m6.2 8.6 1.8 1.8 3.6-3.6"/>
      </g>
      <text x="31" y="52" font-size="9.2" font-weight="700" text-anchor="middle" fill="{t['teal']}">EGRESS</text>
      <text x="31" y="67" font-size="9.5" text-anchor="middle" fill="{t['text']}">Default</text>
      <text x="31" y="80" font-size="9.5" text-anchor="middle" fill="{t['text']}">deny</text>
    </g>"""
    return frame("Running sandbox concept", "An isolated Firecracker microVM running cellglen-envd with private disk, token authentication, and default-deny egress.", body, t)


def svg_checkpoint(t: Dict[str, str]) -> str:
    body = f"""    <!-- Source VM on left -->
    <g transform="translate(20, 26)">
      <rect width="128" height="106" rx="9" fill="{t['card']}" stroke="{t['blue']}" stroke-width="1.2"/>
      <rect x="12" y="0" width="38" height="3" rx="1.5" fill="{t['blue']}"/>
      <text x="12" y="23" font-size="11" font-weight="700" fill="{t['text']}">Source VM</text>
      <text x="12" y="42" font-size="10" fill="{t['muted']}">Live RAM</text>
      <text x="12" y="58" font-size="10" fill="{t['muted']}">Private disk</text>
      <rect x="10" y="74" width="108" height="20" rx="5" fill="{t['blue_bg']}" stroke="{t['blue_border']}" stroke-width="0.75"/>
      <text x="64" y="87.5" font-size="9.2" font-weight="600" text-anchor="middle" fill="{t['blue']}">Continues live</text>
    </g>

    <!-- Capture arrow -->
    <line x1="148" y1="79" x2="188" y2="79" stroke="{t['teal']}" stroke-width="1.75" stroke-linecap="round"/>
    <polygon points="187,74.8 196,79 187,83.2" fill="{t['teal']}"/>
    <text x="171" y="70" font-size="9.2" font-weight="700" text-anchor="middle" fill="{t['teal']}">Capture</text>

    <!-- Captured copy on right -->
    <g transform="translate(198, 26)">
      <rect width="142" height="106" rx="9" fill="{t['teal_bg']}" stroke="{t['teal']}" stroke-width="1.2" stroke-dasharray="4 3"/>
      <rect x="12" y="0" width="44" height="3" rx="1.5" fill="{t['teal']}"/>
      <text x="12" y="23" font-size="11" font-weight="700" fill="{t['text']}">Checkpoint Copy</text>
      <text x="12" y="42" font-size="9.8" fill="{t['text']}">Captured RAM + disk</text>
      <text x="12" y="58" font-size="9.8" font-weight="600" fill="{t['teal']}">Restore -&gt; New SID</text>
      <rect x="10" y="74" width="122" height="20" rx="5" fill="{t['amber_bg']}" stroke="{t['amber_border']}" stroke-width="0.8"/>
      <text x="71" y="87.5" font-size="9" font-weight="700" text-anchor="middle" fill="{t['amber']}">S3 /dataset separate</text>
    </g>"""
    return frame("Checkpoint concept", "A captured live RAM and private disk copy separate from the running source VM; restore creates a new sandbox identity and does not rewind external S3 datasets.", body, t)


BUILDERS = {
    "image": svg_image,
    "template": svg_template,
    "sandbox": svg_sandbox,
    "checkpoint": svg_checkpoint,
}


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    total = 0
    for name, fn in BUILDERS.items():
        for theme_name, tokens in THEMES.items():
            p = OUT_DIR / f"{name}-{theme_name}.svg"
            p.write_text(fn(tokens), encoding="utf-8")
            total += p.stat().st_size
    print(f"Generated {len(BUILDERS) * 2} concept SVGs, total {total / 1024:.1f} KB")


if __name__ == "__main__":
    main()
