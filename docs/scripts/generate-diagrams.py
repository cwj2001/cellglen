#!/usr/bin/env python3
"""Generate all 18 CellGlen docs architecture/workflow diagrams in README-matched light & dark SVG."""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Dict, List, Optional, Tuple

OUT_DIR = Path(__file__).resolve().parents[1] / "public" / "diagrams"

FONT_FAMILY = "Segoe UI,-apple-system,Helvetica Neue,Arial,sans-serif"

THEMES: Dict[str, Dict[str, str]] = {
    "light": {
        "bg": "#FFFFFF",
        "border": "#C9D8ED",
        "card": "#F5F8FF",
        "tint": "#EDF3FF",
        "inner": "#FFFFFF",
        "text": "#142746",
        "muted": "#586C86",
        "blue": "#235CD7",
        "blue_bg": "#EDF3FF",
        "blue_border": "#B9CEF2",
        "slate": "#536B8C",
        "slate_bg": "#F3F6FA",
        "slate_border": "#C6D3E3",
        "teal": "#0E7C66",
        "teal_bg": "#ECF9F5",
        "teal_border": "#A4DDD0",
        "amber": "#B45309",
        "amber_bg": "#FFF7ED",
        "amber_border": "#F2C69C",
        "red": "#B91C1C",
        "red_bg": "#FEF2F2",
        "red_border": "#F1B5B5",
    },
    "dark": {
        "bg": "#0F1724",
        "border": "#3B5272",
        "card": "#162235",
        "tint": "#1D2F4A",
        "inner": "#0F1724",
        "text": "#E8F0FF",
        "muted": "#ACBDD6",
        "blue": "#94BAFF",
        "blue_bg": "#1D2F4A",
        "blue_border": "#486898",
        "slate": "#8DA6C7",
        "slate_bg": "#1A2638",
        "slate_border": "#425672",
        "teal": "#5EEAD4",
        "teal_bg": "#122B2D",
        "teal_border": "#2A6660",
        "amber": "#FDBA74",
        "amber_bg": "#2B2018",
        "amber_border": "#7A4D2A",
        "red": "#FCA5A5",
        "red_bg": "#2D191E",
        "red_border": "#7A3640",
    },
}


def e(text: str) -> str:
    return escape(text, quote=True)


def icon_svg(name: str, x: float, y: float, color: str, fill_bg: str, text_color: str) -> str:
    """Crisp 18x18 stroke-1.5 linear icons matching README architecture.svg."""
    g = f'<g transform="translate({x}, {y})" fill="none" stroke="{color}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">'
    if name == "terminal":
        body = f'<rect x="1" y="2" width="16" height="13" rx="2" fill="{fill_bg}"/><path d="M5 7l3 2.5L5 12M10 12h3.5" stroke="{text_color}" stroke-width="1.35"/>'
    elif name == "cube":
        body = f'<path d="M9 1.5 16.5 5.5v7L9 16.5 1.5 12.5v-7Z" fill="{fill_bg}"/><path d="m1.5 5.5 7.5 4 7.5-4M9 9.5v7"/>'
    elif name == "db":
        body = f'<ellipse cx="9" cy="4" rx="6" ry="2.2" fill="{fill_bg}"/><path d="M3 4v9.5c0 1.2 2.7 2.2 6 2.2s6-1 6-2.2V4"/><path d="M3 8.8c0 1.2 2.7 2.2 6 2.2s6-1 6-2.2"/>'
    elif name == "shield":
        body = f'<path d="M9 1.5 15.5 4v5c0 4-2.8 6.4-6.5 7.5C5.3 15.4 2.5 13 2.5 9V4Z" fill="{fill_bg}"/><path d="m6.5 9 1.8 1.8 3.4-3.6" stroke="{text_color}" stroke-width="1.4"/>'
    elif name == "lock":
        body = f'<rect x="3" y="8" width="12" height="8" rx="2" fill="{fill_bg}"/><path d="M6 8V5.5a3 3 0 0 1 6 0V8"/>'
    elif name == "key":
        body = f'<circle cx="6.2" cy="9" r="3.4" fill="{fill_bg}"/><path d="M9.6 9H16.5M13.5 9v2.6M16 9v2"/>'
    elif name == "server":
        body = f'<rect x="2" y="2.5" width="14" height="5" rx="1.5" fill="{fill_bg}"/><rect x="2" y="10.5" width="14" height="5" rx="1.5" fill="{fill_bg}"/><circle cx="5" cy="5" r="0.7" fill="{color}"/><circle cx="5" cy="13" r="0.7" fill="{color}"/>'
    elif name == "cloud":
        body = f'<path d="M5.5 14h8a3.2 3.2 0 0 0 .5-6.35A4.6 4.6 0 0 0 5.2 6.8 3.3 3.3 0 0 0 5.5 14Z" fill="{fill_bg}"/>'
    elif name == "file":
        body = f'<path d="M4 2h6.5L14.5 6v10H4Z" fill="{fill_bg}"/><path d="M10.5 2v4h4M6.5 10h5M6.5 13h3.5"/>'
    elif name == "globe":
        body = f'<circle cx="9" cy="9" r="7" fill="{fill_bg}"/><ellipse cx="9" cy="9" rx="3.2" ry="7"/><path d="M2.2 9h13.6"/>'
    elif name == "clock":
        body = f'<circle cx="9" cy="9" r="7" fill="{fill_bg}"/><path d="M9 5v4l2.8 1.8"/>'
    elif name == "check":
        body = f'<circle cx="9" cy="9" r="7" fill="{fill_bg}"/><path d="m6 9.2 2.1 2.1 4-4.2"/>'
    elif name == "alert":
        body = f'<path d="M9 2 16.5 15H1.5Z" fill="{fill_bg}"/><path d="M9 7v3.6M9 13v.3"/>'
    elif name == "snapshot":
        body = f'<rect x="2" y="4" width="14" height="11" rx="2" fill="{fill_bg}"/><circle cx="9" cy="9.5" r="2.8"/><path d="M6.5 4 7.5 2.2h3L11.5 4"/>'
    else:
        body = f'<circle cx="9" cy="9" r="6" fill="{fill_bg}"/>'
    return f"{g}{body}</g>"


def wrap_svg(
    title: str,
    desc: str,
    category: str,
    subtitle: str,
    footer: str,
    body: str,
    height: int,
    t: Dict[str, str],
) -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 {height}" role="img" aria-labelledby="title description">
  <title id="title">{e(title)}</title>
  <desc id="description">{e(desc)}</desc>

  <rect x="0.5" y="0.5" width="999" height="{height - 1}" rx="14" fill="{t['bg']}" stroke="{t['border']}"/>

  <g font-family="{FONT_FAMILY}">
    <text x="28" y="34" font-size="13" font-weight="700" letter-spacing="0.6" fill="{t['blue']}">{e(category)}</text>
    <text x="972" y="34" font-size="12" text-anchor="end" fill="{t['muted']}">{e(subtitle)}</text>
    <line x1="28" y1="48" x2="972" y2="48" stroke="{t['border']}" stroke-width="1"/>
{body}
    <text x="28" y="{height - 15}" font-size="11.5" fill="{t['muted']}">{e(footer)}</text>
  </g>
</svg>
"""


def card(
    x: float,
    y: float,
    w: float,
    h: float,
    heading: str,
    lines: List[Tuple[str, str]],
    t: Dict[str, str],
    accent: str = "blue",
    fill: Optional[str] = None,
    border: Optional[str] = None,
    border_width: float = 1.0,
    dashed: bool = False,
    badge: Optional[str] = None,
    icon: Optional[str] = None,
    accent_bar: bool = True,
    heading_size: float = 13.5,
    rx: int = 10,
) -> str:
    ac = t[accent]
    bg = fill or t["card"]
    bd = border or t["border"]
    dash_attr = ' stroke-dasharray="4 3"' if dashed else ""
    bw_attr = f' stroke-width="{border_width}"' if border_width != 1.0 else ""
    parts = [f'    <g transform="translate({x}, {y})">']
    parts.append(f'      <rect width="{w}" height="{h}" rx="{rx}" fill="{bg}" stroke="{bd}"{bw_attr}{dash_attr}/>')
    if accent_bar:
        bar_w = min(48, max(28, int(w * 0.28)))
        parts.append(f'      <rect x="14" y="0" width="{bar_w}" height="3.5" rx="1.75" fill="{ac}"/>')
    hx = 14
    hy = 25 if accent_bar else 22
    if icon:
        parts.append("      " + icon_svg(icon, 12, 12 if accent_bar else 9, ac, t["tint"], t["text"]))
        hx = 36
        hy = 25.5 if accent_bar else 22.5
    parts.append(f'      <text x="{hx}" y="{hy}" font-size="{heading_size}" font-weight="700" fill="{t["text"]}">{e(heading)}</text>')
    if badge:
        parts.append(f'      <text x="{w - 14}" y="24.5" font-size="10.5" font-weight="600" text-anchor="end" fill="{ac}">{e(badge)}</text>')
    ly = (44 if len(lines) <= 2 else 43) if accent_bar else 39
    step = 17.5 if len(lines) <= 2 else 16.5
    for idx, (txt, style) in enumerate(lines):
        color = t["text"] if style == "primary" else (t[accent] if style == "accent" else t["muted"])
        weight = ' font-weight="600"' if style in ("primary-bold", "accent") else ""
        if style == "primary-bold":
            color = t["text"]
        fs = 11.2 if style in ("primary", "primary-bold") else 10.7
        parts.append(f'      <text x="14" y="{ly + idx * step:.1f}" font-size="{fs}"{weight} fill="{color}">{e(txt)}</text>')
    parts.append("    </g>")
    return "\n".join(parts)


def pill(
    x: float,
    y: float,
    w: float,
    h: float,
    lines: List[str],
    t: Dict[str, str],
    accent: str = "blue",
    fill: Optional[str] = None,
    border: Optional[str] = None,
) -> str:
    bg = fill or t[f"{accent}_bg"]
    bd = border or t[f"{accent}_border"]
    ac = t[accent]
    parts = [f'    <g transform="translate({x}, {y})">']
    parts.append(f'      <rect width="{w}" height="{h}" rx="10" fill="{bg}" stroke="{bd}" stroke-width="1.25"/>')
    cx = w / 2
    n = len(lines)
    start_y = h / 2 - (n - 1) * 8 + 4
    for i, line in enumerate(lines):
        fs = 12 if i == 0 else 10.8
        fw = "700" if i == 0 else "600"
        col = t["text"] if i == 0 else ac
        parts.append(f'      <text x="{cx:.1f}" y="{start_y + i * 16:.1f}" font-size="{fs}" font-weight="{fw}" text-anchor="middle" fill="{col}">{e(line)}</text>')
    parts.append("    </g>")
    return "\n".join(parts)


def panel(
    x: float,
    y: float,
    w: float,
    h: float,
    label: str,
    t: Dict[str, str],
    accent: str = "blue",
    dashed: bool = False,
    fill: Optional[str] = None,
    border: Optional[str] = None,
    tag_right: Optional[str] = None,
) -> str:
    bg = fill or t[f"{accent}_bg"]
    bd = border or t[f"{accent}_border"]
    ac = t[accent]
    dash_attr = ' stroke-dasharray="4 3"' if dashed else ""
    parts = [
        f'    <g transform="translate({x}, {y})">',
        f'      <rect width="{w}" height="{h}" rx="11" fill="{bg}" stroke="{bd}"{dash_attr}/>',
        f'      <text x="14" y="21" font-size="10.5" font-weight="700" letter-spacing="0.6" fill="{ac}">{e(label)}</text>',
    ]
    if tag_right:
        parts.append(f'      <text x="{w - 14}" y="21" font-size="10.5" font-weight="600" text-anchor="end" fill="{t["muted"]}">{e(tag_right)}</text>')
    parts.append("    </g>")
    return "\n".join(parts)


def arrow_h(
    x1: float,
    x2: float,
    y: float,
    color: str,
    top_label: str = "",
    bot_label: str = "",
    t: Optional[Dict[str, str]] = None,
    dashed: bool = False,
) -> str:
    dash = ' stroke-dasharray="4 3"' if dashed else ""
    tip = x2
    end = x2 - 8 if x2 > x1 else x2 + 8
    poly = f"{tip - 9},{y - 4.2} {tip},{y} {tip - 9},{y + 4.2}" if x2 > x1 else f"{tip + 9},{y - 4.2} {tip},{y} {tip + 9},{y + 4.2}"
    mid = (x1 + x2) / 2
    parts = [
        f'    <line x1="{x1}" y1="{y}" x2="{end}" y2="{y}" stroke="{color}" stroke-width="1.75" stroke-linecap="round"{dash}/>',
        f'    <polygon points="{poly}" fill="{color}"/>',
    ]
    if top_label:
        parts.append(f'    <text x="{mid:.1f}" y="{y - 8:.1f}" font-size="10.5" font-weight="600" text-anchor="middle" fill="{color}">{e(top_label)}</text>')
    if bot_label and t:
        parts.append(f'    <text x="{mid:.1f}" y="{y + 14:.1f}" font-size="10" text-anchor="middle" fill="{t["muted"]}">{e(bot_label)}</text>')
    return "\n".join(parts)


def arrow_v(
    x: float,
    y1: float,
    y2: float,
    color: str,
    label: str = "",
    label_side: str = "right",
    dashed: bool = False,
) -> str:
    dash = ' stroke-dasharray="4 3"' if dashed else ""
    down = y2 > y1
    end = y2 - 8 if down else y2 + 8
    poly = f"{x - 4.2},{y2 - 9} {x + 4.2},{y2 - 9} {x},{y2}" if down else f"{x - 4.2},{y2 + 9} {x + 4.2},{y2 + 9} {x},{y2}"
    mid = (y1 + y2) / 2 + 3.5
    parts = [
        f'    <line x1="{x}" y1="{y1}" x2="{x}" y2="{end}" stroke="{color}" stroke-width="1.75" stroke-linecap="round"{dash}/>',
        f'    <polygon points="{poly}" fill="{color}"/>',
    ]
    if label:
        lx = x + 8 if label_side == "right" else x - 8
        anchor = "start" if label_side == "right" else "end"
        parts.append(f'    <text x="{lx}" y="{mid:.1f}" font-size="10.5" font-weight="600" text-anchor="{anchor}" fill="{color}">{e(label)}</text>')
    return "\n".join(parts)


def arrow_path(
    d: str,
    tip_x: float,
    tip_y: float,
    direction: str,
    color: str,
    dashed: bool = False,
) -> str:
    dash = ' stroke-dasharray="4 3"' if dashed else ""
    if direction == "right":
        poly = f"{tip_x - 9},{tip_y - 4.2} {tip_x},{tip_y} {tip_x - 9},{tip_y + 4.2}"
    elif direction == "left":
        poly = f"{tip_x + 9},{tip_y - 4.2} {tip_x},{tip_y} {tip_x + 9},{tip_y + 4.2}"
    elif direction == "down":
        poly = f"{tip_x - 4.2},{tip_y - 9} {tip_x + 4.2},{tip_y - 9} {tip_x},{tip_y}"
    else:
        poly = f"{tip_x - 4.2},{tip_y + 9} {tip_x + 4.2},{tip_y + 9} {tip_x},{tip_y}"
    return (
        f'    <path d="{d}" fill="none" stroke="{color}" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"{dash}/>\n'
        f'    <polygon points="{poly}" fill="{color}"/>'
    )


def lbl(x: float, y: float, text: str, color: str, anchor: str = "middle", weight: str = "600", size: float = 10.5) -> str:
    return f'    <text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" text-anchor="{anchor}" fill="{color}">{e(text)}</text>'


# =====================================================================
# 18 DIAGRAMS
# =====================================================================

def d_single_host_bootstrap(t: Dict[str, str]) -> str:
    parts = [
        panel(28, 64, 944, 110, "ROOT PROVISIONING", t, accent="blue", tag_right="Admin setup"),
        panel(28, 186, 944, 110, "SERVICE USER", t, accent="teal", tag_right="Runtime account"),
        # 6 step cards across x = 44, 198, 352, 506, 660, 814 (w=138, gap=16 -> 814+138=952)
        card(44, 92, 138, 72, "01 · Fetch", [("artifacts fetch", "accent"), ("Firecracker + kernel", "muted")], t, "blue", fill=t["inner"], heading_size=12.5),
        card(198, 214, 138, 72, "02 · Init", [("cellglen init", "accent"), ("Config, TLS & CLI", "muted")], t, "teal", fill=t["inner"], heading_size=12.5),
        card(352, 92, 138, 72, "03 · Host Setup", [("host setup", "accent"), ("Jail, netns, systemd", "muted")], t, "blue", fill=t["inner"], heading_size=12.5),
        card(506, 214, 138, 72, "04 · Doctor", [("cellglen doctor", "accent"), ("KVM & host checks", "muted")], t, "teal", fill=t["inner"], heading_size=12.5),
        # Step 5 bridges Root -> Service User cleanly
        card(660, 92, 138, 194, "05 · Template", [
            ("template build", "accent"),
            ("Root: builds ext4", "primary"),
            ("from container image", "muted"),
            ("User: captures", "primary"),
            ("snapshot & metadata", "muted"),
        ], t, "blue", fill=t["inner"], border=t["blue_border"], border_width=1.25, heading_size=12.5),
        card(814, 92, 138, 72, "06 · Start", [("service start", "accent"), ("cellglen-local unit", "muted")], t, "blue", fill=t["inner"], heading_size=12.5),
        # Connectors 1 -> 2 -> 3 -> 4 -> 5 -> 6
        arrow_path("M 182 128 H 188 Q 190 128 190 132 V 246 Q 190 250 193 250 H 197", 198, 250, "right", t["blue"]),
        arrow_path("M 336 250 H 342 Q 344 250 344 246 V 132 Q 344 128 347 128 H 351", 352, 128, "right", t["teal"]),
        arrow_path("M 490 128 H 496 Q 498 128 498 132 V 246 Q 498 250 501 250 H 505", 506, 250, "right", t["blue"]),
        arrow_h(644, 660, 250, t["teal"]),
        arrow_h(798, 814, 128, t["blue"]),
    ]
    return wrap_svg(
        "Single-host bootstrap with cellglen up",
        "cellglen up runs six ordered steps across root host provisioning and the unprivileged runtime service user: artifacts fetch, init, host setup, doctor, template build, and service start.",
        "SINGLE-HOST BOOTSTRAP",
        "cellglen up · six ordered steps separating admin setup from the runtime account",
        "Keep the service user out of sudo, wheel, and docker; host setup grants exact-path sudo for vmm-helper only.",
        "\n".join(parts),
        328,
        t,
    )


def d_cluster_bootstrap_flow(t: Dict[str, str]) -> str:
    parts = [
        panel(28, 64, 656, 206, "CORE CLUSTER PROVISIONING ORDER", t, accent="blue"),
        panel(726, 64, 246, 206, "OPTIONAL SCALE-OUT", t, accent="teal", dashed=True),
        # 4 cards inside core panel (x=42, 202, 362, 522, w=146, gap=14 -> 522+146=668)
        card(42, 98, 146, 156, "01 · Primary", [
            ("cluster init", "accent"),
            ("PostgreSQL + CAs", "primary"),
            ("Creates vault key", "muted"),
            ("Operator profile", "muted"),
        ], t, "blue", fill=t["inner"], icon="db", heading_size=12.5),
        card(202, 98, 146, 156, "02 · Bundles", [
            ("node-bundle", "accent"),
            ("Per-worker archive", "primary"),
            ("controlAddresses", "muted"),
            ("Target numeric UID", "muted"),
        ], t, "blue", fill=t["inner"], icon="file", heading_size=12.5),
        card(362, 98, 146, 156, "03 · Workers", [
            ("cluster join", "accent"),
            ("host setup + KVM", "primary"),
            ("Build templates", "muted"),
            ("doctor -> start", "muted"),
        ], t, "blue", fill=t["inner"], icon="server", heading_size=12.5),
        card(522, 98, 146, 156, "04 · Publish", [
            ("cluster publish", "accent"),
            ("Primary doctor", "primary"),
            ("Publish PG roster", "muted"),
            ("Start controller", "muted"),
        ], t, "blue", fill=t["inner"], icon="check", heading_size=12.5),
        arrow_h(188, 202, 176, t["blue"]),
        arrow_h(348, 362, 176, t["blue"]),
        arrow_h(508, 522, 176, t["blue"]),
        # Optional scale-out cards (x=742, w=214)
        card(742, 96, 214, 76, "Data Gateway", [
            ("gateway-bundle -> join", "accent"),
            ("Stateless sandbox I/O · no PG", "muted"),
        ], t, "teal", fill=t["inner"], icon="globe", heading_size=12.5),
        card(742, 182, 214, 76, "Controller Replicas", [
            ("controller-bundle + key", "accent"),
            ("Active-active HA on shared PG", "muted"),
        ], t, "teal", fill=t["inner"], icon="server", heading_size=12.5),
        # Branching arrows from Card 4 (668, 176) to Optional cards (742, 134 & 220)
        arrow_path("M 668 176 H 700 Q 706 176 706 170 V 140 Q 706 134 712 134 H 734", 742, 134, "right", t["teal"]),
        arrow_path("M 668 176 H 700 Q 706 176 706 182 V 214 Q 706 220 712 220 H 734", 742, 220, "right", t["teal"]),
    ]
    return wrap_svg(
        "Multi-machine cluster provisioning order",
        "Initialize the primary controller against PostgreSQL, generate per-worker bundles with complete controlAddresses, join and start KVM workers, publish the roster and start the primary, then optionally add data gateways and controller replicas.",
        "MULTI-NODE CLUSTER",
        "Ordered setup from primary controller to KVM workers and optional HA scale-out",
        "Include every controller, worker, gateway, and load-balancer IP in controlAddresses before generating worker bundles.",
        "\n".join(parts),
        304,
        t,
    )


def d_sandbox_request_path(t: Dict[str, str]) -> str:
    parts = [
        panel(28, 64, 944, 100, "PHASE 1 · CREATE SANDBOX (apiUrl)", t, accent="blue", tag_right="Management plane"),
        panel(28, 176, 944, 100, "PHASE 2 · COMMANDS & FILES (sandboxUrl)", t, accent="teal", tag_right="Data plane"),
        # Row 1: 4 cards x=44, 278, 512, 746 (w=206, gap=28 -> 746+206=952)
        card(44, 92, 206, 60, "Application / SDK", [("POST /v2/sandboxes · X-API-KEY", "muted")], t, "blue", fill=t["inner"], icon="terminal", heading_size=12.5),
        card(278, 92, 206, 60, "Controller", [("Validates key & picks node", "muted")], t, "blue", fill=t["inner"], icon="server", heading_size=12.5),
        card(512, 92, 206, 60, "Execution Node", [("Starts Firecracker & lease", "muted")], t, "blue", fill=t["inner"], icon="cube", heading_size=12.5),
        card(746, 92, 206, 60, "SDK Handle", [("Returns SID + access token", "accent")], t, "blue", fill=t["inner"], icon="key", heading_size=12.5),
        arrow_h(250, 278, 122, t["blue"]),
        arrow_h(484, 512, 122, t["blue"]),
        arrow_h(718, 746, 122, t["blue"]),
        # Row 2: 4 cards aligned
        card(44, 204, 206, 60, "SDK Handle", [("Sends sandboxUrl + token", "muted")], t, "teal", fill=t["inner"], icon="key", heading_size=12.5),
        card(278, 204, 206, 60, "Data Proxy / Gateway", [("Routes by SID · no policy DB", "muted")], t, "teal", fill=t["inner"], icon="globe", heading_size=12.5),
        card(512, 204, 206, 60, "Owning Node", [("Checks token + effective expiry", "muted")], t, "teal", fill=t["inner"], icon="shield", heading_size=12.5),
        card(746, 204, 206, 60, "Guest envd", [("Runs commands & file I/O", "accent")], t, "teal", fill=t["inner"], icon="terminal", heading_size=12.5),
        arrow_h(250, 278, 234, t["teal"]),
        arrow_h(484, 512, 234, t["teal"]),
        arrow_h(718, 746, 234, t["teal"]),
    ]
    return wrap_svg(
        "Create a sandbox, then use its handle",
        "The application creates a sandbox via apiUrl on the controller with its API key. The node provisions the guest and returns a sandbox handle, which sends commands and files through sandboxUrl to the owning node for token and expiry checks.",
        "SANDBOX REQUEST PATH",
        "Management create on apiUrl, then direct token-checked I/O on sandboxUrl",
        "Descriptor refusal after accepted execution is not permission to create a replacement; inspect the original request first.",
        "\n".join(parts),
        308,
        t,
    )


def d_deployment_topology(t: Dict[str, str]) -> str:
    parts = [
        # Col 1: Application
        card(28, 108, 156, 108, "Application", [
            ("Official E2B SDKs", "primary"),
            ("cellglen CLI", "muted"),
            ("HTTP API", "muted"),
        ], t, "slate", icon="terminal"),
        # Col 2: Controller + Policy Store
        card(268, 68, 204, 82, "Controller", [
            ("cellglen serve controller", "accent"),
            ("Auth, placement & policy", "muted"),
        ], t, "blue", icon="server"),
        card(268, 192, 204, 80, "Policy Store", [
            ("SQLite (local) or PG (cluster)", "primary"),
            ("Zero live sandbox rows", "muted"),
        ], t, "blue", fill=t["tint"], dashed=True, icon="db"),
        arrow_h(184, 268, 108, t["blue"], "Management", "HTTPS", t),
        arrow_v(370, 150, 192, t["slate"], "Policy"),
        # Col 3: Execution Host Container
        panel(558, 64, 414, 218, "EXECUTION HOST · LINUX /dev/kvm", t, accent="teal", fill=t["card"], border=t["blue_border"]),
        card(574, 96, 178, 60, "Prepared Template", [
            ("ext4 rootfs + snapshot", "muted"),
        ], t, "slate", fill=t["tint"], icon="file", heading_size=12.5, accent_bar=False),
        card(574, 192, 178, 74, "Execution Node", [
            ("node-agent + runtime", "accent"),
            ("Starts & owns microVMs", "muted"),
        ], t, "blue", fill=t["inner"], icon="cube", heading_size=12.5),
        card(782, 96, 174, 78, "Guest MicroVM", [
            ("envd + private disk", "primary"),
            ("Jailed Firecracker", "muted"),
        ], t, "teal", fill=t["inner"], icon="terminal", heading_size=12.5),
        card(782, 208, 174, 58, "External Dataset", [
            ("Optional S3 /dataset", "muted"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal_border"], dashed=True, icon="cloud", heading_size=12.5, accent_bar=False),
        # Connectors into Execution Host (bend at x=536 so labels at x=504 never touch the vertical wire)
        arrow_path("M 472 108 H 530 Q 536 108 536 114 V 222 Q 536 228 542 228 H 566", 574, 228, "right", t["blue"]),
        lbl(504, 100, "Role mTLS", t["blue"]),
        lbl(504, 123, "(cluster)", t["muted"], weight="400", size=10),
        arrow_v(663, 156, 192, t["slate"], "Artifact"),
        arrow_path("M 752 228 H 763 Q 767 228 767 222 V 140 Q 767 134 771 134 H 774", 782, 134, "right", t["teal"]),
        arrow_v(869, 174, 208, t["teal"], "Read-only", dashed=True),
    ]
    return wrap_svg(
        "One controller and one execution node",
        "The application sends management HTTPS requests to the controller backed by SQLite or PostgreSQL. In a cluster, the controller contacts separate execution nodes over private role mTLS to boot jailed Firecracker microVMs from prepared templates with optional read-only S3 datasets.",
        "DEPLOYMENT TOPOLOGY",
        "Control-plane policy separated from KVM execution host ownership",
        "Single-host mode embeds the execution node inside the controller with SQLite; clusters separate roles over private mTLS.",
        "\n".join(parts),
        314,
        t,
    )


def d_configuration_map(t: Dict[str, str]) -> str:
    parts = [
        card(28, 114, 208, 112, "client.json", [
            ("Application + SDK input", "primary"),
            ("apiUrl & sandboxUrl", "accent"),
            ("API key · templateID", "muted"),
        ], t, "amber", fill=t["amber_bg"], border=t["amber_border"], icon="terminal"),
        card(372, 66, 244, 92, "controller.json", [
            ("cellglen serve controller", "accent"),
            ("Public HTTPS listen endpoint", "primary"),
            ("Policy store + node inventory", "muted"),
        ], t, "blue", icon="server"),
        card(372, 178, 244, 92, "data-gateway.json", [
            ("cellglen serve gateway", "accent"),
            ("Optional sandboxUrl listener", "primary"),
            ("Stateless · no policy DB", "muted"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal_border"], dashed=True, icon="globe"),
        card(750, 108, 222, 124, "node-agent.json", [
            ("cellglen serve node-agent", "accent"),
            ("Private mTLS listen endpoint", "primary"),
            ("Capacity, jail & snapshot paths", "muted"),
            ("Root ceiling: vmm-helper.json", "muted"),
        ], t, "blue", border=t["blue_border"], border_width=1.25, icon="cube"),
        # Connectors client -> controller / gateway
        arrow_path("M 236 152 H 262 Q 268 152 268 146 V 118 Q 268 112 274 112 H 364", 372, 112, "right", t["blue"]),
        lbl(318, 104, "apiUrl", t["blue"]),
        lbl(318, 126, "sandboxUrl opt. 1", t["muted"], weight="400", size=10),
        arrow_path("M 236 188 H 262 Q 268 188 268 194 V 218 Q 268 224 274 224 H 364", 372, 224, "right", t["teal"]),
        lbl(318, 216, "sandboxUrl", t["teal"]),
        lbl(318, 238, "option 2", t["muted"], weight="400", size=10),
        # Connectors controller / gateway -> node-agent
        arrow_path("M 616 112 H 712 Q 718 112 718 118 V 146 Q 718 152 724 152 H 742", 750, 152, "right", t["blue"]),
        lbl(672, 103, "nodes[].address", t["blue"]),
        arrow_path("M 616 224 H 712 Q 718 224 718 218 V 192 Q 718 186 724 186 H 742", 750, 186, "right", t["teal"]),
        lbl(672, 238, "nodes[].url", t["teal"]),
    ]
    return wrap_svg(
        "Client input and operator configuration are separate",
        "client.json configures SDK origins and credentials separately from operator daemon configs: controller.json, optional data-gateway.json, and private node-agent.json.",
        "CONFIGURATION MAP",
        "Client SDK inputs stay separate from host daemon configuration files",
        "Standard cluster filenames shown; single-host mode collapses controller and execution-node settings into config/sandboxd.json.",
        "\n".join(parts),
        304,
        t,
    )


def d_credential_map(t: Dict[str, str]) -> str:
    parts = [
        panel(28, 64, 944, 90, "MANAGEMENT CONTROL PLANE", t, accent="blue"),
        card(44, 92, 250, 50, "Raw API Key", [("Client management secret", "muted")], t, "blue", fill=t["inner"], icon="key", heading_size=12.5, accent_bar=False),
        arrow_h(294, 418, 117, t["blue"], "X-API-KEY", "", t),
        card(418, 92, 538, 50, "Controller", [("Hashes incoming key and compares against stored apiKeySha256", "muted")], t, "blue", fill=t["inner"], icon="shield", heading_size=12.5, accent_bar=False),

        panel(28, 166, 944, 134, "NODE TRANSPORT & SANDBOX GRANT", t, accent="teal"),
        card(44, 192, 250, 48, "Host Role Certificate", [("Controller or gateway only", "muted")], t, "blue", fill=t["inner"], icon="lock", heading_size=12.2, accent_bar=False),
        card(44, 244, 250, 48, "Sandbox Token", [("Issued per sandbox handle", "muted")], t, "teal", fill=t["inner"], icon="key", heading_size=12.2, accent_bar=False),
        card(418, 196, 224, 92, "Owning Node", [
            ("Authenticates private hop", "primary"),
            ("Routes to local microVM", "muted"),
        ], t, "teal", fill=t["inner"], icon="server", heading_size=13),
        card(704, 196, 252, 92, "Sandbox Grant Check", [
            ("Current owner + valid token", "primary"),
            ("Effective expiry enforced", "accent"),
        ], t, "teal", fill=t["inner"], border=t["teal_border"], border_width=1.25, icon="check", heading_size=13),
        arrow_h(294, 418, 216, t["blue"], "Private mTLS", "", t),
        arrow_h(294, 418, 268, t["teal"], "X-Access-Token", "", t),
        arrow_h(642, 704, 242, t["teal"], "Verify", "", t),
    ]
    return wrap_svg(
        "Management keys, sandbox tokens and role certificates",
        "The raw management API key is hashed by the controller against apiKeySha256. Host-only controller or gateway role certificates authenticate private node mTLS hops, while the owning node independently checks the sandbox token, current owner, and effective expiry.",
        "CREDENTIAL BOUNDARIES",
        "Three separate credentials — host role mTLS never replaces sandbox token checks",
        "None of these credentials authorizes S3 storage: dataset RO keys are mounted into the guest; broker & checkpoint keys stay host-only.",
        "\n".join(parts),
        332,
        t,
    )


def d_egress_dns_enforcement(t: Dict[str, str]) -> str:
    parts = [
        # Col 1: Inputs
        card(28, 66, 214, 92, "Sandbox Request", [
            ("(baseline - denyOut)", "primary"),
            ("union allowOut", "accent"),
            ("Create or updateNetwork", "muted"),
        ], t, "blue", icon="file", heading_size=13),
        card(28, 174, 214, 102, "Root Policy Ceiling", [
            ("/etc/cellglen/vmm-helper.json", "accent"),
            ("Blocks private, metadata,", "primary"),
            ("& controlAddresses IPs", "muted"),
        ], t, "red", fill=t["red_bg"], border=t["red_border"], icon="shield", heading_size=13),
        # Col 2: Slot nftables
        card(280, 114, 198, 112, "Slot nftables", [
            ("inet cellglen_egress", "accent"),
            ("Default-drop firewall", "primary"),
            ("Generation-tagged ct mark", "muted"),
            ("Enforced per sandbox slot", "muted"),
        ], t, "blue", border=t["blue_border"], border_width=1.25, icon="lock", heading_size=13),
        # Connectors Col 1 -> Col 2
        arrow_path("M 242 112 H 256 Q 261 112 261 118 V 146 Q 261 152 266 152 H 272", 280, 152, "right", t["blue"]),
        arrow_path("M 242 224 H 256 Q 261 224 261 218 V 192 Q 261 186 266 186 H 272", 280, 186, "right", t["red"]),
        # Col 3: DNS Proxy + Decision
        panel(510, 66, 204, 210, "PER-SLOT DNS PROXY", t, accent="blue"),
        card(524, 96, 176, 68, "172.30.0.1:53", [
            ("Direct port 53 blocked", "primary"),
            ("Validates resolved IPs", "muted"),
        ], t, "blue", fill=t["inner"], icon="globe", heading_size=12.5, accent_bar=False),
        pill(524, 196, 176, 64, ["All IPs permitted?", "Check ceiling & prefixes"], t, "blue", fill=t["inner"], border=t["blue_border"]),
        arrow_h(478, 524, 130, t["blue"]),
        arrow_v(612, 164, 196, t["blue"]),
        # Col 4: Outcomes
        card(766, 72, 206, 86, "Return REFUSED", [
            ("Zero firewall grants", "primary"),
            ("Blocked event audited", "muted"),
        ], t, "red", fill=t["red_bg"], border=t["red_border"], icon="alert", heading_size=13),
        card(766, 180, 206, 96, "Timed nftables Grant", [
            ("Millisecond-timed IP set", "primary"),
            ("Netlink TTL readback", "muted"),
            ("Clamped DNS reply", "accent"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal_border"], icon="check", heading_size=13),
        arrow_path("M 700 214 H 728 Q 734 214 734 208 V 121 Q 734 115 740 115 H 758", 766, 115, "right", t["red"]),
        lbl(748, 106, "No", t["red"]),
        arrow_h(700, 766, 236, t["teal"]),
        lbl(733, 252, "Yes", t["teal"]),
    ]
    return wrap_svg(
        "Egress policy intersection and anti-rebinding DNS proxy",
        "Sandbox allowOut and denyOut requests are intersected with the root-owned helper ceiling in /etc/cellglen/vmm-helper.json to build a default-drop nftables table. Guest DNS routes through 172.30.0.1:53, refusing disallowed IPs or installing timed kernel grants with clamped TTLs.",
        "EGRESS & ANTI-REBINDING DNS",
        "Root ceiling intersection and kernel-enforced timed IP grants",
        "Updating a live policy bumps the generation ct mark so previously established connections to revoked targets stop immediately.",
        "\n".join(parts),
        312,
        t,
    )


def d_credential_broker_flow(t: Dict[str, str]) -> str:
    parts = [
        panel(28, 64, 194, 248, "UNTRUSTED GUEST VM", t, accent="amber"),
        panel(240, 64, 494, 248, "EXECUTION HOST · node-agent", t, accent="blue"),
        panel(752, 64, 220, 248, "EXTERNAL HTTPS", t, accent="teal"),

        # Panel 1: Guest
        card(42, 112, 166, 152, "Guest MicroVM", [
            ("Placeholder only", "primary-bold"),
            ("or no header value", "muted"),
            ("No raw broker keys", "accent"),
            ("Per-VM public CA", "muted"),
            ("Sends HTTPS traffic", "muted"),
        ], t, "amber", fill=t["inner"], icon="terminal", heading_size=12.5),

        # Panel 2: DNS Proxy -> Direct vs Broker + Secret Store
        card(254, 134, 158, 96, "Slot DNS Proxy", [
            ("172.30.0.1:53", "accent"),
            ("Splits direct vs.", "primary"),
            ("brokered hosts", "muted"),
        ], t, "blue", fill=t["inner"], icon="globe", heading_size=12.2),
        card(482, 92, 236, 60, "Timed nftables Grant", [
            ("Direct passthrough · zero MITM", "muted"),
        ], t, "teal", fill=t["inner"], icon="check", heading_size=12.5),
        card(482, 164, 236, 72, "Host TLS Broker", [
            ("Ephemeral CA · SNI == Host", "primary"),
            ("Checks route method & path", "muted"),
        ], t, "blue", fill=t["inner"], border=t["blue_border"], border_width=1.25, icon="shield", heading_size=12.5),
        card(482, 252, 236, 48, "Host Secret Store", [
            ("0600 secretFile or RAM /secrets", "muted"),
        ], t, "blue", fill=t["tint"], dashed=True, icon="lock", heading_size=12, accent_bar=False),

        # Panel 3: Upstream
        card(766, 92, 192, 60, "Allowed Website", [
            ("End-to-end TLS untouched", "muted"),
        ], t, "teal", fill=t["inner"], icon="globe", heading_size=12.5),
        card(766, 164, 192, 108, "Target API", [
            ("Injected auth header", "accent"),
            ("Independent upstream TLS", "primary"),
            ("SSRF-safe IP dial", "muted"),
            ("Never follows 3xx", "muted"),
        ], t, "teal", fill=t["inner"], border=t["teal_border"], border_width=1.25, icon="cloud", heading_size=12.5),

        # Arrows
        arrow_h(208, 254, 182, t["amber"]),
        arrow_path("M 412 164 H 432 Q 438 164 438 158 V 128 Q 438 122 444 122 H 474", 482, 122, "right", t["teal"]),
        lbl(448, 113, "Direct", t["teal"]),
        arrow_path("M 412 200 H 474", 482, 200, "right", t["blue"]),
        lbl(447, 192, "Brokered", t["blue"]),
        arrow_v(600, 252, 236, t["blue"]),
        arrow_h(718, 766, 122, t["teal"]),
        arrow_h(718, 766, 200, t["teal"], "Inject", "", t),
    ]
    return wrap_svg(
        "Selective-SNI host credential brokering",
        "Untrusted guest microVMs hold placeholders or no credential values. Ordinary allowed HTTPS bypasses the broker with zero TLS inspection, while brokered domains terminate on node-agent with an ephemeral CA, resolve host secrets, and inject headers over an independent SSRF-safe upstream TLS connection.",
        "CREDENTIAL BROKERING",
        "Selective-SNI host injection — ordinary HTTPS domains bypass inspection",
        "Dynamic vault values stay in worker RAM only; upstream APIs can still echo keys in responses, so treat captures as sensitive.",
        "\n".join(parts),
        346,
        t,
    )


def d_storage_boundaries(t: Dict[str, str]) -> str:
    parts = [
        pill(28, 122, 164, 88, ["Create Storage", "Selection", "none or binding ID"], t, "blue"),
        # Top path: none -> Private Guest Disk
        card(256, 68, 224, 78, "Mode: none", [
            ("No business S3 mount", "primary"),
            ("No S3 credentials loaded", "muted"),
        ], t, "slate", fill=t["slate_bg"], border=t["slate_border"], icon="server", heading_size=13),
        card(670, 68, 302, 78, "Private Guest Disk", [
            ("Writable /home/user · per-sandbox ext4", "primary"),
            ("Private writes never update external S3", "muted"),
        ], t, "blue", border=t["blue_border"], border_width=1.25, icon="file", heading_size=13),
        # Bottom path: Binding -> /dataset -> S3
        card(256, 178, 224, 96, "Trusted Node Config", [
            ("Operator-owned TLS", "primary"),
            ("Endpoint & RO S3 key", "muted"),
            ("Supplied to guest mount", "muted"),
        ], t, "blue", icon="lock", heading_size=13),
        card(520, 178, 200, 96, "Guest /dataset", [
            ("Read-only FUSE mount", "primary"),
            ("Scoped to binding ID", "muted"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal_border"], icon="db", heading_size=13),
        card(768, 178, 204, 96, "External S3 Objects", [
            ("Read-only source data", "primary"),
            ("Backup separately", "muted"),
        ], t, "teal", fill=t["inner"], border=t["teal_border"], dashed=True, icon="cloud", heading_size=13),
        # Connectors
        arrow_path("M 192 146 H 214 Q 220 146 220 140 V 113 Q 220 107 226 107 H 248", 256, 107, "right", t["slate"]),
        lbl(226, 98, "none", t["slate"]),
        arrow_path("M 192 186 H 214 Q 220 186 220 192 V 220 Q 220 226 226 226 H 248", 256, 226, "right", t["blue"]),
        lbl(224, 244, "binding", t["blue"]),
        arrow_h(480, 670, 107, t["blue"], "Writable rootfs", "", t),
        arrow_path("M 368 178 V 162 Q 368 156 374 156 H 815 Q 821 156 821 150 V 150", 821, 146, "up", t["blue"]),
        arrow_h(480, 520, 226, t["teal"]),
        arrow_h(720, 768, 226, t["teal"], "RO", "", t, dashed=True),
    ]
    return wrap_svg(
        "Private disk and read-only dataset boundaries",
        "A sandbox selects either explicit none or a configured storage binding. Bindings use operator-owned TLS and credentials to mount external S3 read-only at /dataset while both choices receive an isolated writable private disk at /home/user.",
        "STORAGE BOUNDARIES",
        "Explicit storage selection isolates writable private disks from read-only S3 datasets",
        "External S3 objects are never modified by private guest writes and are excluded from sandbox checkpoints.",
        "\n".join(parts),
        308,
        t,
    )


def d_deployment_checks(t: Dict[str, str]) -> str:
    parts = [
        # Row 1: 1 -> 2 -> 3 (x=28, 354, 680, w=292, gap=34)
        card(28, 66, 292, 84, "01 · Prepare Stores & Trust", [
            ("Keys, CAs, DB & policies ready", "primary"),
            ("Keep external admission closed", "muted"),
        ], t, "blue", icon="lock", heading_size=13),
        card(354, 66, 292, 84, "02 · Start Execution Nodes", [
            ("Start node-agent workers first", "primary"),
            ("Omit if running embedded single-host", "muted"),
        ], t, "blue", icon="cube", heading_size=13),
        card(680, 66, 292, 84, "03 · Start Controller", [
            ("Loads policy & checks node leases", "primary"),
            ("Recovers accepted work & runs expiry", "muted"),
        ], t, "blue", icon="server", heading_size=13),
        arrow_h(320, 354, 108, t["blue"]),
        arrow_h(646, 680, 108, t["blue"]),
        # S-connector from Card 3 bottom (826, 150) to Card 4 top (174, 190)
        arrow_path("M 826 150 V 164 Q 826 170 820 170 H 180 Q 174 170 174 176 V 182", 174, 190, "down", t["blue"]),
        # Row 2: 4 -> 5 -> 6
        card(28, 190, 292, 84, "04 · Start Optional Gateway", [
            ("Start standalone data-gateway", "primary"),
            ("Stateless sandbox I/O · no policy DB", "muted"),
        ], t, "blue", fill=t["tint"], dashed=True, icon="globe", heading_size=13),
        card(354, 190, 292, 84, "05 · Verify Three Signals", [
            ("Liveness (/healthz) · Admission (/readyz)", "primary"),
            ("Owned guest data path on sandboxUrl", "muted"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal_border"], icon="check", heading_size=13),
        card(680, 190, 292, 84, "06 · Open Admission", [
            ("Enable external load balancer", "primary-bold"),
            ("Route live client traffic", "accent"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal"], border_width=1.4, icon="shield", heading_size=13),
        arrow_h(320, 354, 232, t["teal"]),
        arrow_h(646, 680, 232, t["teal"]),
    ]
    return wrap_svg(
        "Startup and admission checks",
        "Prepare trusted identities and persistent stores with admission closed, start execution nodes then the controller then optional data gateways, and separately verify HTTPS liveness, admission readiness, and an owned guest data path before opening admission.",
        "DEPLOYMENT STARTUP",
        "Ordered boot sequence with independent liveness, admission, and data verification",
        "Liveness (/healthz) checks only the process; verify readiness (/readyz) and a live canary independently.",
        "\n".join(parts),
        308,
        t,
    )


def d_node_drain_eviction(t: Dict[str, str]) -> str:
    parts = [
        card(28, 110, 196, 114, "01 · CAS Drain", [
            ("node drain ID --wait", "accent"),
            ("Stops placement on node", "primary"),
            ("/readyz admitting: false", "muted"),
            ("when all workers drain", "muted"),
        ], t, "blue", icon="shield", heading_size=13),
        pill(256, 126, 146, 82, ["Worker status", "after drain?", "0 VMs · 0 snaps"], t, "blue"),
        arrow_h(224, 256, 167, t["blue"]),
        # Top path: Online clean removal
        card(472, 68, 272, 84, "Clean Online Removal", [
            ("Live mTLS ProveQuiescent check", "primary"),
            ("cluster node-remove --publish", "accent"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal_border"], icon="check", heading_size=13),
        # Bottom path: Permanent host loss
        card(472, 180, 120, 94, "Fence Host", [
            ("Power off OOB", "primary"),
            ("Draining +", "muted"),
            ("expired lease", "muted"),
        ], t, "amber", fill=t["amber_bg"], border=t["amber_border"], icon="alert", heading_size=12),
        card(604, 180, 140, 94, "Force Offline", [
            ("--force-offline", "accent"),
            ("3 safety guards", "primary"),
            ("CLI + server", "muted"),
        ], t, "red", fill=t["red_bg"], border=t["red_border"], icon="lock", heading_size=12),
        arrow_h(592, 604, 227, t["red"]),
        # Final card: Publish roster
        card(794, 110, 178, 114, "Publish Roster", [
            ("New PG revision", "accent"),
            ("Roll controller &", "primary"),
            ("gateway configs", "muted"),
            ("Stale configs fence", "muted"),
        ], t, "blue", border=t["blue_border"], border_width=1.25, icon="db", heading_size=13),
        # Branch arrows
        arrow_path("M 402 150 H 422 Q 428 150 428 144 V 116 Q 428 110 434 110 H 464", 472, 110, "right", t["teal"]),
        lbl(436, 102, "Cleared", t["teal"]),
        arrow_path("M 402 184 H 422 Q 428 184 428 190 V 221 Q 428 227 434 227 H 464", 472, 227, "right", t["amber"]),
        lbl(436, 245, "Fenced", t["amber"]),
        # Merge arrows to Publish Roster
        arrow_path("M 744 110 H 762 Q 768 110 768 116 V 146 Q 768 152 774 152 H 786", 794, 152, "right", t["teal"]),
        arrow_path("M 744 227 H 762 Q 768 227 768 221 V 190 Q 768 184 774 184 H 786", 794, 184, "right", t["red"]),
    ]
    return wrap_svg(
        "Worker draining, clean online removal, and fenced offline eviction",
        "Start with CAS draining to stop new placement on the worker (/readyz reports admitting: false once all eligible workers are draining). Reachable cleared workers are removed cleanly via live mTLS ProveQuiescent; permanently lost hosts require out-of-band fencing and --force-offline before publishing the updated PostgreSQL roster.",
        "DAY-TWO NODE EVICTION",
        "CAS draining, live mTLS quiescence proof, and fenced offline override",
        "Busy reachable workers must clear work first; --force-offline blocks reachable busy nodes, undrained nodes, and deleting the last worker.",
        "\n".join(parts),
        312,
        t,
    )


def d_recovery_path(t: Dict[str, str]) -> str:
    parts = [
        # Decision row (top)
        pill(28, 68, 212, 62, ["1 · Outcome known?", "Confirmed reply received?"], t, "blue"),
        pill(282, 68, 212, 62, ["2 · Recovery needed?", "Lost state or crash?"], t, "blue"),
        pill(634, 68, 232, 62, ["3 · Which state?", "Node metadata vs. guest"], t, "blue"),
        arrow_h(240, 282, 99, t["blue"], "Yes", "", t),
        arrow_h(494, 634, 99, t["blue"], "Yes", "", t),
        # 4 Outcome cards (bottom, x=28, 282, 536, 766)
        card(28, 174, 212, 108, "Observe Same ID", [
            ("Query original intent", "primary"),
            ("Preserve original state", "muted"),
            ("Never blindly replay", "accent"),
        ], t, "amber", fill=t["amber_bg"], border=t["amber_border"], icon="alert", heading_size=13),
        card(282, 174, 212, 108, "Fix Known Cause", [
            ("Correct confirmed failure", "primary"),
            ("Check config or limits", "muted"),
            ("No state recovery needed", "muted"),
        ], t, "slate", fill=t["slate_bg"], border=t["slate_border"], icon="check", heading_size=13),
        card(536, 174, 208, 108, "Node Metadata", [
            ("Same-boot daemon restart", "primary"),
            ("with intact state dir, or", "muted"),
            ("replace the failed node", "accent"),
        ], t, "blue", border=t["blue_border"], icon="server", heading_size=13),
        card(764, 174, 208, 108, "Guest State", [
            ("Restore published shared", "primary"),
            ("checkpoint on receiver", "muted"),
            ("New SID + new token", "accent"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal_border"], icon="snapshot", heading_size=13),
        # Downward connectors
        arrow_v(134, 130, 174, t["amber"], "No"),
        arrow_v(388, 130, 174, t["slate"], "No"),
        arrow_path("M 750 130 V 146 Q 750 152 744 152 H 646 Q 640 152 640 158 V 166", 640, 174, "down", t["blue"]),
        lbl(694, 146, "Metadata", t["blue"]),
        arrow_path("M 750 130 V 146 Q 750 152 756 152 H 862 Q 868 152 868 158 V 166", 868, 174, "down", t["teal"]),
        lbl(812, 146, "Guest", t["teal"]),
    ]
    return wrap_svg(
        "Choose observation or recovery without replay",
        "If an outcome is unknown, observe the same ID and preserve original state rather than replaying. Fix known causes when no recovery is needed; otherwise separate node metadata recovery (same-boot restart or node replacement) from guest state recovery (published checkpoint with a new SID and token).",
        "OBSERVATION & RECOVERY",
        "Observe uncertain work first; separate node metadata from guest state recovery",
        "External S3 datasets are outside node and checkpoint recovery and must be backed up and coordinated separately.",
        "\n".join(parts),
        316,
        t,
    )


def d_lifecycle_outcomes(t: Dict[str, str]) -> str:
    parts = [
        card(28, 124, 182, 92, "Create Once", [
            ("POST /v2/sandboxes", "accent"),
            ("Single request attempt", "muted"),
        ], t, "blue", icon="terminal", heading_size=13),
        # 3 outcome rows
        card(272, 66, 290, 62, "SDK-Ready", [
            ("Usable descriptor: SID + access token", "primary"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal_border"], icon="check", heading_size=12.8),
        card(612, 66, 360, 62, "Delete or Effective Expiry", [
            ("Explicit delete or TTL enters owned cleanup", "muted"),
        ], t, "teal", icon="shield", heading_size=12.8),
        arrow_h(562, 612, 97, t["teal"]),

        card(272, 140, 420, 62, "Rejected Before Start", [
            ("Explicit refusal before execution — no sandbox started", "muted"),
        ], t, "slate", fill=t["slate_bg"], border=t["slate_border"], icon="server", heading_size=12.8),

        card(272, 214, 290, 62, "Unknown Outcome", [
            ("Timeout, lost reply, or late refusal", "primary"),
        ], t, "amber", fill=t["amber_bg"], border=t["amber_border"], icon="alert", heading_size=12.8),
        card(612, 214, 360, 62, "Inspect Original Work", [
            ("Observe same ID · preserve state · never blindly replay", "accent"),
        ], t, "amber", icon="lock", heading_size=12.8),
        arrow_h(562, 612, 245, t["amber"]),

        # Branching arrows from Create Once (210, 170)
        arrow_path("M 210 170 H 236 Q 242 170 242 164 V 103 Q 242 97 248 97 H 264", 272, 97, "right", t["teal"]),
        arrow_h(210, 272, 171, t["slate"]),
        arrow_path("M 210 170 H 236 Q 242 170 242 176 V 239 Q 242 245 248 245 H 264", 272, 245, "right", t["amber"]),
    ]
    return wrap_svg(
        "Ordinary creation outcomes",
        "A create request yields an SDK-ready descriptor, a pre-start rejection, or an unknown outcome. Unknown outcomes require inspecting the original request instead of replaying; ready sandboxes clean up on delete or expiry.",
        "LIFECYCLE OUTCOMES",
        "Creation outcomes — inspect uncertain replies rather than replaying",
        "A 409 descriptor refusal after acceptance means the sandbox may already be running — inspect before retrying.",
        "\n".join(parts),
        308,
        t,
    )


def d_timeout_scopes(t: Dict[str, str]) -> str:
    parts = [
        # Top row: Wait interruption chain (y=66, h=70)
        card(28, 66, 290, 70, "01 · Caller Waits", [
            ("Exec, PTY, or file watch stream", "muted"),
        ], t, "blue", icon="clock", heading_size=13),
        card(354, 66, 290, 70, "02 · Wait Interrupted", [
            ("Client timeout, abort, or disconnect", "primary"),
        ], t, "amber", fill=t["amber_bg"], border=t["amber_border"], icon="alert", heading_size=13),
        card(680, 66, 292, 70, "03 · Caller Detached", [
            ("Guest process may still be running", "accent"),
        ], t, "amber", border=t["amber_border"], border_width=1.25, icon="terminal", heading_size=13),
        arrow_h(318, 354, 101, t["amber"]),
        arrow_h(644, 680, 101, t["amber"]),
        # Split drop from Card 3 (826, 136) into 2 independent bottom scope panels
        arrow_path("M 826 136 V 152 Q 826 158 820 158 H 264 Q 258 158 258 164 V 168", 258, 176, "down", t["blue"]),
        arrow_path("M 826 136 V 152 Q 826 158 820 158 H 750 Q 744 158 744 164 V 168", 744, 176, "down", t["teal"]),
        # Bottom-Left: Process Scope
        panel(28, 176, 460, 114, "PROCESS SCOPE (INDEPENDENT)", t, accent="blue"),
        card(42, 206, 200, 72, "Terminate Process", [
            ("Send explicit signal", "primary"),
            ("only if needed", "muted"),
        ], t, "blue", fill=t["inner"], heading_size=12.5),
        card(274, 206, 200, 72, "Check Settlement", [
            ("Verify process exit", "primary"),
            ("Sandbox may still exist", "muted"),
        ], t, "blue", fill=t["inner"], heading_size=12.5),
        arrow_h(242, 274, 242, t["blue"]),
        # Bottom-Right: Sandbox Scope
        panel(512, 176, 460, 114, "SANDBOX SCOPE (INDEPENDENT)", t, accent="teal"),
        card(526, 206, 200, 72, "Delete or Expiry", [
            ("Explicit sandbox delete", "primary"),
            ("or effective TTL expiry", "muted"),
        ], t, "teal", fill=t["inner"], heading_size=12.5),
        card(758, 206, 200, 72, "Owned Removal", [
            ("Enters cleanup path", "primary"),
            ("Inspect if uncertain", "muted"),
        ], t, "teal", fill=t["inner"], heading_size=12.5),
        arrow_h(726, 758, 242, t["teal"]),
    ]
    return wrap_svg(
        "Caller waiting is not process or sandbox lifetime",
        "A client wait timeout, abort, or stream disconnect detaches the caller while the guest process may keep running. Process termination and sandbox deletion or expiry are independent scopes.",
        "TIMEOUT & LIFETIME SCOPES",
        "Ending a client wait or stream disconnect does not stop the guest process or sandbox",
        "Manage client timeouts, guest processes, and sandbox lifetimes independently.",
        "\n".join(parts),
        322,
        t,
    )


def d_application_http_path(t: Dict[str, str]) -> str:
    parts = [
        card(28, 122, 152, 96, "Client Request", [
            ("SID + guest port", "primary"),
            ("+ sandbox token", "muted"),
            ("Public HTTPS", "accent"),
        ], t, "blue", icon="globe", heading_size=12.2),
        pill(210, 128, 138, 84, ["Any selector", "or token", "header?"], t, "blue"),
        arrow_h(180, 210, 170, t["blue"]),
        # Top DEAD END: Management / Health (ZERO outgoing arrow!)
        card(442, 64, 246, 62, "Management / Health", [
            ("Normal controller routes (no guest hop)", "muted"),
        ], t, "slate", fill=t["slate_bg"], border=t["slate_border"], icon="server", heading_size=12.5),
        # Middle: Pinned Node Hop (Yes · Remote) -> ONLY down into Owning Node Check!
        card(442, 140, 194, 54, "Pinned Node Hop", [
            ("Private role mTLS", "accent"),
        ], t, "blue", icon="lock", heading_size=12.5, accent_bar=False),
        # Bottom sequential chain: Owning Node Check -> Strip Headers -> Guest App
        card(442, 214, 194, 74, "Owning Node Check", [
            ("Owner, token, expiry", "primary"),
            ("Host loopback mapping", "muted"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal_border"], icon="shield", heading_size=12.5),
        card(662, 214, 142, 74, "Strip Headers", [
            ("Drop platform creds", "primary"),
            ("Keep app Auth", "accent"),
        ], t, "teal", heading_size=12.5),
        card(830, 214, 142, 74, "Guest App", [
            ("Guest net interface", "primary"),
            ("Declared port", "accent"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal"], border_width=1.25, icon="terminal", heading_size=12.5),
        # Connectors
        arrow_path("M 279 128 V 101 Q 279 95 285 95 H 434", 442, 95, "right", t["slate"]),
        lbl(360, 88, "No · Normal", t["slate"]),
        arrow_h(348, 442, 167, t["blue"], "Yes · Remote", "", t),
        arrow_path("M 279 212 V 245 Q 279 251 285 251 H 434", 442, 251, "right", t["teal"]),
        lbl(360, 267, "Yes · Embedded", t["teal"]),
        arrow_v(539, 194, 214, t["blue"]),
        arrow_h(636, 662, 251, t["teal"]),
        arrow_h(804, 830, 251, t["teal"]),
    ]
    return wrap_svg(
        "Declared application HTTP routing and authorization",
        "Requests carrying any sandbox selector or token enter data routing before management and health routes. Remote traffic takes a pinned role-mTLS hop to the owning node, which checks owner, token, expiry, and declared port, then strips platform headers while keeping app Authorization.",
        "DECLARED APPLICATION HTTP",
        "Sandbox headers route before management; platform credentials are stripped before the guest",
        "Public requests carrying any sandbox selector or token enter data routing even when invalid; app Authorization is preserved.",
        "\n".join(parts),
        320,
        t,
    )


def d_create_intent_recovery(t: Dict[str, str]) -> str:
    parts = [
        card(28, 122, 156, 96, "01 · Save Intent", [
            ("Persist owner,", "primary"),
            ("key & full spec", "accent"),
            ("before POST", "muted"),
        ], t, "blue", icon="file", heading_size=12),
        card(206, 122, 152, 96, "02 · POST Once", [
            ("Submit saved", "primary"),
            ("create intent", "muted"),
            ("Single attempt", "muted"),
        ], t, "blue", icon="terminal", heading_size=12),
        pill(380, 130, 108, 80, ["Descriptor", "saved?"], t, "blue"),
        arrow_h(184, 206, 170, t["blue"]),
        arrow_h(358, 380, 170, t["blue"]),
        # Top path: GET saved descriptor
        card(544, 68, 226, 78, "GET Saved Descriptor", [
            ("Read-only status check", "primary"),
            ("Observes same operation", "muted"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal_border"], icon="check", heading_size=12.5),
        # Bottom path: Reenter identical POST
        card(544, 182, 106, 92, "POST Same", [
            ("Identical", "primary"),
            ("owner, key", "accent"),
            ("& spec", "muted"),
        ], t, "amber", fill=t["amber_bg"], border=t["amber_border"], heading_size=12.2),
        card(664, 182, 114, 92, "Query First", [
            ("Check same", "primary"),
            ("operation ID;", "muted"),
            ("only if absent", "accent"),
        ], t, "amber", heading_size=12.2),
        arrow_h(650, 664, 228, t["amber"]),
        # Right final card
        card(824, 116, 148, 108, "Read Outcome", [
            ("Acceptance &", "primary"),
            ("current state", "muted"),
            ("Keep original ID", "accent"),
            ("& lifetime", "muted"),
        ], t, "teal", border=t["teal"], border_width=1.25, icon="shield", heading_size=12.2),
        # Branch arrows
        arrow_path("M 488 154 H 506 Q 512 154 512 148 V 113 Q 512 107 518 107 H 536", 544, 107, "right", t["teal"]),
        lbl(516, 98, "Yes", t["teal"]),
        arrow_path("M 488 186 H 506 Q 512 186 512 192 V 222 Q 512 228 518 228 H 536", 544, 228, "right", t["amber"]),
        lbl(514, 245, "No reply", t["amber"]),
        # Merge arrows to Read Outcome
        arrow_path("M 770 107 H 794 Q 800 107 800 113 V 148 Q 800 154 806 154 H 816", 824, 154, "right", t["teal"]),
        arrow_path("M 778 228 H 794 Q 800 228 800 222 V 192 Q 800 186 806 186 H 816", 824, 186, "right", t["amber"]),
    ]
    return wrap_svg(
        "Recover one saved create intent",
        "Save the full owner, key, and spec before POST. With a saved descriptor, GET observes the operation read-only; with no reply, reentering the identical POST queries that identity first and submits only after confirmed absence.",
        "CREATE INTENT RECOVERY",
        "Persist owner, key, and spec before POST; never invent a new key after a lost reply",
        "Both recovery paths observe the same owner and operation without creating a duplicate sandbox or replacing the original key.",
        "\n".join(parts),
        310,
        t,
    )


def d_full_checkpoint_restore(t: Dict[str, str]) -> str:
    parts = [
        card(28, 122, 166, 94, "Source Sandbox", [
            ("Quiesce guest if", "primary"),
            ("consistency needed", "muted"),
        ], t, "blue", icon="terminal", heading_size=12.8),
        card(250, 114, 184, 110, "Full Snapshot", [
            ("Live RAM + private disk", "primary"),
            ("Complete graph retained", "muted"),
            ("Source sandbox thaws", "accent"),
        ], t, "blue", border=t["blue_border"], border_width=1.25, icon="snapshot", heading_size=12.8),
        # Middle: Shared checkpoint
        card(494, 126, 214, 86, "Committed Checkpoint", [
            ("Shared object store", "primary"),
            ("Complete graph + receipt", "muted"),
        ], t, "blue", icon="cloud", heading_size=12.2),
        # Right-top: New Sandbox
        card(774, 66, 198, 96, "New Sandbox", [
            ("New SID + new token", "accent"),
            ("Restored RAM & disk", "primary"),
            ("Reauthorize broker grants", "muted"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal"], border_width=1.25, icon="cube", heading_size=12.8),
        # Right-bottom: External /dataset
        card(774, 196, 198, 78, "External /dataset", [
            ("Excluded from capture", "primary"),
            ("Needs separate S3 backup", "muted"),
        ], t, "amber", fill=t["amber_bg"], border=t["amber_border"], dashed=True, icon="alert", heading_size=12.5),
        # Arrows
        arrow_h(194, 250, 169, t["blue"], "Capture", "", t),
        arrow_h(434, 494, 169, t["blue"], "Publish", "", t),
        arrow_path("M 342 114 V 96 Q 342 90 348 90 H 766", 774, 90, "right", t["teal"]),
        lbl(560, 82, "Local restore", t["teal"]),
        arrow_path("M 708 169 H 736 Q 742 169 742 163 V 136 Q 742 130 748 130 H 766", 774, 130, "right", t["blue"]),
        lbl(742, 118, "Receiver", t["blue"]),
        arrow_path("M 342 224 V 230 Q 342 236 348 236 H 766", 774, 236, "right", t["amber"], dashed=True),
        lbl(560, 252, "Not captured", t["amber"]),
    ]
    return wrap_svg(
        "Full capture and new-identity restore",
        "Capture saves live RAM and private disk and thaws the source sandbox. Restore locally or from a published shared checkpoint to create a new sandbox ID and token; external S3 datasets are outside capture and need separate backups.",
        "CHECKPOINT & RESTORE",
        "Full RAM and private disk capture; every restore creates a new SID and token",
        "Captures may hold sensitive guest RAM/files; restore keeps captured egress (within ceiling) but strips broker credential grants.",
        "\n".join(parts),
        310,
        t,
    )


def d_capture_restore_timeline(t: Dict[str, str]) -> str:
    parts = [
        card(28, 120, 158, 92, "Before Capture", [
            ("Private file A", "primary"),
            ("Process P alive", "muted"),
        ], t, "blue", icon="file", heading_size=12.2),
        card(208, 116, 150, 100, "Full Capture", [
            ("RAM + disk", "primary"),
            ("Copy at A saved", "muted"),
            ("Source thaws", "accent"),
        ], t, "blue", border=t["blue_border"], border_width=1.25, icon="snapshot", heading_size=12.2),
        arrow_h(186, 208, 166, t["blue"]),
        # Top lane: Source continues
        card(402, 68, 338, 78, "Source Continues", [
            ("Writes private file B · process P continues", "primary"),
            ("Original SID & lifetime unchanged", "muted"),
        ], t, "blue", icon="terminal", heading_size=12.8),
        # Bottom lane: Copy -> Restore -> Fork
        card(402, 184, 108, 88, "Copy A", [
            ("Optional", "primary"),
            ("shared", "muted"),
            ("receipt", "muted"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal_border"], heading_size=12.2),
        card(522, 184, 96, 88, "Restore", [
            ("New SID", "accent"),
            ("New token", "muted"),
        ], t, "teal", heading_size=12.2),
        card(630, 184, 110, 88, "Fork at A", [
            ("Sees file A", "primary"),
            ("Process P", "muted"),
            ("continues", "muted"),
        ], t, "teal", fill=t["teal_bg"], border=t["teal"], border_width=1.25, heading_size=12.2),
        arrow_h(510, 522, 228, t["teal"]),
        arrow_h(618, 630, 228, t["teal"]),
        # Right caution card: Fence Effects
        card(788, 108, 184, 122, "Fence Effects", [
            ("External S3 dataset", "primary"),
            ("is not rolled back", "accent"),
            ("Coordinate business", "muted"),
            ("side effects separately", "muted"),
        ], t, "amber", fill=t["amber_bg"], border=t["amber_border"], icon="alert", heading_size=12.8),
        # Split & merge arrows
        arrow_path("M 358 150 H 374 Q 380 150 380 144 V 113 Q 380 107 386 107 H 394", 402, 107, "right", t["blue"]),
        arrow_path("M 358 182 H 374 Q 380 182 380 188 V 222 Q 380 228 386 228 H 394", 402, 228, "right", t["teal"]),
        arrow_path("M 740 107 H 760 Q 766 107 766 113 V 146 Q 766 152 772 152 H 780", 788, 152, "right", t["blue"]),
        arrow_path("M 740 228 H 760 Q 766 228 766 222 V 192 Q 766 186 772 186 H 780", 788, 186, "right", t["teal"]),
    ]
    return wrap_svg(
        "Example capture and restore timeline",
        "Conceptual sequence, not measured latency. A source sandbox with file A and process P is captured and thawed, continuing to file B while a restored fork starts at file A with a new SID and token. External datasets are not rolled back.",
        "CAPTURE & FORK TIMELINE",
        "Source and fork diverge after capture — external datasets are never rolled back",
        "Conceptual sequence, not measured latency. Fence external business side effects whenever forking a running workload.",
        "\n".join(parts),
        308,
        t,
    )


BUILDERS = {
    "single-host-bootstrap": d_single_host_bootstrap,
    "cluster-bootstrap-flow": d_cluster_bootstrap_flow,
    "sandbox-request-path": d_sandbox_request_path,
    "deployment-topology": d_deployment_topology,
    "configuration-map": d_configuration_map,
    "credential-map": d_credential_map,
    "egress-dns-enforcement": d_egress_dns_enforcement,
    "credential-broker-flow": d_credential_broker_flow,
    "storage-boundaries": d_storage_boundaries,
    "deployment-checks": d_deployment_checks,
    "node-drain-eviction": d_node_drain_eviction,
    "recovery-path": d_recovery_path,
    "lifecycle-outcomes": d_lifecycle_outcomes,
    "timeout-scopes": d_timeout_scopes,
    "application-http-path": d_application_http_path,
    "create-intent-recovery": d_create_intent_recovery,
    "full-checkpoint-restore": d_full_checkpoint_restore,
    "capture-restore-timeline": d_capture_restore_timeline,
}


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    total_bytes = 0
    for name, fn in BUILDERS.items():
        for theme_name, tokens in THEMES.items():
            svg = fn(tokens)
            out_path = OUT_DIR / f"{name}-{theme_name}.svg"
            out_path.write_text(svg, encoding="utf-8")
            total_bytes += out_path.stat().st_size
    print(f"Generated {len(BUILDERS) * 2} SVGs ({len(BUILDERS)} light/dark pairs) in {OUT_DIR}, total {total_bytes / 1024:.1f} KB")


if __name__ == "__main__":
    main()
