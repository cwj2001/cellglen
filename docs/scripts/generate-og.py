"""Render the CellGlen share card with Pillow and the system DejaVu Sans fonts."""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

SCALE = 3
INK, BLUE, ICE, RULE = '#142746', '#235CD7', '#EDF3FF', '#C9D8ED'
image = Image.new('RGB', (1200 * SCALE, 630 * SCALE), 'white')
draw = ImageDraw.Draw(image)


def text(x, y, label, size, color, bold=False):
    face = 'DejaVuSans-Bold.ttf' if bold else 'DejaVuSans.ttf'
    draw.text((x * SCALE, y * SCALE), label, color, font=ImageFont.truetype(face, size * SCALE), anchor='ls')


def cell(x, y, unit, stroke, mark=False):
    # Same 32-unit geometry as public/mark.svg and the README hero.
    def points(coords):
        return [((x + a * unit) * SCALE, (y + b * unit) * SCALE) for a, b in coords]

    outline = points([(16, 3), (28, 10), (28, 22), (16, 29), (4, 22), (4, 10), (16, 3)])
    draw.polygon(outline, ICE if mark else 'white')
    draw.line(outline, stroke, width=unit * 2, joint='curve')
    draw.line(points([(4, 10), (16, 17), (28, 10)]), stroke, width=unit * 2)
    draw.line(points([(16, 17), (16, 29)]), stroke, width=unit * 2)
    if mark:
        draw.line(points([(10, 7), (22, 14), (22, 21), (16, 25)]), INK, width=unit * SCALE, joint='curve')


text(76, 244, 'CellGlen', 116, INK, bold=True)
text(84, 330, 'Self-hosted Firecracker microVMs', 36, INK)
text(84, 385, 'for AI agents on Linux KVM', 36, INK)
draw.rounded_rectangle((84 * SCALE, 436 * SCALE, 172 * SCALE, 442 * SCALE), 9, BLUE)
draw.line([(713 * SCALE, 468 * SCALE), (929 * SCALE, 344 * SCALE), (1113 * SCALE, 450 * SCALE)], RULE, 6)
cell(737, 82, 12, BLUE, mark=True)
cell(639, 396, 5, BLUE)
cell(1049, 387, 4, '#586C86')
image.resize((1200, 630), Image.Resampling.LANCZOS).save(Path(__file__).resolve().parents[1] / 'public/og-card.png')
