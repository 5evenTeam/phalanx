#!/usr/bin/env python3
"""make_social_card.py — render site/assets/social-card.png (1200x630).

    python tools/make_social_card.py

Dependency: Pillow (+ numpy, used only for the radial glows). The card is drawn
from primitives so it stays identical across machines without a headless browser.
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "site" / "assets" / "social-card.png"
FONTS = Path("C:/Windows/Fonts")

W, H = 1200, 630
BG = (6, 8, 11, 255)
TEXT = (238, 244, 247, 255)
MUTED = (147, 164, 176, 255)
DIM = (109, 125, 136, 255)
ACID = (199, 255, 74, 255)
CYAN = (92, 225, 255, 255)
HAIRLINE = (166, 194, 209, 40)


def font(name: str, size: int) -> ImageFont.FreeTypeFont:
    path = FONTS / name
    if not path.exists():
        raise SystemExit(f"missing font: {path}")
    return ImageFont.truetype(str(path), size)


def tracked(
    draw: ImageDraw.ImageDraw,
    xy: tuple[int, int],
    text: str,
    face: ImageFont.FreeTypeFont,
    fill: tuple[int, int, int, int],
    spacing: float,
) -> int:
    x, y = xy
    for char in text:
        draw.text((x, y), char, font=face, fill=fill)
        x += face.getlength(char) + spacing
    return int(x - xy[0] - spacing * (len(text) > 0))


def glow(size: tuple[int, int], center: tuple[float, float], radius: float,
         color: tuple[int, int, int], peak: float) -> Image.Image:
    """Radial gradient layer, alpha = peak * (1 - d/r)^2 inside the radius."""
    w, h = size
    ys, xs = np.mgrid[0:h, 0:w]
    d = np.sqrt((xs - center[0]) ** 2 + (ys - center[1]) ** 2) / radius
    a = np.clip(1.0 - d, 0.0, 1.0) ** 2 * peak
    layer = np.zeros((h, w, 4), dtype=np.uint8)
    layer[..., 0] = color[0]
    layer[..., 1] = color[1]
    layer[..., 2] = color[2]
    layer[..., 3] = (a * 255).astype(np.uint8)
    return Image.fromarray(layer, "RGBA")


def main() -> int:
    base = Image.new("RGBA", (W, H), BG)

    # Grid.
    grid = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    g = ImageDraw.Draw(grid)
    for x in range(0, W, 42):
        g.line([(x, 0), (x, H)], fill=(166, 194, 209, 9))
    for y in range(0, H, 42):
        g.line([(0, y), (W, y)], fill=(166, 194, 209, 9))
    base = Image.alpha_composite(base, grid)

    # Glows.
    base = Image.alpha_composite(base, glow((W, H), (1030, -40), 620, ACID[0:3] * 1, 0.16))
    base = Image.alpha_composite(base, glow((W, H), (120, 90), 520, CYAN[0:3], 0.07))

    draw = ImageDraw.Draw(base)

    # Brand mark: rounded square, three lime bars, cyan baseline.
    px, py, ps = 64, 52, 52
    draw.rounded_rectangle([px, py, px + ps, py + ps], radius=12,
                           fill=(11, 16, 21, 255), outline=(38, 51, 61, 255), width=1)
    bars = [(11, 26), (21, 37), (31, 47)]
    for i, (top, bottom) in enumerate(bars):
        bx = px + 10 + i * 11
        draw.rectangle([bx, py + top, bx + 5, py + bottom], fill=ACID)
    draw.line([(px + 8, py + 46), (px + ps - 8, py + 46)],
              fill=(92, 225, 255, 170), width=2)

    name = font("consolab.ttf", 20)
    tracked(draw, (px + 70, py + 4), "PHALANX", name, TEXT, 3.6)
    sub = font("consola.ttf", 10)
    tracked(draw, (px + 70, py + 32), "WINDOWS CLIENT INTEGRITY STACK", sub, DIM, 2.0)

    # Right tag.
    tag_text = "AUTHORIZED USE ONLY"
    tag = font("consola.ttf", 11)
    tw = int(sum(tag.getlength(c) + 1.6 for c in tag_text))
    th = 26
    tx = W - 64 - tw - 24
    ty = py + 12
    draw.rounded_rectangle([tx, ty, tx + tw + 24, ty + th], radius=5,
                           outline=(199, 255, 74, 80), width=1)
    tracked(draw, (tx + 12, ty + 8), tag_text, tag, ACID, 1.6)

    # Headline.
    h1 = font("segoeuib.ttf", 84)
    draw.text((62, 176), "Ten layers.", font=h1, fill=TEXT)
    draw.text((62, 262), "One evidence trail.", font=h1, fill=ACID)

    # Lead.
    lead = font("segoeui.ttf", 21)
    draw.text((64, 388),
              "Process, handle, memory, hook, thread, and kernel inspection for",
              font=lead, fill=MUTED)
    draw.text((64, 418),
              "Windows games \u2014 with telemetry that explains the finding.",
              font=lead, fill=MUTED)

    # Rule.
    draw.line([(64, 506), (W - 64, 506)], fill=HAIRLINE, width=1)

    # Stats.
    stats = [("10", "LAYERS"), ("181", "RULES"), ("5.5k", "LINES"), ("5/5", "SMOKE TESTS")]
    sx = 64
    value = font("segoeuib.ttf", 26)
    label = font("consola.ttf", 10)
    for val, lab in stats:
        draw.text((sx, 532), val, font=value, fill=TEXT)
        tracked(draw, (sx, 570), lab, label, DIM, 1.7)
        sx += max(int(value.getlength(val)), int(sum(label.getlength(c) + 1.7 for c in lab))) + 46

    # URL.
    url = font("consola.ttf", 12)
    url_text = "5eventeam.github.io/phalanx"
    draw.text((W - 64 - url.getlength(url_text), 574), url_text, font=url, fill=MUTED)

    base = base.convert("RGB")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    base.save(OUT, "PNG", optimize=True)
    print(f"wrote {OUT.relative_to(ROOT)} ({OUT.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ImportError as exc:  # pragma: no cover
        print(f"Pillow and numpy are required: {exc}", file=sys.stderr)
        sys.exit(2)
