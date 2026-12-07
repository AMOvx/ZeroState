"""Animated GitHub README banner (assets/banner.svg):
Obsidian wave lines damping into a Cryo-Mint ZeroState horizon behind the pulsing ZeroState mark.
Pure SVG/SMIL — renders natively on GitHub with zero JavaScript. Run: python tools/make_banner.py
"""
import math
from pathlib import Path

W, H = 1280, 400


def damped_wave(y0: float, amp: float, cycles: float, phase: float) -> str:
    """Horizontal wave turbulent on the left, collapsing smoothly to dead-flat ZeroState on the right."""
    pts = []
    for i in range(0, 161):
        u = i / 160.0
        x = u * W
        damp = max(0.0, 1.0 - u * 1.35) ** 1.65
        y = y0 + amp * damp * math.sin(u * cycles * 2.0 * math.pi + phase)
        pts.append(f"{x:.1f},{y:.1f}")
    return "M" + " L".join(pts)


lines = []
for l in range(14):
    y0 = H * (l + 1) / 15.0
    op = 0.045 + 0.065 * ((l * 5) % 5) / 4.0
    d1 = damped_wave(y0, 8 + (l % 4) * 4, 4 + (l % 3), l * 0.9)
    d2 = damped_wave(y0, 8 + (l % 4) * 4, 4 + (l % 3), l * 0.9 + math.pi)
    dur = 4.2 + (l % 4) * 0.9
    is_center = (l == 6)
    stroke = "#2ef2c8" if is_center else "#ffffff"
    stroke_op = 0.24 if is_center else op
    sw = "1.5" if is_center else "1.1"
    lines.append(
        f'<path d="{d1}" stroke="{stroke}" stroke-opacity="{stroke_op:.3f}" stroke-width="{sw}" fill="none">'
        f'<animate attributeName="d" values="{d1};{d2};{d1}" dur="{dur:.1f}s" repeatCount="indefinite"/></path>'
    )

svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">
<defs>
  <radialGradient id="glow" cx="50%" cy="50%" r="50%">
    <stop offset="0" stop-color="#2ef2c8" stop-opacity=".13"/>
    <stop offset="1" stop-color="#2ef2c8" stop-opacity="0"/>
  </radialGradient>
  <linearGradient id="fade" x1="0" x2="1">
    <stop offset="0" stop-color="#030406"/>
    <stop offset=".10" stop-color="#030406" stop-opacity="0"/>
    <stop offset=".90" stop-color="#030406" stop-opacity="0"/>
    <stop offset="1" stop-color="#030406"/>
  </linearGradient>
</defs>
<rect width="{W}" height="{H}" rx="24" fill="#030406"/>
<g>{"".join(lines)}</g>
<rect width="{W}" height="{H}" rx="24" fill="url(#fade)"/>
<circle cx="{W / 2}" cy="148" r="150" fill="url(#glow)">
  <animate attributeName="r" values="125;165;125" dur="5.0s" repeatCount="indefinite"/>
</circle>
<g transform="translate({W / 2 - 75} 66) scale(.293)">
  <rect width="512" height="512" rx="112" fill="#000"/>
  <rect x="3" y="3" width="506" height="506" rx="109" fill="none" stroke="#272d37" stroke-width="6"/>
  <g fill="none" stroke="#fff" stroke-linecap="round" stroke-linejoin="round">
    <path d="M 392.9 186.4 A 138 138 0 0 0 119.1 186.4" stroke-width="11" opacity="0.26">
      <animate attributeName="opacity" values="0.26;0.10;0.26" dur="3.0s" repeatCount="indefinite"/>
    </path>
    <path d="M 392.9 325.6 A 138 138 0 0 1 119.1 325.6" stroke-width="11" opacity="0.26">
      <animate attributeName="opacity" values="0.26;0.10;0.26" dur="3.0s" repeatCount="indefinite"/>
    </path>
    <path d="M 358.5 196.6 A 103 103 0 0 0 153.5 196.6" stroke-width="13" opacity="0.56">
      <animate attributeName="opacity" values="0.56;0.25;0.56" dur="3.0s" begin="0.35s" repeatCount="indefinite"/>
    </path>
    <path d="M 358.5 315.4 A 103 103 0 0 1 153.5 315.4" stroke-width="13" opacity="0.56">
      <animate attributeName="opacity" values="0.56;0.25;0.56" dur="3.0s" begin="0.35s" repeatCount="indefinite"/>
    </path>
    <path d="M 324.0 207.8 A 68 68 0 0 0 188.0 207.8" stroke-width="15" opacity="1"/>
    <path d="M 324.0 304.2 A 68 68 0 0 1 188.0 304.2" stroke-width="15" opacity="1"/>
    <path d="M 76 256 C 96 232 112 232 128 256 C 144 274 162 270 182 258 C 198 255 212 256 224 256" stroke-width="13"/>
    <path d="M 288 256 L 436 256" stroke-width="13"/>
    <circle cx="256" cy="256" r="13.5" fill="#2ef2c8" stroke="none">
      <animate attributeName="fill" values="#ffffff;#2ef2c8;#ffffff" dur="3.2s" repeatCount="indefinite"/>
    </circle>
  </g>
</g>
<text x="{W / 2 + 9}" y="290" text-anchor="middle" fill="#f4f6f9" font-family="Segoe UI, Helvetica, Arial, sans-serif" font-size="40" font-weight="600" letter-spacing="18">ZEROSTATE</text>
<text x="{W / 2}" y="330" text-anchor="middle" fill="#7b8494" font-family="Segoe UI, Helvetica, Arial, sans-serif" font-size="17">Reclaim every frame your PC wastes.</text>
<rect x="{W / 2 - 36}" y="352" width="72" height="3" rx="1.5" fill="#2ef2c8">
  <animate attributeName="width" values="24;72;24" dur="2.8s" repeatCount="indefinite"/>
  <animate attributeName="x" values="{W / 2 - 12};{W / 2 - 36};{W / 2 - 12}" dur="2.8s" repeatCount="indefinite"/>
</rect>
</svg>'''

out = Path(__file__).resolve().parent.parent / "assets" / "banner.svg"
out.write_text(svg, encoding="utf-8")
print("wrote", out, len(svg) // 1024, "KB")
