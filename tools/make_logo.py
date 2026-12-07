"""Renders the ZeroState logo ("The Zero Horizon"):
Three precision concentric stadium-Zero shells split by an open equatorial channel,
through which an incoming signal wave collapses into a razor-flat Zero horizon line.

Pure Python + NumPy analytical SDF rasteriser — crisp anti-aliased strokes at every size
from 16x16 taskbar icon up to 512x512 Retina PNG. Run: python tools/make_logo.py
"""
import math
import struct
import zlib
from pathlib import Path

import numpy as np

OUT = Path(__file__).resolve().parent.parent / "assets"
CX, CY = 256.0, 256.0


def arch_points(rx: float, ry: float, top: bool, gap_deg: float = 24.0, n: int = 120) -> np.ndarray:
    """Crisp architectural capsule/stadium arch (upper or lower half of a geometric Zero).
    gap_deg controls the clean negative-space channel across the horizontal equator.
    """
    # Parameterize a smooth stadium (semicircle top/bottom + straight vertical flanks)
    # Radius of the semicircular cap is rx; straight vertical half-height is h_straight = ry - rx
    h_str = max(0.0, ry - rx)
    # Build points on the right flank from gap up to cap, across semicircular cap, down left flank to gap
    gap_y = ry * math.sin(math.radians(gap_deg))
    pts = []
    sign = -1.0 if top else 1.0  # y direction: top goes negative (-ry), bottom goes positive (+ry)

    # Right straight segment (if gap_y < h_str)
    if gap_y < h_str:
        ys = np.linspace(gap_y, h_str, max(8, n // 6), endpoint=False)
        for y in ys:
            pts.append((CX + rx, CY + sign * y))
        cap_start = 0.0
    else:
        # Gap starts inside the semicircular cap
        cap_start = math.asin(min(0.98, (gap_y - h_str) / rx))

    # Semicircular cap from cap_start to pi - cap_start
    angles = np.linspace(cap_start, math.pi - cap_start, n)
    for a in angles:
        x = CX + rx * math.cos(a)
        y = CY + sign * (h_str + rx * math.sin(a))
        pts.append((x, y))

    # Left straight segment back down to gap_y
    if gap_y < h_str:
        ys = np.linspace(h_str, gap_y, max(8, n // 6))[1:]
        for y in ys:
            pts.append((CX - rx, CY + sign * y))

    return np.array(pts, dtype=np.float64)


def horizon_left_wave(n: int = 120) -> np.ndarray:
    """Incoming turbulent signal wave from left edge damping smoothly to 0.0 right at the Zero core."""
    x = np.linspace(76.0, 224.0, n)
    t = (x - 76.0) / (224.0 - 76.0)  # 0..1
    # Smoothly ramps in from 0 at tip, peaks on left, damps smoothly to 0.0 flat before core dot
    env = np.sin(np.pi * np.clip(t * 1.15, 0.0, 1.0)) * ((1.0 - t) ** 1.35)
    y = CY - 32.0 * env * np.sin(t * 2.55 * math.pi)
    return np.column_stack([x, y])


def horizon_right_flat(n: int = 40) -> np.ndarray:
    """Dead-flat absolute ZeroState horizon line exiting cleanly to the right."""
    x = np.linspace(288.0, 436.0, n)
    y = np.full_like(x, CY)
    return np.column_stack([x, y])


# Three concentric Zero shells: (rx, ry, stroke_width, opacity, gap_deg)
SHELLS = [
    (68.0,  114.0, 15.0, 1.00, 25.0),  # Core Zero: bold pure white
    (103.0, 152.0, 13.0, 0.56, 23.0),  # Middle echo shell
    (138.0, 190.0, 11.0, 0.26, 21.5),  # Outer faint shell
]
WAVE_STROKE = 13.0
DOT_RADIUS = 13.5


def polyline_to_svg_path(pts: np.ndarray) -> str:
    return "M " + " L ".join(f"{x:.1f} {y:.1f}" for x, y in pts)


def svg(size: int = 512) -> str:
    elems = []
    # Outer shells first, core Zero on top
    for idx in reversed(range(len(SHELLS))):
        rx, ry, sw, op, gap = SHELLS[idx]
        for half, is_top in (("top", True), ("bot", False)):
            pts = arch_points(rx, ry, is_top, gap, n=90)
            elems.append(
                f'<path class="shell-{idx}" d="{polyline_to_svg_path(pts)}" stroke-width="{sw:.1f}" opacity="{op:.2f}"/>'
            )

    lpts = horizon_left_wave(100)
    rpts = horizon_right_flat(2)
    elems.append(f'<path class="horizon-in" d="{polyline_to_svg_path(lpts)}" stroke-width="{WAVE_STROKE:.1f}" opacity="1.00"/>')
    elems.append(f'<path class="horizon-zero" d="{polyline_to_svg_path(rpts)}" stroke-width="{WAVE_STROKE:.1f}" opacity="1.00"/>')

    body = "".join(elems)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="{size}" height="{size}">'
        f'<rect width="512" height="512" rx="112" fill="#000"/>'
        f'<rect x="3" y="3" width="506" height="506" rx="109" fill="none" stroke="#1d2127" stroke-width="6"/>'
        f'<g fill="none" stroke="#fff" stroke-linecap="round" stroke-linejoin="round">'
        f'{body}'
        f'<circle cx="{CX:.0f}" cy="{CY:.0f}" r="{DOT_RADIUS:.1f}" fill="#fff" stroke="none"/>'
        f'</g></svg>'
    )


def stroke_alpha(pts_grid: np.ndarray, poly: np.ndarray, width: float, size: int) -> np.ndarray:
    a, b = poly[:-1], poly[1:]
    best = np.full(len(pts_grid), 1e9, dtype=np.float64)
    for j in range(0, len(a), 32):
        aa, bb = a[j:j + 32], b[j:j + 32]
        ab = bb - aa
        ap = pts_grid[:, None, :] - aa[None]
        denom = (ab * ab).sum(-1)[None] + 1e-9
        t = np.clip((ap * ab[None]).sum(-1) / denom, 0.0, 1.0)
        dd = np.linalg.norm(ap - t[..., None] * ab[None], axis=-1).min(axis=1)
        best = np.minimum(best, dd)
    return np.clip(width / 2.0 - best + 0.5, 0.0, 1.0).reshape(size, size)


def raster(size: int) -> np.ndarray:
    k = size / 512.0
    yy, xx = np.mgrid[0:size, 0:size] + 0.5
    img = np.zeros((size, size, 4), dtype=np.float64)

    # Rounded black tile + obsidian rim
    r = 112.0 * k
    cx = np.clip(xx, r, size - r)
    cy = np.clip(yy, r, size - r)
    d = np.hypot(xx - cx, yy - cy)
    tile = np.clip(r - d + 0.5, 0.0, 1.0)
    img[..., 3] = tile

    rim_w = max(k * 6.0, 1.0)
    border = np.clip(rim_w / 2.0 - np.abs(d - (r - 3.0 * k)) + 0.5, 0.0, 1.0) * tile
    img[..., 0] += border * (29.0 / 255.0)
    img[..., 1] += border * (33.0 / 255.0)
    img[..., 2] += border * (39.0 / 255.0)

    pts_grid = np.column_stack([xx.ravel(), yy.ravel()])
    shells = SHELLS if size >= 48 else (SHELLS[:2] if size >= 24 else SHELLS[:1])
    boost = 1.45 if size <= 24 else (1.25 if size <= 48 else 1.0)

    for idx in reversed(range(len(shells))):
        rx, ry, sw, op, gap = shells[idx]
        w = max(sw * k * boost, 1.5 if size <= 24 else 1.1)
        for is_top in (True, False):
            poly = arch_points(rx, ry, is_top, gap, n=110) * k
            alpha = stroke_alpha(pts_grid, poly, w, size) * op * tile
            img[..., :3] = img[..., :3] * (1.0 - alpha[..., None]) + alpha[..., None]

    # Horizon wave (left) collapsing to floating Zero node -> razor-flat Zero line (right)
    w_wave = max(WAVE_STROKE * k * boost, 1.5 if size <= 24 else 1.1)
    for wpoly in (horizon_left_wave(120) * k, horizon_right_flat(4) * k):
        walpha = stroke_alpha(pts_grid, wpoly, w_wave, size) * tile
        img[..., :3] = img[..., :3] * (1.0 - walpha[..., None]) + walpha[..., None]

    # Center node dot
    dot_r = max(DOT_RADIUS * k * (1.25 if size <= 32 else 1.0), 1.3)
    dot = np.clip(dot_r - np.hypot(xx - CX * k, yy - CY * k) + 0.5, 0.0, 1.0) * tile
    img[..., :3] = np.maximum(img[..., :3], dot[..., None])

    return (np.clip(img, 0.0, 1.0) * 255.0).astype(np.uint8)


def png(rgba: np.ndarray) -> bytes:
    h, w, _ = rgba.shape
    raw = b"".join(b"\x00" + rgba[y].tobytes() for y in range(h))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def ico(sizes: list[int]) -> bytes:
    imgs = [png(raster(s)) for s in sizes]
    head = struct.pack("<HHH", 0, 1, len(imgs))
    off = 6 + 16 * len(imgs)
    dirs = b""
    for s, data in zip(sizes, imgs):
        dirs += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(data), off)
        off += len(data)
    return head + dirs + b"".join(imgs)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "logo.svg").write_text(svg(), encoding="utf-8")
    (OUT / "logo.png").write_bytes(png(raster(512)))
    (OUT / "zerostate.ico").write_bytes(ico([16, 24, 32, 48, 64, 128, 256]))
    print("ZeroState v2 logo assets written to", OUT)
