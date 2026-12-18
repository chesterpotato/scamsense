#!/usr/bin/env python3
"""Generate the ScamSense toolbar icons (a shield with a check mark).

Pure standard library (zlib + struct, no Pillow): the shapes are defined analytically
in a unit square, rendered with 4x4 supersampling for anti-aliasing and written as
RGBA PNG files. The output is deterministic, so re-running the script reproduces the
committed icons byte for byte.

Usage:
    python3 scripts/make_icons.py [--out extension/icons]
"""

from __future__ import annotations

import argparse
import math
import struct
import zlib
from pathlib import Path

SIZES = (16, 32, 48, 128)
SUPERSAMPLING = 4

TOP_COLOR = (0x1A, 0x73, 0xE8)
BOTTOM_COLOR = (0x0B, 0x3D, 0x91)
CHECK_COLOR = (0xFF, 0xFF, 0xFF)

# Shield geometry in unit coordinates (x to the right, y downwards).
SHIELD_TOP = 0.08
SHIELD_SHOULDER = 0.50
SHIELD_TIP = 0.94
SHIELD_HALF_WIDTH = 0.36
CORNER_RADIUS = 0.08

CHECK_POINTS = ((0.30, 0.50), (0.44, 0.645), (0.71, 0.36))
CHECK_HALF_WIDTH = 0.05


def in_shield(x: float, y: float) -> bool:
    """True when (x, y) lies inside the shield outline."""
    if y < SHIELD_TOP or y > SHIELD_TIP:
        return False
    dx = abs(x - 0.5)
    if y <= SHIELD_SHOULDER:
        half_width = SHIELD_HALF_WIDTH
    else:
        t = (y - SHIELD_SHOULDER) / (SHIELD_TIP - SHIELD_SHOULDER)
        half_width = SHIELD_HALF_WIDTH * math.cos(t * math.pi / 2)
    if dx > half_width:
        return False
    corner_x = SHIELD_HALF_WIDTH - CORNER_RADIUS
    corner_y = SHIELD_TOP + CORNER_RADIUS
    if dx > corner_x and y < corner_y:
        return math.hypot(dx - corner_x, y - corner_y) <= CORNER_RADIUS
    return True


def distance_to_segment(px: float, py: float, a: tuple, b: tuple) -> float:
    """Euclidean distance from point p to segment ab."""
    ax, ay = a
    bx, by = b
    vx, vy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * vx + (py - ay) * vy) / (vx * vx + vy * vy)))
    return math.hypot(px - (ax + t * vx), py - (ay + t * vy))


def in_check(x: float, y: float) -> bool:
    """True when (x, y) lies on the check-mark stroke (round caps and joins)."""
    return any(
        distance_to_segment(x, y, CHECK_POINTS[i], CHECK_POINTS[i + 1]) <= CHECK_HALF_WIDTH
        for i in range(len(CHECK_POINTS) - 1)
    )


def shield_color(y: float) -> tuple:
    """Vertical gradient from TOP_COLOR to BOTTOM_COLOR."""
    t = min(1.0, max(0.0, (y - SHIELD_TOP) / (SHIELD_TIP - SHIELD_TOP)))
    return tuple(round(top + (bottom - top) * t) for top, bottom in zip(TOP_COLOR, BOTTOM_COLOR))


def render(size: int) -> bytes:
    """RGBA pixel rows for one icon size, each row prefixed with PNG filter type 0."""
    rows = bytearray()
    samples = SUPERSAMPLING * SUPERSAMPLING
    for row in range(size):
        rows.append(0)
        for col in range(size):
            red = green = blue = alpha = 0.0
            for sy in range(SUPERSAMPLING):
                for sx in range(SUPERSAMPLING):
                    x = (col + (sx + 0.5) / SUPERSAMPLING) / size
                    y = (row + (sy + 0.5) / SUPERSAMPLING) / size
                    if not in_shield(x, y):
                        continue
                    color = CHECK_COLOR if in_check(x, y) else shield_color(y)
                    red += color[0]
                    green += color[1]
                    blue += color[2]
                    alpha += 1
            if alpha == 0:
                rows.extend((0, 0, 0, 0))
            else:
                rows.extend((
                    round(red / alpha),
                    round(green / alpha),
                    round(blue / alpha),
                    round(255 * alpha / samples),
                ))
    return bytes(rows)


def png_chunk(kind: bytes, data: bytes) -> bytes:
    """One PNG chunk: length, type, data, CRC-32 of type + data."""
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def encode_png(size: int, rows: bytes) -> bytes:
    """Encode filtered RGBA rows as a PNG file (8 bits per channel, no interlace)."""
    header = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", header)
        + png_chunk(b"IDAT", zlib.compress(rows, 9))
        + png_chunk(b"IEND", b"")
    )


def main() -> None:
    default_out = Path(__file__).resolve().parent.parent / "extension" / "icons"
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=default_out, help="output directory")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for size in SIZES:
        path = args.out / f"icon{size}.png"
        path.write_bytes(encode_png(size, render(size)))
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
