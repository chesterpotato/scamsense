#!/usr/bin/env python3
"""Builds docs/images/demo-flow.gif from the frames recorded by the E2E test.

    node tests/e2e/run-e2e.mjs --frames <frames-dir>
    python3 -I tests/e2e/make-demo-gif.py <frames-dir> docs/images/demo-flow.gif

The frames directory holds the PNG screenshots and frames.json
([{"file": "02-warning.png", "caption": "...", "seconds": 2}, ...]) written by
run-e2e.mjs. Every frame gets a numbered zh-TW caption bar and is shown for its
"seconds" (a slow slide show, about one frame per second or slower). Frames are scaled
to --width pixels and reduced to an adaptive palette; if the GIF is larger than
--max-bytes, it is rebuilt smaller with fewer colours.

Requires Pillow. Captions need a CJK font (PingFang / Heiti on macOS, Noto Sans CJK on
Linux, Microsoft JhengHei on Windows); without one the frames are written uncaptioned.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

FONT_CANDIDATES = (
    "/System/Library/Fonts/PingFang.ttc",
    "/System/Library/Fonts/STHeiti Medium.ttc",
    "/System/Library/Fonts/Hiragino Sans GB.ttc",
    "/Library/Fonts/Arial Unicode.ttf",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    "C:/Windows/Fonts/msjh.ttc",
)
BAR_COLOR = (32, 33, 36)
TEXT_COLOR = (255, 255, 255)
ACCENT_COLOR = (138, 180, 248)
MAX_FRAMES = 40


def find_font(size: int) -> ImageFont.FreeTypeFont | None:
    for candidate in FONT_CANDIDATES:
        if Path(candidate).is_file():
            try:
                return ImageFont.truetype(candidate, size)
            except OSError:
                continue
    return None


def load_manifest(frames_dir: Path) -> list[dict]:
    manifest = json.loads((frames_dir / "frames.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, list) or not 0 < len(manifest) <= MAX_FRAMES:
        raise ValueError(f"frames.json must list 1-{MAX_FRAMES} frames")
    frames = []
    for entry in manifest:
        name = entry.get("file") if isinstance(entry, dict) else None
        # Only plain file names inside the frames directory.
        if not isinstance(name, str) or Path(name).name != name or not name.endswith(".png"):
            raise ValueError(f"invalid frame file name: {name!r}")
        seconds = entry.get("seconds", 2)
        if not isinstance(seconds, (int, float)) or not 0.5 <= seconds <= 10:
            raise ValueError(f"invalid duration for {name}")
        caption = entry.get("caption", "")
        frames.append({"path": frames_dir / name, "caption": str(caption)[:60], "seconds": float(seconds)})
    return frames


def render_frame(frame: dict, index: int, total: int, width: int, font, small_font) -> Image.Image:
    with Image.open(frame["path"]) as source:
        image = source.convert("RGB")
    height = round(image.height * width / image.width)
    image = image.resize((width, height), Image.Resampling.LANCZOS)
    if font is None:
        return image
    bar = max(40, width // 18)
    canvas = Image.new("RGB", (width, height + bar), BAR_COLOR)
    canvas.paste(image, (0, 0))
    draw = ImageDraw.Draw(canvas)
    step = f"{index + 1}/{total}"
    draw.text((16, height + bar / 2), step, font=small_font, fill=ACCENT_COLOR, anchor="lm")
    draw.text((width / 2, height + bar / 2), frame["caption"], font=font, fill=TEXT_COLOR, anchor="mm")
    return canvas


def build(frames: list[dict], output: Path, width: int, colors: int) -> int:
    font = find_font(max(14, width // 40))
    small_font = find_font(max(12, width // 60))
    rendered = [render_frame(frame, i, len(frames), width, font, small_font) for i, frame in enumerate(frames)]
    palettes = [image.quantize(colors=colors, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE) for image in rendered]
    durations = [round(frame["seconds"] * 1000) for frame in frames]
    output.parent.mkdir(parents=True, exist_ok=True)
    palettes[0].save(output, save_all=True, append_images=palettes[1:], duration=durations, loop=0, optimize=True, disposal=1)
    return output.stat().st_size


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Build the ScamSense demo GIF from E2E frames.")
    parser.add_argument("frames_dir", type=Path)
    parser.add_argument("output", type=Path, nargs="?", default=Path("docs/images/demo-flow.gif"))
    parser.add_argument("--width", type=int, default=960)
    parser.add_argument("--max-bytes", type=int, default=5_000_000)
    args = parser.parse_args(argv)

    frames = load_manifest(args.frames_dir)
    if find_font(20) is None:
        print("找不到中文字型，動畫將不加字幕。", file=sys.stderr)
    attempts = [(args.width, 128), (args.width, 64), (round(args.width * 0.8), 64), (round(args.width * 0.6), 48)]
    for width, colors in attempts:
        size = build(frames, args.output, width, colors)
        if size <= args.max_bytes:
            print(f"已輸出 {args.output}：{len(frames)} 張畫面，寬 {width} 像素，{colors} 色，{size / 1_000_000:.2f} MB")
            return 0
    print(f"動畫仍超過 {args.max_bytes / 1_000_000:.1f} MB：{size / 1_000_000:.2f} MB", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
