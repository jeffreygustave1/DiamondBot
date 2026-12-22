#!/usr/bin/env python3
"""Create a site-specific colorway of Diamond Lounge's original animated crystal GIF."""
from io import BytesIO
from urllib.request import urlopen
from PIL import Image, ImageSequence
import os

SOURCE = "https://raw.githubusercontent.com/jeffreygustave1/diamondlounge/main/diamond.gif"
COLORWAY = os.environ["DIAMOND_COLORWAY"]
OUTPUT = os.environ["DIAMOND_OUTPUT"]
TARGET_HUES = {"pink": 0.94, "dark-brown": 0.075, "green": 0.34, "rose-gold": 0.985, "blue": 0.60}
if COLORWAY not in TARGET_HUES:
    raise SystemExit(f"Unsupported colorway: {COLORWAY}")

with urlopen(SOURCE, timeout=30) as response:
    source_bytes = response.read()

original = Image.open(BytesIO(source_bytes))
frames, durations = [], []
target_hue = TARGET_HUES[COLORWAY]

for frame in ImageSequence.Iterator(original):
    rgba = frame.convert("RGBA")
    pixels = rgba.load()
    for y in range(rgba.height):
        for x in range(rgba.width):
            r, g, b, a = pixels[x, y]
            if a == 0:
                continue
            h, s, v = __import__("colorsys").rgb_to_hsv(r / 255, g / 255, b / 255)
            # Recolor only the original cool-blue crystal/glow range; retain white highlights.
            if v >= 0.18 and (s >= 0.025 or COLORWAY in ("blue", "rose-gold")):
                if COLORWAY == "dark-brown":
                    s = min(1.0, max(0.42, s * 0.90))
                    v *= 0.58
                elif COLORWAY == "pink":
                    s = min(1.0, max(0.48, s * 1.12))
                else:
                    s = min(1.0, max(0.45, s * 1.08))
                rr, gg, bb = __import__("colorsys").hsv_to_rgb(target_hue, s, v)
                pixels[x, y] = (round(rr * 255), round(gg * 255), round(bb * 255), a)
    frames.append(rgba)
    durations.append(frame.info.get("duration", original.info.get("duration", 80)))

if not frames:
    raise SystemExit("Source GIF contained no frames")

share_output = os.environ.get("DIAMOND_SHARE_OUTPUT")
if share_output:
    os.makedirs(os.path.dirname(share_output) or ".", exist_ok=True)
    frames[0].convert("RGB").save(share_output, format="PNG")

os.makedirs(os.path.dirname(OUTPUT) or ".", exist_ok=True)
frames[0].save(
    OUTPUT, format="GIF", save_all=True, append_images=frames[1:],
    duration=durations, loop=original.info.get("loop", 0),
    disposal=2, optimize=False, transparency=0
)
check = Image.open(OUTPUT)
if getattr(check, "n_frames", 1) != len(frames):
    raise SystemExit("Frame-count verification failed")
print(f"Created {OUTPUT}: {len(frames)} frames, colorway={COLORWAY}")


# Build a tightly-cropped, transparent favicon variant without changing the page-logo GIF.
from pathlib import Path
import subprocess, sys
source_path = os.environ["DIAMOND_OUTPUT"]
tab_path = source_path.replace("-animated.gif", "-tab.gif")
subprocess.run([sys.executable, "scripts/build_tab_favicon.py"], check=True,
               env={**os.environ, "DIAMOND_SOURCE": source_path, "DIAMOND_TAB_OUTPUT": tab_path})
