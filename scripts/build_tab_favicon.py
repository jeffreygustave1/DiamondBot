#!/usr/bin/env python3
"""Crop each animated Diamond tab GIF to its visible centered artwork, then fit it safely."""
import os
from statistics import median
from PIL import Image, ImageSequence

source_path = os.environ["DIAMOND_SOURCE"]
output_path = os.environ["DIAMOND_TAB_OUTPUT"]
source = Image.open(source_path)
width, height = source.size
frames, durations = [], []
bounds = None

for frame in ImageSequence.Iterator(source):
    rgba = frame.convert("RGBA")
    corners = [rgba.getpixel((0, 0)), rgba.getpixel((width - 1, 0)),
               rgba.getpixel((0, height - 1)), rgba.getpixel((width - 1, height - 1))]
    opaque = [p for p in corners if p[3] > 20]
    if opaque:
        bg = tuple(median(p[k] for p in opaque) for k in range(3))
    else:
        bg = (0, 0, 0)
    px = rgba.load()
    # Ignore far-edge sparkle/noise. The brand diamond itself is centered.
    x0, x1 = round(width * .15), round(width * .85)
    y0, y1 = round(height * .10), round(height * .90)
    left, top, right, bottom = x1, y1, x0, y0
    for y in range(y0, y1):
        for x in range(x0, x1):
            r, g, b, a = px[x, y]
            if a <= 20:
                continue
            distance = ((r-bg[0])**2 + (g-bg[1])**2 + (b-bg[2])**2) ** .5
            brightness = (r + g + b) / 3
            bg_brightness = sum(bg) / 3
            if distance > 48 or brightness > bg_brightness + 38:
                left, top = min(left, x), min(top, y)
                right, bottom = max(right, x + 1), max(bottom, y + 1)
    if right <= left or bottom <= top:
        continue
    bounds = (left, top, right, bottom) if bounds is None else (
        min(bounds[0], left), min(bounds[1], top),
        max(bounds[2], right), max(bounds[3], bottom))
    frames.append(rgba)
    durations.append(frame.info.get("duration", source.info.get("duration", 80)))

if not frames or bounds is None:
    raise SystemExit("Could not detect the central diamond artwork")
l, t, r, b = bounds
pad = max(3, round(max(r-l, b-t) * .10))
l, t, r, b = max(0,l-pad), max(0,t-pad), min(width,r+pad), min(height,b+pad)

prepared = []
for frame in frames:
    crop = frame.crop((l,t,r,b))
    crop.thumbnail((232,232), Image.Resampling.LANCZOS)
    canvas = Image.new("RGBA",(256,256),(0,0,0,0))
    canvas.alpha_composite(crop,((256-crop.width)//2,(256-crop.height)//2))
    rgb = canvas.convert("RGB").quantize(colors=255,method=Image.Quantize.MEDIANCUT)
    palette = rgb.getpalette() or [0]*768
    alpha = [p[3] for p in canvas.getdata()]
    indexed = Image.new("P",(256,256))
    indexed.putdata([0 if a < 128 else min(255,p+1) for p,a in zip(rgb.getdata(),alpha)])
    indexed.putpalette([0,0,0]+palette[:765])
    prepared.append(indexed)

os.makedirs(os.path.dirname(output_path) or ".",exist_ok=True)
prepared[0].save(output_path,format="GIF",save_all=True,append_images=prepared[1:],
                 duration=durations,loop=source.info.get("loop",0),disposal=2,
                 transparency=0,optimize=True)
check=Image.open(output_path)
if check.size != (256,256) or getattr(check,"n_frames",1) != len(prepared):
    raise SystemExit("Optimized animated favicon failed verification")
print(f"Built {output_path}: {len(prepared)} frames; detected artwork bounds={bounds}")
