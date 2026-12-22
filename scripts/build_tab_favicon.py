#!/usr/bin/env python3
"""Create a favicon-optimized animated GIF by removing the empty canvas around the diamond."""
import os
from PIL import Image, ImageSequence

SOURCE = os.environ["DIAMOND_SOURCE"]
OUTPUT = os.environ["DIAMOND_TAB_OUTPUT"]
source = Image.open(SOURCE)
frames, durations = [], []
background = None
bounds = None

for frame in ImageSequence.Iterator(source):
    rgba = frame.convert("RGBA")
    if background is None:
        corners = [rgba.getpixel((0, 0)), rgba.getpixel((rgba.width - 1, 0)),
                   rgba.getpixel((0, rgba.height - 1)), rgba.getpixel((rgba.width - 1, rgba.height - 1))]
        opaque_corners = [p[:3] for p in corners if p[3] > 16]
        background = opaque_corners[0] if opaque_corners else None
    px = rgba.load()
    left, top, right, bottom = rgba.width, rgba.height, 0, 0
    for y in range(rgba.height):
        for x in range(rgba.width):
            r, g, b, a = px[x, y]
            if a <= 16 or (background is not None and sum(abs(c-q) for c,q in zip((r,g,b),background)) <= 18):
                px[x, y] = (0, 0, 0, 0)
                continue
            left, top = min(left, x), min(top, y)
            right, bottom = max(right, x + 1), max(bottom, y + 1)
    if right <= left or bottom <= top:
        continue
    bounds = (left, top, right, bottom) if bounds is None else (
        min(bounds[0], left), min(bounds[1], top), max(bounds[2], right), max(bounds[3], bottom)
    )
    frames.append(rgba)
    durations.append(frame.info.get("duration", source.info.get("duration", 80)))

if not frames or bounds is None:
    raise SystemExit("No visible diamond artwork was found")
l, t, r, b = bounds
pad = max(2, round(max(r-l, b-t) * 0.07))
l, t = max(0, l-pad), max(0, t-pad)
r, b = min(frames[0].width, r+pad), min(frames[0].height, b+pad)
prepared = []
for frame in frames:
    crop = frame.crop((l,t,r,b))
    crop.thumbnail((232,232), Image.Resampling.LANCZOS)
    canvas = Image.new("RGBA", (256,256), (0,0,0,0))
    canvas.alpha_composite(crop, ((256-crop.width)//2, (256-crop.height)//2))
    rgb = canvas.convert("RGB").quantize(colors=255, method=Image.Quantize.MEDIANCUT)
    palette = rgb.getpalette() or [0]*768
    alpha = [p[3] for p in canvas.getdata()]
    out = Image.new("P", (256,256))
    out.putdata([0 if a < 128 else min(255, p+1) for p,a in zip(rgb.getdata(),alpha)])
    out.putpalette([0,0,0] + palette[:765])
    prepared.append(out)
os.makedirs(os.path.dirname(OUTPUT) or ".", exist_ok=True)
prepared[0].save(OUTPUT, format="GIF", save_all=True, append_images=prepared[1:],
                 duration=durations[:len(prepared)], loop=source.info.get("loop",0),
                 disposal=2, transparency=0, optimize=True)
check = Image.open(OUTPUT)
if getattr(check,"n_frames",1) != len(prepared) or check.size != (256,256):
    raise SystemExit("Favicon animation verification failed")
print(f"Created {OUTPUT}: {len(prepared)} frames, crop={bounds}")
