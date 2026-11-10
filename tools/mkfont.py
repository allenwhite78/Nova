#!/usr/bin/env python3
"""Rasterise TrueType/OpenType fonts into NOVA's anti-aliased glyph atlas format (.nfnt).

Build-time only. The generated .nfnt files are committed so a kernel build never
depends on the host's installed fonts.

Format (little-endian):
  header  : b"NFNT", u16 pixel_size, u16 line_height, u16 ascent, u16 glyph_count
  records : glyph_count x { u32 codepoint, i16 bearing_x, i16 bearing_y, u16 w, u16 h,
                            u16 advance, u16 reserved, u32 data_offset }   (sorted by codepoint)
  data    : 8-bit coverage bitmaps, row-major, w*h bytes each
bearing_y is the offset from the baseline to the bitmap's top row (negative = above).
"""
import struct
import sys

from PIL import Image, ImageDraw, ImageFont

ASCII = "".join(chr(c) for c in range(32, 127))
EXTRA = "·—…→×°•✓"

FONTS = [
    # (output name, font file, pixel size, charset)
    ("wordmark", "/usr/share/fonts/opentype/inter/Inter-ExtraLight.otf", 64, "NOVA "),
    ("ui", "/usr/share/fonts/opentype/inter/Inter-Regular.otf", 16, ASCII + EXTRA),
    ("ui_medium", "/usr/share/fonts/opentype/inter/Inter-Medium.otf", 12, ASCII + EXTRA),
    ("mono", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 13, ASCII + EXTRA),
]


def build(path, size, charset, out):
    font = ImageFont.truetype(path, size)
    ascent, descent = font.getmetrics()
    records, data = [], bytearray()
    for cp in sorted(set(ord(c) for c in charset)):
        ch = chr(cp)
        # Skip characters the font cannot actually draw (they would render as tofu).
        if cp > 127 and font.getmask(ch).getbbox() is None and ch != " ":
            continue
        adv = round(font.getlength(ch))
        l, t, r, b = font.getbbox(ch, anchor="ls")
        w, h = max(0, r - l), max(0, b - t)
        offset = len(data)
        if w and h:
            img = Image.new("L", (w, h), 0)
            ImageDraw.Draw(img).text((-l, -t), ch, font=font, fill=255, anchor="ls")
            data += img.tobytes()
        else:
            l = t = 0
            w = h = 0
        records.append((cp, l, t, w, h, adv, 0, offset))
    blob = bytearray(b"NFNT")
    blob += struct.pack("<HHHH", size, ascent + descent, ascent, len(records))
    for rec in records:
        blob += struct.pack("<IhhHHHHI", *rec)
    blob += data
    with open(out, "wb") as f:
        f.write(blob)
    print(f"{out}: {len(records)} glyphs, {len(blob)} bytes")


if __name__ == "__main__":
    outdir = sys.argv[1] if len(sys.argv) > 1 else "kernel/assets/fonts"
    for name, path, size, charset in FONTS:
        build(path, size, charset, f"{outdir}/{name}.nfnt")
