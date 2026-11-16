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
EXTRA = "·—…→←↑↓×°•✓✕◆▸⌘›‹±÷−–‘’“”€□"
# File names and documents from other systems: Western and Central European (Latin-1,
# Latin Extended-A), Greek and Cyrillic. CJK and emoji need a fallback font (not yet).
LATIN = "".join(chr(c) for c in range(0xA0, 0x180))
GREEK = "".join(chr(c) for c in range(0x384, 0x3D0))
CYRILLIC = "".join(chr(c) for c in range(0x400, 0x460))
TEXT = ASCII + EXTRA + LATIN + GREEK + CYRILLIC
# The terminal (ADR-0024): what command-line programs draw with. Arrows, maths, technical
# symbols (⏺ ⎿), shapes, symbols, dingbats (✻ ✓ ✗), braille (spinners) and the rest of
# box drawing. Box-drawing and block characters are also drawn as shapes by the terminal,
# so they join up between rows; the glyphs are a fallback elsewhere.
def _span(a, b):
    return "".join(chr(c) for c in range(a, b + 1))
TERMINAL = (_span(0x2010, 0x205E) + _span(0x2190, 0x21FF) + _span(0x2200, 0x22FF) + _span(0x2300, 0x23FF)
            + _span(0x2500, 0x259F) + _span(0x25A0, 0x25FF) + _span(0x2600, 0x26FF) + _span(0x2700, 0x27BF)
            + _span(0x2800, 0x28FF) + _span(0xE0A0, 0xE0B3) + "\ufffd")

FONTS = [
    # (output name, font file, pixel size, charset)
    ("wordmark", "/usr/share/fonts/opentype/inter/Inter-ExtraLight.otf", 64, "NOVA "),
    ("ui", "/usr/share/fonts/opentype/inter/Inter-Regular.otf", 16, TEXT),
    ("ui_medium", "/usr/share/fonts/opentype/inter/Inter-Medium.otf", 12, TEXT),
    ("mono", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 13, TEXT + TERMINAL),
    ("body", "/usr/share/fonts/opentype/inter/Inter-Regular.otf", 14, TEXT),
    ("bold", "/usr/share/fonts/opentype/inter/Inter-SemiBold.otf", 14, TEXT),
    ("title", "/usr/share/fonts/opentype/inter/InterDisplay-SemiBold.otf", 22, TEXT),
    ("display", "/usr/share/fonts/opentype/inter/InterDisplay-Light.otf", 40, ASCII + EXTRA),
]


# Fonts that fill the terminal's gaps (braille, ⏺, ⎿...), each glyph centred in the cell.
FALLBACK = ["/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
            "/usr/share/fonts/truetype/freefont/FreeSerif.ttf", "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"]


def has(font, ch):
    """Does the font really draw `ch` (not nothing, and not its placeholder box)?"""
    m = font.getmask(ch)
    if m.getbbox() is None:
        return False
    missing = font.getmask("\U0010FFFD")
    return not (m.size == missing.size and bytes(m) == bytes(missing))


def build(path, size, charset, out, fallback=False):
    import os
    main = ImageFont.truetype(path, size)
    extra = [ImageFont.truetype(f, size) for f in FALLBACK if fallback and os.path.exists(f)]
    ascent, descent = main.getmetrics()
    cell = round(main.getlength("M"))
    records, data = [], bytearray()
    for cp in sorted(set(ord(c) for c in charset)):
        ch = chr(cp)
        font = main
        # Skip characters the font cannot actually draw (they would render as tofu): blank, or
        # the font's own "missing" box.
        drawable = has(main, ch) if fallback else main.getmask(ch).getbbox() is not None
        if cp > 127 and ch != " " and not drawable:
            font = next((f for f in extra if has(f, ch)), None)
            if font is None:
                continue
        adv = round(font.getlength(ch))
        l, t, r, b = font.getbbox(ch, anchor="ls")
        if font is not main:
            # Centre it in the monospace cell (it may be wider than the cell; then it overlaps).
            shift = (cell - (r - l)) // 2 - l
            img_l = l
            adv = cell
        else:
            shift = 0
        w, h = max(0, r - l), max(0, b - t)
        offset = len(data)
        if w and h:
            img = Image.new("L", (w, h), 0)
            ImageDraw.Draw(img).text((-l, -t), ch, font=font, fill=255, anchor="ls")
            data += img.tobytes()
            l += shift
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
        build(path, size, charset, f"{outdir}/{name}.nfnt", fallback=(name == "mono"))
