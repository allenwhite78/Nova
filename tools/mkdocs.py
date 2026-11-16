#!/usr/bin/env python3
"""Builds documents for testing NOVA's file viewer, saved by LibreOffice (a real office
suite) and in the text encodings Windows, Mac and Linux actually produce.

    python3 tools/mkdocs.py <outdir>
"""
import os, shutil, subprocess, sys, tempfile

TEXT = "Café — naïve résumé, Grüße, Ελληνικά, Русский, 日本語 🎉\nSecond line\twith a tab\n"


def soffice(src, fmt, out):
    subprocess.run(["soffice", "--headless", "--convert-to", fmt, "--outdir", out, src], check=True, capture_output=True, timeout=180)


def build(out):
    os.makedirs(out, exist_ok=True)
    w = lambda n, b: open(os.path.join(out, n), "wb").write(b)
    # Text as different systems write it.
    w("utf8.txt", TEXT.encode())
    w("utf8-bom-crlf.txt", b"\xef\xbb\xbf" + TEXT.replace("\n", "\r\n").encode())       # Windows Notepad (UTF-8)
    w("utf16le-bom.txt", b"\xff\xfe" + TEXT.replace("\n", "\r\n").encode("utf-16-le"))  # Windows "Unicode"
    w("utf16be-bom.txt", b"\xfe\xff" + TEXT.encode("utf-16-be"))
    latin = "Café — naïve résumé, Grüße, “quotes” €5\nSecond line\n"
    w("cp1252.txt", latin.encode("cp1252"))                                            # old Windows
    w("ascii.txt", b"plain ASCII text\nline two\n")
    # CSV: comma (UTF-8), semicolon (European Excel, cp1252), tab-separated.
    w("people.csv", 'name,city,note\n"Smith, Ann",London,"said ""hi"""\nJosé,São Paulo,"two\nlines"\nZoë,Zürich,\n'.encode())
    w("euro.csv", "Produkt;Preis;Menge\nKäse;3,50 €;2\nBrötchen;0,40 €;10\n".encode("cp1252"))
    w("data.tsv", b"id\tvalue\n1\t3.14\n2\t-7\n")
    with tempfile.TemporaryDirectory() as d:
        # A spreadsheet: numbers, text, booleans, Unicode, an empty cell, two sheets (via .fods).
        fods = os.path.join(d, "budget.fods")
        open(fods, "w", encoding="utf-8").write(FODS)
        for fmt in ("xlsx", "ods"):
            soffice(fods, fmt, out)
        # A document with headings, tabs, line breaks, Unicode and a table (via .fodt).
        fodt = os.path.join(d, "letter.fodt")
        open(fodt, "w", encoding="utf-8").write(FODT)
        for fmt in ("docx", "odt"):
            soffice(fodt, fmt, out)
        # A presentation (from python-pptx's minimal deck, re-saved by LibreOffice).
        import pptx
        p = pptx.Presentation()
        for title, body in [("Welcome to NOVA", "Fast · safe · yours"), ("Ελληνικά and 日本語", "Line one\nLine two")]:
            s = p.slides.add_slide(p.slide_layouts[1])
            s.shapes.title.text = title
            s.placeholders[1].text = body
        src = os.path.join(d, "deck.pptx")
        p.save(src)
        tmp = os.path.join(d, "lo")
        os.makedirs(tmp)
        soffice(src, "odp", out)
        soffice(src, "pptx", tmp)
        os.replace(os.path.join(tmp, "deck.pptx"), os.path.join(out, "deck.pptx"))


FODS = """<?xml version="1.0" encoding="UTF-8"?>
<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" office:version="1.3" office:mimetype="application/vnd.oasis.opendocument.spreadsheet">
<office:body><office:spreadsheet>
<table:table table:name="Budget">
<table:table-row><table:table-cell office:value-type="string"><text:p>Item</text:p></table:table-cell><table:table-cell office:value-type="string"><text:p>Cost</text:p></table:table-cell><table:table-cell office:value-type="string"><text:p>Paid</text:p></table:table-cell></table:table-row>
<table:table-row><table:table-cell office:value-type="string"><text:p>Café rent</text:p></table:table-cell><table:table-cell office:value-type="float" office:value="1250.5"><text:p>1250.5</text:p></table:table-cell><table:table-cell office:value-type="boolean" office:boolean-value="true"><text:p>TRUE</text:p></table:table-cell></table:table-row>
<table:table-row><table:table-cell office:value-type="string"><text:p>Ελληνικά</text:p></table:table-cell><table:table-cell office:value-type="float" office:value="42"><text:p>42</text:p></table:table-cell><table:table-cell office:value-type="boolean" office:boolean-value="false"><text:p>FALSE</text:p></table:table-cell></table:table-row>
<table:table-row><table:table-cell/><table:table-cell office:value-type="float" office:value="-0.25"><text:p>-0.25</text:p></table:table-cell><table:table-cell office:value-type="string"><text:p>gap before</text:p></table:table-cell></table:table-row>
</table:table>
<table:table table:name="Notes"><table:table-row><table:table-cell office:value-type="string"><text:p>second sheet</text:p></table:table-cell></table:table-row></table:table>
</office:spreadsheet></office:body></office:document>
"""

FODT = """<?xml version="1.0" encoding="UTF-8"?>
<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" office:version="1.3" office:mimetype="application/vnd.oasis.opendocument.text">
<office:body><office:text>
<text:h text:outline-level="1">A letter from NOVA</text:h>
<text:p>Dear Zoë,</text:p>
<text:p>Name:<text:tab/>Ελληνικά Русский 日本語</text:p>
<text:p>First line<text:line-break/>second line, same paragraph.</text:p>
<text:p>Five<text:s text:c="4"/>spaces and &lt;angle&gt; &amp; ampersand.</text:p>
<text:p/>
<text:p>Yours, the NOVA team</text:p>
</office:text></office:body></office:document>
"""

def pictures(out):
    """JPEGs in every chroma layout, baseline and progressive, restart markers, grayscale,
    CMYK and EXIF orientations (Pillow and libjpeg-turbo's cjpeg); GIFs with palettes,
    interlacing, transparency and animation."""
    import random
    from PIL import Image, ImageDraw
    rnd = random.Random(3)
    os.makedirs(out, exist_ok=True)

    def scene(w, h):
        im = Image.new("RGB", (w, h))
        d = ImageDraw.Draw(im)
        for _ in range(40):
            x0, y0 = rnd.randrange(w), rnd.randrange(h)
            d.ellipse([x0, y0, x0 + rnd.randrange(1, w + 2), y0 + rnd.randrange(1, h + 2)],
                      fill=(rnd.randrange(256), rnd.randrange(256), rnd.randrange(256)))
        for x in range(0, w, 7):
            d.line([x, 0, w - x, h], fill=(x % 256, 255 - x % 256, 128))
        return im
    for (w, h) in [(101, 77), (33, 17), (1, 1), (3, 200)]:
        im = scene(w, h)
        for sub in (0, 1, 2):
            for prog in (False, True):
                im.save(f"{out}/s{w}x{h}-sub{sub}-{'p' if prog else 'b'}.jpg", quality=85, subsampling=sub, progressive=prog)
        im.save(f"{out}/r{w}x{h}-restart.jpg", quality=80, restart_marker_blocks=3)
        im.save(f"{out}/r{w}x{h}-restart-p.jpg", quality=80, restart_marker_blocks=2, progressive=True)
        im.convert("L").save(f"{out}/g{w}x{h}.jpg", quality=85)
        im.convert("CMYK").save(f"{out}/c{w}x{h}.jpg", quality=90)
    src = f"{out}/src.ppm"
    scene(240, 160).save(src)
    if shutil.which("cjpeg"):
        for spec in ("1x2", "4x1", "1x4", "4x2", "2x2,1x2,1x2", "1x1,2x2,1x1"):
            name = spec.replace(",", "_")
            for extra in ([], ["-progressive"]):
                with open(f"{out}/cjpeg-{name}{'-p' if extra else ''}.jpg", "wb") as f:
                    subprocess.run(["cjpeg", "-sample", spec, "-quality", "85", *extra, src], stdout=f, check=True)
    os.remove(src)
    base = Image.open(f"{out}/s101x77-sub2-b.jpg").convert("RGB")
    for o in range(1, 9):
        ex = Image.Exif()
        ex[0x0112] = o
        base.save(f"{out}/orient{o}.jpg", quality=90, exif=ex.tobytes())
    for (w, h) in [(64, 48), (1, 1), (300, 7)]:
        im = Image.new("RGB", (w, h))
        d = ImageDraw.Draw(im)
        for _ in range(30):
            x0, x1 = sorted([rnd.randrange(w), rnd.randrange(w)])
            y0, y1 = sorted([rnd.randrange(h), rnd.randrange(h)])
            d.rectangle([x0, y0, x1, y1], fill=(rnd.randrange(256), rnd.randrange(256), rnd.randrange(256)))
        for colors in (2, 16, 256):
            p = im.convert("P", palette=Image.ADAPTIVE, colors=colors)
            p.save(f"{out}/a{w}x{h}-{colors}.gif")
            p.save(f"{out}/i{w}x{h}-{colors}.gif", interlace=True)
            p.save(f"{out}/t{w}x{h}-{colors}.gif", transparency=0)
        frames = [im.rotate(30 * k).convert("P", palette=Image.ADAPTIVE) for k in range(4)]
        frames[0].save(f"{out}/anim{w}x{h}.gif", save_all=True, append_images=frames[1:], duration=100, loop=0)


def documents2(docs, out):
    """RTF and PDF (LibreOffice, plus WordPad- and TextEdit-style RTF), and spreadsheets full
    of number formats (openpyxl, then re-saved by LibreOffice)."""
    import datetime
    import openpyxl
    os.makedirs(out, exist_ok=True)
    with tempfile.TemporaryDirectory() as d:
        for src, fmt, name in [("letter.odt", "rtf", "letter-odt.rtf"), ("letter.docx", "rtf", "letter-docx.rtf"),
                               ("letter.odt", "pdf", "letter.pdf"), ("deck.odp", "pdf", "deck.pdf"), ("budget.ods", "pdf", "budget.pdf")]:
            soffice(os.path.join(docs, src), fmt, d)
            os.replace(os.path.join(d, os.path.splitext(src)[0] + "." + fmt), os.path.join(out, name))
    B = chr(92)
    wordpad = ("{" + B + "rtf1" + B + "ansi" + B + "ansicpg1252" + B + "deff0{" + B + "fonttbl{" + B + "f0" + B + "fnil Calibri;}}"
               + "{" + B + "*" + B + "generator Riched20 10.0.19041}" + B + "viewkind4" + B + "uc1 \n"
               + B + "pard" + B + "f0 WordPad style: caf" + B + "'e9, na" + B + "'efve, " + B + "'93quotes" + B + "'94 " + B + "'80 5" + B + "par\n"
               + "Unicode: " + "".join(B + "u%d?" % ord(c) for c in "Ελληνικά") + " and " + B + "u26085?" + B + "u26412?" + B + "par\n"
               + "Escapes: " + B + "{braces" + B + "} and a backslash " + B + B + " done." + B + "par\n"
               + "{" + B + "*" + B + "unknowndest this must not appear}Visible again." + B + "par\n}")
    textedit = ("{" + B + "rtf1" + B + "ansi" + B + "ansicpg1252" + B + "cocoartf2709\n{" + B + "fonttbl" + B + "f0" + B + "fswiss" + B + "fcharset0 Helvetica;}\n"
                + "{" + B + "colortbl;" + B + "red255" + B + "green255" + B + "blue255;}\n" + B + "pard" + B + "tx566" + B + "pardirnatural\n\n"
                + B + "f0" + B + "fs24 " + B + "cf0 TextEdit style on a Mac." + B + "\n" + "Second line with a backslash-newline break." + B + "\n"
                + "Accents: " + B + "'e9t" + B + "'e9 " + B + "uc0" + B + "u8364  done}")
    open(os.path.join(out, "wordpad.rtf"), "w", encoding="ascii").write(wordpad)
    open(os.path.join(out, "textedit.rtf"), "w", encoding="ascii").write(textedit)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Formats"
    cases = [
        (1250.5, "General"), (0.1 + 0.2, "General"), (123456789012, "General"), (0.000012345, "General"), (-3.5, "General"),
        (42, "0"), (3.14159, "0.00"), (2.675, "0.00"), (1234567.891, "#,##0.00"), (-1234.5, "#,##0"), (999.5, "#,##0"),
        (0.256, "0%"), (0.12345, "0.00%"), (12345.678, "0.00E+00"), (0.00012, "0.00E+00"), (-5, "0.00;[Red]-0.00"),
        (-5, "0.00;(0.00)"), (0, '0.00;-0.00;"zero"'), (7, '"Total: "0'), (1234.5, '"$"#,##0.00'), (1234.5, '#,##0.00 [$€-407]'),
        (1234.5, '#,##0.00_);(#,##0.00)'), (-1234.5, '#,##0.00_);(#,##0.00)'), (0.5, "#.##"), (12, "000"), (1500000, '#,##0,"K"'),
        (datetime.datetime(2026, 11, 10), "yyyy-mm-dd"), (datetime.datetime(2026, 11, 10), "d mmm yyyy"),
        (datetime.datetime(2026, 11, 10), "dddd, mmmm d, yyyy"), (datetime.datetime(2026, 3, 5), "m/d/yy"),
        (datetime.datetime(2026, 3, 5), "dd/mm/yyyy"), (datetime.datetime(2026, 11, 10, 18, 5, 9), "yyyy-mm-dd hh:mm:ss"),
        (datetime.time(18, 5), "h:mm AM/PM"), (datetime.time(6, 30, 15), "hh:mm:ss"), (datetime.time(9, 7), "h:mm"),
        (datetime.datetime(2000, 2, 29), "mmm-yy"), (datetime.datetime(1999, 12, 31, 23, 59, 59), "d-mmm-yy h:mm:ss AM/PM"),
    ]
    for i, (v, f) in enumerate(cases, 1):
        ws.cell(i, 1, f)
        c = ws.cell(i, 2, v)
        c.number_format = f
    ws.cell(len(cases) + 1, 1, "bool")
    ws.cell(len(cases) + 1, 2, True)
    wb.save(os.path.join(out, "formats.xlsx"))
    with tempfile.TemporaryDirectory() as d:
        soffice(os.path.join(out, "formats.xlsx"), "xlsx", d)
        os.replace(os.path.join(d, "formats.xlsx"), os.path.join(out, "formats-lo.xlsx"))


def hostile(out):
    """Files built to hurt a viewer: decompression bombs, an XML entity bomb, a picture
    that claims to be 3.6 billion pixels. Each must be refused quickly or shown safely."""
    import struct, zipfile, zlib
    os.makedirs(out, exist_ok=True)
    # Zip bomb: document.xml expands to 1 GiB (about 1 MB on disk).
    with zipfile.ZipFile(os.path.join(out, "zipbomb.docx"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        with z.open("word/document.xml", "w", force_zip64=True) as f:
            block = b"\0" * (1 << 20)
            for _ in range(1024):
                f.write(block)
    # "Billion laughs": nested entity definitions that expand to gigabytes if honoured.
    lol = '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">' + "".join(
        f'<!ENTITY lol{i} "{("&lol" + (str(i - 1) if i > 1 else "") + ";") * 10}">' for i in range(1, 10)) + ']>'
    lol += '<w:document xmlns:w="w"><w:body><w:p><w:r><w:t>&lol9;</w:t></w:r></w:p></w:body></w:document>'
    with zipfile.ZipFile(os.path.join(out, "laughs.docx"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", lol)
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    sig = b"\x89PNG\r\n\x1a\n"
    # A picture that claims 60,000 x 60,000 pixels (14 GB of RGBA) in 100 bytes.
    open(os.path.join(out, "huge.png"), "wb").write(sig + chunk(b"IHDR", struct.pack(">IIBBBBB", 60000, 60000, 8, 6, 0, 0, 0))
                                                     + chunk(b"IDAT", zlib.compress(b"\0" * 64)) + chunk(b"IEND", b""))
    # A JPEG header claiming 60,000 x 60,000 pixels.
    open(os.path.join(out, "huge.jpg"), "wb").write(b"\xff\xd8\xff\xc0\x00\x11\x08" + struct.pack(">HH", 60000, 60000)
                                                     + b"\x03\x01\x22\x00\x02\x11\x01\x03\x11\x01\xff\xd9")
    # A small picture whose pixel data inflates to 256 MiB.
    open(os.path.join(out, "pngbomb.png"), "wb").write(sig + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 0, 0, 0, 0))
                                                        + chunk(b"IDAT", zlib.compress(b"\0" * (256 << 20), 9)) + chunk(b"IEND", b""))


if __name__ == "__main__":
    build(sys.argv[1])
    hostile(os.path.join(sys.argv[1], "hostile"))
    pictures(os.path.join(sys.argv[1], "pictures"))
    documents2(sys.argv[1], os.path.join(sys.argv[1], "more"))
