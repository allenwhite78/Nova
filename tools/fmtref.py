#!/usr/bin/env python3
"""Reference decoders for NOVA's file viewer (tools/fmtcheck, the fview cell):
pypng for PNG, python-docx / openpyxl / python-pptx for Office, LibreOffice for
OpenDocument, Python's codecs and csv for text.

    python3 tools/fmtref.py <file>     prints the same shape fmtcheck prints
"""
import csv, hashlib, io, os, subprocess, sys, tempfile


def png_ref(path):
    import png
    try:
        w, h, rows, info = png.Reader(filename=path).asRGBA8()
        data = b"".join(bytes(row) for row in rows)
    except TypeError:
        # pypng 0.20 fails converting some valid files with an sBIT chunk (cs3n2c16.png).
        # Fall back to its raw samples, converted the way the PNG spec recommends.
        w, h, rows, info = png.Reader(filename=path).read()
        if info.get("palette") or info["planes"] not in (1, 2, 3, 4):
            raise
        depth, planes, alpha = info["bitdepth"], info["planes"], info["alpha"]
        mx = (1 << depth) - 1
        sc = lambda v: (v * 255 + mx // 2) // mx
        out = bytearray()
        for row in rows:
            for i in range(0, len(row), planes):
                px = [sc(v) for v in row[i:i + planes]]
                if planes in (1, 2):
                    px = [px[0]] * 3 + px[1:]
                if not alpha:
                    px.append(255)
                out += bytes(px)
        data = bytes(out)
    return w, h, hashlib.sha256(data).hexdigest()


def docx_ref(path):
    import docx
    from docx.text.paragraph import Paragraph
    from docx.oxml.ns import qn
    d = docx.Document(path)
    return "\n".join(Paragraph(p, d).text for p in d.element.body.iter(qn("w:p")))


def pptx_ref(path):
    import pptx
    out = []
    for n, slide in enumerate(pptx.Presentation(path).slides, 1):
        out.append(f"── Slide {n} ──\n")

        def shapes(ss):
            for s in ss:
                if s.shape_type == 6:  # group
                    yield from shapes(s.shapes)
                else:
                    yield s
        for s in shapes(slide.shapes):
            # python-pptx gives an empty paragraph even for a placeholder with no text body.
            if s.has_text_frame and s._element.txBody is not None:
                for p in s.text_frame.paragraphs:
                    out.append(p.text.replace("\v", "\n") + "\n")
            if getattr(s, "has_table", False) and s.has_table:
                for row in s.table.rows:
                    for c in row.cells:
                        for p in c.text_frame.paragraphs:
                            out.append(p.text.replace("\v", "\n") + "\n")
        out.append("\n")
    return "".join(out)


def xlsx_ref(path, sheet=0):
    import openpyxl
    wb = openpyxl.load_workbook(path, data_only=True)
    ws = wb.worksheets[sheet]
    rows = []
    for row in ws.iter_rows():
        vals = []
        for c in row:
            v = c.value
            if v is None:
                vals.append("")
            elif v is True or v is False:
                vals.append("TRUE" if v else "FALSE")
            else:
                vals.append(v if isinstance(v, (int, float)) else str(v))
        while vals and vals[-1] == "":
            vals.pop()
        rows.append(vals)
    while rows and rows[-1] == []:
        rows.pop()
    return [s.title for s in wb.worksheets], rows


def odf_ref(path):
    """LibreOffice's own text export (one paragraph per line). Presentations can't be
    exported as text, so LibreOffice converts them to .pptx and python-pptx reads that."""
    if path.endswith(".odp"):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["soffice", "--headless", "--convert-to", "pptx", "--outdir", d, path], check=True, capture_output=True, timeout=120)
            t = pptx_ref(os.path.join(d, os.path.splitext(os.path.basename(path))[0] + ".pptx"))
        return "\n".join(l for l in t.split("\n") if l and not l.startswith("── Slide"))
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["soffice", "--headless", "--convert-to", "txt:Text (encoded):UTF8", "--outdir", d, path],
                       check=True, capture_output=True, timeout=120)
        t = open(os.path.join(d, os.path.splitext(os.path.basename(path))[0] + ".txt"), encoding="utf-8-sig").read()
    return t.replace("\r\n", "\n").rstrip("\n")


def png_rgba(path):
    """(width, height, RGBA bytes) from pypng, or raises for a file it refuses."""
    import png
    w, h, rows, _ = png.Reader(filename=path).asRGBA8()
    return w, h, b"".join(bytes(r) for r in rows)


FMTCHECK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fmtcheck/target/release/fmtcheck")


def image_matches(path):
    """Full-size pixels from NOVA's decoders (before scaling or EXIF rotation) against
    Pillow (libjpeg-turbo for JPEG) or pypng (PNG)."""
    from PIL import Image
    got = subprocess.run([FMTCHECK, "--rgba", path], capture_output=True, text=True).stdout.strip()
    try:
        if path.lower().endswith(".png"):
            w, h, digest = png_ref(path)
        else:
            im = Image.open(path)
            im.load()
            w, h, digest = im.size[0], im.size[1], hashlib.sha256(im.convert("RGBA").tobytes()).hexdigest()
    except Exception as e:
        return got.startswith("ERR"), f"reference refuses it ({type(e).__name__})"
    return got == f"{w}\t{h}\t{digest}", f"{w}x{h}"


def pdf_matches(path, out):
    """Every character poppler's pdftotext finds (ignoring order, spacing and bidi marks),
    with no more than 1% extra. Encrypted PDFs: refused by NOVA."""
    import collections, unicodedata
    skip = set("\u202a\u202b\u202c\u202d\u202e\u200e\u200f")
    def chars(t):
        return collections.Counter(c for c in unicodedata.normalize("NFKC", t) if not c.isspace() and c not in skip)
    ref = subprocess.run(["pdftotext", "-enc", "UTF-8", path, "-"], capture_output=True, timeout=120).stdout.decode("utf-8", "replace")
    if out.startswith(b"ERR"):
        return b"encrypted" in out and not ref.strip(), out.decode()[:60]
    a, b = chars(ref), chars(out.partition(b"\n")[2].decode("utf-8", "replace"))
    missing, extra = sum((a - b).values()), sum((b - a).values())
    # Extras: at most 1%, or one short label (NOVA draws some button captions poppler doesn't).
    return missing == 0 and extra <= max(8, sum(a.values()) // 100), f"{sum(a.values())} chars, {missing} missing, {extra} extra"


def lo_export(path, fmt, ext):
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["soffice", "--headless", "--convert-to", fmt, "--outdir", d, path], check=True, capture_output=True, timeout=180)
        return open(os.path.join(d, os.path.splitext(os.path.basename(path))[0] + ext), encoding="utf-8-sig").read()


def matches(path, out):
    """Does NOVA's viewer output `out` (bytes) agree with the reference for `path`?
    Returns (agrees, note)."""
    head, _, body = out.partition(b"\n")
    kind = head.split(b"\t")[1].decode() if head.startswith(b"OK") else "error"
    text = body.decode("utf-8", "replace")
    if path.endswith(".png"):
        try:
            w, h, s = png_ref(path)
        except Exception as e:
            return kind != "image", f"reference refuses it ({type(e).__name__})"
        f = head.decode().split("\t")
        return kind == "image" and (int(f[3]), int(f[4])) == (w, h) and hashlib.sha256(body).hexdigest() == s, f"{w}x{h}"
    if path.endswith(".docx"):
        return text == docx_ref(path), "docx"
    if path.endswith((".pptx", ".pptm")):
        return text == pptx_ref(path), "pptx"
    if path.lower().endswith(".pdf"):
        return pdf_matches(path, out)
    if path.endswith(".rtf"):
        ref = lo_export(path, "txt:Text (encoded):UTF8", ".txt")
        norm = lambda t: [c.strip() for l in t.replace("\r\n", "\n").replace("\u00a0", " ").split("\n") for c in l.split("\t") if c.strip()]
        return norm(ref) == norm(text), "rtf"
    if path.endswith(".xlsx"):
        # Cells as displayed (number formats applied): LibreOffice's "as shown" export.
        ref = lo_export(path, "csv:Text - txt - csv (StarCalc):9,34,76,1,,0,false,true,true,false,false", ".csv")
        rr = [r for r in csv.reader(io.StringIO(ref), delimiter="\t")]
        got = [l.split("\t") for l in text.split("\n")[:-1]]
        trim = lambda r: r[:max([i + 1 for i, c in enumerate(r) if c] or [0])]
        rr = [trim(r) for r in rr]
        got = [trim(r) for r in got]
        while rr and not rr[-1]:
            rr.pop()
        while got and not got[-1]:
            got.pop()
        return rr == got, "xlsx as shown"
    if path.endswith(".xlsx"):
        _, rows = xlsx_ref(path)
        def norm(r):
            r = [str(x) if not isinstance(x, float) else repr(x) for x in r]
            while r and r[-1] == "":
                r.pop()
            return r
        def normg(r):
            o = []
            for x in r:
                try:
                    v = float(x)
                    o.append(repr(v) if any(c in x for c in ".eE") else str(int(v)))
                except ValueError:
                    o.append(x)
            while o and o[-1] == "":
                o.pop()
            return o
        got = [normg(l.split("\t")) for l in text.split("\n")[:-1]] if text else []
        while got and got[-1] == []:
            got.pop()
        return [norm(r) for r in rows] == got, "xlsx"
    if path.endswith(".odt"):
        return text + "\n" == odf_ref(path) + "\n", "odt"
    if path.endswith(".odp"):
        return "\n".join(l for l in text.split("\n") if l) == odf_ref(path), "odp"
    if path.endswith((".csv", ".tsv")):
        enc = {"euro.csv": "cp1252"}.get(os.path.basename(path), "utf-8")
        ref = [[c.replace("\n", " ").replace("\r", " ").replace("\t", " ") for c in r] for r in csv_ref(path, enc)]
        return [l.split("\t") for l in text.split("\n")[:-1]] == ref, "csv"
    if path.endswith(".txt"):
        raw = open(path, "rb").read()
        enc = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig" if raw[:3] == b"\xef\xbb\xbf" else "cp1252" if "1252" in path else "utf-8"
        return text == raw.decode(enc), "text"
    return True, "no reference"


def csv_ref(path, encoding):
    text = open(path, "rb").read().decode(encoding)
    first = text.split("\n", 1)[0]
    delim = max([",", ";", "\t"], key=lambda d: first.count(d))
    return [r for r in csv.reader(io.StringIO(text, newline=""), delimiter=delim)]


if __name__ == "__main__":
    p = sys.argv[1]
    if p.lower().endswith(".png"):
        try:
            w, h, s = png_ref(p)
            print(f"{w}\t{h}\t{s}")
        except Exception as e:
            print(f"ERR {type(e).__name__}: {e}")
    elif p.endswith(".docx"):
        print(docx_ref(p))
    elif p.endswith(".pptx"):
        print(pptx_ref(p), end="")
    elif p.endswith(".xlsx"):
        print(xlsx_ref(p))
    elif p.endswith((".odt", ".odp")):
        print(odf_ref(p))
