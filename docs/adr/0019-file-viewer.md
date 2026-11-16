# ADR-0019: A sandboxed viewer for other systems' file formats

**Status:** accepted (iteration 14a; extended in 14b, see the amendment below)

## Context
Once NOVA can read other systems' disks (ADR-0017), people expect to open what's on them: documents, spreadsheets, presentations, pictures and text. File-format decoders are among the most exploited code in any OS. Image libraries, Office parsers and PDF readers produce a steady stream of security fixes, because files arrive from strangers (email, downloads, USB sticks).

## Decision
1. **All decoding happens in the `fview` cell**, in ring 3, holding exactly one capability, `emit`:
   - **Input:** the file arrives read-only in the cell's memory.
   - **Output:** the answer is one bounded result: text, a table, an RGBA picture, or a description.
   - **No other access:** the cell can't open files, draw, keep data, read the clock or reach any device. A file that exploits a decoder bug gets control of a process that can do nothing but hand back a wrong answer.
2. **Version 1 formats.** About 1,500 lines with no dependencies, shared unchanged with the host checker `tools/fmtcheck`:

   | Format | Support |
   |---|---|
   | Deflate / zlib | decompression, with an output limit (shared by PNG, ZIP and later PDF) |
   | PNG | every colour type and bit depth, palettes and transparency, Adam7 interlacing, CRC-checked chunks |
   | Text | UTF-8, UTF-16 (with or without a byte-order mark) and Windows-1252 |
   | CSV / TSV | quotes, with the delimiter detected |
   | ZIP | the container for Office files; CRC-checked, with zip-bomb limits |
   | XML | a tokenizer that never expands custom entities or reads DTDs |
   | Word, Excel, PowerPoint, OpenDocument | text and tables |
3. **Limits are part of the format code:** at most 8 megapixels, 32 MiB per ZIP member, a 1,000:1 ratio cap, a 1 MiB answer, and a bounded token count. The CPU watchdog and the 64 MiB memory quota are behind them.
4. **Correctness is measured against independent decoders:**
   - **References:** pypng for every PngSuite image (pixel for pixel); python-docx, python-pptx and openpyxl for Office files, most of them saved by Microsoft Office; LibreOffice for OpenDocument; Python's codecs and `csv` module for text.
   - **NOVA itself:** NOVA's own output must equal the host build's, byte for byte (SHA-512).

## Consequences
- **What is proven:**
  - 161 PngSuite images match pypng pixel for pixel, and 14 corrupt ones are refused.
  - 96 Office/OpenDocument files and 9 text/CSV files match their references.
  - Inside NOVA, 190 files are identical to the host build.
  - Hostile files are refused or shown safely: a 1 GiB zip bomb, a 256 MiB PNG bomb, a "picture" claiming 14 GB, and an XML entity bomb.
  - Fuzzing, plain and checksum-repaired, found no crashes.
- **Differences found while testing:**
  - The python-pptx reference invents an empty paragraph for placeholders that have no text; the reference was corrected.
  - The reference pypng crashes on one valid PngSuite file; its raw samples are used for that file.
- **Not yet:**
  - JPEG, GIF, WebP and HEIC pictures;
  - PDF and RTF;
  - Excel number formats (dates and booleans stored as numbers show as numbers);
  - layout, fonts and embedded pictures in documents;
  - files over 8 MB.

  JPEG, PDF, RTF and GIF are the next step.

## Amendment: iteration 14b, pictures, PDF, RTF and cell formats
The same cell, still holding only `emit`, now also decodes the following.

- **JPEG**
  - **Coverage:** baseline and progressive; any sampling factors; grayscale, YCbCr, RGB, CMYK and YCCK; restart markers; EXIF orientation applied.
  - **Arithmetic:** the inverse DCT, chroma upsampling and colour conversion are ported from libjpeg-turbo's integer maths. NOVA's pixels are identical to Pillow's, not merely close: 184 test JPEGs, including real photos and every chroma layout cjpeg can make.
  - **Memory:** samples stay at their own resolution and RGB is streamed row by row into the preview. So a 3-megapixel photo fits in the 64 MiB quota and decodes in about 0.7 s under TCG.
  - **Size limits:** 32 MP for baseline JPEGs, 12 MP for progressive (coefficients have to be kept).
- **GIF:** LZW, palettes, transparency and interlacing; animations show their first frame and the frame count. Identical to Pillow.
- **PDF text**
  - **Structure:** xref tables and streams, object streams, incremental updates, and a scan-based rebuild when the index is damaged.
  - **Stream filters:** Flate (lenient about sync-flushed streams, as viewers are), ASCIIHex, ASCII85, LZW, PNG predictors.
  - **Fonts:**
    - ToUnicode maps, standard encodings and Differences;
    - glyph names, including maths and Greek;
    - built-in Type 1 encodings (TeX);
    - embedded TrueType cmaps read in reverse, for glyph-id fonts without ToUnicode.
  - **Page content:**
    - ActualText;
    - annotation appearances, and values of form fields whose appearance is empty;
    - rotated text, and right-to-left runs put in reading order;
    - words hyphenated across a line end, rejoined;
    - only text inside the crop box.
  - **Measured:** every character poppler's `pdftotext` finds, on 50 PDFs from LaTeX, Acrobat, LibreOffice, OCR scans and more. Order differs where poppler reorders columns or splits words at kerning. Encrypted PDFs are refused: decrypting them would need RC4/AES/MD5 implementations, which ADR-0006 forbids writing ourselves.
- **RTF:** groups, destinations, `\uN` with fallback skipping, `\'hh` (Windows-1252), tables. Matches LibreOffice on Word-, WordPad-, TextEdit- and LibreOffice-written files.
- **Excel number formats**
  - **What's applied:** each cell's style is followed to its format code: sections, decimals, thousands, percent, scientific, scaling, literals, currency tags, dates, times and AM/PM.
  - **Rounding:** numbers are rounded to 15 significant digits first, as spreadsheets do.
  - **Measured:** cells match LibreOffice's "as shown" export.
  - **Locale:** built-in short dates, which depend on the user's locale, are shown as ISO dates until NOVA has a locale setting.

**Fuzzing found three more real bugs**, all fixed, with the inputs kept in `tests/formats/regress/`:
- a PDF whose object stream points into itself (unbounded recursion);
- a JPEG with fractional sampling factors (an out-of-bounds read);
- a simple PDF font switched to two-byte codes by its ToUnicode map (wrong text, not a crash).

In NOVA none could have escaped the cell, but they would have stopped it.
