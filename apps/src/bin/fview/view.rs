//! Recognise a file by its content (then its name) and turn it into something NOVA can
//! show: text, a table, or an RGBA picture. Pure: bytes in, bytes out, no system calls,
//! so the same code runs in the sandboxed `fview` cell and in `tools/fmtcheck`.
//!
//! Output:
//!   "OK\ttext\t<what>\n" + UTF-8 text
//!   "OK\ttable\t<what>\t<rows>\t<cols>\n" + rows as TSV (tabs/newlines in cells → spaces)
//!   "OK\timage\t<what>\t<w>\t<h>\t<shown w>\t<shown h>\n" + RGBA
//!   "OK\tbinary\t<what>\n"
//!   "ERR\t<message>"

use super::{gif, jpeg, office, pdf, png, rtf, text, zip::Zip};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const MAX_OUT: usize = (1 << 20) - 256;

fn cell(s: &str) -> String {
    s.chars().map(|c| if c == '\t' || c == '\n' || c == '\r' { ' ' } else { c }).collect()
}

fn text_out(what: &str, t: &str) -> Vec<u8> {
    let mut out = format!("OK\ttext\t{}\n", what).into_bytes();
    let mut end = t.len().min(MAX_OUT - out.len());
    while !t.is_char_boundary(end) {
        end -= 1;
    }
    out.extend_from_slice(t[..end].as_bytes());
    out
}

fn table_out(what: &str, rows: &[Vec<String>]) -> Vec<u8> {
    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    let mut out = format!("OK\ttable\t{}\t{}\t{}\n", what, rows.len(), cols).into_bytes();
    for r in rows {
        let line: Vec<String> = r.iter().map(|c| cell(c)).collect();
        let line = line.join("\t");
        if out.len() + line.len() + 1 > MAX_OUT {
            break;
        }
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out
}

/// The size a w x h picture is shown at inside (max_w, max_h); never upscales.
pub fn target_size(w: u32, h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    let (w, h, mw, mh) = (w as u64, h as u64, max_w as u64, max_h as u64);
    if w <= mw && h <= mh {
        (w as u32, h as u32)
    } else if mw * h <= mh * w {
        (mw as u32, (h * mw / w).max(1) as u32)
    } else {
        ((w * mh / h).max(1) as u32, mh as u32)
    }
}

/// Area-average downscaling fed one source row at a time, so a large photo never has to
/// exist as full-size RGBA.
pub struct Fitter {
    w: u64,
    h: u64,
    ow: u64,
    oh: u64,
    acc: Vec<u32>,
    out: Vec<u8>,
    oy: u64,
}

impl Fitter {
    pub fn new(w: u32, h: u32, ow: u32, oh: u32) -> Fitter {
        Fitter { w: w as u64, h: h as u64, ow: ow as u64, oh: oh as u64, acc: alloc::vec![0; ow as usize * 4], out: alloc::vec![0; ow as usize * oh as usize * 4], oy: 0 }
    }
    fn span(i: u64, n: u64, total: u64) -> (u64, u64) {
        let a = i * total / n;
        (a, ((i + 1) * total / n).max(a + 1))
    }
    pub fn push(&mut self, y: u64, row: &[u8]) {
        if self.oy >= self.oh {
            return;
        }
        let (y0, y1) = Self::span(self.oy, self.oh, self.h);
        if y < y0 {
            return;
        }
        for x in 0..self.ow {
            let (x0, x1) = Self::span(x, self.ow, self.w);
            for sx in x0..x1 {
                for k in 0..4 {
                    self.acc[(x * 4) as usize + k] += row[(sx * 4) as usize + k] as u32;
                }
            }
        }
        if y + 1 == y1 {
            for x in 0..self.ow {
                let (x0, x1) = Self::span(x, self.ow, self.w);
                let n = ((y1 - y0) * (x1 - x0)) as u32;
                for k in 0..4 {
                    let i = (x * 4) as usize + k;
                    self.out[((self.oy * self.ow) * 4) as usize + i] = (self.acc[i] / n) as u8;
                    self.acc[i] = 0;
                }
            }
            self.oy += 1;
        }
    }
    pub fn finish(self) -> Vec<u8> {
        self.out
    }
}

fn fit(img: &png::Image, max_w: u32, max_h: u32) -> (u32, u32, Vec<u8>) {
    let (ow, oh) = target_size(img.w, img.h, max_w, max_h);
    if (ow, oh) == (img.w, img.h) {
        return (ow, oh, img.rgba.clone());
    }
    let mut f = Fitter::new(img.w, img.h, ow, oh);
    let stride = img.w as usize * 4;
    for y in 0..img.h as usize {
        f.push(y as u64, &img.rgba[y * stride..(y + 1) * stride]);
    }
    (ow, oh, f.finish())
}

/// Apply an EXIF orientation (1–8) to a w x h RGBA picture.
pub fn orient(o: u8, w: u32, h: u32, px: &[u8]) -> (u32, u32, Vec<u8>) {
    if !(2..=8).contains(&o) {
        return (w, h, px.to_vec());
    }
    let (w, h) = (w as usize, h as usize);
    let swap = o >= 5;
    let (nw, nh) = if swap { (h, w) } else { (w, h) };
    let mut out = alloc::vec![0u8; px.len()];
    for y in 0..h {
        for x in 0..w {
            let (nx, ny) = match o {
                2 => (w - 1 - x, y),
                3 => (w - 1 - x, h - 1 - y),
                4 => (x, h - 1 - y),
                5 => (y, x),
                6 => (h - 1 - y, x),
                7 => (h - 1 - y, w - 1 - x),
                _ => (y, w - 1 - x),
            };
            let (s, d) = ((y * w + x) * 4, (ny * nw + nx) * 4);
            out[d..d + 4].copy_from_slice(&px[s..s + 4]);
        }
    }
    (nw as u32, nh as u32, out)
}

fn ext(name: &str) -> String {
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

pub fn view(name: &str, d: &[u8], max_w: u32, max_h: u32, sheet: usize, max_pixels: u64) -> Vec<u8> {
    match view_inner(name, d, max_w.clamp(1, 4096), max_h.clamp(1, 4096), sheet, max_pixels) {
        Ok(o) => o,
        Err(e) => format!("ERR\t{}", e).into_bytes(),
    }
}

fn view_inner(name: &str, d: &[u8], max_w: u32, max_h: u32, sheet: usize, max_pixels: u64) -> Result<Vec<u8>, &'static str> {
    let e = ext(name);
    if d.starts_with(b"\x89PNG") {
        let img = png::decode(d, max_pixels)?;
        // Keep the reply under the 1 MiB result limit.
        let (mut mw, mut mh) = (max_w, max_h);
        while (mw as u64 * mh as u64 * 4) as usize > MAX_OUT - 256 {
            mw = mw * 3 / 4;
            mh = mh * 3 / 4;
        }
        let (ow, oh, px) = fit(&img, mw, mh);
        let mut out = format!("OK\timage\tPNG image\t{}\t{}\t{}\t{}\n", img.w, img.h, ow, oh).into_bytes();
        out.extend_from_slice(&px);
        return Ok(out);
    }
    if d.starts_with(b"\xFF\xD8\xFF") {
        let j = jpeg::decode(d)?;
        let (mut mw, mut mh) = (max_w, max_h);
        while (mw as u64 * mh as u64 * 4) as usize > MAX_OUT - 256 {
            mw = mw * 3 / 4;
            mh = mh * 3 / 4;
        }
        let turned = j.orientation >= 5;
        let (fw, fh) = if turned { (mh, mw) } else { (mw, mh) };
        let (ow, oh) = target_size(j.w, j.h, fw, fh);
        let mut f = Fitter::new(j.w, j.h, ow, oh);
        j.rows(|y, row| f.push(y as u64, row));
        let (ow, oh, px) = orient(j.orientation, ow, oh, &f.finish());
        let (w, h) = if turned { (j.h, j.w) } else { (j.w, j.h) };
        let mut out = format!("OK\timage\tJPEG photo\t{}\t{}\t{}\t{}\n", w, h, ow, oh).into_bytes();
        out.extend_from_slice(&px);
        return Ok(out);
    }
    if d.starts_with(b"GIF87a") || d.starts_with(b"GIF89a") {
        let g = gif::decode(d, max_pixels)?;
        let (mut mw, mut mh) = (max_w, max_h);
        while (mw as u64 * mh as u64 * 4) as usize > MAX_OUT - 256 {
            mw = mw * 3 / 4;
            mh = mh * 3 / 4;
        }
        let (ow, oh, px) = fit(&g.image, mw, mh);
        let what = if g.frames > 1 { format!("GIF animation, {} frames (first shown)", g.frames) } else { String::from("GIF image") };
        let mut out = format!("OK\timage\t{}\t{}\t{}\t{}\t{}\n", what, g.image.w, g.image.h, ow, oh).into_bytes();
        out.extend_from_slice(&px);
        return Ok(out);
    }
    if d.starts_with(b"%PDF-") || d[..d.len().min(1024)].windows(5).any(|w| w == b"%PDF-") {
        let t = pdf::text(d, 500)?;
        let what = format!("PDF document · {} page{}", t.total_pages, if t.total_pages == 1 { "" } else { "s" });
        // Pages are separated by form feeds, as pdftotext does.
        let mut body = String::new();
        for p in &t.pages {
            body.push_str(p);
            body.push('\n');
            body.push('\x0c');
        }
        return Ok(text_out(&what, &body));
    }
    if d.starts_with(b"{\\rtf") {
        return Ok(text_out("RTF document", &rtf::text(d)?));
    }
    if d.starts_with(b"PK\x03\x04") || d.starts_with(b"PK\x05\x06") {
        let z = Zip::open(d)?;
        let has = |n: &str| z.names().any(|x| x == n);
        if has("word/document.xml") {
            return Ok(text_out("Word document", &office::docx(&z)?));
        }
        if has("ppt/presentation.xml") {
            return Ok(text_out("PowerPoint presentation", &office::pptx(&z)?));
        }
        if has("xl/workbook.xml") {
            let (names, rows) = office::xlsx(&z, sheet, 10_000, 256)?;
            let what = format!("Excel workbook · sheet {} of {}: {}", sheet + 1, names.len(), names.get(sheet).map(|s| cell(s)).unwrap_or_default());
            return Ok(table_out(&what, &rows));
        }
        if has("content.xml") && has("mimetype") {
            let kind = match z.read("mimetype").ok().as_deref() {
                Some(m) if m.ends_with(b"text") => "OpenDocument text",
                Some(m) if m.ends_with(b"spreadsheet") => "OpenDocument spreadsheet",
                Some(m) if m.ends_with(b"presentation") => "OpenDocument presentation",
                _ => "OpenDocument file",
            };
            return Ok(text_out(kind, &office::odf_text(&z)?));
        }
        let mut list = String::new();
        for (n, e) in z.entries.iter().take(2000).map(|e| (&e.0, e.4)).map(|(n, s)| (n, s)) {
            list.push_str(&format!("{}\t{}\n", e, n));
        }
        return Ok(text_out(&format!("ZIP archive · {} files", z.entries.len()), &list));
    }
    if text::looks_like_text(d) {
        let (t, enc) = text::decode(d);
        if matches!(e.as_str(), "csv" | "tsv") {
            let (rows, delim) = text::csv(&t, 10_000);
            let what = format!("{} table ({}, separated by {})", e.to_uppercase(), enc, match delim {
                ',' => "commas",
                ';' => "semicolons",
                _ => "tabs",
            });
            return Ok(table_out(&what, &rows));
        }
        return Ok(text_out(&format!("{} text", enc), &t));
    }
    let what = match () {
        _ if d.starts_with(b"\x7fELF") => "Linux/NOVA program (ELF)",
        _ if d.starts_with(b"MZ") => "Windows program",
        _ if d.starts_with(b"\0asm") => "WebAssembly module",
        _ if d.starts_with(b"\x1f\x8b") => "gzip archive",
        _ => "binary data",
    };
    Ok(format!("OK\tbinary\t{}\n", what.to_string()).into_bytes())
}
