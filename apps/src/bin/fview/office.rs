//! Text and tables from Office documents: Word (.docx), Excel (.xlsx), PowerPoint (.pptx)
//! and their OpenDocument cousins (.odt, .ods, .odp). Layout, fonts and images are not
//! rendered yet: this is the content, which is what search, preview and AI need first.

use super::inflate::R;
use super::xml::{attr, rel_id, tokens, Tok};
use super::zip::Zip;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

const MAX_TOKENS: usize = 4_000_000;

fn part(z: &Zip, name: &str) -> R<String> {
    let b = z.read(name)?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}

/// Paragraph text from WordprocessingML or DrawingML: `para` is the paragraph element,
/// `text` the text run element; tabs and breaks become \t and \n.
fn paragraphs(xml: &str, para: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    let mut in_text = 0;
    let mut in_run = 0;
    for t in tokens(xml, MAX_TOKENS) {
        match t {
            Tok::Open("r", _, false) => in_run += 1,
            Tok::Close("r") => in_run = (in_run - 1).max(0),
            Tok::Open(n, _, selfc) if n == para => {
                if !selfc {
                    cur = Some(String::new());
                } else {
                    out.push(String::new());
                }
            }
            Tok::Close(n) if n == para => {
                if let Some(p) = cur.take() {
                    out.push(p);
                }
            }
            Tok::Open(n, _, false) if n == text => in_text += 1,
            Tok::Close(n) if n == text => in_text = (in_text - 1).max(0),
            // A tab *character* is inside a run; <w:tabs><w:tab/> in paragraph properties
            // only defines tab stops.
            Tok::Open("tab", _, _) if in_run > 0 => {
                if let Some(p) = cur.as_mut() {
                    p.push('\t')
                }
            }
            // A page or column break isn't a line of text (python-docx agrees).
            Tok::Open("br" | "cr", a, _) => {
                if !matches!(attr(&a, "w:type"), Some("page" | "column")) {
                    if let Some(p) = cur.as_mut() {
                        p.push('\n')
                    }
                }
            }
            Tok::Text(s) if in_text > 0 => {
                if let Some(p) = cur.as_mut() {
                    p.push_str(&s)
                }
            }
            _ => {}
        }
    }
    out
}

/// Relationship id -> target, from a .rels part.
fn rels(xml: &str) -> Vec<(String, String)> {
    tokens(xml, 100_000)
        .into_iter()
        .filter_map(|t| match t {
            Tok::Open("Relationship", a, _) => Some((attr(&a, "Id")?.to_string(), attr(&a, "Target")?.to_string())),
            _ => None,
        })
        .collect()
}

fn join(base: &str, target: &str) -> String {
    if let Some(abs) = target.strip_prefix('/') {
        return String::from(abs);
    }
    let mut parts: Vec<&str> = base.split('/').collect();
    for seg in target.split('/') {
        match seg {
            ".." => {
                parts.pop();
            }
            "." | "" => {}
            s => parts.push(s),
        }
    }
    parts.join("/")
}

pub fn docx(z: &Zip) -> R<String> {
    Ok(paragraphs(&part(z, "word/document.xml")?, "p", "t").join("\n"))
}

pub fn pptx(z: &Zip) -> R<String> {
    let pres = part(z, "ppt/presentation.xml")?;
    let r = rels(&part(z, "ppt/_rels/presentation.xml.rels")?);
    let mut out = String::new();
    let ids: Vec<String> = tokens(&pres, 100_000)
        .into_iter()
        .filter_map(|t| match t {
            Tok::Open("sldId", a, _) => rel_id(&a).map(|s| s.to_string()),
            _ => None,
        })
        .collect();
    for (n, id) in ids.iter().enumerate() {
        let Some((_, target)) = r.iter().find(|(i, _)| i == id) else { continue };
        let xml = part(z, &join("ppt", target))?;
        out.push_str(&format!("── Slide {} ──\n", n + 1));
        for p in paragraphs(&xml, "p", "t") {
            out.push_str(&p);
            out.push('\n');
        }
        out.push('\n');
    }
    Ok(out)
}

/// Column letters of a cell reference ("BC12") to a 0-based column.
fn column(r: &str) -> usize {
    let mut c = 0usize;
    for ch in r.chars().take_while(|c| c.is_ascii_alphabetic()).take(4) {
        c = c * 26 + (ch.to_ascii_uppercase() as u8 - b'A' + 1) as usize;
    }
    c.saturating_sub(1)
}

fn row_of(r: &str) -> usize {
    r.trim_start_matches(|c: char| c.is_ascii_alphabetic()).parse::<usize>().unwrap_or(1).saturating_sub(1)
}

/// (sheet names, rows of the chosen sheet)
pub fn xlsx(z: &Zip, sheet: usize, max_rows: usize, max_cols: usize) -> R<(Vec<String>, Vec<Vec<String>>)> {
    let shared: Vec<String> = match z.read("xl/sharedStrings.xml") {
        Ok(b) => {
            let s = String::from_utf8_lossy(&b).into_owned();
            let mut v = Vec::new();
            let mut cur: Option<String> = None;
            let (mut in_t, mut in_ph) = (false, false);
            for t in tokens(&s, MAX_TOKENS) {
                match t {
                    Tok::Open("si", _, false) => cur = Some(String::new()),
                    Tok::Open("si", _, true) => v.push(String::new()),
                    Tok::Close("si") => v.push(cur.take().unwrap_or_default()),
                    Tok::Open("rPh", _, false) => in_ph = true,
                    Tok::Close("rPh") => in_ph = false,
                    Tok::Open("t", _, false) => in_t = true,
                    Tok::Close("t") => in_t = false,
                    Tok::Text(x) if in_t && !in_ph => {
                        if let Some(c) = cur.as_mut() {
                            c.push_str(&x)
                        }
                    }
                    _ => {}
                }
                if v.len() > 1_000_000 {
                    return Err("too many shared strings");
                }
            }
            v
        }
        Err(_) => Vec::new(),
    };
    // Number formats: styles.xml maps each cell's style index to a format code.
    let mut codes: Vec<(u32, String)> = Vec::new();
    let mut xf_fmt: Vec<u32> = Vec::new();
    if let Ok(b) = z.read("xl/styles.xml") {
        let st = String::from_utf8_lossy(&b).into_owned();
        let mut in_xfs = false;
        for t in tokens(&st, MAX_TOKENS) {
            match t {
                Tok::Open("numFmt", a, _) => {
                    if let (Some(id), Some(c)) = (attr(&a, "numFmtId").and_then(|v| v.parse().ok()), attr(&a, "formatCode")) {
                        codes.push((id, c.to_string()));
                    }
                }
                Tok::Open("cellXfs", _, false) => in_xfs = true,
                Tok::Close("cellXfs") => in_xfs = false,
                Tok::Open("xf", a, _) if in_xfs => xf_fmt.push(attr(&a, "numFmtId").and_then(|v| v.parse().ok()).unwrap_or(0)),
                _ => {}
            }
            if xf_fmt.len() > 100_000 {
                break;
            }
        }
    }
    let wb = part(z, "xl/workbook.xml")?;
    let date1904 = wb.contains("date1904=\"1\"") || wb.contains("date1904=\"true\"");
    let r = rels(&part(z, "xl/_rels/workbook.xml.rels")?);
    let sheets: Vec<(String, String)> = tokens(&wb, 100_000)
        .into_iter()
        .filter_map(|t| match t {
            Tok::Open("sheet", a, _) => Some((attr(&a, "name")?.to_string(), rel_id(&a)?.to_string())),
            _ => None,
        })
        .collect();
    let names: Vec<String> = sheets.iter().map(|s| s.0.clone()).collect();
    let (_, rid) = sheets.get(sheet).ok_or("no such sheet")?;
    let (_, target) = r.iter().find(|(i, _)| i == rid).ok_or("sheet part missing")?;
    let xml = part(z, &join("xl", target))?;
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut cell: Option<(usize, usize, String, usize)> = None; // row, col, type, style
    let mut value = String::new();
    let mut in_v = false;
    let mut next_col = 0usize;
    let mut cur_row = 0usize;
    for t in tokens(&xml, MAX_TOKENS) {
        match t {
            Tok::Open("row", a, _) => {
                cur_row = attr(&a, "r").and_then(|v| v.parse::<usize>().ok()).map(|v| v.saturating_sub(1)).unwrap_or(cur_row + (rows.len() > 0) as usize);
                next_col = 0;
            }
            Tok::Open("c", a, selfc) => {
                let (rr, cc) = match attr(&a, "r") {
                    Some(r) => (row_of(r), column(r)),
                    None => (cur_row, next_col),
                };
                next_col = cc + 1;
                value.clear();
                if !selfc {
                    let style = attr(&a, "s").and_then(|v| v.parse().ok()).unwrap_or(0);
                    cell = Some((rr, cc, attr(&a, "t").unwrap_or("n").to_string(), style));
                }
            }
            Tok::Open("v" | "t", _, false) if cell.is_some() => in_v = true,
            Tok::Close("v" | "t") => in_v = false,
            Tok::Text(x) if in_v => value.push_str(&x),
            Tok::Close("c") => {
                if let Some((rr, cc, ty, style)) = cell.take() {
                    if rr >= max_rows || cc >= max_cols {
                        continue;
                    }
                    let shown = match ty.as_str() {
                        "s" => value.trim().parse::<usize>().ok().and_then(|i| shared.get(i).cloned()).unwrap_or_default(),
                        "b" => String::from(if value.trim() == "1" { "TRUE" } else { "FALSE" }),
                        "n" if !value.trim().is_empty() => {
                            let id = xf_fmt.get(style).copied().unwrap_or(0);
                            let code = codes.iter().find(|(i, _)| *i == id).map(|(_, c)| c.as_str()).or_else(|| super::numfmt::builtin(id)).unwrap_or("General");
                            super::numfmt::format_value(&value, code, date1904).unwrap_or_else(|| value.clone())
                        }
                        _ => value.clone(),
                    };
                    while rows.len() <= rr {
                        rows.push(Vec::new());
                    }
                    let row = &mut rows[rr];
                    while row.len() <= cc {
                        row.push(String::new());
                    }
                    row[cc] = shown;
                }
            }
            _ => {}
        }
    }
    Ok((names, rows))
}

/// OpenDocument text (.odt) and presentations (.odp): paragraphs and headings.
pub fn odf_text(z: &Zip) -> R<String> {
    let xml = part(z, "content.xml")?;
    let mut out: Vec<String> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut in_body = false;
    for t in tokens(&xml, MAX_TOKENS) {
        match t {
            Tok::Open("body", _, false) => in_body = true,
            Tok::Open("p" | "h", _, selfc) if in_body => {
                if selfc {
                    out.push(String::new());
                } else {
                    stack.push(String::new());
                }
            }
            Tok::Close("p" | "h") if in_body => {
                if let Some(p) = stack.pop() {
                    out.push(p);
                }
            }
            Tok::Open("s", a, _) => {
                if let Some(p) = stack.last_mut() {
                    let n = attr(&a, "text:c").and_then(|c| c.parse::<usize>().ok()).unwrap_or(1).min(1000);
                    p.extend(core::iter::repeat(' ').take(n));
                }
            }
            Tok::Open("tab", _, _) => {
                if let Some(p) = stack.last_mut() {
                    p.push('\t')
                }
            }
            Tok::Open("line-break", _, _) => {
                if let Some(p) = stack.last_mut() {
                    p.push('\n')
                }
            }
            Tok::Text(s) => {
                if let Some(p) = stack.last_mut() {
                    p.push_str(&s)
                }
            }
            _ => {}
        }
    }
    Ok(out.join("\n"))
}
