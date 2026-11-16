//! Plain text in the encodings people actually have: UTF-8, UTF-16 (with or without a byte
//! order mark, as Windows Notepad writes), and Windows-1252 for old Western files.

use alloc::string::String;
use alloc::vec::Vec;

const CP1252: [u16; 32] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD,
    0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
];

fn utf16(b: &[u8], big: bool) -> String {
    let units = b.chunks_exact(2).map(|c| if big { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) });
    char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect()
}

/// (text, encoding name)
pub fn decode(b: &[u8]) -> (String, &'static str) {
    if let Some(r) = b.strip_prefix(b"\xEF\xBB\xBF") {
        return (String::from_utf8_lossy(r).into_owned(), "UTF-8");
    }
    if let Some(r) = b.strip_prefix(b"\xFF\xFE") {
        return (utf16(r, false), "UTF-16 LE");
    }
    if let Some(r) = b.strip_prefix(b"\xFE\xFF") {
        return (utf16(r, true), "UTF-16 BE");
    }
    if let Ok(s) = core::str::from_utf8(b) {
        return (String::from(s), if b.is_ascii() { "ASCII" } else { "UTF-8" });
    }
    // UTF-16 without a BOM: mostly-ASCII text has a zero in every other byte.
    let pairs = b.len() / 2;
    if pairs >= 2 {
        let even0 = b.chunks_exact(2).filter(|c| c[0] == 0 && c[1] != 0).count();
        let odd0 = b.chunks_exact(2).filter(|c| c[1] == 0 && c[0] != 0).count();
        if odd0 * 10 >= pairs * 7 {
            return (utf16(b, false), "UTF-16 LE");
        }
        if even0 * 10 >= pairs * 7 {
            return (utf16(b, true), "UTF-16 BE");
        }
    }
    let s = b
        .iter()
        .map(|&x| match x {
            0x80..=0x9F => char::from_u32(CP1252[(x - 0x80) as usize] as u32).unwrap_or('\u{FFFD}'),
            _ => x as char,
        })
        .collect();
    (s, "Windows-1252")
}

/// Is this probably text (rather than binary)?
pub fn looks_like_text(b: &[u8]) -> bool {
    let s = &b[..b.len().min(8192)];
    if s.starts_with(b"\xEF\xBB\xBF") || s.starts_with(b"\xFF\xFE") || s.starts_with(b"\xFE\xFF") {
        return true;
    }
    if core::str::from_utf8(s).is_ok() || core::str::from_utf8(&s[..s.len().saturating_sub(3)]).is_ok() {
        return !s.contains(&0);
    }
    let bad = s.iter().filter(|&&c| c < 0x09 || (0x0E..0x20).contains(&c)).count();
    let (t, enc) = decode(s);
    enc.starts_with("UTF-16") && t.chars().filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')).count() * 20 < t.chars().count() || bad * 50 < s.len()
}

/// CSV (RFC 4180, with the delimiter detected: comma, semicolon or tab) into rows.
pub fn csv(text: &str, max_rows: usize) -> (Vec<Vec<String>>, char) {
    let first: &str = text.lines().next().unwrap_or("");
    let delim = [',', ';', '\t'].into_iter().max_by_key(|d| first.matches(*d).count()).unwrap_or(',');
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    let mut at_start = true;
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if at_start => quoted = true,
            c if c == delim => {
                row.push(core::mem::take(&mut field));
                at_start = true;
                continue;
            }
            '\r' => {}
            '\n' => {
                row.push(core::mem::take(&mut field));
                rows.push(core::mem::take(&mut row));
                if rows.len() >= max_rows {
                    return (rows, delim);
                }
                at_start = true;
                continue;
            }
            c => field.push(c),
        }
        at_start = false;
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    (rows, delim)
}
