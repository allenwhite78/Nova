//! Text from RTF (Rich Text Format, as WordPad, TextEdit and Word write it): groups,
//! control words, skipped destinations (font and colour tables, pictures, metadata),
//! \uN Unicode with \ucN fallback skipping, \'hh code-page bytes (Windows-1252), tables.

use alloc::string::String;
use alloc::vec::Vec;

const CP1252: [u16; 32] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD,
    0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
];

#[derive(Clone, Copy)]
struct State {
    skip: bool, // inside a destination we don't show
    uc: u32,    // bytes to skip after \uN
    hidden: bool,
}

const SKIP: &[&str] = &[
    "fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "header", "footer", "headerl", "headerr", "headerf", "footerl",
    "footerr", "footerf", "listtable", "listoverridetable", "revtbl", "rsidtbl", "generator", "xmlnstbl", "themedata", "colorschememapping",
    "datastore", "latentstyles", "pgdsctbl", "bkmkstart", "bkmkend", "fldinst", "filetbl", "pnseclvl", "nonshppict", "mmathPr",
];

pub fn text(d: &[u8]) -> Result<String, &'static str> {
    if !d.starts_with(b"{\\rtf") {
        return Err("not an RTF document");
    }
    let mut out = String::new();
    let mut stack: Vec<State> = Vec::new();
    let mut st = State { skip: false, uc: 1, hidden: false };
    let mut pending_skip = 0u32; // fallback bytes still to skip after \uN
    let mut i = 0;
    let mut star = false;
    let mut first_in_group = false;
    let push = |out: &mut String, st: &State, c: char| {
        if !st.skip && !st.hidden && out.len() < (1 << 20) {
            out.push(c);
        }
    };
    while i < d.len() {
        let c = d[i];
        match c {
            b'{' => {
                if stack.len() > 1000 {
                    return Err("RTF nested too deeply");
                }
                stack.push(st);
                first_in_group = true;
                star = false;
                pending_skip = 0;
                i += 1;
                continue;
            }
            b'}' => {
                st = stack.pop().unwrap_or(st);
                pending_skip = 0;
                i += 1;
                first_in_group = false;
                continue;
            }
            b'\\' => {
                i += 1;
                let Some(&n) = d.get(i) else { break };
                if n.is_ascii_alphabetic() {
                    let s = i;
                    while i < d.len() && d[i].is_ascii_alphabetic() && i - s < 32 {
                        i += 1;
                    }
                    let word = core::str::from_utf8(&d[s..i]).unwrap_or("");
                    let ns = i;
                    if i < d.len() && (d[i] == b'-' || d[i].is_ascii_digit()) {
                        i += 1;
                        while i < d.len() && d[i].is_ascii_digit() && i - ns < 11 {
                            i += 1;
                        }
                    }
                    let param: Option<i64> = core::str::from_utf8(&d[ns..i]).ok().and_then(|p| p.parse().ok());
                    if i < d.len() && d[i] == b' ' {
                        i += 1;
                    }
                    let was_first = first_in_group;
                    first_in_group = false;
                    if pending_skip > 0 {
                        // A control word counts as one fallback "character".
                        pending_skip -= 1;
                        continue;
                    }
                    if (was_first || star) && SKIP.contains(&word) {
                        st.skip = true;
                        star = false;
                        continue;
                    }
                    if star {
                        // {\*\unknown ...}: an optional destination we don't know: skip it.
                        st.skip = true;
                        star = false;
                        continue;
                    }
                    match word {
                        "par" | "line" | "row" | "sect" | "page" => push(&mut out, &st, '\n'),
                        "tab" | "cell" => push(&mut out, &st, '\t'),
                        "emdash" => push(&mut out, &st, '—'),
                        "endash" => push(&mut out, &st, '–'),
                        "lquote" => push(&mut out, &st, '‘'),
                        "rquote" => push(&mut out, &st, '’'),
                        "ldblquote" => push(&mut out, &st, '“'),
                        "rdblquote" => push(&mut out, &st, '”'),
                        "bullet" => push(&mut out, &st, '•'),
                        "emspace" | "enspace" | "qmspace" => push(&mut out, &st, ' '),
                        "uc" => st.uc = param.unwrap_or(1).clamp(0, 16) as u32,
                        "u" => {
                            let mut v = param.unwrap_or(0);
                            if v < 0 {
                                v += 65536;
                            }
                            push(&mut out, &st, char::from_u32(v as u32).unwrap_or('\u{FFFD}'));
                            pending_skip = st.uc;
                        }
                        "v" => st.hidden = param != Some(0),
                        "plain" => st.hidden = false,
                        "bin" => {
                            // Raw binary data of the given length.
                            let n = param.unwrap_or(0).clamp(0, d.len() as i64) as usize;
                            i = (i + n).min(d.len());
                        }
                        _ => {}
                    }
                    continue;
                }
                i += 1;
                first_in_group = false;
                match n {
                    b'*' => star = true,
                    b'\'' => {
                        let hex = d.get(i..i + 2).and_then(|h| core::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
                        i += 2;
                        if pending_skip > 0 {
                            pending_skip -= 1;
                            continue;
                        }
                        if let Some(b) = hex {
                            let ch = match b {
                                0x80..=0x9F => char::from_u32(CP1252[(b - 0x80) as usize] as u32).unwrap_or('\u{FFFD}'),
                                _ => b as char,
                            };
                            push(&mut out, &st, ch);
                        }
                    }
                    b'~' => push(&mut out, &st, '\u{A0}'),
                    b'_' => push(&mut out, &st, '\u{2011}'),
                    b'-' => {}
                    b'\n' | b'\r' => push(&mut out, &st, '\n'),
                    b'\\' | b'{' | b'}' => {
                        if pending_skip > 0 {
                            pending_skip -= 1;
                        } else {
                            push(&mut out, &st, n as char)
                        }
                    }
                    _ => {}
                }
                continue;
            }
            b'\r' | b'\n' => {
                i += 1;
                continue;
            }
            _ => {
                first_in_group = false;
                if pending_skip > 0 {
                    pending_skip -= 1;
                    i += 1;
                    continue;
                }
                // Plain text: UTF-8 isn't valid RTF, so bytes are Windows-1252.
                let ch = match c {
                    0x80..=0x9F => char::from_u32(CP1252[(c - 0x80) as usize] as u32).unwrap_or('\u{FFFD}'),
                    _ => c as char,
                };
                push(&mut out, &st, ch);
                i += 1;
            }
        }
    }
    Ok(out)
}
