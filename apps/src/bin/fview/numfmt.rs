//! Excel number formats: how a stored number is shown ("0.00", "#,##0", "0%", "0.00E+00",
//! dates and times like "d mmm yyyy" and "h:mm AM/PM", sections for negative and zero
//! values, quoted literals, [colour] tags). Numbers are first rounded to 15 significant
//! digits, as spreadsheets do, so 2.675 shown as "0.00" is "2.68", not "2.67".
//! Locale-dependent built-in dates (ids 14 and 22) are shown as ISO dates.

use super::fmath::F64Ext;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The format code for a built-in number format id, if it has one.
pub fn builtin(id: u32) -> Option<&'static str> {
    Some(match id {
        0 => "General",
        1 => "0",
        2 => "0.00",
        3 => "#,##0",
        4 => "#,##0.00",
        9 => "0%",
        10 => "0.00%",
        11 => "0.00E+00",
        12 => "# ?/?",
        13 => "# ??/??",
        14 => "yyyy-mm-dd",
        15 => "d-mmm-yy",
        16 => "d-mmm",
        17 => "mmm-yy",
        18 => "h:mm AM/PM",
        19 => "h:mm:ss AM/PM",
        20 => "h:mm",
        21 => "h:mm:ss",
        22 => "yyyy-mm-dd h:mm",
        5 => "\"$\"#,##0_);(\"$\"#,##0)",
        6 => "\"$\"#,##0_);[Red](\"$\"#,##0)",
        7 => "\"$\"#,##0.00_);(\"$\"#,##0.00)",
        8 => "\"$\"#,##0.00_);[Red](\"$\"#,##0.00)",
        37 => "#,##0_);(#,##0)",
        38 => "#,##0_);[Red](#,##0)",
        39 => "#,##0.00_);(#,##0.00)",
        40 => "#,##0.00_);[Red](#,##0.00)",
        45 => "mm:ss",
        46 => "[h]:mm:ss",
        47 => "mmss.0",
        48 => "##0.0E+0",
        49 => "@",
        _ => return None,
    })
}

/// Decimal digits of |v| rounded to 15 significant digits: (digits, exponent) meaning
/// 0.d1d2d3… × 10^exp.
fn digits15(v: f64) -> (Vec<u8>, i32) {
    let s = format!("{:.14e}", v.abs());
    let (m, e) = s.split_once('e').unwrap_or((&s, "0"));
    let digits: Vec<u8> = m.bytes().filter(|c| c.is_ascii_digit()).map(|c| c - b'0').collect();
    (digits, e.parse::<i32>().unwrap_or(0) + 1)
}

/// |v| with exactly `dec` decimals, rounding half away from zero on the 15-digit decimal
/// value. Returns (integer part digits, fraction digits).
fn fixed(v: f64, dec: usize) -> (String, String) {
    let (mut d, mut e) = digits15(v);
    if d.iter().all(|&x| x == 0) {
        return (String::from("0"), "0".repeat(dec));
    }
    // Keep e + dec digits.
    let keep = e + dec as i32;
    if keep < 0 {
        return (String::from("0"), "0".repeat(dec));
    }
    let keep = keep as usize;
    if keep < d.len() {
        let up = d[keep] >= 5;
        d.truncate(keep);
        if up {
            let mut i = keep;
            loop {
                if i == 0 {
                    d.insert(0, 1);
                    e += 1;
                    break;
                }
                i -= 1;
                if d[i] == 9 {
                    d[i] = 0;
                } else {
                    d[i] += 1;
                    break;
                }
            }
        }
    }
    let total = (e + dec as i32).max(0) as usize;
    while d.len() < total {
        d.push(0);
    }
    let ilen = e.max(0) as usize;
    let mut int: String = d[..ilen.min(d.len())].iter().map(|x| (b'0' + x) as char).collect();
    let mut frac: String = String::new();
    if e < 0 {
        frac.push_str(&"0".repeat((-e) as usize));
    }
    frac.extend(d[ilen.min(d.len())..].iter().map(|x| (b'0' + x) as char));
    frac.truncate(dec);
    while frac.len() < dec {
        frac.push('0');
    }
    let t = int.trim_start_matches('0').to_string();
    int = if t.is_empty() { String::from("0") } else { t };
    (int, frac)
}

/// "General": up to 15 significant digits, no trailing zeros; scientific for very large or
/// very small magnitudes.
pub fn general(v: f64) -> String {
    if v == 0.0 || !v.is_finite() {
        return String::from("0");
    }
    let (d, e) = digits15(v);
    let sign = if v < 0.0 { "-" } else { "" };
    let mut d: Vec<u8> = d;
    while d.len() > 1 && *d.last().unwrap() == 0 {
        d.pop();
    }
    let ds: String = d.iter().map(|x| (b'0' + x) as char).collect();
    if e > 15 || e < -8 {
        let m = if ds.len() > 1 { format!("{}.{}", &ds[..1], &ds[1..]) } else { ds.clone() };
        let x = e - 1;
        return format!("{}{}E{}{:02}", sign, m, if x < 0 { "-" } else { "+" }, x.abs());
    }
    if e <= 0 {
        return format!("{}0.{}{}", sign, "0".repeat((-e) as usize), ds);
    }
    let e = e as usize;
    if ds.len() <= e {
        format!("{}{}{}", sign, ds, "0".repeat(e - ds.len()))
    } else {
        format!("{}{}.{}", sign, &ds[..e], &ds[e..])
    }
}

/// Split a format code into sections on ';' outside quotes and brackets.
fn sections(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut q, mut b) = (false, false);
    let mut esc = false;
    for c in code.chars() {
        if esc {
            cur.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' if !q => {
                esc = true;
                cur.push(c)
            }
            '"' => {
                q = !q;
                cur.push(c)
            }
            '[' if !q => {
                b = true;
                cur.push(c)
            }
            ']' if !q => {
                b = false;
                cur.push(c)
            }
            ';' if !q && !b => out.push(core::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Tokens of a section: literals (with quotes, escapes, `_x` spaces and `*x` fills
/// resolved) and format characters. Bracket tags are dropped except elapsed-time ones.
fn tokens(sec: &str) -> Vec<(bool, String)> {
    let mut t: Vec<(bool, String)> = Vec::new(); // (is_literal, text)
    let ch: Vec<char> = sec.chars().collect();
    let mut i = 0;
    while i < ch.len() {
        let c = ch[i];
        match c {
            '"' => {
                let mut s = String::new();
                i += 1;
                while i < ch.len() && ch[i] != '"' {
                    s.push(ch[i]);
                    i += 1;
                }
                t.push((true, s));
            }
            '\\' => {
                if let Some(&n) = ch.get(i + 1) {
                    t.push((true, n.to_string()));
                }
                i += 1;
            }
            '_' => {
                t.push((true, String::from(" ")));
                i += 1;
            }
            '*' => i += 1,
            '[' => {
                let s: String = ch[i + 1..].iter().take_while(|&&c| c != ']').collect();
                let lower = s.to_ascii_lowercase();
                if lower == "h" || lower == "hh" || lower == "m" || lower == "mm" || lower == "s" || lower == "ss" {
                    t.push((false, lower));
                } else if let Some(cur) = s.strip_prefix('$') {
                    // [$€-407]: a currency symbol and a locale.
                    let sym: String = cur.chars().take_while(|&c| c != '-').collect();
                    t.push((true, sym));
                }
                i += s.chars().count() + 1;
            }
            _ => {
                let rest: String = ch[i..].iter().take(5).collect::<String>().to_ascii_uppercase();
                if rest.starts_with("AM/PM") {
                    t.push((false, String::from("AMPM")));
                    i += 4;
                } else if rest.starts_with("A/P") {
                    t.push((false, String::from("AP")));
                    i += 2;
                } else {
                    t.push((false, c.to_string()));
                }
            }
        }
        i += 1;
    }
    t
}

fn is_date(t: &[(bool, String)]) -> bool {
    t.iter().any(|(lit, s)| !lit && matches!(s.to_ascii_lowercase().as_str(), "y" | "d" | "h" | "s" | "m" | "hh" | "mm" | "ss" | "ampm" | "ap"))
        && !t.iter().any(|(lit, s)| !lit && (s == "0" || s == "#" || s == "?"))
        || t.iter().any(|(lit, s)| !lit && (s.eq_ignore_ascii_case("y") || s.eq_ignore_ascii_case("d")))
}

fn civil(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's days-from-civil inverse; day 0 = 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

fn date(v: f64, t: &[(bool, String)], date1904: bool) -> Option<String> {
    if !(0.0..2_958_466.0).contains(&v) {
        return None;
    }
    let mut days = v.floor_() as i64;
    let mut secs = ((v - v.floor_()) * 86_400.0).round_() as i64;
    if secs >= 86_400 {
        days += 1;
        secs -= 86_400;
    }
    // Serial 0 = 1899-12-30 (1900 system, as LibreOffice counts) or 1904-01-01.
    let epoch = if date1904 { -24_107 + 1462 } else { -25_569 };
    let (y, mo, d) = civil(days + epoch);
    let wd = ((days + epoch).rem_euclid(7) + 4) % 7; // 1970-01-01 was a Thursday
    let (h, mi, sec) = (secs / 3600, (secs / 60) % 60, secs % 60);
    let ampm = t.iter().any(|(l, s)| !l && (s == "AMPM" || s == "AP"));
    // Merge runs of the same letter into tokens like "yyyy", "mmm".
    let mut runs: Vec<(bool, String)> = Vec::new();
    for (lit, s) in t {
        if let Some(last) = runs.last_mut() {
            if !lit && !last.0 && s.len() == 1 && last.1.len() >= 1 && last.1 != "AMPM" && last.1 != "AP" && last.1.chars().all(|c| c.eq_ignore_ascii_case(&s.chars().next().unwrap_or(' '))) && s.chars().all(|c| c.is_ascii_alphabetic()) {
                last.1.push_str(s);
                continue;
            }
        }
        runs.push((*lit, s.clone()));
    }
    let mut out = String::new();
    for i in 0..runs.len() {
        let (lit, s) = &runs[i];
        if *lit {
            out.push_str(s);
            continue;
        }
        let low = s.to_ascii_lowercase();
        // "m" is minutes after hours or before seconds.
        let prev_h = runs[..i].iter().rev().find(|(l, x)| !l && x.chars().all(|c| c.is_ascii_alphabetic())).map_or(false, |(_, x)| x.to_ascii_lowercase().starts_with('h'));
        let next_s = runs[i + 1..].iter().find(|(l, x)| !l && x.chars().all(|c| c.is_ascii_alphabetic())).map_or(false, |(_, x)| x.to_ascii_lowercase().starts_with('s'));
        match low.as_str() {
            "yyyy" | "yyy" => out.push_str(&format!("{:04}", y)),
            "yy" | "y" => out.push_str(&format!("{:02}", y.rem_euclid(100))),
            "m" | "mm" if prev_h || next_s => out.push_str(&if low == "mm" { format!("{:02}", mi) } else { format!("{}", mi) }),
            "m" => out.push_str(&format!("{}", mo)),
            "mm" => out.push_str(&format!("{:02}", mo)),
            "mmm" => out.push_str(&MONTHS[(mo - 1) as usize][..3]),
            "mmmmm" => out.push_str(&MONTHS[(mo - 1) as usize][..1]),
            l if l.starts_with("mmmm") => out.push_str(MONTHS[(mo - 1) as usize]),
            "d" => out.push_str(&format!("{}", d)),
            "dd" => out.push_str(&format!("{:02}", d)),
            "ddd" => out.push_str(&DAYS[wd as usize][..3]),
            l if l.starts_with("dddd") => out.push_str(DAYS[wd as usize]),
            "h" | "hh" => {
                let hh = if ampm { (h + 11) % 12 + 1 } else { h };
                out.push_str(&if low == "hh" { format!("{:02}", hh) } else { format!("{}", hh) });
            }
            "s" => out.push_str(&format!("{}", sec)),
            "ss" => out.push_str(&format!("{:02}", sec)),
            "ampm" => out.push_str(if h < 12 { "AM" } else { "PM" }),
            "ap" => out.push_str(if h < 12 { "A" } else { "P" }),
            _ => out.push_str(s),
        }
    }
    Some(out)
}

fn number(v: f64, t: &[(bool, String)], neg_sign: bool) -> String {
    // The numeric pattern: from the first to the last placeholder.
    let is_ph = |s: &str| matches!(s, "0" | "#" | "?" | "," | ".");
    let first = t.iter().position(|(l, s)| !l && matches!(s.as_str(), "0" | "#" | "?" | "."));
    let Some(first) = first else {
        return t.iter().map(|(_, s)| s.as_str()).collect();
    };
    let mut last = first;
    for (i, (l, s)) in t.iter().enumerate().skip(first) {
        if !l && (is_ph(s) || s == "E" || s == "e" || s == "+" || s == "-") && (s != "-" && s != "+" || t.get(i.wrapping_sub(1)).map_or(false, |p| p.1 == "E" || p.1 == "e")) {
            last = i;
        } else if !l && is_ph(s) {
            last = i;
        } else {
            break;
        }
    }
    let pat: String = t[first..=last].iter().map(|(_, s)| s.as_str()).collect();
    let percents = t.iter().filter(|(l, s)| !l && s == "%").count();
    let mut val = v.abs() * 100f64.powi_(percents as i32);
    let (ipat, fpat) = pat.split_once('.').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((pat.clone(), String::new()));
    let sci = ipat.to_ascii_uppercase().contains('E') || fpat.to_ascii_uppercase().contains('E');
    let body = if sci {
        let (mant, exp_pat) = pat.to_ascii_uppercase().split_once('E').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((pat.clone(), String::from("+0")));
        let dec = mant.split_once('.').map_or(0, |(_, f)| f.chars().filter(|c| matches!(c, '0' | '#' | '?')).count());
        let int_digits = mant.split_once('.').map_or(mant.as_str(), |(i, _)| i).chars().filter(|c| matches!(c, '0' | '#' | '?')).count().max(1);
        let mut exp = 0i32;
        if val != 0.0 {
            let (_, e) = digits15(val);
            exp = e - int_digits as i32;
            // Engineering-style "##0.0E+0": exponent a multiple of the integer width.
            if int_digits > 1 && mant.starts_with('#') {
                exp = (e - 1).div_euclid(int_digits as i32) * int_digits as i32;
            }
            val /= 10f64.powi_(exp);
        }
        let (i, f) = fixed(val, dec);
        let ed = exp_pat.chars().filter(|c| c.is_ascii_digit()).count().max(1);
        let sign = if exp < 0 { "-" } else if exp_pat.starts_with('+') { "+" } else { "" };
        let m = if dec > 0 { format!("{}.{}", i, f) } else { i };
        format!("{}E{}{:0w$}", m, sign, exp.abs(), w = ed)
    } else {
        let scale_commas = ipat.chars().rev().take_while(|&c| c == ',').count();
        let ipat_trim = ipat.trim_end_matches(',');
        val /= 1000f64.powi_(scale_commas as i32);
        let dec = fpat.chars().filter(|c| matches!(c, '0' | '#' | '?')).count();
        let min_dec = fpat.chars().filter(|&c| c == '0').count();
        let (mut i, mut f) = fixed(val, dec);
        // Optional decimals (#) drop trailing zeros.
        while f.len() > min_dec && f.ends_with('0') {
            f.pop();
        }
        let min_int = ipat_trim.chars().filter(|&c| c == '0').count();
        if i == "0" && min_int == 0 {
            i.clear();
        }
        while i.len() < min_int {
            i.insert(0, '0');
        }
        if ipat_trim.contains(',') && i.len() > 3 {
            let mut g = String::new();
            for (k, c) in i.chars().enumerate() {
                if k > 0 && (i.len() - k) % 3 == 0 {
                    g.push(',');
                }
                g.push(c);
            }
            i = g;
        }
        if dec > 0 && (!f.is_empty() || pat.ends_with('.')) {
            format!("{}.{}", i, f)
        } else if pat.contains('.') && f.is_empty() {
            format!("{}.", i)
        } else {
            i
        }
    };
    let mut out = String::new();
    if neg_sign && v < 0.0 && body.chars().any(|c| c.is_ascii_digit() && c != '0') {
        out.push('-');
    }
    for (k, (_, s)) in t.iter().enumerate() {
        if k == first {
            out.push_str(&body);
        } else if k > first && k <= last {
            continue;
        } else {
            out.push_str(s);
        }
    }
    out
}

/// Show `raw` (a stored number) with format `code`. None: show the raw value.
pub fn format_value(raw: &str, code: &str, date1904: bool) -> Option<String> {
    let v: f64 = raw.trim().parse().ok()?;
    if code.eq_ignore_ascii_case("general") || code.is_empty() {
        return Some(general(v));
    }
    let secs = sections(code);
    let (sec, neg_sign) = if v < 0.0 && secs.len() >= 2 && !secs[1].is_empty() {
        (&secs[1], false)
    } else if v == 0.0 && secs.len() >= 3 {
        (&secs[2], true)
    } else {
        (&secs[0], true)
    };
    if sec.eq_ignore_ascii_case("general") {
        let g = general(v.abs());
        return Some(if neg_sign && v < 0.0 { format!("-{}", g) } else { g });
    }
    let t = tokens(sec);
    if t.iter().any(|(l, s)| !l && s == "@") {
        return Some(general(v));
    }
    if is_date(&t) {
        return date(v, &t, date1904);
    }
    Some(number(v, &t, neg_sign))
}
