//! The intent bar: one line that answers, finds and does.
//!
//! Other systems split this across a launcher, a calculator, a unit converter, settings
//! search and a command line. NOVA resolves whatever is typed into ranked results:
//!
//! - **answers** computed inline: arithmetic and functions, percentages, unit and base
//!   conversions, the time and date, and live system facts (memory, power, security,
//!   what is running);
//! - **things**: apps, open windows, programs, files in signed cells, terminal commands,
//!   all found by fuzzy matching;
//! - **actions** from plain phrases: "open notes", "close calculator", "dark mode",
//!   "go to space 3", "run hello".
//!
//! `resolve` is pure apart from reading system state. It never acts: the desktop (or the
//! agent port's `do`, with the control capability) carries out the chosen result. Input
//! is bounded (80 characters, 64 tokens, nesting depth 24).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const MAX_QUERY: usize = 80;
pub const MAX_RESULTS: usize = 8;

/// What the desktop knows that the resolver needs.
pub struct Ctx<'a> {
    pub windows: &'a [(u32, String, u8)], // id, title, space (0-based)
    pub focus: Option<u32>,
    pub space: u8,
    pub dark: bool,
    pub tz_min: i32,
    pub screen: (i32, i32),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Act {
    /// An answer: Enter puts it back in the bar so it can be used in the next sum.
    Chain(String),
    Launch(&'static str),
    /// Open an app by name (apps written on this machine).
    Open(String),
    Command(String),
    /// Open a web address in Darwood (ADR-0028).
    Browse(String),
    Theme(bool), // true = dark
    Space(u8),
    Focus(u32),
    Close(u32),
    Notify(String),
    Reboot,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Answer,
    Action,
    Setting,
    Window,
    App,
    Program,
    File,
    Command,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Answer => "Answer",
            Kind::Action => "Action",
            Kind::Setting => "Setting",
            Kind::Window => "Window",
            Kind::App => "App",
            Kind::Program => "Program",
            Kind::File => "File",
            Kind::Command => "Command",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Item {
    pub kind: Kind,
    pub title: String,
    pub detail: String,
    pub act: Act,
    pub score: i32,
}

impl Act {
    /// Machine-readable description (agent port).
    pub fn describe(&self) -> String {
        match self {
            Act::Chain(s) => format!("answer {}", s),
            Act::Launch(a) => format!("launch {}", a),
            Act::Open(a) => format!("launch {}", a),
            Act::Command(c) => format!("terminal {}", c),
            Act::Browse(u) => format!("browse {}", u),
            Act::Theme(d) => String::from(if *d { "theme dark" } else { "theme light" }),
            Act::Space(s) => format!("space {}", s + 1),
            Act::Focus(id) => format!("focus {}", id),
            Act::Close(id) => format!("close {}", id),
            Act::Notify(t) => format!("notify {}", t),
            Act::Reboot => String::from("reboot"),
        }
    }
}

// ---- fuzzy matching -------------------------------------------------------------------

/// Score how well `q` matches `s` (both lower case): every query character must appear
/// in order. Prefixes, word starts and contiguous runs score higher. None = no match.
pub fn fuzzy(q: &str, s: &str) -> Option<i32> {
    if q.is_empty() {
        return Some(0);
    }
    if s.starts_with(q) {
        return Some(300 - s.len() as i32);
    }
    if let Some(i) = s.find(q) {
        let word_start = i == 0 || !s.as_bytes()[i - 1].is_ascii_alphanumeric();
        return Some(if word_start { 250 } else { 180 } - s.len() as i32);
    }
    let sb = s.as_bytes();
    let mut score = 0;
    let mut j = 0;
    let mut prev = usize::MAX;
    for qc in q.bytes() {
        if qc == b' ' {
            continue;
        }
        loop {
            if j >= sb.len() {
                return None;
            }
            if sb[j] == qc {
                break;
            }
            j += 1;
        }
        score += if prev != usize::MAX && j == prev + 1 { 6 } else { 1 };
        if j == 0 || !sb[j - 1].is_ascii_alphanumeric() {
            score += 8;
        }
        prev = j;
        j += 1;
    }
    if score < q.len() as i32 * 2 {
        return None; // too scattered to be what was meant
    }
    Some(score * 2 - s.len() as i32)
}

// ---- numbers --------------------------------------------------------------------------
// The kernel has no floating-point library, so the few functions needed are here.

const PI: f64 = 3.141_592_653_589_793;
const E: f64 = 2.718_281_828_459_045;
const LN2: f64 = 0.693_147_180_559_945_3;

fn trunc(x: f64) -> f64 {
    if !x.is_finite() || x.abs() >= 4503599627370496.0 {
        x
    } else {
        (x as i64) as f64
    }
}
fn floor(x: f64) -> f64 {
    let t = trunc(x);
    if t > x {
        t - 1.0
    } else {
        t
    }
}
fn round(x: f64) -> f64 {
    floor(x + 0.5)
}
fn sqrt(x: f64) -> f64 {
    if x < 0.0 || x.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 || x.is_infinite() {
        return x;
    }
    // Start from half the exponent, then Newton: converges in a handful of steps.
    let mut g = f64::from_bits(((x.to_bits() >> 1) + (1023u64 << 51)) & 0x7FFF_FFFF_FFFF_FFFF);
    for _ in 0..8 {
        g = 0.5 * (g + x / g);
    }
    g
}
fn exp(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x > 709.0 {
        return f64::INFINITY;
    }
    if x < -745.0 {
        return 0.0;
    }
    let k = round(x / LN2);
    let r = x - k * LN2;
    let mut term = 1.0;
    let mut sum = 1.0;
    for n in 1..30 {
        term *= r / n as f64;
        sum += term;
    }
    let k = k as i64;
    // Scale by 2^k in two steps so neither factor overflows.
    let half = k / 2;
    let p = |e: i64| f64::from_bits(((e + 1023) as u64) << 52);
    sum * p(half) * p(k - half)
}
fn ln(x: f64) -> f64 {
    if x < 0.0 || x.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 {
        return f64::NEG_INFINITY;
    }
    if x.is_infinite() {
        return x;
    }
    let bits = x.to_bits();
    let e = ((bits >> 52) & 0x7FF) as i64;
    if e == 0 {
        return ln(x * 4503599627370496.0) - 52.0 * LN2; // subnormal
    }
    let m = f64::from_bits((bits & 0x000F_FFFF_FFFF_FFFF) | (1023u64 << 52)); // [1, 2)
    let t = (m - 1.0) / (m + 1.0);
    let t2 = t * t;
    let mut term = t;
    let mut sum = 0.0;
    for n in 0..40 {
        sum += term / (2 * n + 1) as f64;
        term *= t2;
    }
    2.0 * sum + (e - 1023) as f64 * LN2
}
fn pow(a: f64, b: f64) -> f64 {
    if b == trunc(b) && b.abs() <= 4096.0 {
        // Exact for integer powers (2^10 must be 1024, not 1023.9999).
        let mut n = b.abs() as u64;
        let mut base = a;
        let mut r = 1.0;
        while n > 0 {
            if n & 1 == 1 {
                r *= base;
            }
            base *= base;
            n >>= 1;
        }
        return if b < 0.0 { 1.0 / r } else { r };
    }
    if a < 0.0 {
        return f64::NAN;
    }
    if a == 0.0 {
        return if b > 0.0 { 0.0 } else { f64::INFINITY };
    }
    exp(b * ln(a))
}
fn sin(x: f64) -> f64 {
    if !x.is_finite() {
        return f64::NAN;
    }
    let r = x - round(x / (2.0 * PI)) * 2.0 * PI;
    let mut term = r;
    let mut sum = r;
    for n in 1..20 {
        term *= -r * r / ((2 * n) * (2 * n + 1)) as f64;
        sum += term;
    }
    sum
}
fn cos(x: f64) -> f64 {
    sin(x + PI / 2.0)
}

/// The same number in a form the bar can read back (for chaining calculations).
fn plain(x: f64) -> String {
    if !x.is_finite() {
        return String::new();
    }
    let a = x.abs();
    if a != 0.0 && (a >= 1e15 || a < 1e-6) {
        format!("{:e}", x)
    } else {
        show(x).replace(',', "")
    }
}

/// Show a number the way a person would write it.
pub fn show(x: f64) -> String {
    if x.is_nan() {
        return String::from("undefined");
    }
    if x.is_infinite() {
        return String::from("too large to show");
    }
    let x = if x == 0.0 { 0.0 } else { x }; // no "-0"
    if x == trunc(x) && x.abs() < 1e21 {
        let n = x as i128;
        let digits = format!("{}", n.unsigned_abs());
        let mut out = String::new();
        if n < 0 {
            out.push('-');
        }
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i) % 3 == 0 {
                out.push(',');
            }
            out.push(c);
        }
        return out;
    }
    let a = x.abs();
    if a >= 1e21 || a < 1e-6 {
        let s = format!("{:.6e}", x);
        // Trim zeros from the mantissa: 1.500000e3 -> 1.5e3
        if let Some((m, e)) = s.split_once('e') {
            let m = m.trim_end_matches('0').trim_end_matches('.');
            return format!("{} × 10^{}", m, e);
        }
        return s;
    }
    let int_digits = if a < 1.0 { 1 } else { format!("{}", trunc(a) as i64).len() };
    let dp = 10usize.saturating_sub(int_digits).clamp(0, 10);
    let s = format!("{:.*}", dp, x);
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        s
    }
}

// ---- arithmetic ------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tok<'a> {
    Num(f64),
    Ident(&'a str),
    Op(char),
}

fn tokenize(s: &str) -> Option<Vec<Tok<'_>>> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if out.len() > 64 {
            return None;
        }
        let c = b[i];
        if c == b' ' {
            i += 1;
        } else if c.is_ascii_digit() || (c == b'.' && i + 1 < b.len() && b[i + 1].is_ascii_digit()) {
            if c == b'0' && i + 1 < b.len() && (b[i + 1] == b'x' || b[i + 1] == b'b') {
                let radix = if b[i + 1] == b'x' { 16 } else { 2 };
                let start = i + 2;
                let mut j = start;
                while j < b.len() && (b[j] as char).is_digit(radix) {
                    j += 1;
                }
                let v = u64::from_str_radix(&s[start..j], radix).ok()?;
                out.push(Tok::Num(v as f64));
                i = j;
                continue;
            }
            let start = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.' || b[i] == b',') {
                i += 1;
            }
            if i < b.len() && (b[i] == b'e' || b[i] == b'E') && i + 1 < b.len() && (b[i + 1].is_ascii_digit() || b[i + 1] == b'-') {
                i += 2;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let text: String = s[start..i].chars().filter(|&c| c != ',').collect();
            out.push(Tok::Num(text.parse::<f64>().ok()?));
        } else if c.is_ascii_alphabetic() {
            let start = i;
            while i < b.len() && b[i].is_ascii_alphanumeric() {
                i += 1;
            }
            out.push(Tok::Ident(&s[start..i]));
        } else if b"+-*/%^()".contains(&c) {
            out.push(Tok::Op(c as char));
            i += 1;
        } else if s[i..].starts_with('×') || s[i..].starts_with('·') {
            out.push(Tok::Op('*'));
            i += 2;
        } else if s[i..].starts_with('÷') {
            out.push(Tok::Op('/'));
            i += 2;
        } else if s[i..].starts_with('−') {
            out.push(Tok::Op('-'));
            i += 3;
        } else {
            return None;
        }
    }
    Some(out)
}

struct Parser<'a> {
    t: Vec<Tok<'a>>,
    p: usize,
    depth: u32,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<Tok<'a>> {
        self.t.get(self.p).copied()
    }
    fn eat(&mut self, op: char) -> bool {
        if self.peek() == Some(Tok::Op(op)) {
            self.p += 1;
            true
        } else {
            false
        }
    }
    fn expr(&mut self) -> Option<f64> {
        self.depth += 1;
        if self.depth > 24 {
            return None;
        }
        let mut v = self.term()?;
        loop {
            if self.eat('+') {
                v += self.term()?;
            } else if self.eat('-') {
                v -= self.term()?;
            } else {
                break;
            }
        }
        self.depth -= 1;
        Some(v)
    }
    fn term(&mut self) -> Option<f64> {
        let mut v = self.unary()?;
        loop {
            if self.eat('*') {
                v *= self.unary()?;
            } else if self.eat('/') {
                let d = self.unary()?;
                v = if d == 0.0 { f64::NAN } else { v / d }; // undefined, not infinity
            } else if self.eat('%') {
                let d = self.unary()?;
                v -= d * trunc(v / d);
            } else if matches!(self.peek(), Some(Tok::Ident(_)) | Some(Tok::Op('('))) {
                v *= self.unary()?; // implicit: 2pi, 3(4+5)
            } else {
                break;
            }
        }
        Some(v)
    }
    fn unary(&mut self) -> Option<f64> {
        self.depth += 1;
        if self.depth > 24 {
            return None;
        }
        let v = if self.eat('-') {
            -self.unary()?
        } else if self.eat('+') {
            self.unary()?
        } else {
            let base = self.primary()?;
            if self.eat('^') {
                pow(base, self.unary()?) // right-associative
            } else {
                base
            }
        };
        self.depth -= 1;
        Some(v)
    }
    fn primary(&mut self) -> Option<f64> {
        match self.peek()? {
            Tok::Num(n) => {
                self.p += 1;
                Some(n)
            }
            Tok::Op('(') => {
                self.p += 1;
                let v = self.expr()?;
                if !self.eat(')') {
                    return None;
                }
                Some(v)
            }
            Tok::Ident(name) => {
                self.p += 1;
                let lname = name.to_ascii_lowercase();
                match lname.as_str() {
                    "pi" => return Some(PI),
                    "e" => return Some(E),
                    "tau" => return Some(2.0 * PI),
                    _ => {}
                }
                let f: fn(f64) -> f64 = match lname.as_str() {
                    "sqrt" => sqrt,
                    "abs" => |x: f64| x.abs(),
                    "sin" => sin,
                    "cos" => cos,
                    "tan" => |x| sin(x) / cos(x),
                    "ln" => ln,
                    "log" => |x| ln(x) / ln(10.0),
                    "log2" => |x| ln(x) / LN2,
                    "exp" => exp,
                    "floor" => floor,
                    "ceil" => |x| -floor(-x),
                    "round" => round,
                    _ => return None,
                };
                let arg = if self.eat('(') {
                    let v = self.expr()?;
                    if !self.eat(')') {
                        return None;
                    }
                    v
                } else {
                    self.unary()?
                };
                Some(f(arg))
            }
            _ => None,
        }
    }
}

/// Evaluate an arithmetic expression. None if it is not one.
pub fn calc(s: &str) -> Option<f64> {
    let t = tokenize(s)?;
    if t.is_empty() {
        return None;
    }
    let mut p = Parser { t, p: 0, depth: 0 };
    let v = p.expr()?;
    if p.p != p.t.len() {
        return None;
    }
    Some(v)
}

/// Is this worth showing as a calculation (not just a number, not a lone word)?
fn looks_like_math(s: &str, t: &[Tok]) -> bool {
    let has_op = t.iter().any(|x| matches!(x, Tok::Op(c) if *c != '(' && *c != ')'));
    let has_fn = t.iter().any(|x| matches!(x, Tok::Ident(_)));
    let has_num = t.iter().any(|x| matches!(x, Tok::Num(_)));
    let lone_const = matches!(t, [Tok::Ident(n)] if n.eq_ignore_ascii_case("pi") || n.eq_ignore_ascii_case("tau"));
    (has_op && (has_num || has_fn)) || (has_fn && has_num && s.contains('(')) || lone_const
}

// ---- units -----------------------------------------------------------------------------

/// (names, dimension, factor to the base unit)
const UNITS: &[(&[&str], u8, f64)] = &[
    (&["mm", "millimeter", "millimeters", "millimetre", "millimetres"], 0, 0.001),
    (&["cm", "centimeter", "centimeters", "centimetre", "centimetres"], 0, 0.01),
    (&["m", "meter", "meters", "metre", "metres"], 0, 1.0),
    (&["km", "kilometer", "kilometers", "kilometre", "kilometres"], 0, 1000.0),
    (&["in", "inch", "inches"], 0, 0.0254),
    (&["ft", "foot", "feet"], 0, 0.3048),
    (&["yd", "yard", "yards"], 0, 0.9144),
    (&["mi", "mile", "miles"], 0, 1609.344),
    (&["g", "gram", "grams"], 1, 0.001),
    (&["kg", "kilo", "kilos", "kilogram", "kilograms"], 1, 1.0),
    (&["lb", "lbs", "pound", "pounds"], 1, 0.453_592_37),
    (&["oz", "ounce", "ounces"], 1, 0.028_349_523_125),
    (&["st", "stone", "stones"], 1, 6.350_293_18),
    (&["B", "byte", "bytes"], 2, 1.0),
    (&["kB", "kilobyte", "kilobytes"], 2, 1e3),
    (&["MB", "megabyte", "megabytes"], 2, 1e6),
    (&["GB", "gigabyte", "gigabytes"], 2, 1e9),
    (&["TB", "terabyte", "terabytes"], 2, 1e12),
    (&["KiB", "kibibyte", "kibibytes"], 2, 1024.0),
    (&["MiB", "mebibyte", "mebibytes"], 2, 1_048_576.0),
    (&["GiB", "gibibyte", "gibibytes"], 2, 1_073_741_824.0),
    (&["TiB", "tebibyte", "tebibytes"], 2, 1_099_511_627_776.0),
    (&["ms", "millisecond", "milliseconds"], 3, 0.001),
    (&["s", "sec", "secs", "second", "seconds"], 3, 1.0),
    (&["min", "mins", "minute", "minutes"], 3, 60.0),
    (&["h", "hr", "hrs", "hour", "hours"], 3, 3600.0),
    (&["d", "day", "days"], 3, 86400.0),
    (&["wk", "week", "weeks"], 3, 604_800.0),
    (&["l", "liter", "liters", "litre", "litres"], 4, 1.0),
    (&["ml", "milliliter", "milliliters", "millilitre", "millilitres"], 4, 0.001),
    (&["gal", "gallon", "gallons"], 4, 3.785_411_784),
    (&["cup", "cups"], 4, 0.236_588_236_5),
    (&["kph", "kmh", "km/h"], 5, 1.0 / 3.6),
    (&["mph"], 5, 0.447_04),
    (&["m/s", "mps"], 5, 1.0),
];

fn unit(name: &str) -> Option<(u8, f64, &'static str)> {
    UNITS.iter().find(|(n, _, _)| n.iter().any(|x| x.eq_ignore_ascii_case(name))).map(|(n, d, f)| (*d, *f, n[0]))
}

fn temp(name: &str) -> Option<&'static str> {
    match name {
        "c" | "°c" | "celsius" | "centigrade" => Some("°C"),
        "f" | "°f" | "fahrenheit" => Some("°F"),
        "k" | "kelvin" => Some("K"),
        _ => None,
    }
}

/// "5 km in miles", "100f to c", "2.5 GiB as MB"
fn convert(q: &str) -> Option<(String, String)> {
    let mut words: Vec<&str> = q.split_whitespace().collect();
    let sep = words.iter().position(|w| matches!(*w, "in" | "to" | "as" | "->" | "into"))?;
    if sep == 0 || sep + 1 >= words.len() || words.len() > sep + 2 {
        return None;
    }
    let target = words[sep + 1];
    words.truncate(sep);
    let left: String = words.concat();
    // Split "5km" / "5 km" into number and unit.
    let split = left.find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == ',')).unwrap_or(left.len());
    let (num, from) = left.split_at(split);
    let value = calc(num)?;
    let from = from.trim();
    if let (Some(a), Some(b)) = (temp(from), temp(target)) {
        let c = match a {
            "°C" => value,
            "°F" => (value - 32.0) * 5.0 / 9.0,
            _ => value - 273.15,
        };
        let r = match b {
            "°C" => c,
            "°F" => c * 9.0 / 5.0 + 32.0,
            _ => c + 273.15,
        };
        return Some((format!("{} {}", show(r), b), format!("{} {} in {}", show(value), a, b)));
    }
    let (da, fa, na) = unit(from)?;
    let (db, fb, nb) = unit(target)?;
    if da != db {
        return None;
    }
    let r = value * fa / fb;
    Some((format!("{} {}", show(r), nb), format!("{} {} in {}", show(value), na, nb)))
}

fn bases(v: u64) -> String {
    format!("{} = 0x{:X} = 0b{:b}", v, v, v)
}

// ---- the resolver ----------------------------------------------------------------------

fn civil_text(cx: &Ctx, with_date: bool) -> Option<String> {
    let t = crate::time::unix_now()? + cx.tz_min as i64 * 60;
    let (y, mo, d, h, mi, _) = crate::shell::civil(t);
    const DAYS: [&str; 7] = ["Thursday", "Friday", "Saturday", "Sunday", "Monday", "Tuesday", "Wednesday"];
    const MONTHS: [&str; 12] =
        ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
    let wd = DAYS[(t.div_euclid(86_400)).rem_euclid(7) as usize];
    Some(if with_date {
        format!("{} {} {} {}", wd, d, MONTHS[(mo as usize).saturating_sub(1).min(11)], y)
    } else {
        format!("{:02}:{:02}", h, mi)
    })
}

fn has_word(q: &str, words: &[&str]) -> bool {
    q.split(|c: char| !c.is_ascii_alphanumeric() && c != '\'').any(|w| words.contains(&w))
}

fn facts(q: &str, cx: &Ctx, out: &mut Vec<Item>) {
    let ans = |title: String, detail: &str| Item { kind: Kind::Answer, act: Act::Chain(String::new()), title, detail: String::from(detail), score: 950 };
    let short = q.split_whitespace().count() <= 5;
    if !short {
        return;
    }
    if has_word(q, &["time", "clock"]) && !has_word(q, &["uptime"]) {
        if let Some(t) = civil_text(cx, false) {
            out.push(ans(t, "the time now"));
        }
    }
    if has_word(q, &["date", "today", "day"]) && !has_word(q, &["days"]) {
        if let Some(t) = civil_text(cx, true) {
            out.push(ans(t, "today"));
        }
    }
    if has_word(q, &["memory", "ram", "mem"]) {
        let s = crate::memory::pmm::stats();
        out.push(ans(
            format!("{} MiB free of {} MiB", s.free_bytes >> 20, s.usable_bytes >> 20),
            "memory, right now",
        ));
    }
    if has_word(q, &["uptime", "running", "up"]) && has_word(q, &["uptime", "long", "since"]) {
        out.push(ans(crate::shell::uptime_text(), "since NOVA started"));
    }
    if has_word(q, &["version", "nova"]) && has_word(q, &["version", "about", "which", "what"]) {
        out.push(ans(format!("NOVA {}", crate::VERSION), "this system"));
    }
    if has_word(q, &["cpu", "processor"]) {
        let f = crate::facts();
        out.push(ans(String::from(f.cpu_brand.trim()), "processor"));
    }
    if has_word(q, &["security", "protected", "safe", "secure"]) {
        out.push(ans(crate::security::get().summary(), "security posture"));
    }
    if has_word(q, &["processes", "running", "ps"]) && !has_word(q, &["uptime", "long"]) {
        let all = crate::task::list();
        let drivers = all.iter().filter(|p| p.driver).count();
        let list: Vec<_> = all.iter().filter(|p| !p.driver).collect();
        let mut t = if list.is_empty() {
            String::from("No apps are running in user space")
        } else {
            let names: Vec<String> = list.iter().map(|p| format!("{} ({})", p.name, p.kind)).collect();
            names.join(", ")
        };
        if drivers > 0 {
            t.push_str(&format!(" · {} sandboxed driver{}", drivers, if drivers == 1 { "" } else { "s" }));
        }
        out.push(ans(t, "user-space processes"));
    }
    if has_word(q, &["screen", "resolution", "display"]) {
        out.push(ans(format!("{} × {}", cx.screen.0, cx.screen.1), "display"));
    }
    if has_word(q, &["power", "idle", "wakeups", "battery", "efficiency", "energy"]) {
        let (total, idle) = crate::time::cpu_counters();
        out.push(ans(
            format!("{}% idle · {} timer · {} wake-ups since boot", idle * 100 / total.max(1), crate::timer::mode_name(), crate::WAKEUPS.load(core::sync::atomic::Ordering::Relaxed)),
            "power",
        ));
    }
    if has_word(q, &["network", "wifi", "internet", "ip", "online"]) {
        out.push(ans(String::from("No network yet: NOVA runs offline (networking is Milestone 4)"), "network"));
    }
    if has_word(q, &["windows"]) && has_word(q, &["windows", "open", "many"]) {
        out.push(ans(format!("{} windows open", cx.windows.len()), "desktop"));
    }
}

const COMMANDS: &[(&str, &str)] = &[
    ("mem", "memory map and heap"),
    ("cpu", "processor and features"),
    ("cells", "signed software and measurements"),
    ("security", "protections and their proofs"),
    ("audit", "agent-port audit log"),
    ("log", "kernel log"),
    ("selftest", "run every self-test"),
    ("irq", "interrupt counters"),
    ("tasks", "user-mode run statistics"),
    ("apps", "what you can open"),
    ("uptime", "time since boot"),
    ("date", "date and time"),
];

/// Resolve a query into at most MAX_RESULTS ranked items.
pub fn resolve(query: &str, cx: &Ctx) -> Vec<Item> {
    let raw: String = query.chars().filter(|c| !c.is_control()).take(MAX_QUERY).collect();
    let q = raw.trim().to_ascii_lowercase();
    let mut out: Vec<Item> = Vec::new();
    let item = |kind, title: String, detail: String, act, score| Item { kind, title, detail, act, score };

    if q.is_empty() {
        for (name, title, desc) in crate::ui::apps::CATALOG {
            out.push(item(Kind::App, String::from(*title), String::from(*desc), Act::Launch(name), 0));
        }
        out.truncate(MAX_RESULTS);
        return out;
    }

    // 1. Answers.
    if let Some((rest, of)) = q.split_once("% of ").or_else(|| q.split_once(" percent of ")) {
        if let (Some(a), Some(b)) = (calc(rest), calc(of)) {
            let v = a * b / 100.0;
            out.push(item(Kind::Answer, format!("= {}", show(v)), format!("{}% of {}", show(a), show(b)), Act::Chain(plain(v)), 1000));
        }
    }
    if let Some((answer, detail)) = convert(&q) {
        let chain: String = answer.split(' ').next().unwrap_or("").replace(',', "");
        let chain = if chain.parse::<f64>().is_ok() { chain } else { String::new() };
        out.push(item(Kind::Answer, format!("= {}", answer), detail, Act::Chain(chain), 1000));
    }
    if let Some(ws) = q.strip_suffix(" in hex").or_else(|| q.strip_suffix(" in binary")).or_else(|| q.strip_suffix(" in decimal")) {
        if let Some(v) = calc(ws).filter(|v| *v >= 0.0 && *v == trunc(*v) && *v < 1.8e19) {
            out.push(item(Kind::Answer, bases(v as u64), String::from("number bases"), Act::Chain(format!("{}", v as u64)), 1000));
        }
    }
    if let Some(t) = tokenize(&q) {
        if let Some(v) = calc(&q) {
            if looks_like_math(&q, &t) {
                out.push(item(Kind::Answer, format!("= {}", show(v)), raw.trim().to_string(), Act::Chain(plain(v)), 990));
            } else if (q.starts_with("0x") || q.starts_with("0b")) && v >= 0.0 {
                out.push(item(Kind::Answer, bases(v as u64), String::from("number bases"), Act::Chain(format!("{}", v as u64)), 990));
            }
        }
    }
    facts(&q, cx, &mut out);
    if let Some(u) = web_address(raw.trim()) {
        out.push(item(Kind::Action, format!("Open {} in Darwood", u), String::from("web browser · sandboxed, no scripts"), Act::Browse(u), 995));
    }
    if has_word(&q, &["help"]) || q == "?" {
        out.push(item(
            Kind::Answer,
            String::from("Try: 2^10 · 15% of 80 · 5 km in miles · open notes · dark mode · memory"),
            String::from("the intent bar"),
            Act::Chain(String::new()),
            940,
        ));
    }

    // 2. Plain-language actions.
    let (verb, rest) = match q.split_once(' ') {
        Some((v, r)) => (v, r.trim()),
        None => (q.as_str(), ""),
    };
    let rest = rest.strip_prefix("the ").unwrap_or(rest);
    let best_app = |name: &str| -> Option<(&'static str, &'static str, i32)> {
        crate::ui::apps::CATALOG
            .iter()
            .filter_map(|(n, t, _)| {
                let s = fuzzy(name, n).max(fuzzy(name, &t.to_ascii_lowercase()))?;
                Some((*n, *t, s))
            })
            .max_by_key(|x| x.2)
    };
    let best_window = |name: &str| -> Option<(u32, String, u8, i32)> {
        cx.windows
            .iter()
            .filter_map(|(id, t, s)| Some((*id, t.clone(), *s, fuzzy(name, &t.to_ascii_lowercase())?)))
            .max_by_key(|x| x.3)
    };
    match verb {
        "open" | "launch" | "start" | "show" if !rest.is_empty() => {
            let built_in = best_app(rest);
            let local = crate::task::local_apps()
                .into_iter()
                .filter_map(|(n, t)| Some((n, t.clone(), fuzzy(rest, &t.to_ascii_lowercase())?)))
                .max_by_key(|x| x.2);
            match (built_in, local) {
                (Some((_, _, a)), Some((n, t, b))) if b > a => {
                    out.push(item(Kind::Action, format!("Open {}", t), String::from("your app"), Act::Open(n), 900))
                }
                (Some((n, t, _)), _) => out.push(item(Kind::Action, format!("Open {}", t), String::from("app"), Act::Launch(n), 900)),
                (None, Some((n, t, _))) => {
                    out.push(item(Kind::Action, format!("Open {}", t), String::from("your app"), Act::Open(n), 900))
                }
                (None, None) => {}
            }
        }
        "close" | "quit" | "exit" | "kill" => {
            let target = if matches!(rest, "" | "window" | "this" | "this window" | "it") {
                cx.focus.and_then(|f| cx.windows.iter().find(|w| w.0 == f)).map(|w| (w.0, w.1.clone()))
            } else {
                best_window(rest).map(|w| (w.0, w.1))
            };
            if let Some((id, t)) = target {
                out.push(item(Kind::Action, format!("Close {}", t), String::from("window"), Act::Close(id), 900));
            }
        }
        "run" if !rest.is_empty() => {
            out.push(item(Kind::Action, format!("Run {}", rest), String::from("in Terminal"), Act::Command(format!("run {}", rest)), 880));
        }
        "notify" | "say" | "announce" if !rest.is_empty() => {
            let r: String = raw.trim().splitn(2, ' ').nth(1).unwrap_or("").chars().take(100).collect();
            out.push(item(Kind::Action, format!("Show \"{}\"", r), String::from("notification"), Act::Notify(r), 880));
        }
        _ => {}
    }
    for w in ["switch to", "go to", "focus"] {
        if let Some(target) = q.strip_prefix(w).map(str::trim) {
            if let Some((id, t, s, _)) = best_window(target) {
                out.push(item(Kind::Window, format!("Switch to {}", t), format!("space {}", s + 1), Act::Focus(id), 890));
            }
        }
    }
    let words: Vec<&str> = q.split_whitespace().collect();
    if let Some(i) = words.iter().position(|w| matches!(*w, "space" | "desktop" | "workspace")) {
        if let Some(n) = words.get(i + 1).and_then(|w| w.parse::<u8>().ok()).filter(|n| (1..=4).contains(n)) {
            out.push(item(Kind::Action, format!("Go to space {}", n), String::from("desktop"), Act::Space(n - 1), 900));
        }
    }
    if has_word(&q, &["space", "desktop"]) && has_word(&q, &["next", "previous", "prev", "last"]) {
        let next = has_word(&q, &["next"]);
        let n = if next { (cx.space + 1) % 4 } else { (cx.space + 3) % 4 };
        out.push(item(Kind::Action, format!("Go to space {}", n + 1), String::from(if next { "next space" } else { "previous space" }), Act::Space(n), 900));
    }
    let dark_words = has_word(&q, &["dark", "night"]);
    let light_words = has_word(&q, &["light", "bright"]);
    if (dark_words || light_words) && (has_word(&q, &["mode", "theme", "on", "switch", "use", "make", "turn"]) || q.split_whitespace().count() == 1) {
        let dark = dark_words && !light_words;
        out.push(item(
            Kind::Setting,
            format!("{} theme", if dark { "Dark" } else { "Light" }),
            String::from(if dark == cx.dark { "already on" } else { "appearance" }),
            Act::Theme(dark),
            if dark == cx.dark { 600 } else { 870 },
        ));
    } else if has_word(&q, &["theme", "appearance"]) {
        out.push(item(Kind::Setting, format!("{} theme", if cx.dark { "Light" } else { "Dark" }), String::from("switch appearance"), Act::Theme(!cx.dark), 860));
    }
    if matches!(q.as_str(), "restart" | "reboot" | "restart nova" | "reboot nova") {
        out.push(item(Kind::Action, String::from("Restart NOVA"), String::from("everything in RAM is lost"), Act::Reboot, 700));
    }

    // 3. Things, found by fuzzy match.
    for (id, t, s) in cx.windows {
        if let Some(sc) = fuzzy(&q, &t.to_ascii_lowercase()) {
            out.push(item(Kind::Window, format!("Switch to {}", t), format!("open on space {}", s + 1), Act::Focus(*id), 650 + sc));
        }
    }
    for (name, title, desc) in crate::ui::apps::CATALOG {
        let sc = fuzzy(&q, name).max(fuzzy(&q, &title.to_ascii_lowercase())).or_else(|| {
            // Descriptions match only on whole substrings ("puzzle" finds Fifteen).
            (q.len() >= 4 && desc.to_ascii_lowercase().contains(q.as_str())).then_some(40)
        });
        if let Some(sc) = sc {
            out.push(item(Kind::App, String::from(*title), String::from(*desc), Act::Launch(name), 500 + sc));
        }
    }
    // Copy what is needed out of the cell table first: the capability check below reads
    // cells too, and the table's lock must not be held twice.
    let listing: Vec<(String, bool, bool, Vec<(&'static str, usize)>)> = crate::cells::with_cells(|cells, _| {
        cells
            .iter()
            .map(|c| {
                let code = c.entries.iter().any(|e| e.name == "app.elf" || e.name == "app.wasm");
                let wasm = c.entries.iter().any(|e| e.name == "app.wasm");
                (c.name.clone(), code, wasm, c.entries.iter().map(|e| (e.name, e.data.len())).collect())
            })
            .collect()
    });
    let mut programs = Vec::new();
    let mut files = Vec::new();
    for (name, code, wasm, entries) in &listing {
        if *code && name != "hostile" && name != "wasm" && !crate::task::has_window_capability(name) {
            if let Some(sc) = fuzzy(&q, name) {
                programs.push((name.clone(), *wasm, sc));
            }
        }
        for (e, len) in entries {
            if e.ends_with(".txt") || e.ends_with(".toml") || e.ends_with(".md") {
                let path = format!("{}/{}", name, e);
                if let Some(sc) = fuzzy(&q, &path.to_ascii_lowercase()).filter(|_| q.len() >= 3) {
                    files.push((path, *len, sc));
                }
            }
        }
    }
    for (name, title) in crate::task::local_apps() {
        if let Some(sc) = fuzzy(&q, &title.to_ascii_lowercase()) {
            out.push(item(Kind::App, title.clone(), String::from("written here in Lumen · LOCAL"), Act::Open(name), 480 + sc));
        }
    }
    for (name, wasm, sc) in programs {
        out.push(item(Kind::Program, format!("Run {}", name), String::from(if wasm { "WebAssembly program" } else { "program" }), Act::Command(format!("run {}", name)), 420 + sc));
    }
    for (path, len, sc) in files {
        out.push(item(Kind::File, path.clone(), format!("{} bytes, signed", len), Act::Command(format!("cat {}", path)), 350 + sc));
    }
    for (c, d) in COMMANDS {
        if let Some(sc) = fuzzy(&q, c).filter(|_| q.len() >= 2) {
            out.push(item(Kind::Command, String::from(*c), String::from(*d), Act::Command(String::from(*c)), 300 + sc));
        }
    }

    // 4. Always possible: hand the line to the Terminal.
    out.push(item(Kind::Command, format!("Run '{}'", raw.trim()), String::from("in Terminal"), Act::Command(String::from(raw.trim())), 1));

    // Rank, and keep one result per action.
    out.sort_by(|a, b| b.score.cmp(&a.score));
    let mut seen: Vec<Act> = Vec::new();
    out.retain(|i| {
        if matches!(i.act, Act::Chain(_)) {
            return true;
        }
        if seen.contains(&i.act) {
            false
        } else {
            seen.push(i.act.clone());
            true
        }
    });
    out.truncate(MAX_RESULTS);
    out
}

/// Known-answer and hostile-input tests (boot and `selftest`).
/// Does the bar's text look like a web address? (`example.com`, `https://…`; not `1.5`,
/// not a sentence, not `javascript:`.)
fn web_address(t: &str) -> Option<String> {
    if t.is_empty() || t.len() > 300 || t.contains(char::is_whitespace) {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    let explicit = lower.starts_with("http://") || lower.starts_with("https://");
    if !explicit {
        let host = lower.split(['/', '?', ':']).next().unwrap_or("");
        let tld = host.rsplit('.').next().unwrap_or("");
        let named = host.contains('.') && tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic());
        if !named && crate::weburl::dotted(host).is_none() {
            return None;
        }
    }
    crate::weburl::from_typed(t).ok().map(|u| u.to_string())
}

pub fn self_test() -> Result<usize, &'static str> {
    let close = |a: f64, b: f64| (a - b).abs() <= 1e-9 * b.abs().max(1.0);
    let cases: &[(&str, f64)] = &[
        ("2+3*4", 14.0),
        ("(2+3)*4", 20.0),
        ("2^10", 1024.0),
        ("2^3^2", 512.0),
        ("-3^2", -9.0),
        ("10 % 4", 2.0),
        ("sqrt(2)", 1.414_213_562_373_095),
        ("sin(pi/6)", 0.5),
        ("cos(0)", 1.0),
        ("ln(e)", 1.0),
        ("log(1000)", 3.0),
        ("exp(1)", E),
        ("2pi", 2.0 * PI),
        ("1,000 * 3", 3000.0),
        ("0xff + 1", 256.0),
        ("0b1010", 10.0),
        ("1e3 / 8", 125.0),
        ("12 × 3 ÷ 4", 9.0),
    ];
    for (expr, want) in cases {
        match calc(expr) {
            Some(v) if close(v, *want) => {}
            _ => return Err("intent: arithmetic known answer wrong"),
        }
    }
    // Inputs that must be refused, not crash.
    for bad in ["(1+2", "1+", "*3", "2 ** 3", "sqrt(", "((((((((((((((((((((((((((1))))))))))))))))))))))))))", "1 / ", "drop table", "9^9^9^9"] {
        if let Some(v) = calc(bad) {
            if bad != "9^9^9^9" || v.is_finite() {
                return Err("intent: malformed expression accepted");
            }
        }
    }
    if calc("1/0").map_or(true, |v| !v.is_nan())
        || show(f64::INFINITY) != "too large to show"
        || show(0.1 + 0.2) != "0.3"
        || show(1048576.0) != "1,048,576"
        || show(-0.0) != "0"
        || show(18446744073709551616.0) != "18,446,744,073,709,551,616"
    {
        return Err("intent: number formatting");
    }
    match convert("5 km in miles") {
        Some((a, _)) if a.starts_with("3.10685") => {}
        _ => return Err("intent: unit conversion"),
    }
    match convert("212 f to c") {
        Some((a, _)) if a == "100 °C" => {}
        _ => return Err("intent: temperature conversion"),
    }
    if convert("5 km in kg").is_some() {
        return Err("intent: converted between different dimensions");
    }
    if fuzzy("calc", "calculator").is_none() || fuzzy("zzz", "calculator").is_some() || fuzzy("ntes", "notes").is_none() {
        return Err("intent: fuzzy matching");
    }
    if web_address("example.com").as_deref() != Some("https://example.com/")
        || web_address("http://10.0.2.2:8080/x").as_deref() != Some("http://10.0.2.2:8080/x")
        || web_address("1.5").is_some()
        || web_address("2.5*3").is_some()
        || web_address("open notes").is_some()
        || web_address("javascript:alert(1)").is_some()
        || web_address("file:///etc/passwd").is_some()
    {
        return Err("intent: web addresses");
    }
    Ok(cases.len() + 9 + 4 + 3 + 3 + 7)
}
