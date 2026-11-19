//! HTML to Darwood's page format. Hostile input: a bounded tokenizer (tags, attributes,
//! comments, raw-text elements, character references) and a streaming builder that keeps
//! a small stack of open elements, never a full document tree. No scripts run: `<script>`
//! is skipped and `<noscript>` shown, as in a browser with scripting off. A subset of CSS is
//! understood: `display:none` / `visibility:hidden` in `style` attributes and in `<style>`
//! rules whose selectors are a single tag, `.class`, `#id` or `tag.class`.
//!
//! The page format (UTF-8 lines, tab-separated fields, no tabs or newlines inside fields):
//!   TITLE t · URL u · H n · P · LI depth marker · PRE · QUOTE · ROW · HR · BR
//!   T flags link text   (flags: b bold, i italic, c code, - none; link: id or 0)
//!   LINK id url · IMG url alt w h link · FORM id GET|POST action
//!   IN form type name value checked size label · OPT value text selected · CUT

use super::weburl::{self, Url};
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const MAX_OUT: usize = (1 << 20) - 4096;
const MAX_DEPTH: usize = 256;
const MAX_ATTRS: usize = 64;
const MAX_ATTR_LEN: usize = 4096;
const MAX_LINKS: usize = 20_000;
const MAX_IMAGES: usize = 500;
const MAX_FORMS: usize = 64;
const MAX_FIELDS: usize = 512;
const MAX_RULES: usize = 2000;

pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\t' || c == '\n' || c == '\r' || (c as u32) < 0x20 || c == '\u{7f}' { ' ' } else { c })
        .collect()
}

fn clip(s: &str, n: usize) -> &str {
    if s.len() <= n {
        return s;
    }
    let mut e = n;
    while !s.is_char_boundary(e) {
        e -= 1;
    }
    &s[..e]
}

// ---- character references ----------------------------------------------------------------

const ENTITIES: &[(&str, char)] = &[
    ("amp", '&'), ("lt", '<'), ("gt", '>'), ("quot", '"'), ("apos", '\''), ("nbsp", '\u{a0}'),
    ("copy", '©'), ("reg", '®'), ("trade", '™'), ("hellip", '…'), ("mdash", '—'), ("ndash", '–'),
    ("lsquo", '‘'), ("rsquo", '’'), ("ldquo", '“'), ("rdquo", '”'), ("sbquo", '‚'), ("bdquo", '„'),
    ("laquo", '«'), ("raquo", '»'), ("lsaquo", '‹'), ("rsaquo", '›'), ("bull", '•'), ("middot", '·'),
    ("deg", '°'), ("plusmn", '±'), ("times", '×'), ("divide", '÷'), ("frac12", '½'), ("frac14", '¼'),
    ("frac34", '¾'), ("sup1", '¹'), ("sup2", '²'), ("sup3", '³'), ("euro", '€'), ("pound", '£'),
    ("yen", '¥'), ("cent", '¢'), ("sect", '§'), ("para", '¶'), ("shy", '\u{ad}'), ("iexcl", '¡'),
    ("iquest", '¿'), ("acute", '´'), ("cedil", '¸'), ("uml", '¨'), ("macr", '¯'), ("not", '¬'),
    ("micro", 'µ'), ("ordf", 'ª'), ("ordm", 'º'), ("larr", '←'), ("rarr", '→'), ("uarr", '↑'),
    ("darr", '↓'), ("harr", '↔'), ("dagger", '†'), ("Dagger", '‡'), ("permil", '‰'), ("prime", '′'),
    ("minus", '−'), ("le", '≤'), ("ge", '≥'), ("ne", '≠'), ("infin", '∞'), ("asymp", '≈'),
    ("thinsp", '\u{2009}'), ("ensp", '\u{2002}'), ("emsp", '\u{2003}'), ("zwnj", '\u{200c}'),
    ("zwj", '\u{200d}'), ("lrm", '\u{200e}'), ("rlm", '\u{200f}'), ("hearts", '♥'), ("check", '✓'),
    ("Agrave", 'À'), ("Aacute", 'Á'), ("Acirc", 'Â'), ("Atilde", 'Ã'), ("Auml", 'Ä'), ("Aring", 'Å'),
    ("AElig", 'Æ'), ("Ccedil", 'Ç'), ("Egrave", 'È'), ("Eacute", 'É'), ("Ecirc", 'Ê'), ("Euml", 'Ë'),
    ("Igrave", 'Ì'), ("Iacute", 'Í'), ("Icirc", 'Î'), ("Iuml", 'Ï'), ("Ntilde", 'Ñ'), ("Ograve", 'Ò'),
    ("Oacute", 'Ó'), ("Ocirc", 'Ô'), ("Otilde", 'Õ'), ("Ouml", 'Ö'), ("Oslash", 'Ø'), ("Ugrave", 'Ù'),
    ("Uacute", 'Ú'), ("Ucirc", 'Û'), ("Uuml", 'Ü'), ("Yacute", 'Ý'), ("szlig", 'ß'), ("agrave", 'à'),
    ("aacute", 'á'), ("acirc", 'â'), ("atilde", 'ã'), ("auml", 'ä'), ("aring", 'å'), ("aelig", 'æ'),
    ("ccedil", 'ç'), ("egrave", 'è'), ("eacute", 'é'), ("ecirc", 'ê'), ("euml", 'ë'), ("igrave", 'ì'),
    ("iacute", 'í'), ("icirc", 'î'), ("iuml", 'ï'), ("ntilde", 'ñ'), ("ograve", 'ò'), ("oacute", 'ó'),
    ("ocirc", 'ô'), ("otilde", 'õ'), ("ouml", 'ö'), ("oslash", 'ø'), ("ugrave", 'ù'), ("uacute", 'ú'),
    ("ucirc", 'û'), ("uuml", 'ü'), ("yacute", 'ý'), ("yuml", 'ÿ'), ("oelig", 'œ'), ("OElig", 'Œ'),
    ("scaron", 'š'), ("Scaron", 'Š'), ("alpha", 'α'), ("beta", 'β'), ("gamma", 'γ'), ("delta", 'δ'),
    ("pi", 'π'), ("sigma", 'σ'), ("mu", 'μ'), ("lambda", 'λ'), ("omega", 'ω'), ("Omega", 'Ω'),
];

/// Windows-1252's 0x80–0x9F, which numeric references in that range mean (as browsers do).
const CP1252: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}',
    '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
];

pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest.char_indices().skip(1).take(33).find(|(_, c)| *c == ';' || !c.is_ascii_alphanumeric() && *c != '#');
        let (name, used) = match end {
            Some((j, ';')) => (&rest[1..j], j + 1),
            Some((j, _)) => (&rest[1..j], j),
            None => (&rest[1..rest.len().min(33)], rest.len().min(33)),
        };
        let ch = if let Some(num) = name.strip_prefix('#') {
            let v = if let Some(h) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                u32::from_str_radix(clip(h, 8), 16).ok()
            } else {
                clip(num, 9).parse::<u32>().ok()
            };
            v.map(|v| match v {
                0x80..=0x9F => CP1252[(v - 0x80) as usize],
                0 | 0xD800..=0xDFFF => '\u{fffd}',
                v => char::from_u32(v).unwrap_or('\u{fffd}'),
            })
        } else {
            ENTITIES.iter().find(|(n, _)| *n == name).map(|(_, c)| *c)
        };
        match ch {
            Some(c) if !name.is_empty() => {
                out.push(c);
                rest = &rest[used.min(rest.len())..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

// ---- text encodings -------------------------------------------------------------------------

/// The page's text: UTF-8 unless the server or the page says a single-byte encoding.
pub fn to_text(body: &[u8], header_charset: Option<&str>) -> String {
    let declared = header_charset.map(|s| s.to_string()).or_else(|| sniff_charset(body));
    let single = declared.as_deref().is_some_and(|c| {
        matches!(c, "iso-8859-1" | "latin1" | "latin-1" | "windows-1252" | "cp1252" | "us-ascii" | "ascii" | "iso-8859-15")
    });
    let body = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body);
    if !single {
        if let Ok(s) = core::str::from_utf8(body) {
            return s.to_string();
        }
        if declared.as_deref().is_some_and(|c| c == "utf-8" || c == "utf8") {
            return String::from_utf8_lossy(body).into_owned();
        }
    }
    body.iter()
        .map(|&b| match b {
            0x80..=0x9F => CP1252[(b - 0x80) as usize],
            b => b as char,
        })
        .collect()
}

fn sniff_charset(body: &[u8]) -> Option<String> {
    let head = &body[..body.len().min(4096)];
    let low: Vec<u8> = head.iter().map(|b| b.to_ascii_lowercase()).collect();
    let i = low.windows(8).position(|w| w == b"charset=")?;
    let v: Vec<u8> = low[i + 8..]
        .iter()
        .copied()
        .skip_while(|&b| b == b'"' || b == b'\'' || b == b' ')
        .take_while(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        .take(32)
        .collect();
    String::from_utf8(v).ok()
}

// ---- tokenizer --------------------------------------------------------------------------------

pub enum Token {
    Text(String),
    Start { name: String, attrs: Vec<(String, String)>, self_closing: bool },
    End(String),
}

pub struct Tokenizer<'a> {
    s: &'a str,
    pos: usize,
    /// Inside a raw-text element (script, style, textarea, title): its name.
    raw: Option<String>,
    /// The end tag of a raw-text element, handed out after its text.
    pending_end: Option<String>,
}

impl<'a> Tokenizer<'a> {
    pub fn new(s: &'a str) -> Self {
        Tokenizer { s, pos: 0, raw: None, pending_end: None }
    }

    fn rest(&self) -> &'a str {
        &self.s[self.pos..]
    }

    pub fn next(&mut self) -> Option<Token> {
        loop {
            if self.pos >= self.s.len() {
                return None;
            }
            if let Some(name) = self.raw.take() {
                // Everything up to `</name` is text.
                let rest = self.rest();
                let low_end = find_ci(rest, &format!("</{}", name));
                let end = low_end.unwrap_or(rest.len());
                let text = &rest[..end];
                self.pos += end;
                if low_end.is_some() {
                    // Consume the end tag.
                    let close = self.rest().find('>').map_or(self.rest().len(), |i| i + 1);
                    self.pos += close;
                }
                let text = if name == "textarea" || name == "title" { decode_entities(text) } else { text.to_string() };
                // The end tag follows the text: hand both out (text now, end next).
                self.pending_end = Some(name);
                return Some(Token::Text(text));
            }
            if let Some(name) = self.pending_end.take() {
                return Some(Token::End(name));
            }
            let rest = self.rest();
            if !rest.starts_with('<') {
                let end = rest.find('<').unwrap_or(rest.len());
                self.pos += end;
                return Some(Token::Text(decode_entities(&rest[..end])));
            }
            if rest.starts_with("<!--") {
                let end = rest[4..].find("-->").map_or(rest.len(), |i| i + 7);
                self.pos += end;
                continue;
            }
            if rest.starts_with("<!") || rest.starts_with("<?") {
                let end = rest.find('>').map_or(rest.len(), |i| i + 1);
                self.pos += end;
                continue;
            }
            let b = rest.as_bytes();
            let is_end = b.get(1) == Some(&b'/');
            let name_at = if is_end { 2 } else { 1 };
            if !b.get(name_at).is_some_and(|c| c.is_ascii_alphabetic()) {
                // A lone '<' is text.
                self.pos += 1;
                return Some(Token::Text(String::from("<")));
            }
            return Some(self.tag(is_end, name_at));
        }
    }

    fn tag(&mut self, is_end: bool, name_at: usize) -> Token {
        let rest = self.rest();
        let b = rest.as_bytes();
        let mut i = name_at;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'/' && b[i] != b'>' {
            i += 1;
        }
        let name = clip(&rest[name_at..i], 32).to_ascii_lowercase();
        let mut attrs: Vec<(String, String)> = Vec::new();
        let mut self_closing = false;
        loop {
            while i < b.len() && (b[i].is_ascii_whitespace() || (b[i] == b'/' && b.get(i + 1) != Some(&b'>'))) {
                i += 1;
            }
            if i >= b.len() {
                break;
            }
            if b[i] == b'>' {
                i += 1;
                break;
            }
            if b[i] == b'/' {
                self_closing = true;
                i += 2;
                break;
            }
            let ns = i;
            while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'>' && !(b[i] == b'/' && b.get(i + 1) == Some(&b'>')) {
                i += 1;
            }
            let an = rest[ns..i].to_ascii_lowercase();
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            let mut val = String::new();
            if i < b.len() && b[i] == b'=' {
                i += 1;
                while i < b.len() && b[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                    let q = b[i];
                    let vs = i + 1;
                    let ve = b[vs..].iter().position(|&c| c == q).map_or(b.len(), |k| vs + k);
                    val = decode_entities(clip(&rest[vs..ve], MAX_ATTR_LEN));
                    i = (ve + 1).min(b.len());
                } else {
                    let vs = i;
                    while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                        i += 1;
                    }
                    val = decode_entities(clip(&rest[vs..i], MAX_ATTR_LEN));
                }
            }
            if !an.is_empty() && attrs.len() < MAX_ATTRS && !attrs.iter().any(|(k, _)| *k == an) {
                attrs.push((clip(&an, 64).to_string(), val));
            }
        }
        // Stay on a character boundary (a multibyte character can't be at a tag boundary
        // after ASCII scanning, but clamp anyway).
        let mut np = self.pos + i.min(rest.len());
        while !self.s.is_char_boundary(np) {
            np += 1;
        }
        self.pos = np;
        if is_end {
            return Token::End(name);
        }
        if matches!(name.as_str(), "script" | "style" | "textarea" | "title" | "xmp" | "iframe" | "noembed") && !self_closing {
            self.raw = Some(name.clone());
        }
        Token::Start { name, attrs, self_closing }
    }
}

fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n) && hay.is_char_boundary(i))
}

// ---- CSS (the subset that hides things) ---------------------------------------------------

#[derive(Default)]
struct Hides {
    tags: BTreeSet<String>,
    classes: BTreeSet<String>,
    ids: BTreeSet<String>,
    tag_classes: BTreeSet<(String, String)>,
}

impl Hides {
    fn count(&self) -> usize {
        self.tags.len() + self.classes.len() + self.ids.len() + self.tag_classes.len()
    }
    fn add_stylesheet(&mut self, css: &str) {
        // Strip comments, skip @-blocks, read `selectors { declarations }`.
        let mut s = String::new();
        let mut rest = css;
        while let Some(i) = rest.find("/*") {
            s.push_str(&rest[..i]);
            rest = rest[i + 2..].find("*/").map_or("", |j| &rest[i + 2 + j + 2..]);
        }
        s.push_str(rest);
        let mut rest = s.as_str();
        while !rest.is_empty() && self.count() < MAX_RULES {
            let Some(open) = rest.find('{') else { break };
            let sel = rest[..open].trim();
            if sel.starts_with('@') {
                // Skip the whole @-block, nested braces included.
                let mut depth = 0i32;
                let mut end = rest.len();
                for (k, c) in rest[open..].char_indices() {
                    if c == '{' {
                        depth += 1;
                    } else if c == '}' {
                        depth -= 1;
                        if depth == 0 {
                            end = open + k + 1;
                            break;
                        }
                    }
                }
                rest = &rest[end..];
                continue;
            }
            let Some(close) = rest[open..].find('}') else { break };
            let decl = &rest[open + 1..open + close];
            rest = &rest[open + close + 1..];
            if !hides(decl) {
                continue;
            }
            for one in sel.split(',') {
                let one = one.trim();
                if one.is_empty() || one.contains(|c: char| c.is_whitespace() || ":[>+~*".contains(c)) {
                    continue; // only simple selectors
                }
                let ident = |x: &str| !x.is_empty() && x.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
                if let Some(c) = one.strip_prefix('.') {
                    if ident(c) {
                        self.classes.insert(c.to_string());
                    }
                } else if let Some(i) = one.strip_prefix('#') {
                    if ident(i) {
                        self.ids.insert(i.to_string());
                    }
                } else if let Some((t, c)) = one.split_once('.') {
                    if ident(t) && ident(c) {
                        self.tag_classes.insert((t.to_ascii_lowercase(), c.to_string()));
                    }
                } else if ident(one) && !matches!(one.to_ascii_lowercase().as_str(), "html" | "body") {
                    self.tags.insert(one.to_ascii_lowercase());
                }
            }
        }
    }
    fn matches(&self, tag: &str, attrs: &[(String, String)]) -> bool {
        if self.count() == 0 {
            return false;
        }
        if self.tags.contains(tag) {
            return true;
        }
        if let Some(id) = attr(attrs, "id") {
            if self.ids.contains(id) {
                return true;
            }
        }
        if let Some(cls) = attr(attrs, "class") {
            for c in cls.split_ascii_whitespace().take(32) {
                if self.classes.contains(c) || (!self.tag_classes.is_empty() && self.tag_classes.contains(&(String::from(tag), String::from(c)))) {
                    return true;
                }
            }
        }
        false
    }
}

/// Does a declaration block hide its element?
fn hides(decl: &str) -> bool {
    decl.split(';').any(|d| {
        let Some((k, v)) = d.split_once(':') else { return false };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim().trim_end_matches("!important").trim().to_ascii_lowercase();
        (k == "display" && v == "none") || (k == "visibility" && v == "hidden")
    })
}

fn attr<'b>(attrs: &'b [(String, String)], name: &str) -> Option<&'b str> {
    attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

// ---- the builder ---------------------------------------------------------------------------

struct Open {
    name: String,
    hidden: bool,
    /// For lists: the next number (ordered) or 0 (unordered).
    counter: i64,
    ordered: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Capture {
    None,
    Title,
    Button,
    Option,
    Textarea,
}

pub struct Page {
    out: String,
    cut: bool,
    base: Url,
    stack: Vec<Open>,
    hides: Hides,
    /// The block the next content opens (emitted lazily), and whether one is open.
    need_block: bool,
    space: bool,
    links: usize,
    images: usize,
    forms: usize,
    fields: usize,
    form: usize,
    link: usize,
    title: Option<String>,
    capture: Capture,
    captured: String,
    button: Option<(String, String)>,
    row_cells: usize,
    /// A <select>: (name, options as (value, text, selected)).
    select: Option<(String, Vec<(String, String, bool)>)>,
    option: Option<(String, bool)>,
    run: Option<(String, usize, String)>,
    /// The next text is a <style> element's stylesheet.
    capture_style: bool,
}

const BLOCKS: &[&str] = &[
    "p", "div", "section", "article", "header", "footer", "nav", "main", "aside", "ul", "ol", "li", "dl", "dt", "dd",
    "h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote", "table", "tr", "form", "figure", "figcaption", "address",
    "details", "summary", "fieldset", "legend", "center", "body", "hgroup", "menu", "caption", "tbody", "thead", "tfoot",
    "noscript", "search",
];
const VOID: &[&str] = &["br", "img", "input", "hr", "meta", "link", "base", "area", "col", "embed", "source", "track", "wbr", "param", "keygen"];
const HIDDEN_TAGS: &[&str] = &["script", "style", "template", "svg", "math", "head", "object", "embed", "canvas", "audio", "video", "map", "dialog", "noembed", "datalist"];

impl Page {
    pub fn new(base: Url) -> Page {
        let mut p = Page {
            out: String::new(),
            cut: false,
            base: base.clone(),
            stack: Vec::new(),
            hides: Hides::default(),
            need_block: true,
            space: false,
            links: 0,
            images: 0,
            forms: 0,
            fields: 0,
            form: 0,
            link: 0,
            title: None,
            capture: Capture::None,
            captured: String::new(),
            button: None,
            row_cells: 0,
            select: None,
            option: None,
            run: None,
            capture_style: false,
        };
        p.line(&format!("DARWOOD\t1"));
        p.line(&format!("URL\t{}", clean(&base.to_string())));
        p
    }

    fn line(&mut self, l: &str) {
        if self.cut {
            return;
        }
        if self.out.len() + l.len() + 1 > MAX_OUT - 16 {
            self.cut = true;
            self.out.push_str("CUT\n");
            return;
        }
        self.out.push_str(l);
        self.out.push('\n');
    }

    fn hidden(&self) -> bool {
        self.stack.iter().any(|o| o.hidden)
    }
    fn within(&self, names: &[&str]) -> bool {
        self.stack.iter().any(|o| names.contains(&o.name.as_str()))
    }

    fn flags(&self) -> String {
        let mut f = String::new();
        if self.within(&["b", "strong", "th", "dt", "summary", "legend"]) {
            f.push('b');
        }
        if self.within(&["i", "em", "cite", "var", "dfn", "address"]) {
            f.push('i');
        }
        if self.within(&["code", "tt", "kbd", "samp"]) {
            f.push('c');
        }
        if f.is_empty() {
            f.push('-');
        }
        f
    }

    fn flush_run(&mut self) {
        if let Some((flags, link, text)) = self.run.take() {
            if !text.is_empty() {
                self.line(&format!("T\t{}\t{}\t{}", flags, link, clean(&text)));
            }
        }
    }

    /// Open the block the current content belongs to, if none is open.
    fn open_block(&mut self) {
        if !self.need_block {
            return;
        }
        self.need_block = false;
        self.space = false;
        let mut kind = String::from("P");
        let mut depth = 0;
        let mut marker = String::new();
        for o in self.stack.iter() {
            match o.name.as_str() {
                "ul" | "ol" | "menu" | "dl" => depth += 1,
                "blockquote" => kind = String::from("QUOTE"),
                _ => {}
            }
        }
        for (i, o) in self.stack.iter().enumerate().rev() {
            match o.name.as_str() {
                "pre" | "xmp" | "listing" | "plaintext" => {
                    kind = String::from("PRE");
                    break;
                }
                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    kind = format!("H\t{}", &o.name[1..]);
                    break;
                }
                "tr" => {
                    kind = String::from("ROW");
                    break;
                }
                "li" | "dd" | "dt" => {
                    if !o.ordered && o.counter < 0 {
                        // A list item's own marker was already shown: continue its text.
                        kind = format!("LI\t{}\t", depth.max(1));
                        break;
                    }
                    marker = if o.name == "li" {
                        // The list it belongs to.
                        match self.stack[..i].iter().rev().find(|x| matches!(x.name.as_str(), "ul" | "ol" | "menu")) {
                            Some(l) if l.ordered => format!("{}.", l.counter - 1),
                            _ => String::from("•"),
                        }
                    } else {
                        String::new()
                    };
                    kind = format!("LI\t{}\t{}", depth.max(1), marker);
                    break;
                }
                _ => {}
            }
        }
        let _ = marker;
        // A list item shows its marker once.
        if kind.starts_with("LI") {
            if let Some(o) = self.stack.iter_mut().rev().find(|o| matches!(o.name.as_str(), "li" | "dd" | "dt")) {
                o.counter = -1;
            }
        }
        self.line(&kind);
    }

    fn block_break(&mut self) {
        self.flush_run();
        self.need_block = true;
        self.space = false;
    }

    fn text(&mut self, t: &str) {
        if self.capture == Capture::Title {
            if self.captured.len() < 4096 {
                self.captured.push_str(clip(t, 4096));
            }
            return;
        }
        if self.hidden() {
            return;
        }
        match self.capture {
            Capture::Title | Capture::Button | Capture::Option | Capture::Textarea => {
                if self.captured.len() < 4096 {
                    self.captured.push_str(clip(t, 4096));
                }
                return;
            }
            Capture::None => {}
        }
        let pre = self.within(&["pre", "xmp", "listing", "plaintext", "textarea"]);
        if pre {
            // Preformatted: lines become BR-separated runs.
            let mut first = true;
            for l in t.split('\n') {
                if !first {
                    self.open_block();
                    self.flush_run();
                    self.line("BR");
                }
                first = false;
                if !l.is_empty() {
                    self.open_block();
                    let l = l.replace('\t', "    ").replace('\r', "");
                    self.push_run(&l);
                }
            }
            return;
        }
        let mut words = String::new();
        let mut lead = false;
        for (k, c) in t.chars().enumerate() {
            if c.is_whitespace() && c != '\u{a0}' {
                if k == 0 {
                    lead = true;
                }
                if !words.ends_with(' ') {
                    words.push(' ');
                }
            } else {
                words.push(c);
            }
        }
        let trimmed = words.trim();
        if trimmed.is_empty() {
            if !t.is_empty() && !self.need_block {
                self.space = true;
            }
            return;
        }
        self.open_block();
        let mut s = String::new();
        if (self.space || lead) && self.run_has_text() {
            s.push(' ');
        }
        s.push_str(trimmed);
        self.space = words.ends_with(' ');
        self.push_run(&s.replace('\u{a0}', " "));
    }

    fn run_has_text(&self) -> bool {
        !self.need_block
    }

    fn push_run(&mut self, s: &str) {
        let flags = self.flags();
        let link = self.link;
        match &mut self.run {
            Some((f, l, t)) if *f == flags && *l == link && t.len() < 8192 => t.push_str(s),
            _ => {
                self.flush_run();
                self.run = Some((flags, link, s.to_string()));
            }
        }
    }

    fn new_link(&mut self, href: &str) -> usize {
        if self.links >= MAX_LINKS {
            return 0;
        }
        match weburl::resolve(&self.base, href) {
            Some(u) => {
                self.links += 1;
                let id = self.links;
                self.flush_run();
                self.line(&format!("LINK\t{}\t{}", id, clean(&u.to_string())));
                id
            }
            None => 0,
        }
    }

    pub fn start(&mut self, name: &str, attrs: &[(String, String)], self_closing: bool) {
        let hidden_attr = attr(attrs, "hidden").is_some()
            || attr(attrs, "style").is_some_and(hides)
            || self.hides.matches(name, attrs);
        let hidden_now = self.hidden();
        // Elements that always stand alone.
        match name {
            "base" if !hidden_now => {
                if let Some(u) = attr(attrs, "href").and_then(|h| weburl::resolve(&self.base, h)) {
                    self.base = u;
                }
                return;
            }
            "meta" => {
                if attr(attrs, "http-equiv").is_some_and(|v| v.eq_ignore_ascii_case("refresh")) {
                    if let Some(c) = attr(attrs, "content") {
                        if let Some(i) = c.to_ascii_lowercase().find("url=") {
                            let target = c[i + 4..].trim().trim_matches(|c| c == '\'' || c == '"').to_string();
                            let id = self.new_link(&target);
                            if id != 0 {
                                self.block_break();
                                self.open_block();
                                self.link = id;
                                self.push_run("This page moves on to another address: follow it");
                                self.link = 0;
                                self.block_break();
                            }
                        }
                    }
                }
                return;
            }
            "br" if !hidden_now => {
                if self.capture == Capture::None {
                    self.open_block();
                    self.flush_run();
                    self.line("BR");
                    self.space = false;
                }
                return;
            }
            "hr" if !hidden_now && !hidden_attr => {
                self.block_break();
                self.line("HR");
                return;
            }
            "img" if !hidden_now && !hidden_attr && self.capture == Capture::None => {
                self.image(attrs);
                return;
            }
            "input" if !hidden_now && !hidden_attr => {
                self.input(attrs);
                return;
            }
            _ => {}
        }
        if VOID.contains(&name) {
            return;
        }
        if self.stack.len() >= MAX_DEPTH {
            return;
        }
        // Implied end tags: a new <p>, <li>, <tr>, <td> closes an open one.
        let closes: &[&str] = match name {
            "p" | "div" | "ul" | "ol" | "table" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "pre" | "blockquote" | "form" | "section" | "article" | "header" | "footer" | "nav" => &["p"],
            "li" => &["li", "p"],
            "dt" | "dd" => &["dt", "dd", "p"],
            "tr" => &["tr", "td", "th"],
            "td" | "th" => &["td", "th"],
            "option" => &["option"],
            _ => &[],
        };
        for c in closes {
            // Only the innermost run of matching elements, and never past a list or table.
            if let Some(i) = self.stack.iter().rposition(|o| o.name == *c) {
                let barrier = self.stack[i + 1..].iter().any(|o| matches!(o.name.as_str(), "ul" | "ol" | "table" | "dl" | "div" | "blockquote" | "select"));
                if !barrier {
                    self.end(&self.stack[i].name.clone());
                }
            }
        }
        let hidden = hidden_attr || HIDDEN_TAGS.contains(&name);
        if BLOCKS.contains(&name) && !hidden_now {
            self.block_break();
        }
        if self_closing && !matches!(name, "a" | "div" | "span" | "p") {
            return;
        }
        let ordered = name == "ol";
        let counter = if ordered {
            attr(attrs, "start").and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(1).clamp(-1_000_000, 1_000_000)
        } else {
            0
        };
        self.stack.push(Open { name: name.to_string(), hidden, counter, ordered });
        if name == "title" && self.title.is_none() && !self.within(&["svg", "math"]) {
            self.capture = Capture::Title;
            self.captured.clear();
            return;
        }
        if hidden || hidden_now {
            if name == "style" && !hidden_attr {
                self.capture_style = true;
            }
            return;
        }
        match name {
            "li" => {
                let n = self.stack.len();
                if let Some(l) = self.stack[..n - 1].iter_mut().rev().find(|o| matches!(o.name.as_str(), "ul" | "ol" | "menu")) {
                    if l.ordered {
                        l.counter = l.counter.saturating_add(1);
                    }
                }
            }
            "a" => {
                self.flush_run();
                self.link = attr(attrs, "href").map_or(0, |h| self.new_link(h));
            }
            "td" | "th" => {
                self.open_block();
                if self.row_cells > 0 {
                    self.flush_run();
                    let l = self.link;
                    self.link = 0;
                    self.push_run(" | ");
                    self.link = l;
                    self.flush_run();
                }
                self.row_cells += 1;
                self.space = false;
            }
            "tr" => self.row_cells = 0,
            "form" => {
                self.form = 0;
                if self.forms < MAX_FORMS {
                    self.forms += 1;
                    self.form = self.forms;
                    let method = if attr(attrs, "method").is_some_and(|m| m.eq_ignore_ascii_case("post")) { "POST" } else { "GET" };
                    let action = match attr(attrs, "action").filter(|a| !a.trim().is_empty()) {
                        Some(a) => weburl::resolve(&self.base, a),
                        None => Some(self.base.clone()),
                    };
                    match action {
                        Some(u) => {
                            let l = format!("FORM\t{}\t{}\t{}", self.form, method, clean(&u.to_string()));
                            self.line(&l);
                        }
                        None => self.form = 0,
                    }
                }
            }
            "button" => {
                self.capture = Capture::Button;
                self.captured.clear();
                let kind = attr(attrs, "type").unwrap_or("submit").to_ascii_lowercase();
                self.button = Some((
                    if kind == "submit" { String::from(attr(attrs, "name").unwrap_or("")) } else { String::from("\u{1}") },
                    String::from(attr(attrs, "value").unwrap_or("")),
                ));
            }
            "select" => {
                self.select = Some((String::from(attr(attrs, "name").unwrap_or("")), Vec::new()));
            }
            "option" => {
                self.capture = Capture::Option;
                self.captured.clear();
                self.option = Some((
                    attr(attrs, "value").map(String::from).unwrap_or_else(|| String::from("\u{1}")),
                    attr(attrs, "selected").is_some(),
                ));
            }
            "textarea" => {
                self.capture = Capture::Textarea;
                self.captured.clear();
                self.button = Some((String::from(attr(attrs, "name").unwrap_or("")), String::new()));
            }
            "q" => self.text("“"),
            "iframe" => {
                if let Some(src) = attr(attrs, "src") {
                    let id = self.new_link(src);
                    if id != 0 {
                        self.open_block();
                        let l = self.link;
                        self.link = id;
                        self.push_run("[embedded page]");
                        self.link = l;
                    }
                }
            }
            _ => {}
        }
    }

    pub fn end(&mut self, name: &str) {
        let Some(i) = self.stack.iter().rposition(|o| o.name == name) else {
            if name == "p" && !self.hidden() {
                self.block_break(); // </p> with no <p>: an empty paragraph
            }
            return;
        };
        // An inline element (b, i, a, span…) closes just itself, so `<b><i>x</b>y</i>` keeps
        // `y` italic, as browsers do. A block closes everything opened inside it.
        if !BLOCKS.contains(&name) && !matches!(name, "td" | "th" | "select" | "option" | "textarea" | "button" | "title") {
            let o = self.stack.remove(i);
            self.closed(&o);
            return;
        }
        while self.stack.len() > i {
            let o = self.stack.pop().unwrap();
            self.closed(&o);
        }
    }

    fn closed(&mut self, o: &Open) {
        let name = o.name.as_str();
        if name == "title" && self.capture == Capture::Title {
            let t = clean(self.captured.trim());
            let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
            self.title = Some(t.clone());
            self.line(&format!("TITLE\t{}", clip(&t, 512)));
            self.capture = Capture::None;
            return;
        }
        if o.hidden || self.hidden() {
            return;
        }
        match name {
            "a" => {
                self.flush_run();
                self.link = 0;
            }
            "button" => {
                self.capture = Capture::None;
                if let Some((n, v)) = self.button.take() {
                    let label = self.captured.split_whitespace().collect::<Vec<_>>().join(" ");
                    let kind = if n == "\u{1}" { "button" } else { "submit" };
                    let n = if n == "\u{1}" { String::new() } else { n };
                    self.field(kind, &n, &v, false, 0, &label);
                }
            }
            "option" => {
                self.capture = Capture::None;
                if let (Some((v, sel)), Some((_, opts))) = (self.option.take(), self.select.as_mut()) {
                    let text = self.captured.split_whitespace().collect::<Vec<_>>().join(" ");
                    let v = if v == "\u{1}" { text.clone() } else { v };
                    if opts.len() < 200 {
                        opts.push((v, text, sel));
                    }
                }
            }
            "select" => {
                if let Some((n, opts)) = self.select.take() {
                    let chosen = opts.iter().position(|o| o.2).unwrap_or(0);
                    let (v, t) = opts.get(chosen).map(|o| (o.0.clone(), o.1.clone())).unwrap_or_default();
                    if self.field("select", &n, &v, false, 0, &t) {
                        for (ov, ot, _) in opts.iter() {
                            let l = format!("OPT\t{}\t{}", clean(clip(ov, 512)), clean(clip(ot, 200)));
                            self.line(&l);
                        }
                    }
                }
            }
            "textarea" => {
                self.capture = Capture::None;
                if let Some((n, _)) = self.button.take() {
                    let v = self.captured.trim_start_matches('\n').to_string();
                    self.field("textarea", &n, &v, false, 40, "");
                }
            }
            "q" => self.text("”"),
            "form" => {
                self.block_break();
                self.form = 0;
            }
            "tr" => self.row_cells = 0,
            _ => {}
        }
        if BLOCKS.contains(&name) {
            self.block_break();
        }
    }

    fn field(&mut self, kind: &str, name: &str, value: &str, checked: bool, size: u32, label: &str) -> bool {
        if self.form == 0 || self.fields >= MAX_FIELDS {
            if kind == "submit" || kind == "button" {
                // A button outside any form still shows its text.
                if !label.is_empty() {
                    self.open_block();
                    self.push_run(&format!("[{}]", label));
                }
            }
            return false;
        }
        self.fields += 1;
        if kind != "hidden" {
            self.open_block();
        }
        self.flush_run();
        let l = format!(
            "IN\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.form,
            kind,
            clean(clip(name, 256)),
            clean(clip(value, 2048)),
            checked as u8,
            size.min(200),
            clean(clip(label, 200))
        );
        self.line(&l);
        self.space = true;
        true
    }

    fn input(&mut self, attrs: &[(String, String)]) {
        let t = attr(attrs, "type").unwrap_or("text").to_ascii_lowercase();
        let kind = match t.as_str() {
            "text" | "search" | "email" | "url" | "tel" | "number" | "date" | "time" | "datetime-local" | "month" | "week" | "color" | "range" => "text",
            "password" => "password",
            "hidden" => "hidden",
            "checkbox" => "checkbox",
            "radio" => "radio",
            "submit" | "image" => "submit",
            "button" | "reset" => "button",
            "file" => return,
            _ => "text",
        };
        let name = attr(attrs, "name").unwrap_or("");
        let default = if kind == "checkbox" || kind == "radio" { "on" } else { "" };
        let value = attr(attrs, "value").unwrap_or(default);
        let label = if kind == "submit" || kind == "button" {
            attr(attrs, "value").or(attr(attrs, "alt")).unwrap_or(if kind == "submit" { "Submit" } else { "Button" })
        } else {
            attr(attrs, "placeholder").or(attr(attrs, "aria-label")).unwrap_or("")
        };
        let size = attr(attrs, "size").and_then(|s| s.trim().parse::<u32>().ok()).unwrap_or(20);
        let (n, v, l) = (name.to_string(), value.to_string(), label.to_string());
        self.field(kind, &n, &v, attr(attrs, "checked").is_some(), size, &l);
    }

    fn image(&mut self, attrs: &[(String, String)]) {
        let alt = attr(attrs, "alt").unwrap_or("").trim().to_string();
        let src = attr(attrs, "src")
            .filter(|s| !s.trim().is_empty() && !s.trim_start().starts_with("data:"))
            .or_else(|| attr(attrs, "data-src"));
        let dim = |n: &str| attr(attrs, n).and_then(|v| v.trim().trim_end_matches("px").parse::<u32>().ok()).unwrap_or(0).min(4096);
        let (w, h) = (dim("width"), dim("height"));
        // Tracking pixels and spacers are left out.
        if (w > 0 && w <= 2) || (h > 0 && h <= 2) {
            return;
        }
        let url = src.and_then(|s| weburl::resolve(&self.base, s));
        match url {
            Some(u) if self.images < MAX_IMAGES => {
                self.images += 1;
                self.flush_run();
                self.need_block = true;
                let l = format!("IMG\t{}\t{}\t{}\t{}\t{}", clean(&u.to_string()), clean(clip(&alt, 300)), w, h, self.link);
                self.line(&l);
                self.need_block = true;
            }
            _ => {
                if !alt.is_empty() {
                    self.text(&format!("[{}]", alt));
                }
            }
        }
    }

    pub fn finish(mut self) -> String {
        self.flush_run();
        if self.title.is_none() {
            // No <title>: Darwood shows the address.
        }
        self.out
    }
}

/// Turn an HTML page into Darwood's page format.
pub fn render(html: &str, base: Url) -> String {
    let mut page = Page::new(base);
    let mut tok = Tokenizer::new(html);
    let mut steps = 0usize;
    while let Some(t) = tok.next() {
        steps += 1;
        if steps > 4_000_000 || page.cut {
            break;
        }
        match t {
            Token::Text(s) => {
                if page.capture_style {
                    page.capture_style = false;
                    if page.hides.count() < MAX_RULES {
                        page.hides.add_stylesheet(clip(&s, 256 * 1024));
                    }
                } else {
                    page.text(&s);
                }
            }
            Token::Start { name, attrs, self_closing } => page.start(&name, &attrs, self_closing),
            Token::End(name) => {
                page.capture_style = false;
                page.end(&name)
            }
        }
    }
    page.finish()
}

/// Plain text as a page: one preformatted block.
pub fn render_text(text: &str, base: Url) -> String {
    let mut page = Page::new(base);
    page.stack.push(Open { name: String::from("pre"), hidden: false, counter: 0, ordered: false });
    page.text(text);
    page.finish()
}
