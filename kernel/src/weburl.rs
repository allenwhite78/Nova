//! Web addresses for Darwood (ADR-0028): parsing and resolving `http` and `https` URLs.
//! no_std + alloc and free of NOVA calls, so the same file builds in the kernel (the address
//! bar, links handed back by the engine), in the sandboxed `darwood-engine` cell and in
//! `tools/webcheck`. Everything here treats its input as hostile: bounded, ASCII only on the
//! wire, no credentials, no other schemes.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const MAX_URL: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    /// Lowercase name or dotted IPv4 address.
    pub host: String,
    pub port: u16,
    /// Path and query, starting with '/', percent-encoded, no fragment.
    pub target: String,
}

impl Url {
    pub fn scheme(&self) -> &'static str {
        if self.https {
            "https"
        } else {
            "http"
        }
    }
    fn default_port(&self) -> bool {
        self.port == if self.https { 443 } else { 80 }
    }
    /// The host as written in a URL, with the port when it isn't the default.
    pub fn authority(&self) -> String {
        if self.default_port() {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
    pub fn to_string(&self) -> String {
        format!("{}://{}{}", self.scheme(), self.authority(), self.target)
    }
    /// The path without its query.
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("/")
    }
    /// Is the host a dotted address in a private, loopback or link-local range? (Names are
    /// checked by the network service after they are resolved.)
    pub fn private_address(&self) -> bool {
        match dotted(&self.host) {
            Some(a) => !public(a),
            None => self.host == "localhost" || self.host.ends_with(".local"),
        }
    }
}

pub fn dotted(s: &str) -> Option<[u8; 4]> {
    let mut o = [0u8; 4];
    let mut parts = s.split('.');
    for b in o.iter_mut() {
        let p = parts.next()?;
        // No leading zeros: other software reads "010" as octal (8).
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|c| c.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        *b = p.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(o)
}

/// The same ranges the network service refuses for public-only connections.
pub fn public(a: [u8; 4]) -> bool {
    let x = u32::from_be_bytes(a);
    let within = |net: u32, bits: u32| x >> (32 - bits) == net >> (32 - bits);
    !(within(0x0000_0000, 8)
        || within(0x0A00_0000, 8)
        || within(0x6440_0000, 10)
        || within(0x7F00_0000, 8)
        || within(0xA9FE_0000, 16)
        || within(0xAC10_0000, 12)
        || within(0xC000_0000, 24)
        || within(0xC000_0200, 24)
        || within(0xC0A8_0000, 16)
        || within(0xC612_0000, 15)
        || within(0xC633_6400, 24)
        || within(0xCB00_7100, 24)
        || x >> 28 >= 14)
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('.')
        && !h.ends_with('.')
        && !h.contains("..")
        && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-'))
}

/// Percent-encode what may not appear raw in a path or query: controls, spaces, non-ASCII,
/// quotes and angle brackets. Existing escapes are kept.
pub fn encode_target(t: &str) -> String {
    let mut out = String::new();
    let b = t.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let keep = c > 0x20
            && c < 0x7F
            && !matches!(c, b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}')
            && (c != b'%'
                || (b.get(i + 1).is_some_and(|x| x.is_ascii_hexdigit())
                    && b.get(i + 2).is_some_and(|x| x.is_ascii_hexdigit())));
        if keep {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{:02X}", c));
        }
        i += 1;
    }
    out
}

/// Remove `.` and `..` segments (RFC 3986 5.2.4).
fn normalize_path(path: &str) -> String {
    let mut segs: Vec<&str> = Vec::new();
    let parts: Vec<&str> = path.split('/').collect();
    let n = parts.len();
    for (i, s) in parts.iter().enumerate().skip(1) {
        let last = i == n - 1;
        match *s {
            "." | "%2e" | "%2E" => {
                if last {
                    segs.push("");
                }
            }
            ".." | "%2e%2e" | "%2E%2E" | ".%2e" | "%2e." => {
                segs.pop();
                if last {
                    segs.push("");
                }
            }
            s => segs.push(s),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segs.join("/"));
    out
}

/// Parse an absolute http(s) URL. Owner-typed text without a scheme gets `https://`.
pub fn parse(s: &str) -> Result<Url, &'static str> {
    let s = s.trim_matches(|c: char| c.is_ascii_whitespace() || c.is_control());
    if s.is_empty() {
        return Err("empty address");
    }
    if s.len() > MAX_URL {
        return Err("address too long");
    }
    let lower: String = s.chars().take(8).collect::<String>().to_ascii_lowercase();
    let (https, rest) = if lower.starts_with("https://") {
        (true, &s[8..])
    } else if lower.starts_with("http://") {
        (false, &s[7..])
    } else {
        return Err("only http and https addresses");
    };
    let rest = rest.split('#').next().unwrap_or("");
    let cut = rest.find(|c| c == '/' || c == '?').unwrap_or(rest.len());
    let (auth, tail) = rest.split_at(cut);
    if auth.contains('@') {
        return Err("addresses with a user name are not allowed");
    }
    let (host, port) = match auth.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() => {
            if p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err("bad port");
            }
            let n: u32 = p.parse().map_err(|_| "bad port")?;
            if n == 0 || n > 65535 {
                return Err("bad port");
            }
            (h, n as u16)
        }
        Some((h, _)) => (h, if https { 443 } else { 80 }),
        None => (auth, if https { 443 } else { 80 }),
    };
    let host = host.to_ascii_lowercase();
    if !valid_host(&host) {
        return Err("bad host name");
    }
    // Numbers that aren't four dotted parts (0x7f.1, 2130706433) are refused, not guessed.
    // A name's last label is never a number: anything that ends like one must be four dotted
    // decimal parts (0x7f.0.0.1, 0177.1, 2130706433 are refused, not guessed).
    let last = host.rsplit('.').next().unwrap_or("");
    let numeric = last.bytes().all(|b| b.is_ascii_digit())
        || (last.starts_with("0x") && last[2..].bytes().all(|b| b.is_ascii_hexdigit()));
    if numeric && dotted(&host).is_none() {
        return Err("bad address");
    }
    let tail = if tail.is_empty() {
        String::from("/")
    } else if tail.starts_with('?') {
        format!("/{}", tail)
    } else {
        tail.to_string()
    };
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail.as_str(), None),
    };
    let mut target = encode_target(&normalize_path(path));
    if let Some(q) = query {
        target.push('?');
        target.push_str(&encode_target(q));
    }
    if target.len() > MAX_URL {
        return Err("address too long");
    }
    Ok(Url {
        https,
        host,
        port,
        target,
    })
}

/// What the owner typed in the address bar: a full address, or a name like `example.com`.
pub fn from_typed(s: &str) -> Result<Url, &'static str> {
    let t = s.trim();
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        parse(t)
    } else if lower.contains("://") || lower.starts_with("javascript:") || lower.starts_with("data:") {
        Err("only http and https addresses")
    } else {
        parse(&format!("https://{}", t))
    }
}

/// Resolve a reference found in a page against the page's address. None for anything Darwood
/// doesn't follow (other schemes such as `javascript:` or `mailto:`, malformed addresses).
pub fn resolve(base: &Url, r: &str) -> Option<Url> {
    let r = r.trim_matches(|c: char| c.is_ascii_whitespace() || c.is_control());
    let r: String = r.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect();
    if r.len() > MAX_URL {
        return None;
    }
    let lower = r.chars().take(12).collect::<String>().to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return parse(&r).ok();
    }
    if r.starts_with("//") {
        return parse(&format!("{}:{}", base.scheme(), r)).ok();
    }
    // Any other scheme (letters then ':' before any '/', '?' or '#'): not followed.
    if let Some(i) = r.find(':') {
        let before = &r[..i];
        if !before.is_empty()
            && before.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
            && !before.contains(|c| c == '/' || c == '?' || c == '#')
        {
            return None;
        }
    }
    let r = r.split('#').next().unwrap_or("");
    let target = if r.is_empty() {
        base.target.clone()
    } else if r.starts_with('/') {
        r.to_string()
    } else if r.starts_with('?') {
        format!("{}{}", base.path(), r)
    } else {
        let p = base.path();
        let dir = &p[..p.rfind('/').map_or(0, |i| i + 1)];
        format!("{}{}", if dir.is_empty() { "/" } else { dir }, r)
    };
    parse(&format!("{}://{}{}", base.scheme(), base.authority(), target)).ok()
}

/// application/x-www-form-urlencoded (form fields).
pub fn form_encode(fields: &[(String, String)]) -> String {
    let enc = |s: &str| {
        let mut o = String::new();
        for &b in s.as_bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => o.push(b as char),
                b' ' => o.push('+'),
                _ => o.push_str(&format!("%{:02X}", b)),
            }
        }
        o
    };
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}
