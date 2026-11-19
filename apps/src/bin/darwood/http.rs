//! HTTP/1.x responses, as darwood-net received them from the server: hostile bytes. Parses
//! the status line and headers (bounded), undoes chunked transfer coding and gzip/deflate
//! content coding (with a hard output limit), and returns the body.

use super::inflate;
use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_HEAD: usize = 64 * 1024;
pub const MAX_HEADERS: usize = 128;
pub const MAX_BODY: usize = 8 << 20;

pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The body ended before its stated length (the connection was cut).
    pub truncated: bool,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    /// The media type, lowercase, without parameters ("text/html").
    pub fn media_type(&self) -> String {
        let ct = self.header("content-type").unwrap_or("");
        String::from(ct.split(';').next().unwrap_or("").trim()).to_ascii_lowercase()
    }
    pub fn charset(&self) -> Option<String> {
        let ct = self.header("content-type")?;
        for p in ct.split(';').skip(1) {
            if let Some((k, v)) = p.split_once('=') {
                if k.trim().eq_ignore_ascii_case("charset") {
                    return Some(String::from(v.trim().trim_matches('"')).to_ascii_lowercase());
                }
            }
        }
        None
    }
}

fn find(h: &[u8], pat: &[u8]) -> Option<usize> {
    h.windows(pat.len()).position(|w| w == pat)
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| if c < 0x20 || c == 0x7F { ' ' } else { c as char }).collect()
}

pub fn parse(raw: &[u8]) -> Result<Response, &'static str> {
    if !raw.starts_with(b"HTTP/1.") {
        return Err("not an HTTP response");
    }
    let search = &raw[..raw.len().min(MAX_HEAD)];
    let (head_end, body_at) = match find(search, b"\r\n\r\n") {
        Some(i) => (i, i + 4),
        None => match find(search, b"\n\n") {
            Some(i) => (i, i + 2),
            None if raw.len() <= MAX_HEAD => (raw.len(), raw.len()),
            None => return Err("response headers too large"),
        },
    };
    let head = &raw[..head_end];
    let mut lines = head.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status_line = lines.next().ok_or("no status line")?;
    let mut parts = status_line.splitn(3, |&b| b == b' ');
    let _version = parts.next();
    let code = parts.next().ok_or("no status code")?;
    if code.len() != 3 || !code.iter().all(|b| b.is_ascii_digit()) {
        return Err("bad status code");
    }
    let status = (code[0] - b'0') as u16 * 100 + (code[1] - b'0') as u16 * 10 + (code[2] - b'0') as u16;
    if !(100..=599).contains(&status) {
        return Err("bad status code");
    }
    let reason = latin1(&parts.next().unwrap_or(b"")[..]);
    let mut headers: Vec<(String, String)> = Vec::new();
    for l in lines {
        if headers.len() >= MAX_HEADERS {
            return Err("too many headers");
        }
        if l.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            continue; // obsolete line folding: ignored
        }
        let Some(i) = l.iter().position(|&b| b == b':') else {
            continue;
        };
        let k = latin1(&l[..i]);
        if k.is_empty() || k.contains(' ') {
            continue;
        }
        headers.push((k, String::from(latin1(&l[i + 1..]).trim())));
    }
    let mut r = Response {
        status,
        reason: String::from(reason.trim()),
        headers,
        body: Vec::new(),
        truncated: false,
    };
    let rest = &raw[body_at.min(raw.len())..];
    let chunked = r
        .header("transfer-encoding")
        .is_some_and(|t| t.to_ascii_lowercase().contains("chunked"));
    let mut body = if chunked {
        let (b, cut) = dechunk(rest);
        r.truncated = cut;
        b
    } else {
        let len = r.header("content-length").and_then(|v| v.trim().parse::<usize>().ok());
        match len {
            Some(n) if n < rest.len() => rest[..n].to_vec(),
            Some(n) => {
                r.truncated = n > rest.len();
                rest.to_vec()
            }
            None => rest.to_vec(),
        }
    };
    let coding = r.header("content-encoding").map(|v| v.trim().to_ascii_lowercase());
    match coding.as_deref() {
        None | Some("") | Some("identity") => {}
        Some("gzip") | Some("x-gzip") => body = gunzip(&body)?,
        Some("deflate") => {
            body = match inflate::zlib(&body, MAX_BODY) {
                Ok(b) => b,
                Err(_) => inflate::inflate_lenient(&body, MAX_BODY),
            }
        }
        Some(_) => return Err("unsupported content encoding"),
    }
    body.truncate(MAX_BODY);
    r.body = body;
    Ok(r)
}

/// Chunked transfer coding. Returns the data and whether it ended early.
fn dechunk(mut d: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    loop {
        let Some(nl) = d.iter().take(1024).position(|&b| b == b'\n') else {
            return (out, true);
        };
        let line = &d[..nl];
        let hex: Vec<u8> = line
            .iter()
            .copied()
            .take_while(|b| b.is_ascii_hexdigit())
            .collect();
        if hex.is_empty() || hex.len() > 8 {
            return (out, true);
        }
        let mut n: usize = 0;
        for h in hex {
            n = n * 16 + (h as char).to_digit(16).unwrap_or(0) as usize;
        }
        d = &d[nl + 1..];
        if n == 0 {
            return (out, false);
        }
        if n > d.len() {
            out.extend_from_slice(d);
            return (out, true);
        }
        if out.len() + n > MAX_BODY {
            return (out, true);
        }
        out.extend_from_slice(&d[..n]);
        d = &d[n..];
        if d.starts_with(b"\r\n") {
            d = &d[2..];
        } else if d.starts_with(b"\n") {
            d = &d[1..];
        }
    }
}

/// gzip (RFC 1952): the header, then raw deflate. A cut-off stream keeps what was decoded.
pub fn gunzip(d: &[u8]) -> Result<Vec<u8>, &'static str> {
    if d.len() < 18 || d[0] != 0x1F || d[1] != 0x8B || d[2] != 8 {
        return Err("bad gzip data");
    }
    let flags = d[3];
    let mut i = 10;
    if flags & 4 != 0 {
        let x = *d.get(i).ok_or("bad gzip data")? as usize | (*d.get(i + 1).ok_or("bad gzip data")? as usize) << 8;
        i += 2 + x;
    }
    for bit in [8u8, 16] {
        if flags & bit != 0 {
            while *d.get(i).ok_or("bad gzip data")? != 0 {
                i += 1;
            }
            i += 1;
        }
    }
    if flags & 2 != 0 {
        i += 2;
    }
    if i >= d.len() {
        return Err("bad gzip data");
    }
    Ok(inflate::inflate_lenient(&d[i..], MAX_BODY))
}
