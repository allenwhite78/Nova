//! Darwood's engine (ADR-0028): a raw HTTP response in, a page out. Pure (no system calls),
//! so the same code runs in the sandboxed `darwood-engine` cell and in `tools/webcheck`.
//!
//! Input: "<mode> <url>\n" + the response exactly as darwood-net received it.
//!   mode `page`: the page format (see html.rs), or for a redirect "DARWOOD\t1\nREDIRECT\t<url>",
//!                for a picture "DARWOOD\t1\nIMAGE\t<media type>", for anything else
//!                "DARWOOD\t1\nFILE\t<media type>\t<bytes>".
//!   mode `body`: "BODY\t<status>\t<media type>\n" + the decoded body (pictures, for the
//!                file viewer).
//! Errors: "ERR\t<message>".

use super::{html, http, weburl};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_BODY_OUT: usize = (1 << 20) - 256;

pub fn run(input: &[u8]) -> Vec<u8> {
    match run_inner(input) {
        Ok(v) => v,
        Err(e) => format!("ERR\t{}", e).into_bytes(),
    }
}

fn run_inner(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let nl = input.iter().take(weburl::MAX_URL + 16).position(|&b| b == b'\n').ok_or("bad request")?;
    let head = core::str::from_utf8(&input[..nl]).map_err(|_| "bad request")?;
    let (mode, url) = head.split_once(' ').ok_or("bad request")?;
    let base = weburl::parse(url)?;
    let raw = &input[nl + 1..];
    let r = http::parse(raw)?;
    if mode == "body" {
        let mut out = format!("BODY\t{}\t{}\n", r.status, html::clean(&r.media_type())).into_bytes();
        if r.body.len() > MAX_BODY_OUT - out.len() {
            return Err("picture too large");
        }
        out.extend_from_slice(&r.body);
        return Ok(out);
    }
    if mode != "page" {
        return Err("bad request");
    }
    let mut status = String::new();
    if r.status != 200 {
        status = format!("STATUS\t{}\t{}\n", r.status, html::clean(&r.reason));
    }
    if (300..400).contains(&r.status) && r.status != 304 {
        let loc = r.header("location").ok_or("redirect without an address")?;
        let to = weburl::resolve(&base, loc).ok_or("redirect to an address Darwood doesn't follow")?;
        return Ok(format!("DARWOOD\t1\nURL\t{}\n{}REDIRECT\t{}\n", html::clean(&base.to_string()), status, html::clean(&to.to_string())).into_bytes());
    }
    let mt = r.media_type();
    let sniff_html = mt.is_empty() && {
        let start: Vec<u8> = r.body.iter().take(512).map(|b| b.to_ascii_lowercase()).collect();
        start.windows(5).any(|w| w == b"<html") || start.windows(9).any(|w| w == b"<!doctype")
    };
    let mut out = if mt == "text/html" || mt == "application/xhtml+xml" || sniff_html {
        let text = html::to_text(&r.body, r.charset().as_deref());
        html::render(&text, base)
    } else if mt.starts_with("text/") || mt == "application/json" || mt == "application/xml" || (mt.is_empty() && looks_textual(&r.body)) {
        let text = html::to_text(&r.body, r.charset().as_deref());
        html::render_text(&text, base)
    } else if mt.starts_with("image/") {
        format!("DARWOOD\t1\nURL\t{}\nIMAGE\t{}\n", html::clean(&base.to_string()), html::clean(&mt))
    } else {
        format!("DARWOOD\t1\nURL\t{}\nFILE\t{}\t{}\n", html::clean(&base.to_string()), html::clean(if mt.is_empty() { "unknown" } else { &mt }), r.body.len())
    };
    if !status.is_empty() {
        // After the first line.
        let at = out.find('\n').map_or(out.len(), |i| i + 1);
        out.insert_str(at, &status);
    }
    if r.truncated {
        out.push_str("CUT\n");
    }
    Ok(out.into_bytes())
}

fn looks_textual(b: &[u8]) -> bool {
    let s = &b[..b.len().min(1024)];
    !s.is_empty() && core::str::from_utf8(s).is_ok() && !s.contains(&0)
}
