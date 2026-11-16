//! A small, strict-enough XML tokenizer for Office documents. It never expands custom
//! entities or reads DTDs (no "billion laughs", no external entities): only the five
//! predefined entities and numeric character references.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, PartialEq)]
pub enum Tok<'a> {
    /// (name without prefix, attributes, self-closing)
    Open(&'a str, Vec<(&'a str, String)>, bool),
    Close(&'a str),
    Text(String),
}

fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

pub fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return String::from(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest[..rest.len().min(12)].find(';') else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let c = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
            _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match c {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn tokens(s: &str, max: usize) -> Vec<Tok<'_>> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && out.len() < max {
        if b[i] != b'<' {
            let j = s[i..].find('<').map_or(s.len(), |k| i + k);
            out.push(Tok::Text(unescape(&s[i..j])));
            i = j;
            continue;
        }
        if s[i..].starts_with("<![CDATA[") {
            let j = s[i..].find("]]>").map_or(s.len(), |k| i + k);
            out.push(Tok::Text(String::from(&s[i + 9..j.max(i + 9)])));
            i = j + 3;
            continue;
        }
        if s[i..].starts_with("<!--") {
            i = s[i..].find("-->").map_or(s.len(), |k| i + k + 3);
            continue;
        }
        if s[i..].starts_with("<?") || s[i..].starts_with("<!") {
            i = s[i..].find('>').map_or(s.len(), |k| i + k + 1);
            continue;
        }
        let Some(k) = s[i..].find('>') else { break };
        let tag = &s[i + 1..i + k];
        i += k + 1;
        if let Some(name) = tag.strip_prefix('/') {
            out.push(Tok::Close(local(name.trim())));
            continue;
        }
        let selfc = tag.ends_with('/');
        let tag = tag.trim_end_matches('/');
        let mut parts = tag.splitn(2, |c: char| c.is_whitespace());
        let name = local(parts.next().unwrap_or(""));
        let mut attrs = Vec::new();
        let mut rest = parts.next().unwrap_or("");
        while let Some(eq) = rest.find('=') {
            let key = rest[..eq].trim();
            let after = rest[eq + 1..].trim_start();
            let Some(q) = after.chars().next().filter(|c| *c == '"' || *c == '\'') else { break };
            let Some(end) = after[1..].find(q) else { break };
            attrs.push((key, unescape(&after[1..1 + end])));
            rest = &after[2 + end..];
        }
        out.push(Tok::Open(name, attrs, selfc));
    }
    out
}

/// An attribute by name. Names keep their prefix ("r:id"); a key without a prefix also
/// matches an unprefixed attribute only.
pub fn attr<'a>(attrs: &'a [(&str, String)], key: &str) -> Option<&'a str> {
    attrs.iter().find(|(k, _)| *k == key).map(|(_, v)| v.as_str())
}

/// The relationship id attribute ("r:id" whatever the prefix is called).
pub fn rel_id<'a>(attrs: &'a [(&str, String)]) -> Option<&'a str> {
    attrs.iter().find(|(k, _)| k.ends_with(":id")).map(|(_, v)| v.as_str())
}
