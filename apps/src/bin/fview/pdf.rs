//! Text from PDF documents: the object structure (xref tables and streams, object streams,
//! and a rebuild by scanning when the index is damaged), Flate/ASCIIHex/ASCII85/LZW
//! streams, the page tree, and a text interpreter for page content (text matrices, TJ
//! spacing, form XObjects) with font decoding through ToUnicode maps, standard encodings
//! and glyph names. Encrypted PDFs are refused (not yet supported). Every structure is
//! bounded: object counts, recursion depth, stream sizes, operator counts.

use super::inflate::{zlib, R};
use super::fmath::F64Ext;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

#[derive(Clone, Debug)]
#[allow(dead_code)] // Bool's value and a stream's raw length are parsed but unused so far
pub enum Obj {
    Null,
    Bool(bool),
    Num(f64),
    Name(Vec<u8>),
    Str(Vec<u8>),
    Arr(Vec<Obj>),
    Dict(Vec<(Vec<u8>, Obj)>),
    Ref(u32),
    Stream(Vec<(Vec<u8>, Obj)>, usize, usize), // dict, data start, data length (raw)
    Op(Vec<u8>),
}

impl Obj {
    fn get(&self, k: &[u8]) -> Option<&Obj> {
        match self {
            Obj::Dict(d) | Obj::Stream(d, _, _) => d.iter().find(|(n, _)| n == k).map(|(_, v)| v),
            _ => None,
        }
    }
    fn num(&self) -> Option<f64> {
        match self {
            Obj::Num(n) => Some(*n),
            _ => None,
        }
    }
    fn name(&self) -> Option<&[u8]> {
        match self {
            Obj::Name(n) => Some(n),
            _ => None,
        }
    }
}

const MAX_DEPTH: usize = 64;
const MAX_STREAM: usize = 64 << 20;

fn ws(c: u8) -> bool {
    matches!(c, 0 | 9 | 10 | 12 | 13 | 32)
}
fn delim(c: u8) -> bool {
    matches!(c, b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%')
}

pub struct Lexer<'a> {
    pub d: &'a [u8],
    pub p: usize,
}

impl<'a> Lexer<'a> {
    fn skip(&mut self) {
        while self.p < self.d.len() {
            let c = self.d[self.p];
            if ws(c) {
                self.p += 1;
            } else if c == b'%' {
                while self.p < self.d.len() && !matches!(self.d[self.p], b'\r' | b'\n') {
                    self.p += 1;
                }
            } else {
                break;
            }
        }
    }

    fn word(&mut self) -> &'a [u8] {
        let s = self.p;
        while self.p < self.d.len() && !ws(self.d[self.p]) && !delim(self.d[self.p]) {
            self.p += 1;
        }
        &self.d[s..self.p]
    }

    /// One object (or operator). `refs`: recognise "N G R".
    pub fn obj(&mut self, depth: usize) -> R<Obj> {
        if depth > MAX_DEPTH {
            return Err("PDF nested too deeply");
        }
        self.skip();
        let Some(&c) = self.d.get(self.p) else { return Err("PDF ends early") };
        match c {
            b'/' => {
                self.p += 1;
                let w = self.word();
                let mut n = Vec::with_capacity(w.len());
                let mut i = 0;
                while i < w.len() {
                    if w[i] == b'#' && i + 2 < w.len() + 0 && i + 2 <= w.len() - 1 {
                        if let Ok(v) = u8::from_str_radix(core::str::from_utf8(&w[i + 1..i + 3]).unwrap_or("zz"), 16) {
                            n.push(v);
                            i += 3;
                            continue;
                        }
                    }
                    n.push(w[i]);
                    i += 1;
                }
                Ok(Obj::Name(n))
            }
            b'(' => {
                self.p += 1;
                let mut s = Vec::new();
                let mut level = 1;
                while self.p < self.d.len() {
                    let c = self.d[self.p];
                    self.p += 1;
                    match c {
                        b'\\' => {
                            let Some(&e) = self.d.get(self.p) else { break };
                            self.p += 1;
                            match e {
                                b'n' => s.push(b'\n'),
                                b'r' => s.push(b'\r'),
                                b't' => s.push(b'\t'),
                                b'b' => s.push(8),
                                b'f' => s.push(12),
                                b'\r' => {
                                    if self.d.get(self.p) == Some(&b'\n') {
                                        self.p += 1;
                                    }
                                }
                                b'\n' => {}
                                b'0'..=b'7' => {
                                    let mut v = (e - b'0') as u32;
                                    for _ in 0..2 {
                                        match self.d.get(self.p) {
                                            Some(&o @ b'0'..=b'7') => {
                                                v = v * 8 + (o - b'0') as u32;
                                                self.p += 1;
                                            }
                                            _ => break,
                                        }
                                    }
                                    s.push(v as u8);
                                }
                                other => s.push(other),
                            }
                        }
                        b'(' => {
                            level += 1;
                            s.push(c);
                        }
                        b')' => {
                            level -= 1;
                            if level == 0 {
                                break;
                            }
                            s.push(c);
                        }
                        _ => s.push(c),
                    }
                }
                Ok(Obj::Str(s))
            }
            b'<' if self.d.get(self.p + 1) == Some(&b'<') => {
                self.p += 2;
                let mut d = Vec::new();
                loop {
                    self.skip();
                    if self.d.get(self.p..self.p + 2) == Some(b">>") {
                        self.p += 2;
                        break;
                    }
                    if self.p >= self.d.len() {
                        break;
                    }
                    let k = match self.obj(depth + 1)? {
                        Obj::Name(n) => n,
                        _ => continue, // tolerate junk keys
                    };
                    let v = self.obj(depth + 1)?;
                    if d.len() < 4096 {
                        d.push((k, v));
                    }
                }
                // A stream?
                let save = self.p;
                self.skip();
                if self.d.get(self.p..self.p + 6) == Some(b"stream") {
                    self.p += 6;
                    if self.d.get(self.p) == Some(&b'\r') {
                        self.p += 1;
                    }
                    if self.d.get(self.p) == Some(&b'\n') {
                        self.p += 1;
                    }
                    return Ok(Obj::Stream(d, self.p, 0));
                }
                self.p = save;
                Ok(Obj::Dict(d))
            }
            b'<' => {
                self.p += 1;
                let mut s = Vec::new();
                let mut hi: Option<u8> = None;
                while self.p < self.d.len() && self.d[self.p] != b'>' {
                    let c = self.d[self.p];
                    self.p += 1;
                    let v = match c {
                        b'0'..=b'9' => c - b'0',
                        b'a'..=b'f' => c - b'a' + 10,
                        b'A'..=b'F' => c - b'A' + 10,
                        _ => continue,
                    };
                    match hi.take() {
                        None => hi = Some(v),
                        Some(h) => s.push(h << 4 | v),
                    }
                }
                if let Some(h) = hi {
                    s.push(h << 4);
                }
                self.p += 1;
                Ok(Obj::Str(s))
            }
            b'[' => {
                self.p += 1;
                let mut a = Vec::new();
                loop {
                    self.skip();
                    match self.d.get(self.p) {
                        None => break,
                        Some(b']') => {
                            self.p += 1;
                            break;
                        }
                        _ => {}
                    }
                    let o = self.obj(depth + 1)?;
                    if a.len() < 1_000_000 {
                        a.push(o);
                    }
                }
                Ok(Obj::Arr(a))
            }
            b']' | b'>' | b')' | b'{' | b'}' => {
                self.p += 1;
                Ok(Obj::Op(vec![c]))
            }
            _ => {
                let w = self.word();
                if w.is_empty() {
                    self.p += 1;
                    return Ok(Obj::Op(vec![c]));
                }
                if let Some(n) = parse_num(w) {
                    // "N G R" reference?
                    if !w.contains(&b'.') && n >= 0.0 {
                        let save = self.p;
                        self.skip();
                        let w2 = self.word();
                        if !w2.is_empty() && w2.iter().all(|c| c.is_ascii_digit()) {
                            self.skip();
                            if self.d.get(self.p) == Some(&b'R') && self.d.get(self.p + 1).map_or(true, |&c| ws(c) || delim(c)) {
                                self.p += 1;
                                return Ok(Obj::Ref(n as u32));
                            }
                        }
                        self.p = save;
                    }
                    return Ok(Obj::Num(n));
                }
                Ok(match w {
                    b"true" => Obj::Bool(true),
                    b"false" => Obj::Bool(false),
                    b"null" => Obj::Null,
                    _ => Obj::Op(w.to_vec()),
                })
            }
        }
    }
}

fn parse_num(w: &[u8]) -> Option<f64> {
    let s = core::str::from_utf8(w).ok()?;
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'+')) || !s.bytes().any(|c| c.is_ascii_digit()) {
        return None;
    }
    let s = s.trim_start_matches('+');
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r.trim_start_matches('-')),
        None => (false, s),
    };
    let mut v = 0f64;
    let mut frac = 0f64;
    let mut scale = 1f64;
    let mut dot = false;
    for c in s.bytes() {
        match c {
            b'.' if !dot => dot = true,
            b'0'..=b'9' => {
                if dot {
                    scale /= 10.0;
                    frac += (c - b'0') as f64 * scale;
                } else {
                    v = v * 10.0 + (c - b'0') as f64;
                }
            }
            _ => {}
        }
    }
    let v = v + frac;
    Some(if neg { -v } else { v })
}

enum Loc {
    At(usize),
    InStream(u32, usize),
}

pub struct Doc<'a> {
    d: &'a [u8],
    xref: BTreeMap<u32, Loc>,
    trailer: Obj,
    objstm: BTreeMap<u32, Vec<(u32, Obj)>>,
    budget: usize,
    /// Nested object loads (an object stream can be made to point into itself).
    depth: usize,
}

fn find_last(d: &[u8], pat: &[u8]) -> Option<usize> {
    (0..d.len().saturating_sub(pat.len() - 1)).rev().find(|&i| &d[i..i + pat.len()] == pat)
}

impl<'a> Doc<'a> {
    pub fn open(d: &'a [u8]) -> R<Doc<'a>> {
        let mut doc = Doc { d, xref: BTreeMap::new(), trailer: Obj::Null, objstm: BTreeMap::new(), budget: 2_000_000, depth: 0 };
        let ok = doc.read_xref_chain().is_ok() && doc.trailer.get(b"Root").is_some();
        if !ok || doc.xref.is_empty() {
            doc.rebuild()?;
        }
        if doc.trailer.get(b"Encrypt").is_some() {
            return Err("this PDF is encrypted (not supported yet)");
        }
        Ok(doc)
    }

    fn read_xref_chain(&mut self) -> R<()> {
        let sx = find_last(&self.d[self.d.len().saturating_sub(2048)..], b"startxref").ok_or("no startxref")? + self.d.len().saturating_sub(2048);
        let mut lx = Lexer { d: self.d, p: sx + 9 };
        let mut at = match lx.obj(0)? {
            Obj::Num(n) => n as usize,
            _ => return Err("bad startxref"),
        };
        let mut seen = Vec::new();
        let mut first_trailer = true;
        while at < self.d.len() && !seen.contains(&at) && seen.len() < 64 {
            seen.push(at);
            let mut lx = Lexer { d: self.d, p: at };
            lx.skip();
            let trailer;
            if self.d[lx.p..].starts_with(b"xref") {
                lx.p += 4;
                loop {
                    lx.skip();
                    if self.d[lx.p..].starts_with(b"trailer") {
                        lx.p += 7;
                        break;
                    }
                    let (Obj::Num(start), Obj::Num(count)) = (lx.obj(0)?, lx.obj(0)?) else { return Err("bad xref") };
                    for i in 0..(count as usize).min(10_000_000) {
                        lx.skip();
                        let e = self.d.get(lx.p..lx.p + 18).ok_or("bad xref")?;
                        let off = core::str::from_utf8(&e[0..10]).ok().and_then(|s| s.trim().parse::<usize>().ok()).unwrap_or(0);
                        let kind = e[17];
                        let num = start as u32 + i as u32;
                        if kind == b'n' && off > 0 {
                            self.xref.entry(num).or_insert(Loc::At(off));
                        }
                        lx.p += 18;
                        while lx.p < self.d.len() && matches!(self.d[lx.p], b'\r' | b'\n' | b' ') {
                            lx.p += 1;
                        }
                    }
                }
                trailer = lx.obj(0)?;
                if let Some(Obj::Num(xs)) = trailer.get(b"XRefStm") {
                    let _ = self.xref_stream(*xs as usize);
                }
            } else {
                trailer = self.xref_stream(at)?;
            }
            let prev = trailer.get(b"Prev").and_then(|p| p.num());
            if first_trailer {
                self.trailer = trailer;
                first_trailer = false;
            }
            match prev {
                Some(p) => at = p as usize,
                None => break,
            }
        }
        Ok(())
    }

    fn xref_stream(&mut self, at: usize) -> R<Obj> {
        let mut lx = Lexer { d: self.d, p: at };
        lx.obj(0)?;
        lx.obj(0)?;
        lx.skip();
        lx.word(); // "obj"
        let s = lx.obj(0)?;
        let data = self.stream_data(&s)?;
        let w: Vec<usize> = match s.get(b"W") {
            Some(Obj::Arr(a)) => a.iter().map(|x| x.num().unwrap_or(0.0) as usize).collect(),
            _ => return Err("bad xref stream"),
        };
        if w.len() != 3 || w.iter().any(|&x| x > 8) {
            return Err("bad xref stream");
        }
        let size = s.get(b"Size").and_then(|x| x.num()).unwrap_or(0.0) as usize;
        let index: Vec<usize> = match s.get(b"Index") {
            Some(Obj::Arr(a)) => a.iter().map(|x| x.num().unwrap_or(0.0) as usize).collect(),
            _ => vec![0, size],
        };
        let row = w[0] + w[1] + w[2];
        if row == 0 {
            return Err("bad xref stream");
        }
        let mut pos = 0;
        let field = |b: &[u8], n: usize| b.iter().take(n).fold(0usize, |a, &x| a << 8 | x as usize);
        for pair in index.chunks(2) {
            if pair.len() < 2 {
                break;
            }
            for i in 0..pair[1].min(10_000_000) {
                let Some(e) = data.get(pos..pos + row) else { break };
                pos += row;
                let t = if w[0] == 0 { 1 } else { field(e, w[0]) };
                let f2 = field(&e[w[0]..], w[1]);
                let f3 = field(&e[w[0] + w[1]..], w[2]);
                let num = (pair[0] + i) as u32;
                match t {
                    1 => {
                        self.xref.entry(num).or_insert(Loc::At(f2));
                    }
                    2 => {
                        self.xref.entry(num).or_insert(Loc::InStream(f2 as u32, f3));
                    }
                    _ => {}
                }
            }
        }
        Ok(Obj::Dict(match s {
            Obj::Stream(d, _, _) => d,
            _ => Vec::new(),
        }))
    }

    /// Rebuild the index by finding every "N G obj" in the file (damaged or missing xref).
    fn rebuild(&mut self) -> R<()> {
        self.xref.clear();
        let d = self.d;
        let mut i = 0;
        while i + 3 < d.len() {
            if &d[i..i + 3] == b"obj" && (i == 0 || ws(d[i - 1])) {
                // Walk back over "N G ".
                let mut j = i;
                let mut nums = 0;
                let mut start = i;
                while j > 0 && nums < 2 {
                    while j > 0 && ws(d[j - 1]) {
                        j -= 1;
                    }
                    let e = j;
                    while j > 0 && d[j - 1].is_ascii_digit() {
                        j -= 1;
                    }
                    if j == e {
                        break;
                    }
                    nums += 1;
                    start = j;
                }
                if nums == 2 {
                    let mut lx = Lexer { d, p: start };
                    if let Ok(Obj::Num(n)) = lx.obj(0) {
                        self.xref.insert(n as u32, Loc::At(start));
                    }
                }
            }
            if &d[i..(i + 7).min(d.len())] == b"trailer" {
                let mut lx = Lexer { d, p: i + 7 };
                if let Ok(t) = lx.obj(0) {
                    if t.get(b"Root").is_some() {
                        self.trailer = t;
                    }
                }
            }
            i += 1;
        }
        if self.trailer.get(b"Root").is_none() {
            // Find a catalog ourselves (e.g. xref-stream PDFs with a damaged index).
            let keys: Vec<u32> = self.xref.keys().copied().collect();
            for k in keys {
                if let Ok(o) = self.load(k) {
                    if o.get(b"Type").and_then(|t| t.name()) == Some(b"Catalog") {
                        self.trailer = Obj::Dict(vec![(b"Root".to_vec(), Obj::Ref(k))]);
                        break;
                    }
                    if o.get(b"Type").and_then(|t| t.name()) == Some(b"XRef") {
                        if let Some(r) = o.get(b"Root") {
                            self.trailer = Obj::Dict(vec![(b"Root".to_vec(), r.clone())]);
                        }
                        if let Some(e) = o.get(b"Encrypt") {
                            if let Obj::Dict(t) = &mut self.trailer {
                                t.push((b"Encrypt".to_vec(), e.clone()));
                            }
                        }
                    }
                }
            }
        }
        if self.trailer.get(b"Root").is_none() {
            return Err("not a readable PDF");
        }
        Ok(())
    }

    fn load(&mut self, num: u32) -> R<Obj> {
        if self.budget == 0 {
            return Err("PDF too complex");
        }
        if self.depth > 16 {
            return Err("PDF objects refer to each other in a loop");
        }
        self.budget -= 1;
        self.depth += 1;
        let r = self.load_inner(num);
        self.depth -= 1;
        r
    }

    fn load_inner(&mut self, num: u32) -> R<Obj> {
        match self.xref.get(&num) {
            Some(Loc::At(at)) => {
                let mut lx = Lexer { d: self.d, p: *at };
                lx.obj(0)?;
                lx.obj(0)?;
                lx.skip();
                if lx.word() != b"obj" {
                    return Err("bad PDF object");
                }
                lx.obj(0)
            }
            Some(&Loc::InStream(sn, idx)) => {
                if !self.objstm.contains_key(&sn) {
                    let s = self.load(sn)?;
                    let data = self.stream_data(&s)?;
                    let n = s.get(b"N").and_then(|x| x.num()).unwrap_or(0.0) as usize;
                    let first = s.get(b"First").and_then(|x| x.num()).unwrap_or(0.0) as usize;
                    let mut lx = Lexer { d: &data, p: 0 };
                    let mut heads = Vec::new();
                    for _ in 0..n.min(100_000) {
                        let (Ok(Obj::Num(a)), Ok(Obj::Num(b))) = (lx.obj(0), lx.obj(0)) else { break };
                        heads.push((a as u32, b as usize));
                    }
                    let mut objs = Vec::new();
                    for (a, off) in heads {
                        let mut l2 = Lexer { d: &data, p: first + off };
                        objs.push((a, l2.obj(0).unwrap_or(Obj::Null)));
                    }
                    // Streams inside object streams aren't allowed; ranges refer to `data`.
                    self.objstm.insert(sn, objs);
                }
                let objs = &self.objstm[&sn];
                Ok(objs.get(idx).filter(|(n, _)| *n == num).or_else(|| objs.iter().find(|(n, _)| *n == num)).map(|(_, o)| o.clone()).unwrap_or(Obj::Null))
            }
            None => Ok(Obj::Null),
        }
    }

    pub fn resolve(&mut self, o: &Obj) -> R<Obj> {
        let mut o = o.clone();
        for _ in 0..16 {
            match o {
                Obj::Ref(n) => o = self.load(n)?,
                other => return Ok(other),
            }
        }
        Err("PDF reference loop")
    }

    fn rget(&mut self, o: &Obj, k: &[u8]) -> R<Obj> {
        match o.get(k) {
            Some(v) => self.resolve(&v.clone()),
            None => Ok(Obj::Null),
        }
    }

    pub fn stream_data(&mut self, s: &Obj) -> R<Vec<u8>> {
        let Obj::Stream(dict, start, _) = s else { return Err("not a stream") };
        let dobj = Obj::Dict(dict.clone());
        let len = match self.rget(&dobj, b"Length") {
            Ok(Obj::Num(n)) if n >= 0.0 && *start + n as usize <= self.d.len() && self.d[*start + n as usize..].iter().take(40).any(|_| true) => {
                let e = *start + n as usize;
                // Trust /Length only if "endstream" follows it.
                let tail = &self.d[e..(e + 32).min(self.d.len())];
                if tail.windows(9).any(|w| w == b"endstream") {
                    n as usize
                } else {
                    usize::MAX
                }
            }
            _ => usize::MAX,
        };
        let len = if len == usize::MAX {
            let rest = &self.d[(*start).min(self.d.len())..];
            let e = rest.windows(9).position(|w| w == b"endstream").unwrap_or(rest.len());
            let mut e = e;
            while e > 0 && matches!(rest[e - 1], b'\r' | b'\n') {
                e -= 1;
            }
            e
        } else {
            len
        };
        let raw = &self.d[(*start).min(self.d.len())..(*start + len).min(self.d.len())];
        let filters: Vec<Vec<u8>> = match self.rget(&dobj, b"Filter")? {
            Obj::Name(n) => vec![n],
            Obj::Arr(a) => a.iter().filter_map(|x| x.name().map(|n| n.to_vec())).collect(),
            _ => Vec::new(),
        };
        let parms: Vec<Obj> = match self.rget(&dobj, b"DecodeParms")? {
            Obj::Arr(a) => a,
            Obj::Null => Vec::new(),
            o => vec![o],
        };
        let mut data = raw.to_vec();
        for (i, f) in filters.iter().enumerate() {
            data = match f.as_slice() {
                b"FlateDecode" | b"Fl" => {
                    let out = match zlib(&data, MAX_STREAM) {
                        Ok(o) => o,
                        // Damaged or sync-flushed streams: keep what decodes (as viewers do).
                        Err(_) => super::inflate::inflate_lenient(data.get(2..).unwrap_or(&[]), MAX_STREAM),
                    };
                    let p = parms.get(i).cloned().unwrap_or(Obj::Null);
                    let p = self.resolve(&p)?;
                    predict(out, &p)?
                }
                b"ASCIIHexDecode" | b"AHx" => {
                    let mut l = Lexer { d: &[], p: 0 };
                    let mut s = vec![b'<'];
                    s.extend_from_slice(&data);
                    if !s.contains(&b'>') {
                        s.push(b'>');
                    }
                    l.d = &s;
                    match l.obj(0)? {
                        Obj::Str(v) => v,
                        _ => Vec::new(),
                    }
                }
                b"ASCII85Decode" | b"A85" => a85(&data),
                b"LZWDecode" | b"LZW" => lzw(&data),
                _ => return Err("unsupported PDF stream filter"),
            };
        }
        Ok(data)
    }
}

fn predict(data: Vec<u8>, p: &Obj) -> R<Vec<u8>> {
    let pred = p.get(b"Predictor").and_then(|x| x.num()).unwrap_or(1.0) as u32;
    if pred < 10 {
        return Ok(data);
    }
    let cols = p.get(b"Columns").and_then(|x| x.num()).unwrap_or(1.0) as usize;
    let colors = p.get(b"Colors").and_then(|x| x.num()).unwrap_or(1.0) as usize;
    let bpc = p.get(b"BitsPerComponent").and_then(|x| x.num()).unwrap_or(8.0) as usize;
    let bpp = (colors * bpc).div_ceil(8).max(1);
    let stride = (cols * colors * bpc).div_ceil(8);
    if stride == 0 || stride > 1 << 20 {
        return Err("bad PDF predictor");
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = vec![0u8; stride];
    for row in data.chunks(stride + 1) {
        if row.len() < stride + 1 {
            break;
        }
        let f = row[0];
        let mut cur = row[1..].to_vec();
        for i in 0..stride {
            let a = if i >= bpp { cur[i - bpp] as i16 } else { 0 };
            let b = prev[i] as i16;
            let c = if i >= bpp { prev[i - bpp] as i16 } else { 0 };
            let add = match f {
                1 => a,
                2 => b,
                3 => (a + b) / 2,
                4 => {
                    let pp = a + b - c;
                    let (pa, pb, pc) = ((pp - a).abs(), (pp - b).abs(), (pp - c).abs());
                    if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    }
                }
                _ => 0,
            };
            cur[i] = cur[i].wrapping_add(add as u8);
        }
        out.extend_from_slice(&cur);
        prev = cur;
    }
    Ok(out)
}

fn a85(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut group = [0u32; 5];
    let mut n = 0;
    for &c in d {
        match c {
            b'~' => break,
            b'z' if n == 0 => out.extend_from_slice(&[0, 0, 0, 0]),
            b'!'..=b'u' => {
                group[n] = (c - b'!') as u32;
                n += 1;
                if n == 5 {
                    let v = group.iter().fold(0u64, |a, &x| a * 85 + x as u64) as u32;
                    out.extend_from_slice(&v.to_be_bytes());
                    n = 0;
                }
            }
            _ => {}
        }
    }
    if n > 1 {
        for g in group.iter_mut().skip(n) {
            *g = 84;
        }
        let v = group.iter().fold(0u64, |a, &x| a * 85 + x as u64) as u32;
        out.extend_from_slice(&v.to_be_bytes()[..n - 1]);
    }
    out
}

/// PDF LZW (MSB-first codes, early change).
fn lzw(d: &[u8]) -> Vec<u8> {
    let mut dict: Vec<Vec<u8>> = (0..256).map(|i| vec![i as u8]).collect();
    dict.push(Vec::new());
    dict.push(Vec::new());
    let mut out = Vec::new();
    let (mut acc, mut nb, mut size) = (0u32, 0u32, 9u32);
    let mut prev: Option<Vec<u8>> = None;
    for &b in d {
        acc = acc << 8 | b as u32;
        nb += 8;
        while nb >= size {
            let code = ((acc >> (nb - size)) & ((1 << size) - 1)) as usize;
            nb -= size;
            if code == 256 {
                dict.truncate(258);
                size = 9;
                prev = None;
                continue;
            }
            if code == 257 || out.len() > MAX_STREAM {
                return out;
            }
            let entry = if code < dict.len() {
                dict[code].clone()
            } else if let Some(p) = &prev {
                let mut e = p.clone();
                e.push(p[0]);
                e
            } else {
                return out;
            };
            out.extend_from_slice(&entry);
            if let Some(mut p) = prev.take() {
                if dict.len() < 4096 {
                    p.push(entry[0]);
                    dict.push(p);
                }
            }
            if dict.len() + 1 >= (1 << size) && size < 12 {
                size += 1;
            }
            prev = Some(entry);
        }
    }
    out
}

// ---- fonts ----------------------------------------------------------------------------

struct Font {
    /// code -> text
    map: BTreeMap<u32, String>,
    two_byte: bool,
    widths: BTreeMap<u32, f64>,
    default_w: f64,
    /// Codes that are a space (for word spacing).
    has_unicode: bool,
}

const WIN_ANSI_HI: [u16; 32] = [
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
];

fn win_ansi(c: u8) -> char {
    match c {
        0x80..=0x9F => char::from_u32(WIN_ANSI_HI[(c - 0x80) as usize] as u32).unwrap_or('\u{FFFD}'),
        _ => c as char,
    }
}

const MAC_HI: &str = "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»… ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ";

fn mac_roman(c: u8) -> char {
    if c < 128 {
        c as char
    } else {
        MAC_HI.chars().nth((c - 128) as usize).unwrap_or('\u{FFFD}')
    }
}

/// Adobe StandardEncoding differs from Latin-1 mainly in quotes and a few symbols.
fn standard(c: u8) -> char {
    match c {
        0x27 => '’',
        0x60 => '‘',
        0xA1..=0xFF => match c {
            0xA1 => '¡',
            0xA2 => '¢',
            0xA3 => '£',
            0xA4 => '⁄',
            0xA5 => '¥',
            0xA6 => 'ƒ',
            0xA7 => '§',
            0xA8 => '¤',
            0xA9 => '\'',
            0xAA => '“',
            0xAB => '«',
            0xAC => '‹',
            0xAD => '›',
            0xAE => 'ﬁ',
            0xAF => 'ﬂ',
            0xB1 => '–',
            0xB2 => '†',
            0xB3 => '‡',
            0xB4 => '·',
            0xB6 => '¶',
            0xB7 => '•',
            0xB8 => '‚',
            0xB9 => '„',
            0xBA => '”',
            0xBB => '»',
            0xBC => '…',
            0xBD => '‰',
            0xBF => '¿',
            0xC1 => '`',
            0xC2 => '´',
            0xC3 => 'ˆ',
            0xC4 => '˜',
            0xC5 => '¯',
            0xC6 => '˘',
            0xC7 => '˙',
            0xC8 => '¨',
            0xCA => '˚',
            0xCB => '¸',
            0xCD => '˝',
            0xCE => '˛',
            0xCF => 'ˇ',
            0xD0 => '—',
            0xE1 => 'Æ',
            0xE3 => 'ª',
            0xE8 => 'Ł',
            0xE9 => 'Ø',
            0xEA => 'Œ',
            0xEB => 'º',
            0xF1 => 'æ',
            0xF5 => 'ı',
            0xF8 => 'ł',
            0xF9 => 'ø',
            0xFA => 'œ',
            0xFB => 'ß',
            _ => '\u{FFFD}',
        },
        _ => c as char,
    }
}

/// Glyph names to text: the Adobe Glyph List's common names, uniXXXX and uXXXXX.
fn glyph(name: &[u8]) -> Option<String> {
    let n = core::str::from_utf8(name).ok()?;
    let base = n.split('.').next().unwrap_or(n);
    if base.len() == 1 && base.as_bytes()[0].is_ascii_alphabetic() {
        return Some(String::from(base));
    }
    if let Some(h) = base.strip_prefix("uni") {
        if h.len() >= 4 && h.len() % 4 == 0 {
            let mut s = String::new();
            for i in (0..h.len()).step_by(4) {
                s.push(char::from_u32(u32::from_str_radix(&h[i..i + 4], 16).ok()?)?);
            }
            return Some(s);
        }
    }
    if let Some(h) = base.strip_prefix('u') {
        if (4..=6).contains(&h.len()) {
            if let Ok(v) = u32::from_str_radix(h, 16) {
                return char::from_u32(v).map(|c| String::from(c));
            }
        }
    }
    const NAMES: &[(&str, &str)] = &[
        ("space", " "), ("exclam", "!"), ("quotedbl", "\""), ("numbersign", "#"), ("dollar", "$"), ("percent", "%"), ("ampersand", "&"),
        ("quotesingle", "'"), ("quoteright", "’"), ("quoteleft", "‘"), ("parenleft", "("), ("parenright", ")"), ("asterisk", "*"), ("plus", "+"),
        ("comma", ","), ("hyphen", "-"), ("minus", "−"), ("period", "."), ("slash", "/"), ("zero", "0"), ("one", "1"), ("two", "2"),
        ("three", "3"), ("four", "4"), ("five", "5"), ("six", "6"), ("seven", "7"), ("eight", "8"), ("nine", "9"), ("colon", ":"),
        ("semicolon", ";"), ("less", "<"), ("equal", "="), ("greater", ">"), ("question", "?"), ("at", "@"), ("bracketleft", "["),
        ("backslash", "\\"), ("bracketright", "]"), ("asciicircum", "^"), ("underscore", "_"), ("grave", "`"), ("braceleft", "{"),
        ("bar", "|"), ("braceright", "}"), ("asciitilde", "~"), ("bullet", "•"), ("endash", "–"), ("emdash", "—"), ("ellipsis", "…"),
        ("quotedblleft", "“"), ("quotedblright", "”"), ("quotesinglbase", "‚"), ("quotedblbase", "„"), ("fi", "fi"), ("fl", "fl"),
        ("ff", "ff"), ("ffi", "ffi"), ("ffl", "ffl"), ("dagger", "†"), ("daggerdbl", "‡"), ("degree", "°"), ("copyright", "©"),
        ("registered", "®"), ("trademark", "™"), ("section", "§"), ("paragraph", "¶"), ("periodcentered", "·"), ("Euro", "€"),
        ("sterling", "£"), ("yen", "¥"), ("cent", "¢"), ("multiply", "×"), ("divide", "÷"), ("plusminus", "±"), ("guillemotleft", "«"),
        ("guillemotright", "»"), ("guilsinglleft", "‹"), ("guilsinglright", "›"), ("exclamdown", "¡"), ("questiondown", "¿"),
        ("germandbls", "ß"), ("ae", "æ"), ("AE", "Æ"), ("oe", "œ"), ("OE", "Œ"), ("oslash", "ø"), ("Oslash", "Ø"), ("dotlessi", "ı"),
        ("lslash", "ł"), ("Lslash", "Ł"), ("nbspace", "\u{a0}"), ("onehalf", "½"), ("onequarter", "¼"), ("threequarters", "¾"),
        ("periodcentered", "·"), ("florin", "ƒ"), ("perthousand", "‰"), ("fraction", "⁄"), ("circumflex", "ˆ"),
        ("tilde", "˜"), ("dieresis", "¨"), ("acute", "´"), ("cedilla", "¸"), ("macron", "¯"), ("ring", "˚"), ("caron", "ˇ"),
        ("ordfeminine", "ª"), ("ordmasculine", "º"), ("logicalnot", "¬"), ("brokenbar", "¦"), ("currency", "¤"), ("eth", "ð"),
        ("Eth", "Ð"), ("thorn", "þ"), ("Thorn", "Þ"), ("twosuperior", "²"), ("threesuperior", "³"), ("onesuperior", "¹"),
        ("element", "∈"), ("notelement", "∉"), ("lessequal", "≤"), ("greaterequal", "≥"), ("notequal", "≠"), ("approxequal", "≈"),
        ("infinity", "∞"), ("summation", "∑"), ("product", "∏"), ("integral", "∫"), ("radical", "√"), ("partialdiff", "∂"),
        ("arrowright", "→"), ("arrowleft", "←"), ("arrowup", "↑"), ("arrowdown", "↓"), ("arrowboth", "↔"), ("arrowdblright", "⇒"),
        ("arrowdblleft", "⇐"), ("arrowdblboth", "⇔"), ("universal", "∀"), ("existential", "∃"), ("emptyset", "∅"), ("intersection", "∩"),
        ("union", "∪"), ("propersubset", "⊂"), ("propersuperset", "⊃"), ("reflexsubset", "⊆"), ("reflexsuperset", "⊇"), ("logicaland", "∧"),
        ("logicalor", "∨"), ("equivalence", "≡"), ("proportional", "∝"), ("angle", "∠"), ("nabla", "∇"), ("prime", "′"), ("dotmath", "⋅"),
        ("circleplus", "⊕"), ("circlemultiply", "⊗"), ("perpendicular", "⊥"), ("similar", "∼"), ("congruent", "≅"), ("asteriskmath", "∗"),
        ("alpha", "α"), ("beta", "β"), ("gamma", "γ"), ("delta", "δ"), ("epsilon", "ε"), ("zeta", "ζ"), ("eta", "η"), ("theta", "θ"),
        ("iota", "ι"), ("kappa", "κ"), ("lambda", "λ"), ("mu", "μ"), ("nu", "ν"), ("xi", "ξ"), ("omicron", "ο"), ("pi", "π"), ("rho", "ρ"),
        ("sigma", "σ"), ("tau", "τ"), ("upsilon", "υ"), ("phi", "φ"), ("chi", "χ"), ("psi", "ψ"), ("omega", "ω"), ("Gamma", "Γ"),
        ("Delta", "Δ"), ("Theta", "Θ"), ("Lambda", "Λ"), ("Xi", "Ξ"), ("Pi", "Π"), ("Sigma", "Σ"), ("Upsilon", "Υ"), ("Phi", "Φ"),
        ("Psi", "Ψ"), ("Omega", "Ω"), ("quoteright", "’"), ("dotlessj", "ȷ"),
    ];
    if let Some((_, v)) = NAMES.iter().find(|(k, _)| *k == base) {
        return Some(String::from(*v));
    }
    // Accented Latin letters: base letter + accent name (e.g. "eacute", "Udieresis").
    let accents: &[(&str, [char; 2])] = &[
        ("acute", ['\u{301}', ' ']), ("grave", ['\u{300}', ' ']), ("circumflex", ['\u{302}', ' ']), ("dieresis", ['\u{308}', ' ']),
        ("tilde", ['\u{303}', ' ']), ("ring", ['\u{30A}', ' ']), ("cedilla", ['\u{327}', ' ']), ("caron", ['\u{30C}', ' ']),
    ];
    for (acc, comb) in accents {
        if let Some(letter) = base.strip_suffix(acc) {
            if letter.len() == 1 {
                let l = letter.chars().next()?;
                return compose(l, comb[0]).map(|c| String::from(c));
            }
        }
    }
    None
}

/// Precomposed Latin letters for base + combining accent (the common ones).
fn compose(l: char, acc: char) -> Option<char> {
    const T: &[(char, char, char)] = &[
        ('a', '\u{301}', 'á'), ('e', '\u{301}', 'é'), ('i', '\u{301}', 'í'), ('o', '\u{301}', 'ó'), ('u', '\u{301}', 'ú'), ('y', '\u{301}', 'ý'),
        ('A', '\u{301}', 'Á'), ('E', '\u{301}', 'É'), ('I', '\u{301}', 'Í'), ('O', '\u{301}', 'Ó'), ('U', '\u{301}', 'Ú'), ('Y', '\u{301}', 'Ý'),
        ('a', '\u{300}', 'à'), ('e', '\u{300}', 'è'), ('i', '\u{300}', 'ì'), ('o', '\u{300}', 'ò'), ('u', '\u{300}', 'ù'),
        ('A', '\u{300}', 'À'), ('E', '\u{300}', 'È'), ('I', '\u{300}', 'Ì'), ('O', '\u{300}', 'Ò'), ('U', '\u{300}', 'Ù'),
        ('a', '\u{302}', 'â'), ('e', '\u{302}', 'ê'), ('i', '\u{302}', 'î'), ('o', '\u{302}', 'ô'), ('u', '\u{302}', 'û'),
        ('A', '\u{302}', 'Â'), ('E', '\u{302}', 'Ê'), ('I', '\u{302}', 'Î'), ('O', '\u{302}', 'Ô'), ('U', '\u{302}', 'Û'),
        ('a', '\u{308}', 'ä'), ('e', '\u{308}', 'ë'), ('i', '\u{308}', 'ï'), ('o', '\u{308}', 'ö'), ('u', '\u{308}', 'ü'), ('y', '\u{308}', 'ÿ'),
        ('A', '\u{308}', 'Ä'), ('E', '\u{308}', 'Ë'), ('I', '\u{308}', 'Ï'), ('O', '\u{308}', 'Ö'), ('U', '\u{308}', 'Ü'), ('Y', '\u{308}', 'Ÿ'),
        ('a', '\u{303}', 'ã'), ('n', '\u{303}', 'ñ'), ('o', '\u{303}', 'õ'), ('A', '\u{303}', 'Ã'), ('N', '\u{303}', 'Ñ'), ('O', '\u{303}', 'Õ'),
        ('a', '\u{30A}', 'å'), ('A', '\u{30A}', 'Å'), ('c', '\u{327}', 'ç'), ('C', '\u{327}', 'Ç'),
        ('s', '\u{30C}', 'š'), ('S', '\u{30C}', 'Š'), ('z', '\u{30C}', 'ž'), ('Z', '\u{30C}', 'Ž'), ('c', '\u{30C}', 'č'), ('C', '\u{30C}', 'Č'),
        ('r', '\u{30C}', 'ř'), ('R', '\u{30C}', 'Ř'), ('e', '\u{30C}', 'ě'), ('E', '\u{30C}', 'Ě'),
    ];
    T.iter().find(|(b, a, _)| *b == l && *a == acc).map(|t| t.2)
}

fn utf16be_str(b: &[u8]) -> String {
    char::decode_utf16(b.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))).map(|c| c.unwrap_or('\u{FFFD}')).collect()
}

/// ToUnicode CMap: bfchar and bfrange sections.
fn parse_cmap(data: &[u8], map: &mut BTreeMap<u32, String>) -> bool {
    let mut lx = Lexer { d: data, p: 0 };
    let mut two = false;
    let mut toks: Vec<Obj> = Vec::new();
    while lx.p < data.len() && toks.len() < 400_000 {
        match lx.obj(0) {
            Ok(o) => toks.push(o),
            Err(_) => break,
        }
    }
    let code = |s: &[u8]| s.iter().fold(0u32, |a, &x| a << 8 | x as u32);
    let mut i = 0;
    while i < toks.len() {
        match &toks[i] {
            Obj::Op(op) if op == b"begincodespacerange" => {
                if let Some(Obj::Str(s)) = toks.get(i + 1) {
                    two = s.len() >= 2;
                }
            }
            Obj::Op(op) if op == b"beginbfchar" => {
                i += 1;
                while i + 1 < toks.len() {
                    match (&toks[i], &toks[i + 1]) {
                        (Obj::Str(src), Obj::Str(dst)) => {
                            two |= src.len() >= 2;
                            map.insert(code(src), utf16be_str(dst));
                        }
                        (Obj::Str(src), Obj::Name(n)) => {
                            if let Some(t) = glyph(n) {
                                map.insert(code(src), t);
                            }
                        }
                        _ => break,
                    }
                    i += 2;
                }
                continue;
            }
            Obj::Op(op) if op == b"beginbfrange" => {
                i += 1;
                while i + 2 < toks.len() {
                    let (Obj::Str(lo), Obj::Str(hi)) = (&toks[i], &toks[i + 1]) else { break };
                    two |= lo.len() >= 2;
                    let (lo, hi) = (code(lo), code(hi));
                    if hi < lo || hi - lo > 65_536 {
                        i += 3;
                        continue;
                    }
                    match &toks[i + 2] {
                        Obj::Str(dst) => {
                            let base = utf16be_str(dst);
                            let mut chars: Vec<char> = base.chars().collect();
                            for c in lo..=hi {
                                map.insert(c, chars.iter().collect());
                                if let Some(last) = chars.last_mut() {
                                    *last = char::from_u32(*last as u32 + 1).unwrap_or('\u{FFFD}');
                                }
                            }
                        }
                        Obj::Arr(a) => {
                            for (k, d) in a.iter().enumerate() {
                                if let Obj::Str(d) = d {
                                    map.insert(lo + k as u32, utf16be_str(d));
                                }
                            }
                        }
                        _ => {}
                    }
                    i += 3;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    two
}

/// The built-in encoding of an embedded Type 1 font ("dup 50 /element put" in its
/// cleartext part), as TeX fonts use.
fn type1_encoding(prog: &[u8]) -> BTreeMap<u32, Vec<u8>> {
    let mut out = BTreeMap::new();
    let clear = &prog[..prog.windows(6).position(|w| w == b"eexec").unwrap_or(prog.len())];
    let Some(at) = clear.windows(9).position(|w| w == b"/Encoding") else { return out };
    let mut lx = Lexer { d: clear, p: at + 9 };
    let mut toks: Vec<Obj> = Vec::new();
    while lx.p < clear.len() && toks.len() < 4096 {
        match lx.obj(0) {
            Ok(Obj::Op(o)) if o == b"def" => break,
            Ok(o) => toks.push(o),
            Err(_) => break,
        }
    }
    for w in toks.windows(4) {
        if let (Obj::Op(d), Obj::Num(n), Obj::Name(nm), Obj::Op(p)) = (&w[0], &w[1], &w[2], &w[3]) {
            if d == b"dup" && p == b"put" && *n >= 0.0 && *n < 256.0 {
                out.insert(*n as u32, nm.clone());
            }
        }
    }
    out
}

/// glyph id -> character, from an embedded TrueType font's cmap (formats 4 and 12).
fn truetype_reverse_cmap(f: &[u8]) -> BTreeMap<u32, char> {
    let mut out = BTreeMap::new();
    let u16_ = |a: usize| -> u32 { f.get(a..a + 2).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]) as u32) };
    let u32_ = |a: usize| -> u32 { f.get(a..a + 4).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])) };
    let n = u16_(4) as usize;
    let Some(cmap) = (0..n.min(64)).map(|i| 12 + 16 * i).find(|&r| f.get(r..r + 4) == Some(b"cmap")).map(|r| u32_(r + 8) as usize) else { return out };
    let subs = u16_(cmap + 2) as usize;
    let mut best: Option<(u32, usize)> = None;
    for i in 0..subs.min(64) {
        let r = cmap + 4 + 8 * i;
        let (pid, eid, off) = (u16_(r), u16_(r + 2), u32_(r + 4) as usize);
        let rank = match (pid, eid) {
            (3, 10) => 4,
            (0, 4) | (0, 6) => 3,
            (3, 1) => 2,
            (0, _) => 1,
            _ => 0,
        };
        if rank > 0 && best.map_or(true, |b| rank > b.0) {
            best = Some((rank, cmap + off));
        }
    }
    let Some((_, t)) = best else { return out };
    let mut add = |c: u32, g: u32| {
        if g != 0 && out.len() < 100_000 {
            if let Some(ch) = char::from_u32(c) {
                out.entry(g).or_insert(ch);
            }
        }
    };
    match u16_(t) {
        4 => {
            let segs = (u16_(t + 6) / 2) as usize;
            let (ends, starts, deltas, ranges) = (t + 14, t + 16 + 2 * segs, t + 16 + 4 * segs, t + 16 + 6 * segs);
            let mut total = 0;
            for s in 0..segs.min(8192) {
                let (end, start, delta, ro) = (u16_(ends + 2 * s), u16_(starts + 2 * s), u16_(deltas + 2 * s), u16_(ranges + 2 * s));
                if start > end || end == 0xFFFF && start == 0xFFFF {
                    continue;
                }
                for c in start..=end {
                    total += 1;
                    if total > 70_000 {
                        return out;
                    }
                    let g = if ro == 0 {
                        (c + delta) & 0xFFFF
                    } else {
                        let a = ranges + 2 * s + ro as usize + 2 * (c - start) as usize;
                        let g = u16_(a);
                        if g == 0 {
                            0
                        } else {
                            (g + delta) & 0xFFFF
                        }
                    };
                    add(c, g);
                }
            }
        }
        12 => {
            let groups = u32_(t + 12) as usize;
            let mut total = 0u32;
            for i in 0..groups.min(10_000) {
                let r = t + 16 + 12 * i;
                let (sc, ec, sg) = (u32_(r), u32_(r + 4), u32_(r + 8));
                if ec < sc || ec - sc > 70_000 {
                    continue;
                }
                for c in sc..=ec {
                    total += 1;
                    if total > 200_000 {
                        return out;
                    }
                    add(c, sg + (c - sc));
                }
            }
        }
        _ => {}
    }
    out
}

impl<'a> Doc<'a> {
    fn font(&mut self, fobj: &Obj) -> R<Font> {
        let f = self.resolve(fobj)?;
        let subtype = f.get(b"Subtype").and_then(|s| s.name()).unwrap_or(b"").to_vec();
        let mut font = Font { map: BTreeMap::new(), two_byte: false, widths: BTreeMap::new(), default_w: 500.0, has_unicode: false };
        let type0 = subtype == b"Type0";
        if type0 {
            font.two_byte = true;
            let enc = self.rget(&f, b"Encoding")?;
            if let Obj::Name(n) = &enc {
                if !n.ends_with(b"-H") && !n.ends_with(b"-V") {
                    font.two_byte = true;
                }
            }
            if let Obj::Arr(d) = self.rget(&f, b"DescendantFonts")? {
                if let Some(df) = d.first() {
                    let df = self.resolve(df)?;
                    // Without a ToUnicode map, glyph ids can be turned back into text through
                    // the embedded TrueType font's own character map.
                    if f.get(b"ToUnicode").is_none() {
                        let desc = self.rget(&df, b"FontDescriptor")?;
                        let ff = self.rget(&desc, b"FontFile2")?;
                        if let Ok(prog) = self.stream_data(&ff) {
                            let rev = truetype_reverse_cmap(&prog);
                            let c2g = self.rget(&df, b"CIDToGIDMap")?;
                            let table = if let Obj::Stream(..) = c2g { self.stream_data(&c2g).ok() } else { None };
                            match table {
                                Some(t) => {
                                    for (cid, pair) in t.chunks_exact(2).enumerate().take(65_536) {
                                        let g = u16::from_be_bytes([pair[0], pair[1]]) as u32;
                                        if let Some(ch) = rev.get(&g) {
                                            font.map.insert(cid as u32, String::from(*ch));
                                        }
                                    }
                                }
                                None => {
                                    for (g, ch) in rev {
                                        font.map.insert(g, String::from(ch));
                                    }
                                }
                            }
                            font.has_unicode = !font.map.is_empty();
                        }
                    }
                    font.default_w = self.rget(&df, b"DW")?.num().unwrap_or(1000.0);
                    if let Obj::Arr(w) = self.rget(&df, b"W")? {
                        let mut i = 0;
                        while i + 1 < w.len() && font.widths.len() < 200_000 {
                            let first = w[i].num().unwrap_or(0.0) as u32;
                            match &w[i + 1] {
                                Obj::Arr(ws) => {
                                    for (k, x) in ws.iter().enumerate() {
                                        font.widths.insert(first + k as u32, x.num().unwrap_or(0.0));
                                    }
                                    i += 2;
                                }
                                Obj::Num(last) if i + 2 < w.len() => {
                                    let v = w[i + 2].num().unwrap_or(0.0);
                                    for c in first..=(*last as u32).min(first + 65_536) {
                                        font.widths.insert(c, v);
                                    }
                                    i += 3;
                                }
                                _ => break,
                            }
                        }
                    }
                }
            }
        } else {
            let first = self.rget(&f, b"FirstChar")?.num().unwrap_or(0.0) as u32;
            if let Obj::Arr(w) = self.rget(&f, b"Widths")? {
                for (k, x) in w.iter().enumerate().take(256) {
                    let x = self.resolve(x)?;
                    font.widths.insert(first + k as u32, x.num().unwrap_or(0.0));
                }
            }
            // Base encoding, then Differences.
            let enc = self.rget(&f, b"Encoding")?;
            let (base, diffs): (Vec<u8>, Vec<Obj>) = match &enc {
                Obj::Name(n) => (n.clone(), Vec::new()),
                Obj::Dict(_) => (
                    enc.get(b"BaseEncoding").and_then(|b| b.name()).unwrap_or(b"").to_vec(),
                    match self.rget(&enc, b"Differences")? {
                        Obj::Arr(a) => a,
                        _ => Vec::new(),
                    },
                ),
                _ => (Vec::new(), Vec::new()),
            };
            let symbolic = matches!(f.get(b"BaseFont").and_then(|b| b.name()), Some(n) if n.ends_with(b"Symbol") || n.ends_with(b"Dingbats"));
            // An embedded Type 1 font without an /Encoding uses its own built-in one.
            let builtin = if matches!(enc, Obj::Null) || (matches!(enc, Obj::Dict(_)) && base.is_empty()) {
                let desc = self.rget(&f, b"FontDescriptor")?;
                let ff = self.rget(&desc, b"FontFile")?;
                if let Obj::Stream(..) = ff {
                    self.stream_data(&ff).map(|p| type1_encoding(&p)).unwrap_or_default()
                } else {
                    BTreeMap::new()
                }
            } else {
                BTreeMap::new()
            };
            for c in 0u32..256 {
                let ch = match base.as_slice() {
                    b"WinAnsiEncoding" => win_ansi(c as u8),
                    b"MacRomanEncoding" => mac_roman(c as u8),
                    _ if subtype == b"TrueType" => win_ansi(c as u8),
                    _ => standard(c as u8),
                };
                if !symbolic && (c >= 32) && ch != '\u{FFFD}' && ch != '\0' && builtin.is_empty() {
                    font.map.insert(c, String::from(ch));
                }
            }
            for (c, name) in &builtin {
                if let Some(t) = glyph(name) {
                    font.map.insert(*c, t);
                }
            }
            let mut code = 0u32;
            for d in diffs {
                match d {
                    Obj::Num(n) => code = n as u32,
                    Obj::Name(n) => {
                        match glyph(&n) {
                            Some(t) => {
                                font.map.insert(code, t);
                            }
                            None => {
                                font.map.remove(&code);
                            }
                        }
                        code += 1;
                    }
                    _ => {}
                }
            }
        }
        let tu = self.rget(&f, b"ToUnicode")?;
        if let Obj::Stream(..) = tu {
            if let Ok(data) = self.stream_data(&tu) {
                let mut m = BTreeMap::new();
                let two = parse_cmap(&data, &mut m);
                if !m.is_empty() {
                    font.has_unicode = true;
                    // Only composite (Type 0) fonts use multi-byte codes; a simple font's
                    // ToUnicode map can't change that.
                    let _ = two;
                    for (k, v) in m {
                        font.map.insert(k, v);
                    }
                }
            }
        }
        Ok(font)
    }
}

// ---- pages and text ---------------------------------------------------------------------

#[derive(Clone, Copy)]
struct M([f64; 6]);

impl M {
    const I: M = M([1.0, 0.0, 0.0, 1.0, 0.0, 0.0]);
    fn mul(self, o: M) -> M {
        let (a, b) = (self.0, o.0);
        M([
            a[0] * b[0] + a[1] * b[2],
            a[0] * b[1] + a[1] * b[3],
            a[2] * b[0] + a[3] * b[2],
            a[2] * b[1] + a[3] * b[3],
            a[4] * b[0] + a[5] * b[2] + b[4],
            a[4] * b[1] + a[5] * b[3] + b[5],
        ])
    }
}

struct Glyph {
    text: String,
    x: f64,
    y: f64,
    w: f64,
    size: f64,
    /// Unit vector along the baseline (rotated or vertical text).
    dx: f64,
    dy: f64,
}

pub struct Text {
    pub pages: Vec<String>,
    pub total_pages: usize,
}

impl<'a> Doc<'a> {
    fn pages(&mut self) -> R<Vec<Obj>> {
        let root = self.rget(&self.trailer.clone(), b"Root")?;
        let pages = self.rget(&root, b"Pages")?;
        let mut out = Vec::new();
        let mut stack = vec![(pages, Vec::<(Vec<u8>, Obj)>::new(), 0usize)];
        let mut visits = 0;
        while let Some((node, inherited, depth)) = stack.pop() {
            visits += 1;
            if visits > 200_000 || depth > 64 {
                break;
            }
            let mut inh = inherited.clone();
            for k in [&b"Resources"[..], b"MediaBox", b"CropBox"] {
                if let Some(v) = node.get(k) {
                    inh.retain(|(n, _)| n != k);
                    inh.push((k.to_vec(), v.clone()));
                }
            }
            match self.rget(&node, b"Kids")? {
                Obj::Arr(kids) => {
                    for k in kids.iter().rev() {
                        let kid = self.resolve(k)?;
                        stack.push((kid, inh.clone(), depth + 1));
                    }
                }
                _ => {
                    if let Obj::Dict(mut d) = node {
                        for (k, v) in inh {
                            if !d.iter().any(|(n, _)| *n == k) {
                                d.push((k, v));
                            }
                        }
                        out.push(Obj::Dict(d));
                    }
                }
            }
            if out.len() > 100_000 {
                break;
            }
        }
        Ok(out)
    }

    fn run(&mut self, content: &[u8], res: &Obj, ctm0: M, glyphs: &mut Vec<Glyph>, depth: usize, ops: &mut usize) -> R<()> {
        if depth > 8 {
            return Ok(());
        }
        let fonts = self.rget(res, b"Font")?;
        let xobjs = self.rget(res, b"XObject")?;
        let mut cache: BTreeMap<Vec<u8>, Font> = BTreeMap::new();
        let mut lx = Lexer { d: content, p: 0 };
        let mut args: Vec<Obj> = Vec::new();
        let mut ctm = ctm0;
        let mut stack: Vec<(M, Option<Vec<u8>>, [f64; 6])> = Vec::new();
        let (mut tm, mut tlm) = (M::I, M::I);
        let (mut tc, mut tw, mut th, mut tl, mut tfs, mut rise) = (0.0, 0.0, 1.0, 0.0, 1.0, 0.0);
        let mut font: Option<Vec<u8>> = None;
        // Marked content: ActualText replaces the glyphs it covers (emoji, ligatures, etc.).
        let mut marked: Vec<Option<String>> = Vec::new();
        let mut actual_done = false;
        loop {
            lx.skip();
            if lx.p >= content.len() {
                break;
            }
            let o = match lx.obj(0) {
                Ok(o) => o,
                Err(_) => break,
            };
            let Obj::Op(op) = o else {
                if args.len() < 64 {
                    args.push(o);
                }
                continue;
            };
            *ops += 1;
            if *ops > 5_000_000 {
                return Err("PDF page too complex");
            }
            let n = |i: usize| args.get(i).and_then(|a| a.num()).unwrap_or(0.0);
            let mut show: Option<Vec<Obj>> = None;
            match op.as_slice() {
                // The font and text state are part of the graphics state that q/Q save.
                b"q" => {
                    if stack.len() < 64 {
                        stack.push((ctm, font.clone(), [tc, tw, th, tl, tfs, rise]))
                    }
                }
                b"Q" => {
                    if let Some((m, f, t)) = stack.pop() {
                        ctm = m;
                        font = f;
                        [tc, tw, th, tl, tfs, rise] = t;
                    } else {
                        ctm = ctm0;
                    }
                }
                b"cm" if args.len() >= 6 => ctm = M([n(0), n(1), n(2), n(3), n(4), n(5)]).mul(ctm),
                b"BT" => {
                    tm = M::I;
                    tlm = M::I;
                }
                b"Tc" => tc = n(0),
                b"Tw" => tw = n(0),
                b"Tz" => th = n(0) / 100.0,
                b"TL" => tl = n(0),
                b"Ts" => rise = n(0),
                b"Tf" => {
                    if let Some(Obj::Name(f)) = args.first() {
                        font = Some(f.clone());
                    }
                    tfs = n(1);
                }
                b"Td" => {
                    tlm = M([1.0, 0.0, 0.0, 1.0, n(0), n(1)]).mul(tlm);
                    tm = tlm;
                }
                b"TD" => {
                    tl = -n(1);
                    tlm = M([1.0, 0.0, 0.0, 1.0, n(0), n(1)]).mul(tlm);
                    tm = tlm;
                }
                b"Tm" if args.len() >= 6 => {
                    tlm = M([n(0), n(1), n(2), n(3), n(4), n(5)]);
                    tm = tlm;
                }
                b"T*" => {
                    tlm = M([1.0, 0.0, 0.0, 1.0, 0.0, -tl]).mul(tlm);
                    tm = tlm;
                }
                b"Tj" => show = Some(args.clone()),
                b"TJ" => {
                    if let Some(Obj::Arr(a)) = args.first() {
                        show = Some(a.clone());
                    }
                }
                b"'" => {
                    tlm = M([1.0, 0.0, 0.0, 1.0, 0.0, -tl]).mul(tlm);
                    tm = tlm;
                    show = Some(args.clone());
                }
                b"\"" => {
                    tw = n(0);
                    tc = n(1);
                    tlm = M([1.0, 0.0, 0.0, 1.0, 0.0, -tl]).mul(tlm);
                    tm = tlm;
                    show = Some(args.get(2).cloned().into_iter().collect());
                }
                b"Do" => {
                    if let Some(Obj::Name(nm)) = args.first() {
                        if let Some(x) = xobjs.get(nm).cloned() {
                            let x = self.resolve(&x)?;
                            if x.get(b"Subtype").and_then(|s| s.name()) == Some(b"Form") {
                                let data = self.stream_data(&x).unwrap_or_default();
                                let m = match x.get(b"Matrix") {
                                    Some(Obj::Arr(a)) if a.len() == 6 => M([0, 1, 2, 3, 4, 5].map(|i| a[i].num().unwrap_or(0.0))),
                                    _ => M::I,
                                };
                                let r = match self.rget(&x, b"Resources")? {
                                    Obj::Null => res.clone(),
                                    r => r,
                                };
                                self.run(&data, &r, m.mul(ctm), glyphs, depth + 1, ops)?;
                            }
                        }
                    }
                }
                b"BMC" => marked.push(None),
                b"BDC" => {
                    let props = match args.get(1) {
                        Some(Obj::Name(n)) => {
                            let p = self.rget(res, b"Properties")?;
                            self.rget(&p, n).unwrap_or(Obj::Null)
                        }
                        Some(o) => o.clone(),
                        None => Obj::Null,
                    };
                    let at = match props.get(b"ActualText") {
                        Some(Obj::Str(s)) => Some(pdf_text_string(s)),
                        _ => None,
                    };
                    if at.is_some() {
                        actual_done = false;
                    }
                    if marked.len() < 64 {
                        marked.push(at);
                    }
                }
                b"EMC" => {
                    marked.pop();
                }
                b"BI" => {
                    // Inline image: skip to EI.
                    while lx.p + 2 < content.len() {
                        if &content[lx.p..lx.p + 2] == b"EI" && ws(content[lx.p - 1]) && (lx.p + 2 >= content.len() || ws(content[lx.p + 2])) {
                            lx.p += 2;
                            break;
                        }
                        lx.p += 1;
                    }
                }
                _ => {}
            }
            if let Some(items) = show {
                let Some(fname) = font.clone() else {
                    args.clear();
                    continue;
                };
                if !cache.contains_key(&fname) {
                    let f = match fonts.get(&fname).cloned() {
                        Some(fo) => self.font(&fo).unwrap_or(Font { map: BTreeMap::new(), two_byte: false, widths: BTreeMap::new(), default_w: 500.0, has_unicode: false }),
                        // A font the page doesn't define can't be drawn: no text (as viewers do).
                        None => Font { map: BTreeMap::new(), two_byte: false, widths: BTreeMap::new(), default_w: 500.0, has_unicode: true },
                    };
                    cache.insert(fname.clone(), f);
                }
                let f = &cache[&fname];
                for it in items {
                    match it {
                        Obj::Num(adj) => {
                            let tx = -adj / 1000.0 * tfs * th;
                            tm = M([1.0, 0.0, 0.0, 1.0, tx, 0.0]).mul(tm);
                        }
                        Obj::Str(s) => {
                            let step = if f.two_byte { 2 } else { 1 };
                            let mut i = 0;
                            while i + step <= s.len() {
                                let code = if step == 2 { (s[i] as u32) << 8 | s[i + 1] as u32 } else { s[i] as u32 };
                                i += step;
                                let w0 = f.widths.get(&code).copied().unwrap_or(f.default_w) / 1000.0;
                                let space = step == 1 && code == 32;
                                let tx = (w0 * tfs + tc + if space { tw } else { 0.0 }) * th;
                                let trm = M([tfs * th, 0.0, 0.0, tfs, 0.0, rise]).mul(tm).mul(ctm);
                                let size = (trm.0[2] * trm.0[2] + trm.0[3] * trm.0[3]).sqrt_();
                                let mut text = match f.map.get(&code) {
                                    Some(t) => t.clone(),
                                    None if !f.has_unicode && step == 1 && (32..127).contains(&code) => String::from(code as u8 as char),
                                    None => String::new(),
                                };
                                if let Some(at) = marked.iter().rev().find_map(|m| m.as_ref()) {
                                    text = if actual_done { String::new() } else { at.clone() };
                                    actual_done = true;
                                }
                                let adv = M([1.0, 0.0, 0.0, 1.0, tx, 0.0]).mul(tm).mul(ctm);
                                let wdev = ((adv.0[4] - trm.0[4]).powi_(2) + (adv.0[5] - trm.0[5]).powi_(2)).sqrt_();
                                let (bx, by) = (trm.0[0], trm.0[1]);
                                let blen = (bx * bx + by * by).sqrt_().max(1e-9);
                                if glyphs.len() < 2_000_000 {
                                    glyphs.push(Glyph { text, x: trm.0[4], y: trm.0[5], w: wdev, size, dx: bx / blen, dy: by / blen });
                                }
                                tm = M([1.0, 0.0, 0.0, 1.0, tx, 0.0]).mul(tm);
                            }
                        }
                        _ => {}
                    }
                }
            }
            args.clear();
        }
        Ok(())
    }

    fn page_text(&mut self, page: &Obj) -> R<String> {
        let res = self.rget(page, b"Resources")?;
        let contents = self.rget(page, b"Contents")?;
        let mut data = Vec::new();
        let parts = match contents {
            Obj::Arr(a) => a,
            o => vec![o],
        };
        for p in parts {
            let s = self.resolve(&p)?;
            if let Ok(d) = self.stream_data(&s) {
                data.extend_from_slice(&d);
                data.push(b'\n');
            }
        }
        let mut glyphs = Vec::new();
        let mut ops = 0;
        self.run(&data, &res, M::I, &mut glyphs, 0, &mut ops)?;
        // Annotation appearances (filled-in form fields, stamps), as viewers draw them.
        if let Obj::Arr(annots) = self.rget(page, b"Annots")? {
            for a in annots.iter().take(2000) {
                let a = self.resolve(a)?;
                let flags = a.get(b"F").and_then(|f| f.num()).unwrap_or(0.0) as u32;
                if flags & 2 != 0 || a.get(b"Subtype").and_then(|s| s.name()) == Some(b"Popup") {
                    continue;
                }
                let ap = self.rget(&a, b"AP")?;
                let mut n = self.rget(&ap, b"N")?;
                let before = glyphs.len();
                if let Obj::Dict(_) = n {
                    let state = a.get(b"AS").and_then(|s| s.name()).map(|s| s.to_vec());
                    n = match state {
                        Some(st) => self.rget(&n, &st)?,
                        None => Obj::Null,
                    };
                }
                if let Obj::Stream(..) = n {
                    let data = self.stream_data(&n).unwrap_or_default();
                    let num = |o: Option<&Obj>, i: usize| match o {
                        Some(Obj::Arr(v)) => v.get(i).and_then(|x| x.num()).unwrap_or(0.0),
                        _ => 0.0,
                    };
                    let rect = a.get(b"Rect").cloned();
                    let bbox = n.get(b"BBox").cloned();
                    let m = M([1.0, 0.0, 0.0, 1.0, num(rect.as_ref(), 0) - num(bbox.as_ref(), 0), num(rect.as_ref(), 1) - num(bbox.as_ref(), 1)]);
                    // Appearance resources, falling back to the form's shared ones (/DR).
                    let mut r = match self.rget(&n, b"Resources")? {
                        Obj::Null => res.clone(),
                        r => r,
                    };
                    if self.rget(&r, b"Font")?.get(b"Helv").is_none() {
                        let root = self.rget(&self.trailer.clone(), b"Root")?;
                        let form = self.rget(&root, b"AcroForm")?;
                        let dr = self.rget(&form, b"DR")?;
                        if let Obj::Dict(drd) = dr {
                            let mut merged = match r {
                                Obj::Dict(d) => d,
                                _ => Vec::new(),
                            };
                            for (k, v) in drd {
                                if !merged.iter().any(|(n, _)| *n == k) {
                                    merged.push((k, v));
                                }
                            }
                            r = Obj::Dict(merged);
                        }
                    }
                    let _ = self.run(&data, &r, m, &mut glyphs, 1, &mut ops);
                }
                if glyphs[before..].iter().all(|g| g.text.trim().is_empty()) {
                    glyphs.truncate(before);
                    // A filled-in field whose appearance shows nothing (missing, or an empty
                    // placeholder left for the viewer to redraw): viewers draw its value.
                    let mut field = a.clone();
                    let mut is_text = false;
                    let mut value = None;
                    let mut options: Vec<String> = Vec::new();
                    let mut combo = false;
                    for _ in 0..16 {
                        let ft = field.get(b"FT").and_then(|t| t.name()).map(|t| t.to_vec());
                        is_text |= matches!(ft.as_deref(), Some(b"Tx") | Some(b"Ch"));
                        if ft.as_deref() == Some(b"Ch") {
                            combo |= field.get(b"Ff").and_then(|f| f.num()).unwrap_or(0.0) as u32 & (1 << 17) != 0;
                            if options.is_empty() {
                                if let Ok(Obj::Arr(o)) = self.rget(&field, b"Opt") {
                                    for e in o.iter().take(500) {
                                        let e = self.resolve(e)?;
                                        match e {
                                            Obj::Str(t) => options.push(pdf_text_string(&t)),
                                            Obj::Arr(pair) => {
                                                if let Some(Obj::Str(t)) = pair.get(1) {
                                                    options.push(pdf_text_string(t));
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                        if value.is_none() {
                            match self.rget(&field, b"V").ok() {
                                Some(Obj::Str(v)) => value = Some(pdf_text_string(&v)),
                                Some(Obj::Arr(vs)) => {
                                    let t: Vec<String> = vs.iter().filter_map(|v| if let Obj::Str(v) = v { Some(pdf_text_string(v)) } else { None }).collect();
                                    if !t.is_empty() {
                                        value = Some(t.join(" "));
                                    }
                                }
                                _ => {}
                            }
                        }
                        match field.get(b"Parent").cloned() {
                            Some(p) => field = self.resolve(&p)?,
                            None => break,
                        }
                    }
                    // A list box shows its options; a combo box or text field shows its value.
                    let value = if !combo && !options.is_empty() { Some(options.join("\n")) } else { value };
                    if let (true, Some(v)) = (is_text, value) {
                        let x = match a.get(b"Rect") {
                            Some(Obj::Arr(r)) => [r.first(), r.get(1)].map(|v| v.and_then(|v| v.num()).unwrap_or(0.0)),
                            _ => [0.0, 0.0],
                        };
                        glyphs.push(Glyph { text: v, x: x[0], y: x[1], w: 0.0, size: 12.0, dx: 1.0, dy: 0.0 });
                    }
                }

            }
        }
        // Only what lies on the page is shown (the crop box, else the media box), as viewers do.
        let bx = match (self.rget(page, b"CropBox")?, self.rget(page, b"MediaBox")?) {
            (Obj::Arr(b), _) | (Obj::Null, Obj::Arr(b)) if b.len() == 4 => {
                let v: Vec<f64> = b.iter().map(|x| x.num().unwrap_or(0.0)).collect();
                Some((v[0].min(v[2]), v[1].min(v[3]), v[0].max(v[2]), v[1].max(v[3])))
            }
            _ => None,
        };
        if let Some((x0, y0, x1, y1)) = bx {
            if x1 - x0 > 1.0 && y1 - y0 > 1.0 {
                glyphs.retain(|g| {
                    let (cx, cy) = (g.x + g.dx * g.w / 2.0, g.y + g.dy * g.w / 2.0);
                    cx >= x0 - 1.0 && cx <= x1 + 1.0 && cy >= y0 - 1.0 && cy <= y1 + 1.0
                });
            }
        }
        Ok(layout(&glyphs))
    }
}

/// Glyphs in drawing order into lines and words: a new line when the baseline moves by
/// more than half the text size or the pen jumps back; a space where a gap is wider than
/// a fraction of the text size.
fn layout(g: &[Glyph]) -> String {
    let mut out = String::new();
    let mut prev: Option<&Glyph> = None;
    for c in g {
        if c.text.is_empty() {
            continue;
        }
        if let Some(p) = prev {
            let size = p.size.max(c.size).max(1.0);
            // Distances along and across the previous glyph's baseline.
            let (vx, vy) = (c.x - p.x, c.y - p.y);
            let along = vx * p.dx + vy * p.dy;
            let across = -vx * p.dy + vy * p.dx;
            let turned = (p.dx * c.dx + p.dy * c.dy) < 0.9;
            if turned || across.abs() > size * 0.5 || along < -size * 0.5 {
                out.push('\n');
            } else if along - p.w > size * 0.15 && !out.ends_with(' ') && !c.text.starts_with(' ') {
                out.push(' ');
            }
        }
        out.push_str(&c.text);
        prev = Some(c);
    }
    // Join words hyphenated across a line break ("dan-" + "gerous"), as pdftotext does.
    let lines: Vec<String> = out.split('\n').map(rtl_runs).collect();
    let mut joined = String::with_capacity(out.len());
    for (i, l) in lines.iter().enumerate() {
        let next_lower = lines.get(i + 1).and_then(|n| n.chars().next()).map_or(false, |c| c.is_lowercase());
        let t = l.trim_end();
        let hyphen = t.ends_with('-') && t.chars().rev().nth(1).map_or(false, |c| c.is_alphabetic());
        if hyphen && next_lower {
            joined.push_str(&t[..t.len() - 1]);
        } else {
            joined.push_str(l);
            if i + 1 < lines.len() {
                joined.push('\n');
            }
        }
    }
    joined
}

fn is_rtl(c: char) -> bool {
    matches!(c as u32, 0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF)
}

/// PDFs draw right-to-left scripts (Arabic, Hebrew) in visual order; reverse each run
/// (with the spaces inside it) back into reading order. A simple form of the Unicode
/// bidirectional algorithm, enough for lines of RTL text among LTR text.
fn rtl_runs(line: &str) -> String {
    let ch: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < ch.len() {
        if is_rtl(ch[i]) {
            let mut j = i;
            let mut last = i;
            while j < ch.len() && (is_rtl(ch[j]) || ch[j] == ' ' || ch[j].is_ascii_punctuation()) {
                if is_rtl(ch[j]) {
                    last = j;
                }
                j += 1;
            }
            out.extend(ch[i..=last].iter().rev());
            i = last + 1;
        } else {
            out.push(ch[i]);
            i += 1;
        }
    }
    out
}

/// A PDF "text string": UTF-16BE with a BOM, UTF-8 with a BOM, or PDFDocEncoding.
fn pdf_text_string(s: &[u8]) -> String {
    if let Some(r) = s.strip_prefix(b"\xFE\xFF") {
        return utf16be_str(r);
    }
    if let Some(r) = s.strip_prefix(b"\xEF\xBB\xBF") {
        return String::from_utf8_lossy(r).into_owned();
    }
    s.iter().map(|&c| win_ansi(c)).collect()
}

pub fn text(d: &[u8], max_pages: usize) -> R<Text> {
    let mut doc = Doc::open(d)?;
    let pages = doc.pages()?;
    let mut out = Vec::new();
    for p in pages.iter().take(max_pages) {
        out.push(doc.page_text(p).unwrap_or_default());
    }
    Ok(Text { pages: out, total_pages: pages.len() })
}
