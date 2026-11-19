//! Darwood's plumbing (ADR-0028): fetch with the sandboxed `darwood-net` cell, read the
//! response with the sandboxed `darwood-engine` cell, and parse the engine's page format.
//! The kernel never parses HTTP or HTML; it reads only the engine's line format, and that
//! too as hostile input (bounded, checked field by field).

use crate::task::{self, Ending, State};
use crate::weburl::{self, Url};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// fw_cfg `opt/nova/darwood` = "test …": use the fetcher that trusts only the test CA.
static TEST_FETCHER: AtomicBool = AtomicBool::new(false);
/// "… public=a.b.c.d": tests only. Pages from that address count as public, so what they
/// reference is fetched public-only (the private-address attack, simulated on a test network).
static PRETEND_PUBLIC: AtomicU32 = AtomicU32::new(0);
/// "… nopublic": the negative control. Every fetch may reach private addresses.
pub static PUBLIC_CHECK_OFF: AtomicBool = AtomicBool::new(false);

pub fn init() -> String {
    let mut b = [0u8; 128];
    if let Some(n) = crate::fwcfg::read_file("opt/nova/darwood", &mut b) {
        let s = core::str::from_utf8(&b[..n]).unwrap_or("");
        for w in s.split_whitespace() {
            match w {
                "test" => TEST_FETCHER.store(true, Ordering::Relaxed),
                "nopublic" => PUBLIC_CHECK_OFF.store(true, Ordering::Relaxed),
                w if w.starts_with("public=") => {
                    if let Some(a) = weburl::dotted(&w[7..]) {
                        PRETEND_PUBLIC.store(u32::from_be_bytes(a), Ordering::Relaxed);
                    }
                }
                _ => {}
            }
        }
    }
    let mut notes = String::new();
    if TEST_FETCHER.load(Ordering::Relaxed) {
        notes.push_str(" · TEST fetcher (test CA only)");
    }
    if PRETEND_PUBLIC.load(Ordering::Relaxed) != 0 {
        notes.push_str(" · one test address treated as public");
    }
    if PUBLIC_CHECK_OFF.load(Ordering::Relaxed) {
        notes.push_str(" · public-only check OFF (negative control)");
    }
    match self_test() {
        Ok(n) => format!("page format self-test: {} checks passed{}", n, notes),
        Err(e) => format!("page format self-test FAILED: {}{}", e, notes),
    }
}

pub fn fetcher() -> &'static str {
    if TEST_FETCHER.load(Ordering::Relaxed) {
        "darwood-net-test"
    } else {
        "darwood-net"
    }
}

/// Is a page from this address public (its references are then fetched public-only)?
pub fn counts_as_public(u: &Url) -> bool {
    let pretend = PRETEND_PUBLIC.load(Ordering::Relaxed);
    if pretend != 0 && weburl::dotted(&u.host) == Some(pretend.to_be_bytes()) {
        return true;
    }
    !u.private_address()
}

pub struct Request {
    pub url: Url,
    /// Some((content type, body)): a POST.
    pub post: Option<(String, Vec<u8>)>,
    /// Only public addresses may be reached.
    pub public_only: bool,
}

fn stdin_for(r: &Request) -> Vec<u8> {
    let mut v = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n",
        if r.post.is_some() { "POST" } else { "GET" },
        r.url.scheme(),
        r.url.host,
        r.url.port,
        r.url.target,
        r.post.as_ref().map_or("-", |p| p.0.as_str())
    )
    .into_bytes();
    if let Some((_, body)) = &r.post {
        v.extend_from_slice(body);
    }
    v
}

#[derive(Debug, Clone, PartialEq)]
pub enum FetchError {
    /// The address is private and only public ones were allowed.
    Private,
    Other(String),
}

impl FetchError {
    pub fn text(&self) -> String {
        match self {
            FetchError::Private => String::from("blocked: this address is on a private network, and the page asking for it is public"),
            FetchError::Other(s) => s.clone(),
        }
    }
}

pub struct Fetch {
    pid: u32,
    started_ms: u64,
    refused_before: u32,
}

pub enum Poll {
    Running,
    Done(Result<Vec<u8>, FetchError>),
}

pub const FETCH_TIMEOUT_MS: u64 = 45_000;

fn refused_count() -> u32 {
    crate::devices::net::info().map_or(0, |i| i.refused_private)
}

/// Start a fetch. It runs in turns: call `poll` from the idle loop or a window's tick.
pub fn start(r: &Request) -> Result<(Fetch, Poll), FetchError> {
    start_with(r, fetcher(), None)
}

/// `start` with another cell, or a grant for another host than the request's (tests: the
/// grant must hold even when the program asks for something else).
fn start_with(r: &Request, cell: &str, grant: Option<(&str, u16)>) -> Result<(Fetch, Poll), FetchError> {
    let public = r.public_only && !PUBLIC_CHECK_OFF.load(Ordering::Relaxed);
    let refused_before = refused_count();
    let input = stdin_for(r);
    let (host, port) = grant.unwrap_or((&r.url.host, r.url.port));
    let (pid, state) = task::spawn_session(cell, &input, Some((host, port, public)))
        .map_err(|o| FetchError::Other(ending_text(&o)))?;
    let f = Fetch {
        pid,
        started_ms: crate::time::now_us() / 1000,
        refused_before,
    };
    let p = f.absorb(state);
    Ok((f, p))
}

fn ending_text(o: &task::Outcome) -> String {
    match &o.ending {
        Ending::Refused(r) => format!("the fetcher could not start: {}", r),
        Ending::Killed { reason, .. } => format!("the fetcher was stopped: {}", reason),
        Ending::Exited(c) => format!("the fetcher stopped (exit {})", c),
    }
}

impl Fetch {
    fn absorb(&self, s: State) -> Poll {
        match s {
            State::Waiting => Poll::Running,
            State::Ended(mut o) => {
                let refused = refused_count() != self.refused_before;
                let out = core::mem::take(&mut o.emitted);
                if let Some(m) = out.strip_prefix(b"DARWOOD-ERROR ") {
                    if refused {
                        return Poll::Done(Err(FetchError::Private));
                    }
                    let m = String::from_utf8_lossy(&m[..m.len().min(200)]).trim().to_string();
                    return Poll::Done(Err(FetchError::Other(m)));
                }
                if out.is_empty() {
                    if refused {
                        return Poll::Done(Err(FetchError::Private));
                    }
                    return Poll::Done(Err(FetchError::Other(match &o.ending {
                        Ending::Exited(0) => String::from("nothing came back"),
                        _ => ending_text(&o),
                    })));
                }
                Poll::Done(Ok(out))
            }
        }
    }

    pub fn poll(&mut self) -> Poll {
        if crate::time::now_us() / 1000 > self.started_ms + FETCH_TIMEOUT_MS {
            task::kill(self.pid);
            return Poll::Done(Err(FetchError::Other(String::from("timed out"))));
        }
        match task::term_turn(self.pid) {
            None => Poll::Running,
            Some(s) => self.absorb(s),
        }
    }

    pub fn cancel(self) {
        task::kill(self.pid);
    }
}

/// Fetch and wait (agents and tests; the desktop isn't drawn meanwhile), optionally with
/// another grant or cell.
pub fn fetch_debug(r: &Request, grant: Option<(&str, u16)>, cell: Option<&str>) -> Result<Vec<u8>, FetchError> {
    let (mut f, mut p) = start_with(r, cell.unwrap_or(fetcher()), grant)?;
    loop {
        if let Poll::Done(res) = p {
            return res;
        }
        crate::devices::net::pump();
        crate::devices::net::wait_a_bit(2_000);
        p = f.poll();
    }
}

/// Run the engine on a response. `mode`: "page" or "body".
pub fn engine(mode: &str, url: &Url, raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut input = format!("{} {}\n", mode, url.to_string()).into_bytes();
    input.extend_from_slice(raw);
    let o = task::run_with_input("darwood-engine", 0, &input);
    match &o.ending {
        Ending::Exited(0) => {
            if let Some(m) = o.emitted.strip_prefix(b"ERR\t") {
                return Err(String::from_utf8_lossy(&m[..m.len().min(200)]).into_owned());
            }
            Ok(o.emitted)
        }
        _ => Err(format!("the page engine {}", ending_text(&o).trim_start_matches("the fetcher "))),
    }
}

// ---- the page format (hostile input: from the engine, which read a hostile page) ---------------

pub const MAX_BLOCKS: usize = 20_000;
pub const MAX_RUNS: usize = 60_000;
pub const MAX_LINKS: usize = 20_000;
pub const MAX_IMAGES: usize = 500;
pub const MAX_FIELDS: usize = 512;
pub const MAX_FORMS: usize = 64;
pub const MAX_OPTIONS: usize = 200;
pub const MAX_TEXT: usize = 8192;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    P,
    H(u8),
    Li(u8),
    Pre,
    Quote,
    Row,
    Hr,
    Image(usize),
}

#[derive(Clone, Debug)]
pub enum Piece {
    Text { text: String, bold: bool, italic: bool, code: bool, link: usize },
    Br,
    Field(usize),
}

#[derive(Clone, Debug)]
pub struct Block {
    pub kind: Kind,
    pub marker: String,
    pub pieces: Vec<Piece>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum FieldKind {
    Text,
    Password,
    Hidden,
    Checkbox,
    Radio,
    Submit,
    Button,
    Textarea,
    Select,
}

#[derive(Clone, Debug)]
pub struct Field {
    pub form: usize,
    pub kind: FieldKind,
    pub name: String,
    pub value: String,
    pub checked: bool,
    pub size: u32,
    pub label: String,
    pub options: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct Form {
    pub post: bool,
    pub action: Url,
}

#[derive(Clone, Debug)]
pub struct ImageRef {
    pub url: Url,
    pub alt: String,
    pub w: u32,
    pub h: u32,
    pub link: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Page {
    pub url: Option<Url>,
    pub title: String,
    pub status: Option<(u16, String)>,
    pub blocks: Vec<Block>,
    /// links[id - 1]
    pub links: Vec<Url>,
    pub images: Vec<ImageRef>,
    pub fields: Vec<Field>,
    /// forms[id - 1]
    pub forms: Vec<Option<Form>>,
    pub redirect: Option<Url>,
    /// A picture, or another file: (media type, size).
    pub image: Option<String>,
    pub file: Option<(String, u64)>,
    pub cut: bool,
}

fn num(s: Option<&&str>, max: u64) -> Result<u64, &'static str> {
    let s = s.ok_or("missing field")?;
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("bad number");
    }
    let v: u64 = s.parse().map_err(|_| "bad number")?;
    if v > max {
        return Err("number out of range");
    }
    Ok(v)
}

fn text(s: Option<&&str>, max: usize) -> String {
    let s = s.copied().unwrap_or("");
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].chars().filter(|c| !c.is_control()).collect()
}

fn url(s: Option<&&str>) -> Result<Url, &'static str> {
    weburl::parse(s.ok_or("missing address")?)
}

/// Parse the engine's page format. Every count is bounded; anything malformed is refused.
pub fn parse(out: &[u8]) -> Result<Page, &'static str> {
    let s = core::str::from_utf8(out).map_err(|_| "page is not UTF-8")?;
    let mut lines = s.split('\n');
    if lines.next() != Some("DARWOOD\t1") {
        return Err("not a Darwood page");
    }
    let mut p = Page::default();
    let mut runs = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.splitn(9, '\t').collect();
        let need_block = |p: &mut Page| {
            if p.blocks.is_empty() {
                p.blocks.push(Block { kind: Kind::P, marker: String::new(), pieces: Vec::new() });
            }
        };
        match f[0] {
            "URL" => p.url = Some(url(f.get(1))?),
            "TITLE" => p.title = text(f.get(1), 512),
            "STATUS" => p.status = Some((num(f.get(1), 999)? as u16, text(f.get(2), 200))),
            "REDIRECT" => p.redirect = Some(url(f.get(1))?),
            "IMAGE" => p.image = Some(text(f.get(1), 100)),
            "FILE" => p.file = Some((text(f.get(1), 100), num(f.get(2), u32::MAX as u64)?)),
            "CUT" => p.cut = true,
            "P" | "PRE" | "QUOTE" | "ROW" | "HR" | "H" | "LI" => {
                if p.blocks.len() >= MAX_BLOCKS {
                    p.cut = true;
                    break;
                }
                let (kind, marker) = match f[0] {
                    "P" => (Kind::P, String::new()),
                    "PRE" => (Kind::Pre, String::new()),
                    "QUOTE" => (Kind::Quote, String::new()),
                    "ROW" => (Kind::Row, String::new()),
                    "HR" => (Kind::Hr, String::new()),
                    "H" => (Kind::H(num(f.get(1), 6)?.max(1) as u8), String::new()),
                    _ => (Kind::Li(num(f.get(1), 1000)?.clamp(1, 8) as u8), text(f.get(2), 16)),
                };
                p.blocks.push(Block { kind, marker, pieces: Vec::new() });
            }
            "T" => {
                runs += 1;
                if runs > MAX_RUNS {
                    p.cut = true;
                    break;
                }
                let flags = f.get(1).copied().ok_or("missing field")?;
                if flags.len() > 3 || !flags.bytes().all(|b| b"bic-".contains(&b)) {
                    return Err("bad flags");
                }
                let link = num(f.get(2), MAX_LINKS as u64)? as usize;
                if link > p.links.len() {
                    return Err("link not defined");
                }
                need_block(&mut p);
                let t = text(f.get(3), MAX_TEXT);
                p.blocks.last_mut().unwrap().pieces.push(Piece::Text {
                    text: t,
                    bold: flags.contains('b'),
                    italic: flags.contains('i'),
                    code: flags.contains('c'),
                    link,
                });
            }
            "BR" => {
                runs += 1;
                if runs > MAX_RUNS {
                    p.cut = true;
                    break;
                }
                need_block(&mut p);
                p.blocks.last_mut().unwrap().pieces.push(Piece::Br);
            }
            "LINK" => {
                let id = num(f.get(1), MAX_LINKS as u64)? as usize;
                if id != p.links.len() + 1 {
                    return Err("links out of order");
                }
                p.links.push(url(f.get(2))?);
            }
            "IMG" => {
                if p.images.len() >= MAX_IMAGES || p.blocks.len() >= MAX_BLOCKS {
                    continue;
                }
                let link = num(f.get(5), MAX_LINKS as u64)? as usize;
                if link > p.links.len() {
                    return Err("link not defined");
                }
                p.images.push(ImageRef {
                    url: url(f.get(1))?,
                    alt: text(f.get(2), 300),
                    w: num(f.get(3), 4096)? as u32,
                    h: num(f.get(4), 4096)? as u32,
                    link,
                });
                p.blocks.push(Block { kind: Kind::Image(p.images.len() - 1), marker: String::new(), pieces: Vec::new() });
            }
            "FORM" => {
                let id = num(f.get(1), MAX_FORMS as u64)? as usize;
                if id != p.forms.len() + 1 {
                    return Err("forms out of order");
                }
                let post = match f.get(2).copied() {
                    Some("GET") => false,
                    Some("POST") => true,
                    _ => return Err("bad form method"),
                };
                p.forms.push(Some(Form { post, action: url(f.get(3))? }));
            }
            "IN" => {
                if p.fields.len() >= MAX_FIELDS {
                    continue;
                }
                let form = num(f.get(1), MAX_FORMS as u64)? as usize;
                if form == 0 || form > p.forms.len() {
                    return Err("field outside a form");
                }
                let kind = match f.get(2).copied() {
                    Some("text") => FieldKind::Text,
                    Some("password") => FieldKind::Password,
                    Some("hidden") => FieldKind::Hidden,
                    Some("checkbox") => FieldKind::Checkbox,
                    Some("radio") => FieldKind::Radio,
                    Some("submit") => FieldKind::Submit,
                    Some("button") => FieldKind::Button,
                    Some("textarea") => FieldKind::Textarea,
                    Some("select") => FieldKind::Select,
                    _ => return Err("bad field type"),
                };
                let checked = match f.get(5).copied() {
                    Some("0") => false,
                    Some("1") => true,
                    _ => return Err("bad field"),
                };
                p.fields.push(Field {
                    form,
                    kind: kind.clone(),
                    name: text(f.get(3), 256),
                    value: text(f.get(4), 2048),
                    checked,
                    size: num(f.get(6), 200)? as u32,
                    label: text(f.get(7), 200),
                    options: Vec::new(),
                });
                if kind != FieldKind::Hidden {
                    need_block(&mut p);
                    let i = p.fields.len() - 1;
                    p.blocks.last_mut().unwrap().pieces.push(Piece::Field(i));
                }
            }
            "OPT" => {
                let Some(fl) = p.fields.last_mut() else { return Err("option outside a field") };
                if fl.kind != FieldKind::Select {
                    return Err("option outside a list");
                }
                if fl.options.len() < MAX_OPTIONS {
                    fl.options.push((text(f.get(1), 512), text(f.get(2), 200)));
                }
            }
            _ => return Err("unknown line"),
        }
    }
    if p.url.is_none() {
        return Err("page without an address");
    }
    Ok(p)
}

/// Known answers and hostile cases for the page-format parser (boot self-test).
pub fn self_test() -> Result<usize, &'static str> {
    let mut n = 0;
    let ok = "DARWOOD\t1\nURL\thttps://example.test/a/b\nTITLE\tHi\nLINK\t1\thttps://example.test/x\nP\nT\tb\t1\tbold link\nT\t-\t0\t plain\nFORM\t1\tPOST\thttps://example.test/f\nIN\t1\ttext\tq\tv\t0\t20\tSearch\nIN\t1\tselect\ts\t2\t0\t0\ttwo\nOPT\t1\tone\nOPT\t2\ttwo\nIMG\thttps://example.test/i.png\talt\t10\t20\t1\nHR\n";
    let p = parse(ok.as_bytes())?;
    if p.title != "Hi" || p.links.len() != 1 || p.blocks.len() != 3 || p.fields.len() != 2 || p.fields[1].options.len() != 2 || p.images.len() != 1 || !p.forms[0].as_ref().is_some_and(|f| f.post) {
        return Err("known page parsed wrongly");
    }
    n += 1;
    let hostile: &[&str] = &[
        "",
        "DARWOOD\t2\nURL\thttps://a.test/",
        "DARWOOD\t1\nP\n",                                           // no address
        "DARWOOD\t1\nURL\tjavascript:alert(1)\n",                     // not http(s)
        "DARWOOD\t1\nURL\thttps://a.test/\nT\tb\t5\tx\n",             // link not defined
        "DARWOOD\t1\nURL\thttps://a.test/\nLINK\t2\thttps://a.test/\n", // out of order
        "DARWOOD\t1\nURL\thttps://a.test/\nT\tbz\t0\tx\n",            // bad flags
        "DARWOOD\t1\nURL\thttps://a.test/\nIN\t1\ttext\tq\tv\t0\t20\tx\n", // field without form
        "DARWOOD\t1\nURL\thttps://a.test/\nH\t99999999999\n",         // number too long
        "DARWOOD\t1\nURL\thttps://a.test/\nLINK\t1\thttps://user@a.test/\n", // credentials
        "DARWOOD\t1\nURL\thttps://a.test/\nFORM\t1\tPUT\thttps://a.test/\n",
        "DARWOOD\t1\nURL\thttps://a.test/\nOPT\tx\ty\n",
        "DARWOOD\t1\nURL\thttps://a.test/\nEXEC\trm\n",
        "DARWOOD\t1\nURL\thttps://a.test/\nIMG\thttps://a.test/i\tx\t99999\t1\t0\n",
    ];
    for h in hostile {
        if parse(h.as_bytes()).is_ok() {
            return Err("hostile page accepted");
        }
        n += 1;
    }
    if parse(&[0xFF, 0xFE, 0x00]).is_ok() {
        return Err("non-UTF-8 page accepted");
    }
    n += 1;
    // Bounds: more runs than allowed are cut, not kept.
    let mut big = String::from("DARWOOD\t1\nURL\thttps://a.test/\nP\n");
    for _ in 0..MAX_RUNS + 10 {
        big.push_str("T\t-\t0\tx\n");
    }
    let p = parse(big.as_bytes())?;
    if !p.cut || p.blocks[0].pieces.len() != MAX_RUNS {
        return Err("run limit not enforced");
    }
    n += 1;
    // Control characters in text are dropped.
    let p = parse(b"DARWOOD\t1\nURL\thttps://a.test/\nP\nT\t-\t0\ta\x1b[2Jb\n")?;
    match &p.blocks[0].pieces[0] {
        Piece::Text { text, .. } if text == "a[2Jb" => {}
        _ => return Err("control characters kept"),
    }
    n += 1;
    // Addresses: resolution and refusals.
    let base = weburl::parse("https://Example.test:443/dir/page.html?q=1#frag")?;
    let cases: &[(&str, Option<&str>)] = &[
        ("other.html", Some("https://example.test/dir/other.html")),
        ("../up/x?y=1", Some("https://example.test/up/x?y=1")),
        ("/abs", Some("https://example.test/abs")),
        ("//cdn.test/p.png", Some("https://cdn.test/p.png")),
        ("?q=2", Some("https://example.test/dir/page.html?q=2")),
        ("#top", Some("https://example.test/dir/page.html?q=1")),
        ("http://a.test:8080/a b", Some("http://a.test:8080/a%20b")),
        ("javascript:alert(1)", None),
        ("JaVaScRiPt:alert(1)", None),
        ("mailto:x@y.test", None),
        ("data:text/html,x", None),
        ("http://user:pw@a.test/", None),
        ("http://0x7f.0.0.1/", None),
        ("http://010.0.0.1/", None),
        ("http://2130706433/", None),
        ("http://a.test:99999/", None),
        ("http://a..test/", None),
    ];
    for (r, want) in cases {
        let got = weburl::resolve(&base, r).map(|u| u.to_string());
        if got.as_deref() != *want {
            return Err("address resolved wrongly");
        }
        n += 1;
    }
    for (a, private) in [("10.1.2.3", true), ("192.168.1.1", true), ("127.0.0.1", true), ("169.254.169.254", true), ("100.64.0.1", true), ("8.8.8.8", false), ("172.32.0.1", false)] {
        if weburl::dotted(a).map(|o| !weburl::public(o)) != Some(private) {
            return Err("public/private ranges wrong");
        }
        n += 1;
    }
    Ok(n)
}
