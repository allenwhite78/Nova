//! Darwood, NOVA's web browser (ADR-0028). This window is NOVA's own: the address bar, the
//! buttons, the layout and the drawing. It never reads anything a web server sent: pages are
//! fetched by the sandboxed `darwood-net` cell (one host per fetch, public addresses only
//! unless the owner asked for a local one) and read by the sandboxed `darwood-engine` cell
//! (only `emit`), which hands back a simple page format (`crate::web`). Pictures are decoded
//! by the file viewer cell. No scripts, no cookies, no plug-ins.

use super::{Action, App, Env, Mode};
use crate::gfx::{Canvas, Font, Rect, Rgb, BODY, BOLD, MONO, TITLE, UI_SMALL};
use crate::keyboard::{Key, KeyEvent};
use crate::web::{self, Block, FetchError, Field, FieldKind, Kind, Page, Piece, Poll, Request};
use crate::weburl::{self, Url};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

const BAR_H: i32 = 46;
const STATUS_H: i32 = 24;
const PAD: i32 = 24;
const MAX_WIDTH: i32 = 820;
const MAX_REDIRECTS: u32 = 8;
const MAX_HISTORY: usize = 100;
const MAX_BOOKMARKS: usize = 200;
/// Pictures fetched per page (the rest show their description).
const MAX_PICTURES: usize = 24;
const STORE_NS: &str = "nova:darwood";

// Button ids for `press` (agents and tests).
pub const B_BACK: u16 = 1;
pub const B_FORWARD: u16 = 2;
pub const B_RELOAD: u16 = 3;
pub const B_HOME: u16 = 4;
pub const B_BOOKMARK: u16 = 5;
pub const B_ADDRESS: u16 = 6;
pub const B_ANYWAY: u16 = 7;
pub const B_LINK: u16 = 1000; // + link id
pub const B_FIELD: u16 = 22000; // + field index

#[derive(Clone, Copy, PartialEq)]
enum Origin {
    /// Darwood's own pages (start page, errors): their links count as typed by the owner.
    Internal,
    Web { public: bool },
}

#[derive(Clone)]
enum Pic {
    Waiting,
    Loading,
    Shown { w: u32, h: u32, rgba: Vec<u8> },
    Failed(String),
    Skipped,
}

enum Job {
    Page { url: Url, req: Request, redirects: u32, push: bool, started_ms: u64 },
    Picture { idx: usize },
}

struct Item {
    r: Rect,
    what: What,
}

enum What {
    Text { font: &'static Font, text: String, link: usize, italic: bool, code: bool, base: i32 },
    Marker { text: String, base: i32 },
    Field(usize),
    Picture(usize),
    Rule,
    QuoteBar,
}

pub struct Darwood {
    address: String,
    editing: bool,
    cursor: usize,
    page: Page,
    origin: Origin,
    /// The page's address (None: the start page).
    current: Option<Url>,
    back: Vec<Url>,
    forward: Vec<Url>,
    status: String,
    error: bool,
    job: Option<(web::Fetch, Job)>,
    /// A navigation waiting for the fetcher (it runs one fetch at a time).
    queued: Option<Job>,
    pics: Vec<Pic>,
    fields: Vec<Field>,
    items: Vec<Item>,
    laid_w: i32,
    height: i32,
    scroll: i32,
    view_h: i32,
    focus: Option<Focus>,
    hits: Vec<(Rect, u16)>,
    bookmarks: Vec<(String, String)>,
    history: Vec<(String, String)>,
    loaded: bool,
    dirty_store: bool,
    /// A blocked private address the owner may still open (B_ANYWAY).
    anyway: Option<Url>,
    secure: bool,
    loaded_bytes: usize,
    load_ms: u64,
}

#[derive(Clone, Copy, PartialEq)]
enum Focus {
    Link(usize),
    Field(usize),
}

fn now_ms() -> u64 {
    crate::time::now_us() / 1000
}

fn human(n: usize) -> String {
    if n >= 1 << 20 {
        format!("{}.{} MB", n >> 20, (n % (1 << 20)) * 10 >> 20)
    } else if n >= 1024 {
        format!("{} KB", n >> 10)
    } else {
        format!("{} bytes", n)
    }
}

impl Darwood {
    pub fn new(command: Option<String>) -> Darwood {
        let mut d = Darwood {
            address: String::new(),
            editing: true,
            cursor: 0,
            page: Page::default(),
            origin: Origin::Internal,
            current: None,
            back: Vec::new(),
            forward: Vec::new(),
            status: String::from("Type an address and press Enter"),
            error: false,
            job: None,
            queued: None,
            pics: Vec::new(),
            fields: Vec::new(),
            items: Vec::new(),
            laid_w: 0,
            height: 0,
            scroll: 0,
            view_h: 400,
            focus: None,
            hits: Vec::new(),
            bookmarks: Vec::new(),
            history: Vec::new(),
            loaded: false,
            dirty_store: false,
            anyway: None,
            secure: false,
            loaded_bytes: 0,
            load_ms: 0,
        };
        d.load_store();
        d.start_page();
        if let Some(c) = command {
            d.go_typed(&c);
        }
        d
    }

    // ---- saved bookmarks and history (on the store, under the system's own namespace) ----

    fn load_store(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        let read = |key: &str, max: usize| -> Vec<(String, String)> {
            let Some(v) = crate::storage::get(STORE_NS, key) else { return Vec::new() };
            String::from_utf8_lossy(&v)
                .lines()
                .filter_map(|l| l.split_once('\t'))
                .filter(|(_, u)| weburl::parse(u).is_ok())
                .take(max)
                .map(|(t, u)| (t.chars().take(200).collect(), u.to_string()))
                .collect()
        };
        self.bookmarks = read("bookmarks", MAX_BOOKMARKS);
        self.history = read("history", MAX_HISTORY);
    }

    fn save_store(&mut self) {
        if !self.dirty_store {
            return;
        }
        self.dirty_store = false;
        let ser = |v: &[(String, String)]| -> Vec<u8> {
            v.iter()
                .map(|(t, u)| format!("{}\t{}\n", t.replace(['\t', '\n'], " "), u))
                .collect::<String>()
                .into_bytes()
        };
        let _ = crate::storage::put(STORE_NS, "bookmarks", &ser(&self.bookmarks));
        let _ = crate::storage::put(STORE_NS, "history", &ser(&self.history));
    }

    fn remember(&mut self, url: &Url, title: &str) {
        let u = url.to_string();
        self.history.retain(|(_, x)| *x != u);
        self.history.insert(0, (String::from(if title.is_empty() { u.as_str() } else { title }), u));
        self.history.truncate(MAX_HISTORY);
        self.dirty_store = true;
    }

    fn bookmarked(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|u| self.bookmarks.iter().any(|(_, x)| *x == u.to_string()))
    }

    fn toggle_bookmark(&mut self) {
        let Some(u) = self.current.clone() else { return };
        let s = u.to_string();
        if self.bookmarked() {
            self.bookmarks.retain(|(_, x)| *x != s);
            self.status = String::from("Bookmark removed");
        } else if self.bookmarks.len() < MAX_BOOKMARKS {
            let t = if self.page.title.is_empty() { s.clone() } else { self.page.title.clone() };
            self.bookmarks.insert(0, (t, s));
            self.status = String::from("Bookmarked");
        }
        self.dirty_store = true;
    }

    // ---- pages Darwood makes itself ----

    fn set_page(&mut self, page: Page, origin: Origin, current: Option<Url>) {
        self.page = page;
        self.origin = origin;
        self.current = current;
        self.fields = self.page.fields.clone();
        self.pics = self
            .page
            .images
            .iter()
            .enumerate()
            .map(|(i, _)| if i < MAX_PICTURES { Pic::Waiting } else { Pic::Skipped })
            .collect();
        self.laid_w = 0;
        self.scroll = 0;
        self.focus = None;
        self.anyway = None;
        if let Some(u) = &self.current {
            self.address = u.to_string();
            self.editing = false;
        }
    }

    fn internal(title: &str, blocks: Vec<(Kind, Vec<(String, usize, bool)>)>, links: Vec<Url>) -> Page {
        let mut p = Page { title: String::from(title), links, ..Page::default() };
        for (kind, runs) in blocks {
            p.blocks.push(Block {
                kind,
                marker: if matches!(kind, Kind::Li(_)) { String::from("•") } else { String::new() },
                pieces: runs
                    .into_iter()
                    .map(|(text, link, bold)| Piece::Text { text, bold, italic: false, code: false, link })
                    .collect(),
            });
        }
        p
    }

    fn start_page(&mut self) {
        let mut links = Vec::new();
        let mut blocks: Vec<(Kind, Vec<(String, usize, bool)>)> = Vec::new();
        blocks.push((Kind::H(1), alloc::vec![(String::from("Darwood"), 0, false)]));
        blocks.push((
            Kind::P,
            alloc::vec![(String::from("A light web browser for NOVA. Type an address above (example.com, or a full https:// address) and press Enter."), 0, false)],
        ));
        let list = |title: &str, v: &[(String, String)], links: &mut Vec<Url>, blocks: &mut Vec<(Kind, Vec<(String, usize, bool)>)>| {
            if v.is_empty() {
                return;
            }
            blocks.push((Kind::H(3), alloc::vec![(String::from(title), 0, false)]));
            for (t, u) in v.iter().take(12) {
                if let Ok(url) = weburl::parse(u) {
                    links.push(url);
                    blocks.push((Kind::Li(1), alloc::vec![(t.clone(), links.len(), false), (format!("  {}", u), 0, false)]));
                }
            }
        };
        list("Bookmarks", &self.bookmarks.clone(), &mut links, &mut blocks);
        list("Recently visited", &self.history.clone(), &mut links, &mut blocks);
        blocks.push((Kind::H(3), alloc::vec![(String::from("How Darwood keeps you safe"), 0, false)]));
        for t in [
            "Pages are fetched by a sandboxed program that can reach only the one site you asked for, and only public addresses unless you typed a local one.",
            "What a site sends is read by another sandboxed program that can do nothing but hand back the page. NOVA never reads it itself.",
            "No scripts run. No cookies are kept. Secure (https) pages are checked against public certificate authorities.",
        ] {
            blocks.push((Kind::Li(1), alloc::vec![(String::from(t), 0, false)]));
        }
        let page = Self::internal("Darwood", blocks, links);
        self.set_page(page, Origin::Internal, None);
        self.address.clear();
        self.cursor = 0;
        self.editing = true;
        self.status = String::from("Type an address and press Enter");
        self.error = false;
    }

    fn message_page(&mut self, title: &str, lines: &[&str], url: Option<Url>) {
        let mut blocks: Vec<(Kind, Vec<(String, usize, bool)>)> = alloc::vec![(Kind::H(2), alloc::vec![(String::from(title), 0, false)])];
        for l in lines {
            blocks.push((Kind::P, alloc::vec![(String::from(*l), 0, false)]));
        }
        let page = Self::internal(title, blocks, Vec::new());
        let keep = url.as_ref().map(|u| u.to_string());
        self.set_page(page, Origin::Internal, None);
        if let Some(a) = keep {
            self.address = a;
            self.editing = false;
        }
    }

    // ---- navigation ----

    fn go_typed(&mut self, text: &str) {
        match weburl::from_typed(text) {
            Ok(u) => {
                // The owner asked for this address: a local one is allowed if typed as such.
                let public_only = !u.private_address();
                self.go(u, public_only, None, true);
            }
            Err(e) => {
                self.status = format!("Can't open that: {}", e);
                self.error = true;
            }
        }
    }

    fn follow(&mut self, url: Url) {
        let public_only = match self.origin {
            Origin::Internal => !url.private_address(),
            Origin::Web { public } => public,
        };
        self.go(url, public_only, None, true);
    }

    fn go(&mut self, url: Url, public_only: bool, post: Option<(String, Vec<u8>)>, push: bool) {
        if let Some((f, _)) = self.job.take() {
            f.cancel();
        }
        self.queued = None;
        self.address = url.to_string();
        self.editing = false;
        self.error = false;
        self.status = format!("Opening {}…", url.authority());
        let req = Request { url: url.clone(), post, public_only };
        self.queued = Some(Job::Page { url, req, redirects: 0, push, started_ms: now_ms() });
    }

    fn back(&mut self) {
        if let Some(u) = self.back.pop() {
            if let Some(c) = self.current.clone() {
                self.forward.push(c);
            }
            let p = self.origin_public_for(&u);
            self.go(u, p, None, false);
        }
    }

    fn forward(&mut self) {
        if let Some(u) = self.forward.pop() {
            if let Some(c) = self.current.clone() {
                self.back.push(c);
            }
            let p = self.origin_public_for(&u);
            self.go(u, p, None, false);
        }
    }

    /// Going back or forward: as if the owner typed the address.
    fn origin_public_for(&self, u: &Url) -> bool {
        !u.private_address()
    }

    fn reload(&mut self) {
        if self.job.is_some() {
            if let Some((f, _)) = self.job.take() {
                f.cancel();
            }
            self.status = String::from("Stopped");
            return;
        }
        if let Some(u) = self.current.clone() {
            let p = match self.origin {
                Origin::Web { public } => public,
                Origin::Internal => !u.private_address(),
            };
            self.go(u, p, None, false);
        }
    }

    /// Start whatever is waiting, or the next picture.
    fn pump(&mut self) -> bool {
        if self.job.is_some() {
            return false;
        }
        let job = match self.queued.take() {
            Some(j) => j,
            None => {
                let Some(i) = self.pics.iter().position(|p| matches!(p, Pic::Waiting)) else { return false };
                self.pics[i] = Pic::Loading;
                Job::Picture { idx: i }
            }
        };
        let req = match &job {
            Job::Page { req, .. } => Request { url: req.url.clone(), post: req.post.clone(), public_only: req.public_only },
            Job::Picture { idx } => Request {
                url: self.page.images[*idx].url.clone(),
                post: None,
                public_only: match self.origin {
                    Origin::Web { public } => public,
                    Origin::Internal => true,
                },
            },
        };
        match web::start(&req) {
            Ok((f, Poll::Running)) => self.job = Some((f, job)),
            Ok((_, Poll::Done(r))) => self.finish(job, r),
            Err(e) => self.finish(job, Err(e)),
        }
        true
    }

    fn finish(&mut self, job: Job, r: Result<Vec<u8>, FetchError>) {
        match job {
            Job::Picture { idx } => {
                self.pics[idx] = match r {
                    Ok(raw) => self.decode_picture(idx, &raw),
                    Err(e) => Pic::Failed(e.text()),
                };
                self.laid_w = 0;
            }
            Job::Page { url, req, redirects, push, started_ms } => {
                let raw = match r {
                    Ok(raw) => raw,
                    Err(FetchError::Private) => {
                        self.message_page(
                            "Blocked: a private address",
                            &[
                                &format!("{} is on a private network (your router, a printer, another computer).", url.authority()),
                                "Darwood doesn't let a public page, or a name you typed, reach private addresses: a web site could use that to attack the devices around you.",
                                "If you meant to open a device on your own network, press \"Open anyway\" below the address bar.",
                            ],
                            Some(url.clone()),
                        );
                        self.anyway = Some(url);
                        self.status = String::from("Blocked: private address");
                        self.error = true;
                        return;
                    }
                    Err(FetchError::Other(e)) => {
                        self.message_page("Darwood can't open this page", &[&e, &url.to_string()], Some(url));
                        self.status = format!("Failed: {}", e);
                        self.error = true;
                        return;
                    }
                };
                let bytes = raw.len();
                let out = match web::engine("page", &url, &raw) {
                    Ok(o) => o,
                    Err(e) => {
                        self.message_page("Darwood can't show this page", &[&e], Some(url));
                        self.status = format!("Failed: {}", e);
                        self.error = true;
                        return;
                    }
                };
                let page = match web::parse(&out) {
                    Ok(p) => p,
                    Err(e) => {
                        self.message_page("Darwood can't show this page", &[&format!("the page engine's answer was refused: {}", e)], Some(url));
                        self.error = true;
                        return;
                    }
                };
                if let Some(to) = page.redirect.clone() {
                    if redirects >= MAX_REDIRECTS {
                        self.message_page("Too many redirects", &[&url.to_string()], Some(url));
                        self.error = true;
                        return;
                    }
                    // A redirect keeps the request's rule (a public page can't bounce to a
                    // private address), and turns a POST into a GET.
                    self.status = format!("Redirected to {}…", to.authority());
                    let req = Request { url: to.clone(), post: None, public_only: req.public_only || web::counts_as_public(&url) };
                    self.queued = Some(Job::Page { url: to, req, redirects: redirects + 1, push, started_ms });
                    return;
                }
                if push {
                    if let Some(c) = self.current.clone() {
                        self.back.push(c);
                        if self.back.len() > 100 {
                            self.back.remove(0);
                        }
                    }
                    self.forward.clear();
                }
                let public = req.public_only || web::counts_as_public(&url);
                let mut page = page;
                if let Some(mt) = page.image.clone() {
                    // A picture on its own: show it as the page.
                    page.images.push(web::ImageRef { url: url.clone(), alt: format!("{} picture", mt), w: 0, h: 0, link: 0 });
                    page.blocks.push(Block { kind: Kind::Image(0), marker: String::new(), pieces: Vec::new() });
                }
                if let Some((mt, n)) = page.file.clone() {
                    page.blocks.push(Block {
                        kind: Kind::P,
                        marker: String::new(),
                        pieces: alloc::vec![Piece::Text {
                            text: format!("This is a file Darwood doesn't show ({}, {}). Darwood doesn't save downloads yet.", mt, human(n as usize)),
                            bold: false,
                            italic: false,
                            code: false,
                            link: 0
                        }],
                    });
                }
                let title = page.title.clone();
                self.secure = url.https;
                self.loaded_bytes = bytes;
                self.load_ms = now_ms().saturating_sub(started_ms);
                self.set_page(page, Origin::Web { public }, Some(url.clone()));
                if self.pics.len() == 1 && self.page.image.is_some() {
                    // The response is the picture: no second fetch.
                    self.pics[0] = self.decode_picture(0, &raw);
                }
                self.remember(&url, &title);
                self.status = match &self.page.status {
                    Some((c, r)) => format!("{} {} · {}", c, r, human(bytes)),
                    None => format!("Loaded {} in {} ms", human(bytes), self.load_ms),
                };
                if self.page.cut {
                    self.status.push_str(" · cut short (too large)");
                }
            }
        }
    }

    fn decode_picture(&self, idx: usize, raw: &[u8]) -> Pic {
        let url = &self.page.images[idx].url;
        let body = match web::engine("body", url, raw) {
            Ok(b) => b,
            Err(e) => return Pic::Failed(e),
        };
        let nl = body.iter().take(256).position(|&b| b == b'\n').unwrap_or(0);
        let head = String::from_utf8_lossy(&body[..nl]).into_owned();
        if !head.starts_with("BODY\t2") {
            return Pic::Failed(String::from("the server didn't send the picture"));
        }
        let name = url.path().rsplit('/').next().unwrap_or("picture").to_string();
        let name = if name.contains('.') { name } else { format!("{}.img", name) };
        match crate::view::raw(&name, &body[nl + 1..], 760, 1200, 0).and_then(|o| crate::view::parse(&o)) {
            Ok(crate::view::Viewed::Image { shown_w, shown_h, rgba, .. }) => Pic::Shown { w: shown_w, h: shown_h, rgba },
            Ok(_) => Pic::Failed(String::from("not a picture Darwood can show")),
            Err(e) => Pic::Failed(e),
        }
    }

    // ---- forms ----

    fn submit(&mut self, form: usize, by: Option<usize>) {
        let Some(Some(f)) = self.page.forms.get(form.wrapping_sub(1)).cloned() else { return };
        let mut pairs: Vec<(String, String)> = Vec::new();
        for (i, fl) in self.fields.iter().enumerate() {
            if fl.form != form || fl.name.is_empty() {
                continue;
            }
            let include = match fl.kind {
                FieldKind::Text | FieldKind::Password | FieldKind::Hidden | FieldKind::Textarea | FieldKind::Select => true,
                FieldKind::Checkbox | FieldKind::Radio => fl.checked,
                FieldKind::Submit => by == Some(i),
                FieldKind::Button => false,
            };
            if include {
                pairs.push((fl.name.clone(), fl.value.clone()));
            }
        }
        let encoded = weburl::form_encode(&pairs);
        let public_only = match self.origin {
            Origin::Web { public } => public,
            Origin::Internal => !f.action.private_address(),
        };
        if f.post {
            self.go(f.action, public_only, Some((String::from("application/x-www-form-urlencoded"), encoded.into_bytes())), true);
        } else {
            let mut u = f.action.clone();
            u.target = format!("{}?{}", u.path(), encoded);
            if u.target.len() > weburl::MAX_URL {
                self.status = String::from("Too much to send in an address");
                self.error = true;
                return;
            }
            self.go(u, public_only, None, true);
        }
    }

    fn activate_field(&mut self, i: usize) {
        let Some(fl) = self.fields.get(i).cloned() else { return };
        self.focus = Some(Focus::Field(i));
        self.editing = false;
        match fl.kind {
            FieldKind::Checkbox => self.fields[i].checked = !fl.checked,
            FieldKind::Radio => {
                for (j, o) in self.fields.iter_mut().enumerate() {
                    if o.form == fl.form && o.kind == FieldKind::Radio && o.name == fl.name {
                        o.checked = j == i;
                    }
                }
            }
            FieldKind::Select => {
                if !fl.options.is_empty() {
                    let k = fl.options.iter().position(|(v, _)| *v == fl.value).map_or(0, |k| (k + 1) % fl.options.len());
                    self.fields[i].value = fl.options[k].0.clone();
                    self.fields[i].label = fl.options[k].1.clone();
                }
            }
            FieldKind::Submit => self.submit(fl.form, Some(i)),
            _ => {}
        }
    }

    fn activate_link(&mut self, id: usize) {
        if let Some(u) = self.page.links.get(id.wrapping_sub(1)).cloned() {
            self.follow(u);
        }
    }

    // ---- layout ----

    fn layout(&mut self, width: i32) {
        self.items.clear();
        let w = width.min(MAX_WIDTH + 2 * PAD);
        let x0 = (width - w) / 2 + PAD;
        let maxw = w - 2 * PAD;
        let mut y = 16;
        let blocks = core::mem::take(&mut self.page.blocks);
        for b in blocks.iter() {
            match b.kind {
                Kind::Hr => {
                    y += 8;
                    self.items.push(Item { r: Rect::new(x0, y, maxw, 1), what: What::Rule });
                    y += 10;
                }
                Kind::Image(i) => {
                    let (pw, ph) = self.picture_size(i, maxw);
                    if ph > 0 {
                        self.items.push(Item { r: Rect::new(x0, y + 4, pw, ph), what: What::Picture(i) });
                        y += ph + 10;
                    }
                }
                _ => y = self.lay_block(b, x0, y, maxw),
            }
        }
        self.page.blocks = blocks;
        self.height = y + 24;
        self.laid_w = width;
    }

    fn picture_size(&self, i: usize, maxw: i32) -> (i32, i32) {
        let im = &self.page.images[i];
        match &self.pics[i] {
            Pic::Shown { w, h, .. } => {
                let (mut dw, mut dh) = (*w as i32, *h as i32);
                if im.w > 0 && im.h > 0 {
                    dw = im.w as i32;
                    dh = im.h as i32;
                }
                if dw > maxw {
                    dh = dh * maxw / dw.max(1);
                    dw = maxw;
                }
                (dw.max(1), dh.max(1))
            }
            _ => {
                let label = self.picture_label(i);
                let lw = UI_SMALL.measure(&label, 0) + 20;
                if im.w > 0 && im.h > 0 {
                    let (mut dw, mut dh) = (im.w as i32, im.h as i32);
                    if dw > maxw {
                        dh = dh * maxw / dw.max(1);
                        dw = maxw;
                    }
                    (dw.max(lw.min(maxw)), dh.max(28))
                } else {
                    (lw.min(maxw), 28)
                }
            }
        }
    }

    fn picture_label(&self, i: usize) -> String {
        let im = &self.page.images[i];
        let alt = if im.alt.is_empty() { String::from("picture") } else { im.alt.clone() };
        match &self.pics[i] {
            Pic::Waiting | Pic::Loading => format!("{} · loading", alt),
            Pic::Failed(e) => format!("{} · {}", alt, e),
            Pic::Skipped => format!("{} · not loaded", alt),
            Pic::Shown { .. } => alt,
        }
    }

    fn lay_block(&mut self, b: &Block, x0: i32, mut y: i32, maxw: i32) -> i32 {
        let (font, gap): (&'static Font, i32) = match b.kind {
            Kind::H(1) | Kind::H(2) => (&TITLE, 14),
            Kind::H(_) => (&BOLD, 10),
            Kind::Pre => (&MONO, 8),
            _ => (&BODY, 8),
        };
        let mut x_start = x0;
        let mut width = maxw;
        if let Kind::Li(d) = b.kind {
            let indent = 22 * d as i32;
            x_start = x0 + indent;
            width = maxw - indent;
            let m = if b.marker.is_empty() { String::new() } else { b.marker.clone() };
            if !m.is_empty() {
                let mw = BODY.measure(&m, 0);
                self.items.push(Item {
                    r: Rect::new(x_start - mw - 8, y, mw, BODY.line as i32),
                    what: What::Marker { text: m, base: BODY.ascent as i32 },
                });
            }
        }
        if b.kind == Kind::Quote {
            x_start = x0 + 18;
            width = maxw - 18;
        }
        let top = y;
        let line_h = |f: &Font| f.line as i32 + 4;
        let mut lh = line_h(font);
        let mut x = x_start;
        let mut line_items: Vec<usize> = Vec::new();
        let wrap = b.kind != Kind::Pre;
        let newline = |me: &mut Darwood, x: &mut i32, y: &mut i32, lh: &mut i32, line_items: &mut Vec<usize>| {
            // Align the line's items on one baseline.
            let base = line_items.iter().map(|&k| match &me.items[k].what {
                What::Text { base, .. } => *base,
                _ => 0,
            }).max().unwrap_or(0);
            for &k in line_items.iter() {
                let it = &mut me.items[k];
                if let What::Text { base: b, .. } = &mut it.what {
                    it.r.y += base - *b;
                    *b = base;
                }
            }
            line_items.clear();
            *y += *lh;
            *x = x_start;
            *lh = line_h(font);
        };
        for piece in b.pieces.iter() {
            match piece {
                Piece::Br => newline(self, &mut x, &mut y, &mut lh, &mut line_items),
                Piece::Field(i) => {
                    let (fw, fh) = self.field_size(*i, width);
                    if x + fw > x_start + width && x > x_start {
                        newline(self, &mut x, &mut y, &mut lh, &mut line_items);
                    }
                    self.items.push(Item { r: Rect::new(x, y, fw, fh), what: What::Field(*i) });
                    x += fw + 8;
                    lh = lh.max(fh + 6);
                }
                Piece::Text { text, bold, italic, code, link } => {
                    let f: &'static Font = if *code || b.kind == Kind::Pre {
                        &MONO
                    } else if *bold && core::ptr::eq(font, &BODY) {
                        &BOLD
                    } else {
                        font
                    };
                    lh = lh.max(line_h(f));
                    // Words with the spaces before them, so a line can break between them.
                    let mut rest = text.as_str();
                    while !rest.is_empty() {
                        let cut = if wrap {
                            let lead = rest.len() - rest.trim_start_matches(' ').len();
                            rest[lead..].find(' ').map_or(rest.len(), |k| k + lead)
                        } else {
                            rest.len()
                        };
                        let mut word = &rest[..cut];
                        rest = &rest[cut..];
                        let mut ww = f.measure(word, 0);
                        if wrap && x + ww > x_start + width && x > x_start {
                            newline(self, &mut x, &mut y, &mut lh, &mut line_items);
                            lh = lh.max(line_h(f));
                            word = word.trim_start_matches(' ');
                            ww = f.measure(word, 0);
                        }
                        if word.is_empty() {
                            continue;
                        }
                        // A word wider than the line is cut into pieces.
                        let mut word = String::from(word);
                        while wrap && ww > width {
                            let mut end = 0;
                            for (k, ch) in word.char_indices() {
                                let nx = k + ch.len_utf8();
                                if f.measure(&word[..nx], 0) > width - (x - x_start) {
                                    break;
                                }
                                end = nx;
                            }
                            if end == 0 {
                                end = word.chars().next().map_or(1, |c| c.len_utf8());
                            }
                            let head: String = word[..end].into();
                            let hw = f.measure(&head, 0);
                            line_items.push(self.items.len());
                            self.items.push(Item {
                                r: Rect::new(x, y, hw, f.line as i32),
                                what: What::Text { font: f, text: head, link: *link, italic: *italic, code: *code, base: f.ascent as i32 },
                            });
                            newline(self, &mut x, &mut y, &mut lh, &mut line_items);
                            word = word[end..].into();
                            ww = f.measure(&word, 0);
                        }
                        if word.is_empty() {
                            continue;
                        }
                        line_items.push(self.items.len());
                        self.items.push(Item {
                            r: Rect::new(x, y, ww, f.line as i32),
                            what: What::Text { font: f, text: word, link: *link, italic: *italic, code: *code, base: f.ascent as i32 },
                        });
                        x += ww;
                    }
                }
            }
        }
        if x > x_start || !line_items.is_empty() {
            newline(self, &mut x, &mut y, &mut lh, &mut line_items);
        }
        if b.kind == Kind::Quote && y > top {
            self.items.push(Item { r: Rect::new(x0 + 4, top, 3, y - top), what: What::QuoteBar });
        }
        if b.kind == Kind::Row {
            self.items.push(Item { r: Rect::new(x0, y + 2, maxw, 1), what: What::Rule });
            y += 4;
        }
        if y == top {
            y
        } else {
            y + gap
        }
    }

    fn field_size(&self, i: usize, width: i32) -> (i32, i32) {
        let f = &self.fields[i];
        match f.kind {
            FieldKind::Checkbox | FieldKind::Radio => (18, 18),
            FieldKind::Submit | FieldKind::Button => ((BOLD.measure(&self.field_text(i), 0) + 24).min(width), 28),
            FieldKind::Select => ((BODY.measure(&self.field_text(i), 0) + 40).clamp(80, width), 28),
            FieldKind::Textarea => (width.min(520), 84),
            _ => ((f.size as i32 * 9 + 16).clamp(120, width.min(420)), 28),
        }
    }

    fn field_text(&self, i: usize) -> String {
        let f = &self.fields[i];
        match f.kind {
            FieldKind::Submit | FieldKind::Button => {
                if !f.label.is_empty() {
                    f.label.clone()
                } else if !f.value.is_empty() {
                    f.value.clone()
                } else {
                    String::from("Submit")
                }
            }
            FieldKind::Select => format!("{} ▾", if f.label.is_empty() { &f.value } else { &f.label }),
            FieldKind::Password => "•".repeat(f.value.chars().count().min(64)),
            _ => f.value.clone(),
        }
    }

    // ---- input ----

    fn scroll_by(&mut self, dy: i32) {
        let max = (self.height - self.view_h).max(0);
        self.scroll = (self.scroll + dy).clamp(0, max);
    }

    /// Links and fields in page order, for Tab.
    fn focusables(&self) -> Vec<(Focus, i32)> {
        let mut v: Vec<(Focus, i32)> = Vec::new();
        for it in self.items.iter() {
            let f = match &it.what {
                What::Text { link, .. } if *link != 0 => Focus::Link(*link),
                What::Field(i) => Focus::Field(*i),
                What::Picture(i) if self.page.images[*i].link != 0 => Focus::Link(self.page.images[*i].link),
                _ => continue,
            };
            if v.last().map(|l| l.0) != Some(f) {
                v.push((f, it.r.y));
            }
        }
        v
    }

    fn tab(&mut self, back: bool) {
        let all = self.focusables();
        if all.is_empty() {
            return;
        }
        let at = self.focus.and_then(|f| all.iter().position(|x| x.0 == f));
        let k = match (at, back) {
            (None, false) => 0,
            (None, true) => all.len() - 1,
            (Some(i), false) => (i + 1) % all.len(),
            (Some(i), true) => (i + all.len() - 1) % all.len(),
        };
        self.focus = Some(all[k].0);
        self.editing = false;
        let y = all[k].1;
        if y < self.scroll || y > self.scroll + self.view_h - 40 {
            self.scroll = (y - self.view_h / 3).clamp(0, (self.height - self.view_h).max(0));
        }
    }

    fn edit_address(&mut self, k: &KeyEvent) -> bool {
        match k.key {
            Key::Char(c) if !k.ctrl && !c.is_control() => {
                if self.address.len() < weburl::MAX_URL {
                    let at = self.byte_at(self.cursor);
                    self.address.insert(at, c);
                    self.cursor += 1;
                }
            }
            Key::Backspace if self.cursor > 0 => {
                let at = self.byte_at(self.cursor - 1);
                self.address.remove(at);
                self.cursor -= 1;
            }
            Key::Delete if self.cursor < self.address.chars().count() => {
                let at = self.byte_at(self.cursor);
                self.address.remove(at);
            }
            Key::Left => self.cursor = self.cursor.saturating_sub(1),
            Key::Right => self.cursor = (self.cursor + 1).min(self.address.chars().count()),
            Key::Home => self.cursor = 0,
            Key::End => self.cursor = self.address.chars().count(),
            Key::Char('u') if k.ctrl => {
                self.address.clear();
                self.cursor = 0;
            }
            Key::Enter => {
                let a = self.address.clone();
                if !a.trim().is_empty() {
                    self.go_typed(&a);
                }
            }
            Key::Esc => {
                self.editing = false;
                self.address = self.current.as_ref().map(|u| u.to_string()).unwrap_or_default();
            }
            _ => return false,
        }
        true
    }

    fn byte_at(&self, chars: usize) -> usize {
        self.address.char_indices().nth(chars).map_or(self.address.len(), |(i, _)| i)
    }

    fn edit_field(&mut self, i: usize, k: &KeyEvent) -> bool {
        let kind = self.fields[i].kind.clone();
        let text_like = matches!(kind, FieldKind::Text | FieldKind::Password | FieldKind::Textarea);
        match k.key {
            Key::Char(c) if text_like && !k.ctrl && !c.is_control() => {
                if self.fields[i].value.len() < 2048 {
                    self.fields[i].value.push(c);
                }
            }
            Key::Backspace if text_like => {
                self.fields[i].value.pop();
            }
            Key::Enter if kind == FieldKind::Textarea && !k.ctrl => {
                if self.fields[i].value.len() < 2048 {
                    self.fields[i].value.push('\n');
                }
            }
            Key::Enter | Key::Char(' ') if !text_like => self.activate_field(i),
            Key::Enter => {
                let form = self.fields[i].form;
                self.submit(form, None);
            }
            Key::Esc => self.focus = None,
            _ => return false,
        }
        true
    }
}

fn link_colour(env: &Env) -> Rgb {
    env.accent
}

impl App for Darwood {
    fn name(&self) -> &'static str {
        "darwood"
    }

    fn title(&self) -> String {
        if self.page.title.is_empty() {
            match &self.current {
                Some(u) => format!("Darwood · {}", u.authority()),
                None => String::from("Darwood"),
            }
        } else {
            format!("{} · Darwood", self.page.title)
        }
    }

    fn render(&mut self, c: &mut Canvas, env: &Env) {
        let th = env.th;
        self.hits.clear();
        self.view_h = (c.h - BAR_H - STATUS_H).max(40);
        if self.laid_w != c.w {
            self.layout(c.w);
            self.scroll_by(0);
        }
        c.fill(Rect::new(0, 0, c.w, c.h), th.surface, 255);

        // ---- the page
        let top = BAR_H;
        c.set_scissor(Rect::new(0, top, c.w, self.view_h));
        let first = self.items.partition_point(|it| it.r.y + it.r.h + 40 < self.scroll);
        let hl = if env.mode == Mode::Dark { 60 } else { 36 };
        for k in first..self.items.len() {
            let it = &self.items[k];
            let y = it.r.y - self.scroll + top;
            if y > c.h {
                break;
            }
            let r = Rect::new(it.r.x, y, it.r.w, it.r.h);
            match &it.what {
                What::Text { font, text, link, italic, code, base } => {
                    let col = if *link != 0 {
                        link_colour(env)
                    } else if *italic {
                        th.dim
                    } else {
                        th.text
                    };
                    if *code {
                        c.fill(Rect::new(r.x - 1, r.y, r.w + 2, r.h), th.surface_alt, 255);
                    }
                    c.text(font, r.x, r.y + base, text, col, 0);
                    if *link != 0 {
                        let lead = font.measure(&text[..text.len() - text.trim_start().len()], 0);
                        c.fill(Rect::new(r.x + lead, r.y + base + 2, r.w - lead, 1), col, 140);
                        if self.focus == Some(Focus::Link(*link)) {
                            c.rrect_outline(Rect::new(r.x - 3, r.y - 1, r.w + 6, r.h + 3), 4, col, 255);
                        }
                        self.hits.push((r, B_LINK + (*link as u16)));
                    }
                }
                What::Marker { text, base } => {
                    c.text(&BODY, r.x, r.y + base, text, th.dim, 0);
                }
                What::Rule => c.fill(r, th.border, 255),
                What::QuoteBar => c.fill(r, env.accent, 160),
                What::Field(i) => {
                    let i = *i;
                    let f = &self.fields[i];
                    let focused = self.focus == Some(Focus::Field(i));
                    match f.kind {
                        FieldKind::Checkbox | FieldKind::Radio => {
                            let rad = if f.kind == FieldKind::Radio { 9 } else { 4 };
                            c.rrect(r, rad, th.surface_alt, 255);
                            c.rrect_outline(r, rad, if focused { env.accent } else { th.border }, 255);
                            if f.checked {
                                c.rrect(Rect::new(r.x + 4, r.y + 4, r.w - 8, r.h - 8), rad.min(5), env.accent, 255);
                            }
                        }
                        FieldKind::Submit | FieldKind::Button => {
                            c.rrect(r, 8, env.accent, if focused { 255 } else { 210 });
                            c.text_fit(&BOLD, r.x + 12, r.y + 19, &self.field_text(i), th.surface, r.w - 20);
                        }
                        _ => {
                            c.rrect(r, 6, th.surface_alt, 255);
                            c.rrect_outline(r, 6, if focused { env.accent } else { th.border }, 255);
                            let t = self.field_text(i);
                            if t.is_empty() && !f.label.is_empty() {
                                c.text_fit(&BODY, r.x + 8, r.y + 19, &f.label, th.faint, r.w - 16);
                            } else if f.kind == FieldKind::Textarea {
                                let mut yy = r.y + 19;
                                for l in t.lines().take(4) {
                                    c.text_fit(&BODY, r.x + 8, yy, l, th.text, r.w - 16);
                                    yy += 18;
                                }
                            } else {
                                let tw = BODY.measure(&t, 0);
                                // Show the end of a long value (where the typing is).
                                let shown: String = if tw > r.w - 16 {
                                    let mut s = String::new();
                                    for ch in t.chars().rev() {
                                        s.insert(0, ch);
                                        if BODY.measure(&s, 0) > r.w - 24 {
                                            s.remove(0);
                                            break;
                                        }
                                    }
                                    s
                                } else {
                                    t
                                };
                                let w = c.text(&BODY, r.x + 8, r.y + 19, &shown, th.text, 0);
                                if focused {
                                    c.fill(Rect::new(r.x + 9 + w, r.y + 6, 2, r.h - 12), env.accent, 255);
                                }
                            }
                        }
                    }
                    self.hits.push((r, B_FIELD + i as u16));
                }
                What::Picture(i) => {
                    let i = *i;
                    match &self.pics[i] {
                        Pic::Shown { w, h, rgba } => c.image(r, *w, *h, rgba),
                        _ => {
                            c.rrect(r, 6, th.surface_alt, 255);
                            c.rrect_outline(r, 6, th.border, 255);
                            c.text_fit(&UI_SMALL, r.x + 10, r.y + 18, &self.picture_label(i), th.dim, r.w - 16);
                        }
                    }
                    let link = self.page.images[i].link;
                    if link != 0 {
                        if self.focus == Some(Focus::Link(link)) {
                            c.rrect_outline(Rect::new(r.x - 3, r.y - 3, r.w + 6, r.h + 6), 4, env.accent, 255);
                        }
                        self.hits.push((r, B_LINK + link as u16));
                    }
                }
            }
        }
        let _ = hl;
        c.reset_scissor();
        // Scroll bar.
        if self.height > self.view_h {
            let track = Rect::new(c.w - 8, top + 2, 5, self.view_h - 4);
            let th_h = (track.h as i64 * self.view_h as i64 / self.height as i64).max(24) as i32;
            let max = (self.height - self.view_h).max(1);
            let ty = track.y + ((track.h - th_h) as i64 * self.scroll as i64 / max as i64) as i32;
            c.rrect(Rect::new(track.x, ty, track.w, th_h), 2, th.faint, 200);
        }

        // ---- the bar: NOVA's own, drawn above whatever the page holds
        c.fill(Rect::new(0, 0, c.w, BAR_H), th.surface_alt, 255);
        c.fill(Rect::new(0, BAR_H - 1, c.w, 1), th.border, 255);
        let mut x = 10;
        let loading = self.job.is_some() || self.queued.is_some();
        for (id, label, on) in [
            (B_BACK, "←", !self.back.is_empty()),
            (B_FORWARD, "→", !self.forward.is_empty()),
            (B_RELOAD, if loading { "✕" } else { "↻" }, self.current.is_some() || loading),
            (B_HOME, "⌂", true),
        ] {
            let r = Rect::new(x, 8, 30, 30);
            c.rrect(r, 8, th.surface, if on { 255 } else { 120 });
            // The terminal font has the arrows and symbols.
            let lw = MONO.measure(label, 0);
            c.text(&MONO, r.x + (30 - lw) / 2, r.y + 20, label, if on { th.text } else { th.faint }, 0);
            self.hits.push((r, id));
            x += 34;
        }
        let bw = 34;
        let ar = Rect::new(x + 4, 8, (c.w - x - 4 - bw - 14).max(60), 30);
        c.rrect(ar, 15, th.surface, 255);
        c.rrect_outline(ar, 15, if self.editing { env.accent } else { th.border }, 255);
        let (lock, lock_col) = match (&self.current, self.secure) {
            (Some(_), true) => ("https", th.ok),
            (Some(_), false) => ("http", th.warn),
            _ => ("", th.dim),
        };
        let mut tx = ar.x + 14;
        if !lock.is_empty() && !self.editing {
            let lw = c.text(&UI_SMALL, tx, ar.y + 19, lock, lock_col, 0);
            tx += lw + 8;
        }
        if self.editing {
            let shown = &self.address;
            let w = c.text_fit(&BODY, tx, ar.y + 20, shown, th.text, ar.w - (tx - ar.x) - 12);
            let cw = BODY.measure(&self.address[..self.byte_at(self.cursor)], 0).min(w);
            c.fill(Rect::new(tx + cw, ar.y + 7, 2, 16), env.accent, 255);
            if self.address.is_empty() {
                c.text(&BODY, tx + 6, ar.y + 20, "Search or type an address", th.faint, 0);
            }
        } else {
            c.text_fit(&BODY, tx, ar.y + 20, &self.address, th.text, ar.w - (tx - ar.x) - 12);
        }
        self.hits.push((ar, B_ADDRESS));
        let br = Rect::new(ar.x + ar.w + 6, 8, 30, 30);
        let star = if self.bookmarked() { "★" } else { "☆" };
        let sw = MONO.measure(star, 0);
        c.rrect(br, 8, th.surface, if self.current.is_some() { 255 } else { 120 });
        c.text(&MONO, br.x + (30 - sw) / 2, br.y + 20, star, if self.bookmarked() { env.accent } else { th.dim }, 0);
        self.hits.push((br, B_BOOKMARK));
        if loading {
            // A thin moving bar under the address field.
            let t = (now_ms() / 8 % (ar.w as u64 + 80)) as i32 - 80;
            c.fill(Rect::new((ar.x + t).max(ar.x), BAR_H - 3, 80.min(ar.x + ar.w - (ar.x + t).max(ar.x)).max(0), 2), env.accent, 255);
        }

        // ---- status line
        let sy = c.h - STATUS_H;
        c.fill(Rect::new(0, sy, c.w, STATUS_H), th.surface_alt, 255);
        c.fill(Rect::new(0, sy, c.w, 1), th.border, 255);
        let mut sx = 12;
        if self.anyway.is_some() {
            let r = Rect::new(sx, sy + 3, 110, STATUS_H - 6);
            c.rrect(r, 6, th.warn, 200);
            c.text(&UI_SMALL, r.x + 12, r.y + 13, "Open anyway", th.surface, 0);
            self.hits.push((r, B_ANYWAY));
            sx += 120;
        }
        let col = if self.error { th.err } else { th.dim };
        c.text_fit(&UI_SMALL, sx, sy + 16, &self.status, col, c.w - sx - 200);
        let note = match (&self.current, self.secure) {
            (Some(_), true) => "Secure · verified · no scripts",
            (Some(_), false) => "Not secure · no scripts",
            _ => "No scripts · no cookies",
        };
        let nw = UI_SMALL.measure(note, 0);
        c.text(&UI_SMALL, c.w - nw - 12, sy + 16, note, th.faint, 0);
    }

    fn key(&mut self, k: &KeyEvent, out: &mut Vec<Action>) -> bool {
        let _ = out;
        // Shortcuts that work everywhere.
        match k.key {
            Key::Char('l') if k.ctrl => {
                self.editing = true;
                self.focus = None;
                self.cursor = self.address.chars().count();
                return true;
            }
            Key::Char('d') if k.ctrl => {
                self.toggle_bookmark();
                return true;
            }
            Key::Char('r') if k.ctrl => {
                self.reload();
                return true;
            }
            Key::F(5) => {
                self.reload();
                return true;
            }
            Key::Left if k.alt => {
                self.back();
                return true;
            }
            Key::Right if k.alt => {
                self.forward();
                return true;
            }
            _ => {}
        }
        if self.editing {
            return self.edit_address(k);
        }
        if let Some(Focus::Field(i)) = self.focus {
            if !matches!(k.key, Key::Tab) && self.edit_field(i, k) {
                return true;
            }
        }
        let page = self.view_h - 40;
        match k.key {
            Key::Tab => self.tab(k.shift),
            Key::Enter => match self.focus {
                Some(Focus::Link(id)) => self.activate_link(id),
                Some(Focus::Field(i)) => self.activate_field(i),
                None => return false,
            },
            Key::Down => self.scroll_by(40),
            Key::Up => self.scroll_by(-40),
            Key::PageDown | Key::Char(' ') => self.scroll_by(page),
            Key::PageUp => self.scroll_by(-page),
            Key::Home => self.scroll = 0,
            Key::End => self.scroll_by(self.height),
            Key::Backspace => self.back(),
            Key::Esc => {
                self.focus = None;
            }
            Key::Char(c) if !k.ctrl && !c.is_control() => {
                // Typing starts a new address.
                self.editing = true;
                self.address = String::from(c);
                self.cursor = 1;
            }
            _ => return false,
        }
        true
    }

    fn click(&mut self, x: i32, y: i32, out: &mut Vec<Action>) -> bool {
        let _ = out;
        let hit = self.hits.iter().rev().find(|(r, _)| x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h).map(|h| h.1);
        match hit {
            Some(id) => {
                self.press(id);
                true
            }
            None => {
                if y > BAR_H && self.height > self.view_h && x > 0 {
                    // The scroll bar's track: a page up or down.
                    if let Some(w) = self.hits.iter().find(|(_, id)| *id == B_BOOKMARK).map(|(r, _)| r.x + r.w + 10) {
                        if x >= w - 12 {
                            let thumb_mid = BAR_H + self.scroll * self.view_h / self.height.max(1);
                            self.scroll_by(if y < thumb_mid { -(self.view_h - 40) } else { self.view_h - 40 });
                            return true;
                        }
                    }
                }
                let changed = self.editing || self.focus.is_some();
                self.editing = false;
                self.focus = None;
                changed
            }
        }
    }

    fn press(&mut self, id: u16) -> bool {
        match id {
            B_BACK => self.back(),
            B_FORWARD => self.forward(),
            B_RELOAD => self.reload(),
            B_HOME => {
                if let Some((f, _)) = self.job.take() {
                    f.cancel();
                }
                self.queued = None;
                self.start_page();
            }
            B_BOOKMARK => self.toggle_bookmark(),
            B_ADDRESS => {
                self.editing = true;
                self.focus = None;
                self.cursor = self.address.chars().count();
            }
            B_ANYWAY => {
                if let Some(u) = self.anyway.take() {
                    self.go(u, false, None, true);
                } else {
                    return false;
                }
            }
            _ if (B_LINK + 1..B_FIELD).contains(&id) => {
                let link = (id - B_LINK) as usize;
                if link > self.page.links.len() {
                    return false;
                }
                self.focus = Some(Focus::Link(link));
                self.activate_link(link);
            }
            _ if id >= B_FIELD => {
                let i = (id - B_FIELD) as usize;
                if i >= self.fields.len() || self.fields[i].kind == FieldKind::Hidden {
                    return false;
                }
                self.activate_field(i);
            }
            _ => return false,
        }
        true
    }

    fn tick_interval_ms(&self) -> Option<u64> {
        if self.job.is_some() || self.queued.is_some() || self.pics.iter().any(|p| matches!(p, Pic::Waiting)) || self.dirty_store {
            Some(16)
        } else {
            None
        }
    }

    fn tick(&mut self, _now: u64) -> bool {
        let mut changed = false;
        if let Some((mut f, job)) = self.job.take() {
            match f.poll() {
                Poll::Running => {
                    self.job = Some((f, job));
                    return true; // the progress bar moves
                }
                Poll::Done(r) => {
                    self.finish(job, r);
                    changed = true;
                }
            }
        }
        changed |= self.pump();
        if self.job.is_none() && self.queued.is_none() {
            self.save_store();
        }
        changed || self.job.is_some()
    }

    fn on_close(&mut self) {
        if let Some((f, _)) = self.job.take() {
            f.cancel();
        }
        self.save_store();
    }

    fn navigate(&mut self, url: &str) -> bool {
        self.go_typed(url);
        true
    }

    fn describe(&self) -> String {
        let state = if self.job.is_some() || self.queued.is_some() {
            String::from("loading")
        } else if self.error {
            format!("error: {}", self.status)
        } else {
            self.status.clone()
        };
        let mut s = format!(
            "darwood {} · {} · {} · title \"{}\"{}{}\n",
            self.current.as_ref().map_or(String::from("(start page)"), |u| u.to_string()),
            state,
            match self.origin {
                Origin::Internal => "darwood's own page",
                Origin::Web { public: true } => "public page",
                Origin::Web { public: false } => "local page",
            },
            self.page.title,
            if self.anyway.is_some() { " · [button 7: Open anyway]" } else { "" },
            if self.editing { format!(" · editing address \"{}\"", self.address) } else { String::new() }
        );
        for b in self.page.blocks.iter() {
            if s.len() > 24_000 {
                s.push_str("…\n");
                break;
            }
            let mut line = match b.kind {
                Kind::H(n) => format!("{} ", "#".repeat(n as usize)),
                Kind::Li(d) => format!("{}{} ", "  ".repeat(d as usize - 1), if b.marker.is_empty() { "-" } else { &b.marker }),
                Kind::Quote => String::from("> "),
                Kind::Hr => String::from("----"),
                _ => String::new(),
            };
            if let Kind::Image(i) = b.kind {
                let im = &self.page.images[i];
                let state = match &self.pics[i] {
                    Pic::Shown { w, h, .. } => format!("shown {}x{}", w, h),
                    Pic::Failed(e) => format!("not shown: {}", e),
                    Pic::Waiting | Pic::Loading => String::from("loading"),
                    Pic::Skipped => String::from("not loaded"),
                };
                line = format!("[picture {} \"{}\" {}{}]", i, im.alt, state, if im.link != 0 { format!(" link {}", im.link) } else { String::new() });
            }
            for p in b.pieces.iter() {
                match p {
                    Piece::Text { text, link, .. } => {
                        line.push_str(text);
                        if *link != 0 {
                            line.push_str(&format!("[link {}]", link));
                        }
                    }
                    Piece::Br => line.push_str(" / "),
                    Piece::Field(i) => {
                        let f = &self.fields[*i];
                        let v = if f.kind == FieldKind::Password { format!("{} characters", f.value.chars().count()) } else { f.value.clone() };
                        line.push_str(&format!(
                            "[field {} {:?} {}=\"{}\"{}{}]",
                            i,
                            f.kind,
                            f.name,
                            v,
                            if f.checked { " checked" } else { "" },
                            if f.label.is_empty() { String::new() } else { format!(" \"{}\"", f.label) }
                        ));
                    }
                }
            }
            s.push_str(line.trim_end());
            s.push('\n');
        }
        s
    }
}
