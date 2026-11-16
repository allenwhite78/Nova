//! Files: this NOVA's signed cells, and the files on other systems' disks: Windows (NTFS,
//! exFAT, FAT), Linux (ext2/3/4) and Mac (APFS, HFS+). Disks are read-only, and every disk
//! read is done by the sandboxed `fsread` cell (one partition granted per request), never
//! by the kernel or this app.

use super::{Action, App, Env, Mode};
use crate::cells;
use crate::crypto;
use crate::gfx::{Canvas, Rect, BODY, BOLD, MONO, TITLE, UI_SMALL};
use crate::keyboard::{Key, KeyEvent};
use crate::storage;
use crate::view::Viewed;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Column widths for a window `w` wide: the preview always keeps at least ~40%; in narrow
/// windows the sidebar folds away (← → still switch disks) and the list narrows.
fn columns(w: i32) -> (i32, i32) {
    if w >= 1000 {
        (224, 300)
    } else if w >= 720 {
        (w * 22 / 100, w * 30 / 100)
    } else {
        (0, (w * 45 / 100).max(140))
    }
}
const ROW: i32 = 28;

struct Vol {
    id: String,
    fs: &'static str,
    title: String,
    size: String,
}

#[derive(Clone)]
enum Want {
    List,
}

struct Preview {
    name: String,
    size: u64,
    /// None while the viewer is working.
    shown: Option<Result<Viewed, String>>,
}

pub struct Files {
    vols: Vec<Vol>,
    /// 0 = signed cells; 1.. = vols[src - 1]
    src: usize,
    path: String,
    entries: Vec<(char, u64, String)>,
    fs_line: String,
    sel: usize,
    scroll: usize,
    preview: Option<Preview>,
    pending: Option<(String, String)>,
    pending_view: Option<(String, String)>,
    waiting: Option<Want>,
    error: Option<String>,
    hits: Vec<(Rect, u16)>, // 100+i source; 200+i row; 1 up
    /// storage::generation() when `vols` was read (USB sticks come and go).
    seen: u64,
}

fn read_vols() -> Vec<Vol> {
    storage::volumes()
        .into_iter()
        .map(|v| {
            let title = if !v.name.is_empty() { v.name.clone() } else { format!("{} volume", os_of(v.fs)) };
            Vol { id: v.id, fs: v.fs, title, size: storage::size(v.sectors) }
        })
        .collect()
}

fn human(n: u64) -> String {
    if n >= 1 << 30 {
        format!("{}.{} GB", n >> 30, (n % (1 << 30)) * 10 >> 30)
    } else if n >= 1 << 20 {
        format!("{}.{} MB", n >> 20, (n % (1 << 20)) * 10 >> 20)
    } else if n >= 1024 {
        format!("{} KB", n >> 10)
    } else {
        format!("{} bytes", n)
    }
}

fn os_of(fs: &str) -> &'static str {
    match fs {
        "NTFS" => "Windows",
        "exFAT" | "FAT" | "FAT32" => "USB / Windows",
        "ext2" | "ext3" | "ext4" => "Linux",
        "APFS" | "HFS+" => "Mac",
        _ => "",
    }
}

impl Files {
    pub fn new() -> Self {
        let seen = storage::generation();
        let vols = read_vols();
        Files {
            seen,
            vols,
            src: 0,
            path: String::from("/"),
            entries: Vec::new(),
            fs_line: String::new(),
            sel: 0,
            scroll: 0,
            preview: None,
            pending: None,
            pending_view: None,
            waiting: None,
            error: None,
            hits: Vec::new(),
        }
    }

    fn cell_entries() -> Vec<(String, String, usize, String)> {
        let mut v = Vec::new();
        cells::with_cells(|cs, _| {
            for c in cs {
                let m = cells::measurement_hex(c);
                for e in &c.entries {
                    v.push((c.name.clone(), String::from(e.name), e.data.len(), m.clone()));
                }
            }
        });
        v
    }

    fn vol(&self) -> Option<&Vol> {
        self.src.checked_sub(1).and_then(|i| self.vols.get(i))
    }

    /// Rows in the middle list: ".." first when inside a folder.
    fn rows(&self) -> usize {
        if self.src == 0 {
            Self::cell_entries().len()
        } else {
            self.entries.len() + (self.path != "/") as usize
        }
    }

    fn request(&mut self, req: String, want: Want) {
        if let Some(v) = self.vol() {
            self.pending = Some((v.id.clone(), req));
            self.waiting = Some(want);
            self.error = None;
        }
    }

    fn select_source(&mut self, i: usize) {
        if i > self.vols.len() {
            return;
        }
        self.src = i;
        self.path = String::from("/");
        self.entries.clear();
        self.preview = None;
        self.sel = 0;
        self.scroll = 0;
        self.error = None;
        if i > 0 {
            self.request(String::from("ls /"), Want::List);
        }
    }

    fn child(&self, name: &str) -> String {
        if self.path == "/" {
            format!("/{}", name)
        } else {
            format!("{}/{}", self.path, name)
        }
    }

    fn go_up(&mut self) {
        if self.src == 0 || self.path == "/" {
            return;
        }
        let cut = self.path.rfind('/').unwrap_or(0);
        self.path = if cut == 0 { String::from("/") } else { self.path[..cut].to_string() };
        self.sel = 0;
        self.scroll = 0;
        self.preview = None;
        self.request(format!("ls {}", self.path), Want::List);
    }

    /// Open row `i`: enter a folder or preview a file.
    fn activate(&mut self, i: usize) {
        self.sel = i;
        if self.src == 0 {
            return;
        }
        let up = (self.path != "/") as usize;
        if up == 1 && i == 0 {
            return self.go_up();
        }
        let Some((k, size, name)) = self.entries.get(i - up).cloned() else { return };
        match k {
            'd' => {
                self.path = self.child(&name);
                self.sel = 0;
                self.scroll = 0;
                self.preview = None;
                self.request(format!("ls {}", self.path), Want::List);
            }
            'f' => {
                let p = self.child(&name);
                if let Some(v) = self.vol() {
                    self.pending_view = Some((v.id.clone(), p));
                }
                self.preview = Some(Preview { name, size, shown: None });
            }
            _ => {
                self.preview = Some(Preview { name, size, shown: Some(Ok(Viewed::Binary { what: String::from("a link or special file: not opened") })) });
            }
        }
    }

    fn keep_visible(&mut self, rows_visible: usize) {
        if self.sel < self.scroll {
            self.scroll = self.sel;
        } else if rows_visible > 0 && self.sel >= self.scroll + rows_visible {
            self.scroll = self.sel + 1 - rows_visible;
        }
    }
}

impl App for Files {
    /// USB sticks appear and disappear while the window is open.
    fn tick_interval_ms(&self) -> Option<u64> {
        Some(500)
    }
    fn tick(&mut self, _now_ms: u64) -> bool {
        let g = storage::generation();
        if g == self.seen {
            return false;
        }
        self.seen = g;
        let current = self.src.checked_sub(1).and_then(|i| self.vols.get(i)).map(|v| v.id.clone());
        self.vols = read_vols();
        if let Some(id) = current {
            match self.vols.iter().position(|v| v.id == id) {
                Some(i) => self.src = i + 1,
                None => {
                    self.src = 0;
                    self.path = String::from("/");
                    self.entries.clear();
                    self.preview = None;
                    self.error = Some(format!("{} was unplugged", id));
                }
            }
        }
        true
    }
    fn name(&self) -> &'static str {
        "files"
    }
    fn title(&self) -> String {
        match self.vol() {
            Some(v) => format!("Files — {} {}", v.title, self.path),
            None => String::from("Files"),
        }
    }

    fn take_browse(&mut self) -> Option<(String, String)> {
        self.pending.take()
    }

    fn take_view(&mut self) -> Option<(String, String)> {
        self.pending_view.take()
    }

    fn viewed(&mut self, r: Result<Viewed, String>) {
        if let Some(p) = self.preview.as_mut() {
            p.shown = Some(r);
        }
    }

    fn browsed(&mut self, r: Result<Vec<u8>, String>) {
        let want = self.waiting.take();
        let out = match r {
            Ok(o) => o,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        match want {
            Some(Want::List) => {
                let text = String::from_utf8_lossy(&out);
                let mut lines = text.lines();
                let head: Vec<&str> = lines.next().unwrap_or("").split('\t').collect();
                self.fs_line = format!("{}{}", head.get(1).unwrap_or(&""), head.get(2).filter(|l| !l.is_empty()).map(|l| format!(" · “{}”", l)).unwrap_or_default());
                self.entries = lines
                    .filter_map(|l| {
                        let f: Vec<&str> = l.splitn(3, '\t').collect();
                        (f.len() == 3).then(|| (f[0].chars().next().unwrap_or('o'), f[1].parse().unwrap_or(0), f[2].to_string()))
                    })
                    .collect();
            }
            None => {}
        }
    }

    fn key(&mut self, k: &KeyEvent, _out: &mut Vec<Action>) -> bool {
        let n = self.rows();
        match k.key {
            Key::Up => self.sel = self.sel.saturating_sub(1),
            Key::Down => self.sel = (self.sel + 1).min(n.saturating_sub(1)),
            Key::Enter => self.activate(self.sel),
            Key::Backspace => self.go_up(),
            Key::Left => self.select_source(self.src.saturating_sub(1)),
            Key::Right => self.select_source((self.src + 1).min(self.vols.len())),
            _ => return false,
        }
        true
    }

    fn click(&mut self, x: i32, y: i32, _out: &mut Vec<Action>) -> bool {
        let hit = self.hits.iter().find(|(r, _)| x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h).map(|h| h.1);
        match hit {
            Some(id) => self.press(id),
            None => false,
        }
    }

    fn press(&mut self, id: u16) -> bool {
        match id {
            1 => self.go_up(),
            100..=199 => self.select_source((id - 100) as usize),
            200..=4999 => {
                let i = (id - 200) as usize;
                if i >= self.rows() {
                    return false;
                }
                self.activate(i);
            }
            _ => return false,
        }
        true
    }

    fn render(&mut self, c: &mut Canvas, env: &Env) {
        let th = env.th;
        self.hits.clear();
        let hl = if env.mode == Mode::Dark { 70 } else { 40 };
        #[allow(non_snake_case)]
        let (SIDEBAR, LIST) = columns(c.w);

        if SIDEBAR > 0 {
            // ---- sidebar: sources
            c.fill(Rect::new(0, 0, SIDEBAR, c.h), th.surface_alt, 160);
            c.text(&UI_SMALL, 16, 26, "THIS NOVA", th.faint, 2);
            let r = Rect::new(8, 36, SIDEBAR - 16, 30);
            if self.src == 0 {
                c.rrect(r, 8, env.accent, hl);
            }
            c.text(&BOLD, r.x + 12, r.y + 20, "Signed cells", th.text, 0);
            self.hits.push((r, 100));
            let mut y = 96;
            c.text(&UI_SMALL, 16, y, "DISKS · READ-ONLY", th.faint, 2);
            y += 10;
            if self.vols.is_empty() {
                c.text(&BODY, 16, y + 20, "No disks NOVA can read", th.dim, 0);
            }
            for (i, v) in self.vols.iter().enumerate() {
                let r = Rect::new(8, y, SIDEBAR - 16, 44);
                if self.src == i + 1 {
                    c.rrect(r, 8, env.accent, hl);
                }
                c.text_fit(&BOLD, r.x + 12, r.y + 18, &v.title, th.text, r.w - 20);
                c.text_fit(&UI_SMALL, r.x + 12, r.y + 36, &format!("{} · {} · {}", v.fs, v.size, v.id), th.dim, r.w - 20);
                self.hits.push((r, 101 + i as u16));
                y += 48;
                if y > c.h - 48 {
                    break;
                }
            }
        }

        // ---- middle: the list
        let lx = SIDEBAR + 8;
        let visible = ((c.h - 70) / ROW).max(1) as usize;
        self.keep_visible(visible);
        if self.src == 0 {
            c.text(&UI_SMALL, lx + 8, 26, "RAM CELLS (SIGNED)", th.faint, 2);
            let list = Self::cell_entries();
            let mut last = String::new();
            for (i, (cell, file, _, _)) in list.iter().enumerate().skip(self.scroll).take(visible) {
                let r = Rect::new(lx, 40 + (i - self.scroll) as i32 * ROW, LIST - 16, ROW - 2);
                if i == self.sel {
                    c.rrect(r, 8, env.accent, hl);
                }
                if *cell != last || i == self.scroll {
                    c.text_fit(&BODY, r.x + 10, r.y + 18, &format!("{} /", cell), th.faint, 90);
                }
                c.text_fit(&BOLD, r.x + 100, r.y + 18, file, th.text, r.w - 110);
                self.hits.push((r, 200 + i as u16));
                last = cell.clone();
            }
        } else {
            let crumb = format!("{}  {}", self.vol().map(|v| v.title.as_str()).unwrap_or(""), self.path);
            c.text_fit(&BOLD, lx + 8, 26, &crumb, th.text, LIST - 24);
            c.text_fit(&UI_SMALL, lx + 8, 44, &self.fs_line, th.dim, LIST - 24);
            let top = 54;
            if self.waiting.is_some() && self.entries.is_empty() {
                c.text(&BODY, lx + 8, top + 24, "Reading…", th.dim, 0);
            }
            if let Some(e) = &self.error {
                c.text_fit(&BODY, lx + 8, top + 24, e, th.err, LIST - 24);
            }
            let up = (self.path != "/") as usize;
            let n = self.entries.len() + up;
            for i in (self.scroll..n).take(visible.saturating_sub(1)) {
                let r = Rect::new(lx, top + 8 + (i - self.scroll) as i32 * ROW, LIST - 16, ROW - 2);
                if i == self.sel {
                    c.rrect(r, 8, env.accent, hl);
                }
                if up == 1 && i == 0 {
                    c.text(&BOLD, r.x + 10, r.y + 18, "‹ Up", th.dim, 0);
                } else if let Some((k, size, name)) = self.entries.get(i - up) {
                    let (label, info) = match k {
                        'd' => (format!("{}/", name), String::new()),
                        'l' => (format!("{} →", name), String::from("link")),
                        _ => (name.clone(), human(*size)),
                    };
                    let font = if *k == 'd' { &BOLD } else { &BODY };
                    let iw = UI_SMALL.measure(&info, 0);
                    c.text_fit(font, r.x + 10, r.y + 18, &label, if *k == 'd' { th.text } else { th.text }, r.w - iw - 30);
                    c.text(&UI_SMALL, r.x + r.w - iw - 10, r.y + 18, &info, th.faint, 0);
                }
                self.hits.push((r, 200 + i as u16));
            }
        }
        c.fill(Rect::new(SIDEBAR + LIST, 12, 1, c.h - 24), th.border, 255);

        // ---- right: preview
        let x = SIDEBAR + LIST + 18;
        let w = c.w - x - 16;
        if w < 80 {
            return;
        }
        if self.src != 0 {
            let Some(p) = &self.preview else {
                c.text(&BODY, x, 40, "Select a file to see what's inside.", th.dim, 0);
                c.text(&BODY, x, 64, "Enter opens · Backspace goes up · ← → switch disks", th.faint, 0);
                return;
            };
            c.text_fit(&TITLE, x, 38, &p.name, th.text, w);
            let what = match &p.shown {
                None => String::from("Opening…"),
                Some(Ok(Viewed::Text { what, .. } | Viewed::Table { what, .. } | Viewed::Binary { what })) => what.clone(),
                Some(Ok(Viewed::Image { what, w, h, .. })) => format!("{} · {} × {}", what, w, h),
                Some(Err(e)) => format!("Can't show this file: {}", e),
            };
            c.text_fit(&BODY, x, 60, &format!("{} · {}", human(p.size), what), th.dim, w);
            c.text_fit(&BODY, x, 80, "Read-only · opened in a sandbox: the file can't reach anything", th.ok, w);
            c.fill(Rect::new(x, 94, w, 1), th.border, 255);
            let top = 108;
            match &p.shown {
                Some(Ok(Viewed::Text { text, .. })) => draw_text(c, env, x, top + 8, w, text),
                Some(Ok(Viewed::Table { rows, .. })) => draw_table(c, env, Rect::new(x, top, w, c.h - top - 8), rows),
                Some(Ok(Viewed::Image { shown_w, shown_h, rgba, .. })) => {
                    let area = Rect::new(x, top, w, c.h - top - 12);
                    // Fit, enlarging small pictures up to 8x with whole-number steps.
                    let (sw, sh) = (*shown_w as i32, *shown_h as i32);
                    let k = (area.w / sw.max(1)).min(area.h / sh.max(1)).clamp(1, 8);
                    let (mut dw, mut dh) = (sw * k, sh * k);
                    if dw > area.w || dh > area.h {
                        let f = (area.w * 1000 / sw.max(1)).min(area.h * 1000 / sh.max(1));
                        dw = (sw * f / 1000).max(1);
                        dh = (sh * f / 1000).max(1);
                    }
                    let r = Rect::new(x, top, dw, dh);
                    // Checkerboard behind transparent pixels.
                    let cell = 8;
                    for yy in (0..dh).step_by(cell as usize) {
                        for xx in (0..dw).step_by(cell as usize) {
                            let light = ((xx / cell) + (yy / cell)) % 2 == 0;
                            c.fill(Rect::new(x + xx, top + yy, cell.min(dw - xx), cell.min(dh - yy)), if light { th.surface_alt } else { th.border }, 255);
                        }
                    }
                    c.image(r, *shown_w, *shown_h, rgba);
                }
                _ => {}
            }
            return;
        }
        let list = Self::cell_entries();
        let Some((cell, file, size, m)) = list.get(self.sel) else { return };
        let data = cells::read(&format!("{}/{}", cell, file)).unwrap_or(&[]).to_vec();
        let (name, sub, sub2) = (
            file.clone(),
            format!("in cell '{}' · {} bytes", cell, size),
            format!("✓ signed by {} · sha512 {}…", crypto::hex(&cells::trusted_key_id()), &m[..12]),
        );
        c.text_fit(&TITLE, x, 38, &name, th.text, w);
        c.text_fit(&BODY, x, 60, &sub, th.dim, w);
        c.text_fit(&BODY, x, 80, &sub2, th.ok, w);
        c.fill(Rect::new(x, 94, w, 1), th.border, 255);
        let mut y = 116;
        match core::str::from_utf8(&data) {
            Ok(t) => draw_text(c, env, x, y, w, t),
            Err(_) => {
                let kind = if data.starts_with(b"\x7fELF") { "ELF executable: runs in ring 3 under the cell's manifest" } else { "binary data" };
                c.text(&BOLD, x, y, kind, th.text, 0);
                y += 26;
                for chunk in data.chunks(16).take(((c.h - y) / 18).max(0) as usize) {
                    let hex: Vec<String> = chunk.iter().map(|b| format!("{:02x}", b)).collect();
                    let ascii: String = chunk.iter().map(|&b| if (0x20..0x7F).contains(&b) { b as char } else { '·' }).collect();
                    c.text_fit(&MONO, x, y, &format!("{:<47}   {}", hex.join(" "), ascii), th.dim, w);
                    y += 18;
                }
            }
        }
    }

    fn describe(&self) -> String {
        let mut s = Vec::new();
        s.push(format!("sources: cells{}", self.vols.iter().map(|v| format!(", {} ({} {})", v.id, v.fs, v.title)).collect::<String>()));
        match self.vol() {
            None => {
                s.push(String::from("source: signed cells"));
                let list = Self::cell_entries();
                if let Some((c, f, _, _)) = list.get(self.sel) {
                    s.push(format!("selected: {}/{}", c, f));
                }
                s.extend(list.iter().map(|(c, f, n, _)| format!("{}/{} ({} bytes)", c, f, n)));
            }
            Some(v) => {
                s.push(format!("source: {} {} {}", v.id, v.fs, v.title));
                s.push(format!("path: {}", self.path));
                if let Some(e) = &self.error {
                    s.push(format!("error: {}", e));
                }
                if let Some(p) = &self.preview {
                    let shown = match &p.shown {
                        None => String::from("opening"),
                        Some(Err(e)) => format!("error: {}", e),
                        Some(Ok(Viewed::Text { what, text })) => format!("{}: {}", what, text.lines().take(3).collect::<Vec<_>>().join(" / ").chars().take(160).collect::<String>()),
                        Some(Ok(Viewed::Table { what, rows })) => {
                            format!("{}: {} rows; {}", what, rows.len(), rows.iter().take(3).map(|r| r.join(" | ")).collect::<Vec<_>>().join(" / "))
                        }
                        Some(Ok(Viewed::Image { what, w, h, shown_w, shown_h, .. })) => format!("{} {}x{} (shown {}x{})", what, w, h, shown_w, shown_h),
                        Some(Ok(Viewed::Binary { what })) => what.clone(),
                    };
                    s.push(format!("preview: {} ({} bytes): {}", p.name, p.size, shown));
                }
                s.extend(self.entries.iter().map(|(k, n, name)| format!("{} {} {}", k, n, name)));
            }
        }
        s.join("\n")
    }
}

fn draw_text(c: &mut Canvas, env: &Env, x: i32, mut y: i32, w: i32, text: &str) {
    for l in text.lines() {
        if y > c.h - 8 {
            break;
        }
        c.text_fit(&MONO, x, y, &l.replace('\t', "    "), env.th.text, w);
        y += 18;
    }
}

/// A simple grid: column widths from the content (capped), first row as the header.
fn draw_table(c: &mut Canvas, env: &Env, r: Rect, rows: &[Vec<String>]) {
    let th = env.th;
    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0).min(64);
    let mut widths = alloc::vec![40i32; cols];
    for row in rows.iter().take(200) {
        for (i, cell) in row.iter().enumerate().take(cols) {
            widths[i] = widths[i].max((BODY.measure(cell, 0) + 20).min(220));
        }
    }
    let rh = 26;
    let mut y = r.y;
    for (ri, row) in rows.iter().enumerate() {
        if y + rh > r.y + r.h {
            break;
        }
        if ri == 0 {
            c.fill(Rect::new(r.x, y, r.w, rh), th.surface_alt, 255);
        }
        let mut x = r.x;
        for (i, cell) in row.iter().enumerate().take(cols) {
            if x >= r.x + r.w {
                break;
            }
            let cw = widths[i].min(r.x + r.w - x);
            c.text_fit(if ri == 0 { &BOLD } else { &BODY }, x + 8, y + 18, cell, th.text, cw - 14);
            x += widths[i];
            c.fill(Rect::new(x - 1, y, 1, rh), th.border, 255);
        }
        y += rh;
        c.fill(Rect::new(r.x, y - 1, r.w.min(widths.iter().sum()), 1), th.border, 255);
    }
}
