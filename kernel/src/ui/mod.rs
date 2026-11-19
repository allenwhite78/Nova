//! The NOVA desktop: compositor, tiled window manager, top bar, launcher, pointer.
//!
//! Interaction model ("spaces"): four full-screen spaces, each holding up to four
//! windows that tile themselves. No overlapping, no dragging, no lost windows. The
//! launcher (Ctrl+Space, the Super key, or the ◆ NOVA button) finds apps and also
//! accepts shell commands.
//!
//! Rendering: the wallpaper is rendered once per theme. Each window owns a canvas
//! its app redraws only when something changed. A frame is wallpaper + window
//! blits + chrome, presented in whole rows. The pointer is drawn straight onto
//! the screen and never forces a recompose.
//!
//! Locking: the desktop lives behind a `Mutex` that leaves interrupts on. Apps never
//! call back into the desktop; they return `Action`s. Work that may re-enter the
//! desktop (running a ring-3 task, which can post notifications) is deferred until
//! the lock is released.

pub mod apps;
mod art;
pub mod term;
pub mod vt;
pub mod studio;
pub mod devices;
pub mod disks;
pub mod files;
pub mod darwood;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::gfx::{rgb, Canvas, Display, Rect, Rgb, BODY, BOLD, POINTER_H, POINTER_W, UI as UI_FONT, UI_SMALL};
use crate::keyboard::{Key, KeyEvent};
use crate::mouse::Packet;
use crate::shell::Line;
use crate::sync::{Mutex, SpinLock};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Dark,
    Light,
}

pub struct Theme {
    pub sky_top: Rgb,
    pub sky_bottom: Rgb,
    pub nebula: [(Rgb, u32); 3],
    pub stars: bool,
    pub core: Rgb,
    pub core_hot: Rgb,
    pub ring: Rgb,
    pub orbit: Rgb,
    pub surface: Rgb,
    pub surface_alt: Rgb,
    pub border: Rgb,
    pub bar: Rgb,
    pub bar_alpha: u32,
    pub text: Rgb,
    pub dim: Rgb,
    pub faint: Rgb,
    pub ok: Rgb,
    pub warn: Rgb,
    pub err: Rgb,
    pub shadow: u32,
}

pub const DARK: Theme = Theme {
    sky_top: rgb(5, 6, 16),
    sky_bottom: rgb(13, 11, 34),
    nebula: [(rgb(92, 72, 255), 78), (rgb(255, 86, 172), 34), (rgb(40, 170, 230), 26)],
    stars: true,
    core: rgb(120, 206, 255),
    core_hot: rgb(255, 255, 255),
    ring: rgb(176, 166, 255),
    orbit: rgb(255, 160, 214),
    surface: rgb(17, 18, 34),
    surface_alt: rgb(26, 27, 49),
    border: rgb(52, 54, 92),
    bar: rgb(7, 8, 18),
    bar_alpha: 200,
    text: rgb(236, 238, 255),
    dim: rgb(150, 154, 196),
    faint: rgb(92, 96, 136),
    ok: rgb(88, 226, 162),
    warn: rgb(255, 184, 76),
    err: rgb(255, 99, 124),
    shadow: 120,
};

pub const LIGHT: Theme = Theme {
    sky_top: rgb(246, 247, 252),
    sky_bottom: rgb(228, 230, 246),
    nebula: [(rgb(140, 120, 255), 64), (rgb(255, 120, 190), 30), (rgb(80, 180, 240), 26)],
    stars: false,
    core: rgb(124, 104, 255),
    core_hot: rgb(64, 40, 214),
    ring: rgb(96, 74, 232),
    orbit: rgb(226, 70, 150),
    surface: rgb(253, 253, 255),
    surface_alt: rgb(241, 242, 250),
    border: rgb(212, 214, 234),
    bar: rgb(255, 255, 255),
    bar_alpha: 200,
    text: rgb(20, 22, 44),
    dim: rgb(88, 92, 128),
    faint: rgb(150, 154, 186),
    ok: rgb(18, 150, 96),
    warn: rgb(196, 118, 0),
    err: rgb(208, 40, 72),
    shadow: 60,
};

pub const ACCENTS: [(&str, Rgb); 3] = [("Violet", rgb(124, 108, 255)), ("Ocean", rgb(36, 168, 232)), ("Rose", rgb(238, 88, 150))];

pub fn theme(mode: Mode) -> &'static Theme {
    if mode == Mode::Dark { &DARK } else { &LIGHT }
}

/// What an app sees while rendering.
pub struct Env<'a> {
    pub th: &'a Theme,
    pub mode: Mode,
    pub accent: Rgb,
    pub accent_idx: usize,
    pub focused: bool,
    pub tz_min: i32,
    pub pointer_speed: i32,
    pub frames: u64,
}

/// What an app may ask the desktop to do.
pub enum Action {
    Launch(String),
    LaunchCommand(String),
    /// Open a web address in a new Darwood window.
    Browse(String),
    Notify(String),
    SetMode(Mode),
    SetAccent(usize),
    ShiftTz(i32),
    SetPointerSpeed(i32),
    Reboot,
}

pub trait App: Send {
    fn name(&self) -> &'static str;
    fn title(&self) -> String;
    fn render(&mut self, c: &mut Canvas, env: &Env);
    fn key(&mut self, _k: &KeyEvent, _out: &mut Vec<Action>) -> bool {
        false
    }
    fn click(&mut self, _x: i32, _y: i32, _out: &mut Vec<Action>) -> bool {
        false
    }
    /// What changed in the last update, relative to the content area (None: all of it).
    /// Lets the desktop present a few rows instead of the whole window.
    fn damage_hint(&mut self) -> Option<Vec<Rect>> {
        None
    }
    /// How often the app wants `tick` while visible (None: never; saves wake-ups).
    fn tick_interval_ms(&self) -> Option<u64> {
        None
    }
    /// Periodic update while visible; return true to be redrawn.
    fn tick(&mut self, _now_ms: u64) -> bool {
        false
    }
    /// Results of deferred work (e.g. a task run started from the terminal).
    fn deliver(&mut self, _lines: Vec<Line>) {}
    /// Actions produced outside a key or click (e.g. a command given at launch).
    fn take_actions(&mut self) -> Vec<Action> {
        Vec::new()
    }
    /// A ring-3 task the app wants run once the desktop is unlocked.
    fn take_task(&mut self) -> Option<(String, u64)> {
        None
    }
    /// Source the app wants compiled (Lumen Studio), once the desktop is unlocked.
    fn take_compile(&mut self) -> Option<String> {
        None
    }
    /// The result of that compile (and of running the program, if it has no window).
    fn compiled(&mut self, _r: studio::Report) {}
    /// (volume, request) for the sandboxed file-system reader, once the desktop is unlocked.
    fn take_browse(&mut self) -> Option<(String, String)> {
        None
    }
    /// The reader's answer to that request.
    fn browsed(&mut self, _r: Result<Vec<u8>, String>) {}
    /// (volume, path) of a file to show with the sandboxed viewer, once the desktop is unlocked.
    fn take_view(&mut self) -> Option<(String, String)> {
        None
    }
    /// What the viewer made of it.
    fn viewed(&mut self, _r: Result<crate::view::Viewed, String>) {}
    /// A device job ("selftest" or "attack") to run once the desktop is unlocked.
    fn take_device_job(&mut self) -> Option<String> {
        None
    }
    /// Its result, as text lines.
    fn device_job_done(&mut self, _r: Result<String, String>) {}
    /// A label the desktop draws in the title bar (third-party apps: "APP").
    fn badge(&self) -> Option<&'static str> {
        None
    }
    /// Press a button by id (agents and tests; semantic, not pixel-based).
    fn press(&mut self, _id: u16) -> bool {
        false
    }
    /// The window is closing.
    fn on_close(&mut self) {}
    /// It wants Ctrl+W, Ctrl+T and Ctrl+1–4 itself (a terminal); the desktop's shortcuts then
    /// need Shift too.
    fn takes_ctrl_keys(&self) -> bool {
        false
    }
    /// Raw input bytes (agents and tests driving a terminal).
    fn input_bytes(&mut self, _b: &[u8]) -> bool {
        false
    }
    /// Open an address (Darwood; agents and the intent bar).
    fn navigate(&mut self, _url: &str) -> bool {
        false
    }
    /// Plain-text description of what the window shows, for agents and tests.
    fn describe(&self) -> String {
        self.title()
    }
}

pub struct StageLine {
    pub name: String,
    pub at_us: u64,
    pub detail: String,
}

pub struct Info {
    pub version: &'static str,
    pub stages: Vec<StageLine>,
    pub panel: Vec<(String, String)>,
}

pub static INFO: SpinLock<Option<Info>> = SpinLock::new(None);

// ---- geometry -----------------------------------------------------------------------

const BAR_H: i32 = 40;
const GAP: i32 = 12;
const TITLE_H: i32 = 38;
const PAD: i32 = 8;
const RADIUS: i32 = 12;
const SPACES: u8 = 4;
const MAX_PER_SPACE: usize = 4;
const PALETTE_W: i32 = 600;
const PALETTE_ROWS: usize = 8;

fn tile(area: Rect, n: usize, i: usize) -> Rect {
    match n {
        0 | 1 => area,
        2 => {
            let w = (area.w - GAP) / 2;
            Rect::new(area.x + i as i32 * (w + GAP), area.y, if i == 1 { area.w - w - GAP } else { w }, area.h)
        }
        _ => {
            let lw = area.w * 55 / 100 - GAP / 2;
            if i == 0 {
                return Rect::new(area.x, area.y, lw, area.h);
            }
            let k = (n - 1) as i32;
            let h = (area.h - GAP * (k - 1)) / k;
            let j = (i - 1) as i32;
            let y = area.y + j * (h + GAP);
            let hh = if j == k - 1 { area.y + area.h - y } else { h };
            Rect::new(area.x + lw + GAP, y, area.w - lw - GAP, hh)
        }
    }
}

fn content_rect(r: Rect) -> Rect {
    Rect::new(r.x + PAD, r.y + TITLE_H, r.w - 2 * PAD, r.h - TITLE_H - PAD)
}

fn close_center(r: Rect) -> (i32, i32) {
    (r.x + r.w - 22, r.y + 19)
}

fn intersect(a: Rect, b: Rect) -> Rect {
    let x0 = a.x.max(b.x);
    let y0 = a.y.max(b.y);
    let x1 = (a.x + a.w).min(b.x + b.w);
    let y1 = (a.y + a.h).min(b.y + b.h);
    Rect::new(x0, y0, (x1 - x0).max(0), (y1 - y0).max(0))
}

fn overlaps(a: Rect, b: Rect) -> bool {
    let i = intersect(a, b);
    i.w > 0 && i.h > 0
}

fn union(a: Option<Rect>, b: Option<Rect>) -> Option<Rect> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(a), Some(b)) => {
            let x0 = a.x.min(b.x);
            let y0 = a.y.min(b.y);
            let x1 = (a.x + a.w).max(b.x + b.w);
            let y1 = (a.y + a.h).max(b.y + b.h);
            Some(Rect::new(x0, y0, x1 - x0, y1 - y0))
        }
    }
}

fn inside(r: Rect, x: i32, y: i32) -> bool {
    x >= r.x && y >= r.y && x < r.x + r.w && y < r.y + r.h
}

// ---- state ----------------------------------------------------------------------------

struct Window {
    id: u32,
    space: u8,
    app: Box<dyn App>,
    rect: Rect,
    content: Canvas,
    dirty: bool,
    next_tick: u64,
}

struct Palette {
    query: String,
    sel: usize,
}

struct Desk {
    display: Display,
    back: Canvas,
    wall: Canvas,
    mode: Mode,
    accent_idx: usize,
    tz_min: i32,
    pointer_speed: i32,
    windows: Vec<Window>,
    focus: Option<u32>,
    space: u8,
    palette: Option<Palette>,
    toast: Option<(String, u64)>,
    agent: Option<String>,
    ptr: (i32, i32),
    ptr_drawn: bool,
    left_down: bool,
    next_id: u32,
    frames: u64,
    last_minute: i64,
    bar_hits: Vec<(Rect, BarHit)>,
    compose_us: u64,
    compose_us_max: u64,
    partial_us_last: u64,
    full_frames: u64,
    partial_frames: u64,
    partial_px: u64,
    last_toast_rect: Option<Rect>,
    window_count_seen: usize,
    render_us_last: u64,
    fast_frames: u64,
    last_region: Rect,
    last_window_update: (Rect, u64, u64, u64, u32),
}

#[derive(Clone, Copy)]
enum BarHit {
    Launcher,
    Space(u8),
    Security,
}

static DESK: Mutex<Option<Desk>> = Mutex::new("desktop", None);
static PENDING_TOASTS: SpinLock<Vec<String>> = SpinLock::new(Vec::new());

/// Things that must happen with the desktop unlocked.
enum Deferred {
    RunTask { window: u32, app: String, arg: u64 },
    Compile { window: u32, source: String },
    Browse { window: u32, volume: String, request: String },
    View { window: u32, volume: String, path: String },
    DeviceJob { window: u32, job: String },
    Reboot,
}

// ---- rendering ---------------------------------------------------------------------------

impl Desk {
    fn th(&self) -> &'static Theme {
        theme(self.mode)
    }

    fn accent(&self) -> Rgb {
        ACCENTS[self.accent_idx].1
    }

    fn area(&self) -> Rect {
        Rect::new(GAP, BAR_H + GAP, self.back.w - 2 * GAP, self.back.h - BAR_H - 2 * GAP)
    }

    fn render_wall(&mut self) {
        let t = self.th();
        let a = self.area();
        let (cx, cy) = (a.x + a.w / 2, a.y + a.h * 40 / 100);
        art::sky(&mut self.wall, t, cx, cy);
        let er = (self.wall.h / 13) as i64;
        art::emblem(&mut self.wall, t, cx, cy, er);

    }

    fn layout(&mut self) {
        let area = self.area();
        let space = self.space;
        let n = self.windows.iter().filter(|w| w.space == space).count();
        let mut i = 0;
        for w in self.windows.iter_mut().filter(|w| w.space == space) {
            let r = tile(area, n, i);
            i += 1;
            if r != w.rect {
                w.rect = r;
                let c = content_rect(r);
                w.content = Canvas::new(c.w.max(1), c.h.max(1));
                w.dirty = true;
            }
        }
    }

    fn env(&self, focused: bool) -> Env<'static> {
        Env {
            th: self.th(),
            mode: self.mode,
            accent: self.accent(),
            accent_idx: self.accent_idx,
            focused,
            tz_min: self.tz_min,
            pointer_speed: self.pointer_speed,
            frames: self.frames,
        }
    }

    fn compose(&mut self) {
        self.compose_rect(None);
    }

    fn full_rect(&self) -> Rect {
        Rect::new(0, 0, self.back.w, self.back.h)
    }

    /// Redraw only `damage` (or everything when None): every drawing operation is
    /// clipped to it, and only it is sent to the display.
    fn compose_rect(&mut self, damage: Option<Rect>) {
        let t0 = crate::time::now_us();
        let now = t0 / 1000;
        self.layout();
        let full = self.full_rect();
        let region = match damage {
            Some(d) => intersect(d, full),
            None => full,
        };
        if region.w <= 0 || region.h <= 0 {
            return;
        }
        let th = self.th();
        let accent = self.accent();
        self.back.set_scissor(region);
        self.back.blit(&self.wall, 0, 0);

        let space = self.space;
        let focus = self.focus;
        let envs: Vec<(u32, Env<'static>)> =
            self.windows.iter().filter(|w| w.space == space).map(|w| (w.id, self.env(Some(w.id) == focus))).collect();
        for (id, env) in envs {
            let w = self.windows.iter_mut().find(|w| w.id == id).unwrap();
            if w.dirty {
                let r0 = crate::time::now_us();
                let full = Rect::new(0, 0, w.content.w, w.content.h);
                w.content.fill_opaque(full, th.surface);
                w.app.render(&mut w.content, &env);
                w.dirty = false;
                self.render_us_last = crate::time::now_us() - r0;
            }
            let r = w.rect;
            self.back.shadow(r, RADIUS, 6, th.shadow);
            self.back.rrect(r, RADIUS, th.surface, 255);
            let focused = Some(w.id) == focus;
            if focused {
                self.back.rrect_outline(r, RADIUS, accent, 230);
                self.back.rrect_outline(Rect::new(r.x + 1, r.y + 1, r.w - 2, r.h - 2), RADIUS - 1, accent, 90);
            } else {
                self.back.rrect_outline(r, RADIUS, th.border, 255);
            }
            self.back.disc(r.x + 18, r.y + 19, 16 * 4, if focused { accent } else { th.faint }, 255);
            let title = w.app.title();
            let tw = self.back.text_fit(&BOLD, r.x + 30, r.y + 24, &title, if focused { th.text } else { th.dim }, r.w - 160);
            if let Some(badge) = w.app.badge() {
                let bw = UI_SMALL.measure(badge, 2) + 16;
                let br = Rect::new(r.x + 40 + tw, r.y + 10, bw, 18);
                self.back.rrect(br, 9, th.surface_alt, 255);
                self.back.rrect_outline(br, 9, th.border, 255);
                self.back.text(&UI_SMALL, br.x + 8, br.y + 13, badge, th.dim, 2);
            }
            let (cx, cy) = close_center(r);
            self.back.disc(cx, cy, 16 * 9, th.surface_alt, 255);
            let xw = BODY.measure("×", 0);
            self.back.text(&BODY, cx - xw / 2, cy + 5, "×", th.dim, 0);
            self.back.fill(Rect::new(r.x + 1, r.y + TITLE_H - 2, r.w - 2, 1), th.border, 200);
            let c = content_rect(r);
            self.back.blit(&w.content, c.x, c.y);
        }

        // An empty space shows the wordmark and how to get started.
        if !self.windows.iter().any(|w| w.space == space) {
            let a = self.area();
            let (cx, cy) = (a.x + a.w / 2, a.y + a.h * 40 / 100);
            let r2 = self.back.h / 13 * 2;
            let word = "NOVA";
            let ww = crate::gfx::WORDMARK.measure(word, 30);
            self.back.text(&crate::gfx::WORDMARK, cx - ww / 2, cy + r2 + 70, word, th.text, 30);
            let hint = "Press Ctrl+Space or click  ◆ NOVA  to open apps";
            let hw = BODY.measure(hint, 0);
            self.back.text(&BODY, cx - hw / 2, cy + r2 + 110, hint, th.dim, 0);
        }
        self.draw_bar(now);
        if self.palette.is_some() {
            self.draw_palette();
        }
        self.last_toast_rect = self.toast_rect();
        if let Some((msg, _)) = &self.toast {
            let tw = UI_FONT.measure(msg, 0).min(self.back.w - 200);
            let pill = Rect::new(self.back.w / 2 - tw / 2 - 24, BAR_H + 10, tw + 48, 36);
            self.back.shadow(pill, 18, 4, th.shadow);
            self.back.rrect(pill, 18, if self.mode == Mode::Dark { rgb(34, 36, 64) } else { rgb(24, 26, 48) }, 250);
            self.back.disc(pill.x + 18, pill.y + 18, 16 * 3, th.ok, 255);
            self.back.text_fit(&UI_FONT, pill.x + 30, pill.y + 24, msg, rgb(240, 242, 255), tw + 10);
        }
        self.back.reset_scissor();
        self.display.present(&self.back, region);
        let pr = Rect::new(self.ptr.0, self.ptr.1, POINTER_W, POINTER_H);
        if overlaps(pr, region) || !self.ptr_drawn {
            self.ptr_drawn = false;
            self.draw_pointer();
        }
        self.frames += 1;
        let dt = crate::time::now_us() - t0;
        self.compose_us = dt;
        if region == full {
            self.full_frames += 1;
            self.compose_us_max = self.compose_us_max.max(dt);
        } else {
            self.partial_frames += 1;
            self.partial_us_last = dt;
            self.partial_px += (region.w * region.h) as u64;
        }
        self.last_region = region;
    }

    /// Fast path: a single window's content changed. If nothing overlays it, copy just
    /// that content (or the part the app says changed) to the screen and stop there.
    fn update_window(&mut self, id: u32) {
        let Some(idx) = self.windows.iter().position(|w| w.id == id && w.space == self.space) else { return };
        let c = content_rect(self.windows[idx].rect);
        if c.w != self.windows[idx].content.w || c.h != self.windows[idx].content.h {
            return self.compose();
        }
        // Separate rectangles stay separate: a change at the top and one at the bottom
        // should not repaint everything between them.
        let hints: Vec<Rect> = match self.windows[idx].app.damage_hint() {
            Some(list) => list.into_iter().map(|h| intersect(Rect::new(c.x + h.x, c.y + h.y, h.w, h.h), c)).filter(|r| r.w > 0 && r.h > 0).collect(),
            None => alloc::vec![c],
        };
        let all = hints.iter().fold(None, |acc, r| union(acc, Some(*r)));
        let overlay = self.palette.is_some() || match (self.toast_rect(), all) {
            (Some(t), Some(a)) => overlaps(t, a),
            _ => false,
        };
        if overlay {
            return self.compose_rect(all);
        }
        let t0 = crate::time::now_us();
        let focused = self.focus == Some(id);
        let env = self.env(focused);
        let th = self.th();
        let mut painted = 0u64;
        let mut render_us = 0;
        for region in &hints {
            let w = &mut self.windows[idx];
            if w.dirty {
                // Re-render only this part of the app's canvas: every drawing call is
                // clipped, so unchanged widgets cost (almost) nothing.
                let r0 = crate::time::now_us();
                w.content.set_scissor(Rect::new(region.x - c.x, region.y - c.y, region.w, region.h));
                let full = Rect::new(0, 0, w.content.w, w.content.h);
                w.content.fill_opaque(full, th.surface);
                w.app.render(&mut w.content, &env);
                w.content.reset_scissor();
                render_us += crate::time::now_us() - r0;
            }
            let w = &self.windows[idx];
            self.back.set_scissor(*region);
            self.back.blit(&w.content, c.x, c.y);
            self.back.reset_scissor();
            self.display.present(&self.back, *region);
            painted += (region.w * region.h) as u64;
        }
        self.windows[idx].dirty = false;
        self.render_us_last = render_us;
        if let Some(a) = all {
            let pr = Rect::new(self.ptr.0, self.ptr.1, POINTER_W, POINTER_H);
            if overlaps(pr, a) {
                self.ptr_drawn = false;
                self.draw_pointer();
            }
        }
        self.frames += 1;
        self.fast_frames += 1;
        let dt = crate::time::now_us() - t0;
        self.compose_us = dt;
        self.partial_frames += 1;
        self.partial_us_last = dt;
        self.partial_px += painted;
        let region = all.unwrap_or(Rect::new(0, 0, 0, 0));
        self.last_region = region;
        self.last_window_update = (region, dt, render_us, painted, hints.len() as u32);
    }

    fn toast_rect(&self) -> Option<Rect> {
        let (msg, _) = self.toast.as_ref()?;
        let tw = UI_FONT.measure(msg, 0).min(self.back.w - 200);
        Some(Rect::new(self.back.w / 2 - tw / 2 - 24 - 8, BAR_H + 10 - 8, tw + 48 + 16, 36 + 18))
    }

    fn bar_rect(&self) -> Rect {
        Rect::new(0, 0, self.back.w, BAR_H)
    }

    fn draw_bar(&mut self, _now: u64) {
        let th = self.th();
        let accent = self.accent();
        let w = self.back.w;
        self.back.fill(Rect::new(0, 0, w, BAR_H), th.bar, th.bar_alpha);
        self.back.fill(Rect::new(0, BAR_H - 1, w, 1), th.border, 160);
        self.bar_hits.clear();

        // Launcher button.
        let lb = Rect::new(10, 6, 96, 28);
        if self.palette.is_some() {
            self.back.rrect(lb, 8, accent, 60);
        }
        self.back.text(&BOLD, 22, 25, "◆", accent, 0);
        self.back.text(&BOLD, 40, 25, "NOVA", th.text, 2);
        self.bar_hits.push((lb, BarHit::Launcher));

        // Spaces.
        for s in 0..SPACES {
            let r = Rect::new(118 + s as i32 * 34, 8, 28, 24);
            let used = self.windows.iter().any(|w| w.space == s);
            if s == self.space {
                self.back.rrect(r, 8, accent, 255);
            } else if used {
                self.back.rrect(r, 8, th.surface_alt, 255);
            }
            let label = format!("{}", s + 1);
            let lw = BOLD.measure(&label, 0);
            let col = if s == self.space { rgb(255, 255, 255) } else if used { th.text } else { th.faint };
            self.back.text(&BOLD, r.x + (r.w - lw) / 2, 25, &label, col, 0);
            self.bar_hits.push((r, BarHit::Space(s)));
        }

        // Focused window title, centred.
        if let Some(f) = self.focus.and_then(|id| self.windows.iter().find(|w| w.id == id && w.space == self.space)) {
            let t = f.app.title();
            let tw = BODY.measure(&t, 0).min(360);
            self.back.text_fit(&BODY, w / 2 - tw / 2, 25, &t, th.dim, 360);
        }

        // Right side, right to left: clock, security, agent.
        let mut x = w - 16;
        let clock = self.clock_text();
        let cw = BOLD.measure(&clock, 0);
        x -= cw;
        self.back.text(&BOLD, x, 25, &clock, th.text, 0);
        x -= 20;

        let p = crate::security::get();
        let healthy = p.probes_passed() == p.probes.len() && p.wx_pages == 0 && p.cells_rejected == 0 && crate::devices::iommu_on();
        let (label, col) = if healthy { ("Protected", th.ok) } else { ("Check security", th.warn) };
        let lw = UI_SMALL.measure(label, 1);
        let sr = Rect::new(x - lw - 30, 8, lw + 30, 24);
        self.back.rrect(sr, 12, col, 36);
        self.back.disc(sr.x + 12, sr.y + 12, 16 * 3, col, 255);
        self.back.text(&UI_SMALL, sr.x + 21, sr.y + 16, label, col, 1);
        self.bar_hits.push((sr, BarHit::Security));
        x = sr.x - 10;

        if let Some(caps) = &self.agent {
            let amber = th.warn;
            let label = "AGENT";
            let cw2 = UI_SMALL.measure(caps, 1);
            let lw2 = UI_SMALL.measure(label, 2);
            let pr = Rect::new(x - (lw2 + cw2 + 44), 8, lw2 + cw2 + 44, 24);
            self.back.rrect(pr, 12, amber, 46);
            self.back.disc(pr.x + 12, pr.y + 12, 16 * 3, amber, 255);
            let t1 = self.back.text(&UI_SMALL, pr.x + 22, pr.y + 16, label, amber, 2);
            self.back.text(&UI_SMALL, pr.x + 30 + t1, pr.y + 16, caps, th.text, 1);
        }
    }

    fn clock_text(&self) -> String {
        match crate::time::unix_now() {
            Some(t) => {
                let (_, _, _, h, m, _) = crate::shell::civil(t + self.tz_min as i64 * 60);
                format!("{:02}:{:02}", h, m)
            }
            None => crate::shell::uptime_text(),
        }
    }

    fn intent_items(&self, query: &str) -> Vec<crate::intent::Item> {
        let windows: Vec<(u32, String, u8)> = self.windows.iter().map(|w| (w.id, w.app.title(), w.space)).collect();
        let cx = crate::intent::Ctx {
            windows: &windows,
            focus: self.focus,
            space: self.space,
            dark: self.mode == Mode::Dark,
            tz_min: self.tz_min,
            screen: (self.back.w, self.back.h),
        };
        crate::intent::resolve(query, &cx)
    }

    fn palette_items(&self) -> Vec<crate::intent::Item> {
        let q = self.palette.as_ref().map(|p| p.query.clone()).unwrap_or_default();
        let mut items = self.intent_items(&q);
        items.truncate(PALETTE_ROWS);
        items
    }

    /// Carry out a result from the intent bar. Returns true if the bar should stay open.
    fn run_intent(&mut self, act: crate::intent::Act, deferred: &mut Vec<Deferred>) -> bool {
        use crate::intent::Act;
        match act {
            Act::Chain(v) => {
                if !v.is_empty() {
                    self.palette = Some(Palette { query: v, sel: 0 });
                }
                return true;
            }
            Act::Launch(n) => self.apply(None, alloc::vec![Action::Launch(String::from(n))], deferred),
            Act::Open(n) => self.apply(None, alloc::vec![Action::Launch(n)], deferred),
            Act::Command(c) => self.apply(None, alloc::vec![Action::LaunchCommand(c)], deferred),
            Act::Browse(u) => self.apply(None, alloc::vec![Action::Browse(u)], deferred),
            Act::Theme(dark) => self.apply(None, alloc::vec![Action::SetMode(if dark { Mode::Dark } else { Mode::Light })], deferred),
            Act::Space(sp) => self.switch_space(sp.min(SPACES - 1)),
            Act::Focus(id) => {
                if let Some(sp) = self.windows.iter().find(|w| w.id == id).map(|w| w.space) {
                    self.space = sp;
                    self.focus = Some(id);
                }
            }
            Act::Close(id) => self.close(id),
            Act::Notify(t) => self.apply(None, alloc::vec![Action::Notify(t)], deferred),
            Act::Reboot => self.apply(None, alloc::vec![Action::Reboot], deferred),
        }
        false
    }

    fn palette_rect(&self, rows: usize) -> Rect {
        Rect::new(self.back.w / 2 - PALETTE_W / 2, 110, PALETTE_W, 70 + rows as i32 * 46 + 10)
    }

    fn draw_palette(&mut self) {
        let th = self.th();
        let accent = self.accent();
        let items = self.palette_items();
        let p = self.palette.as_ref().unwrap();
        let sel = p.sel.min(items.len().saturating_sub(1));
        let query = p.query.clone();
        let r = self.palette_rect(items.len());
        self.back.shadow(r, 16, 14, th.shadow + 40);
        self.back.rrect(r, 16, th.surface, 255);
        self.back.rrect_outline(r, 16, accent, 160);
        let field = Rect::new(r.x + 12, r.y + 12, r.w - 24, 48);
        self.back.rrect(field, 10, th.surface_alt, 255);
        self.back.text(&UI_FONT, field.x + 16, field.y + 30, "◆", accent, 0);
        if query.is_empty() {
            self.back.text(&UI_FONT, field.x + 42, field.y + 30, "Ask, calculate, open or search…", th.faint, 0);
            self.back.fill(Rect::new(field.x + 42, field.y + 14, 2, 22), accent, 255);
        } else {
            let tw = self.back.text_fit(&UI_FONT, field.x + 42, field.y + 30, &query, th.text, field.w - 60);
            self.back.fill(Rect::new(field.x + 44 + tw, field.y + 14, 2, 22), accent, 255);
        }
        for (i, it) in items.iter().enumerate() {
            let row = Rect::new(r.x + 12, r.y + 70 + i as i32 * 46, r.w - 24, 42);
            if i == sel {
                self.back.rrect(row, 10, accent, if self.mode == Mode::Dark { 70 } else { 40 });
            }
            // Right to left: a kind chip, the detail, then the title gets what is left.
            let label = it.kind.label();
            let cw = UI_SMALL.measure(label, 0) + 16;
            let chip = Rect::new(row.x + row.w - 10 - cw, row.y + 11, cw, 20);
            let answer = it.kind == crate::intent::Kind::Answer;
            self.back.rrect(chip, 10, if answer { accent } else { th.surface_alt }, if answer { 90 } else { 255 });
            self.back.text(&UI_SMALL, chip.x + 8, chip.y + 15, label, if answer { th.text } else { th.dim }, 0);
            let title_w = BOLD.measure(&it.title, 0).min(row.w - cw - 60);
            let detail_room = (chip.x - 12) - (row.x + 16 + title_w + 16);
            if detail_room > 30 {
                let dw = BODY.measure(&it.detail, 0).min(detail_room);
                self.back.text_fit(&BODY, chip.x - 12 - dw, row.y + 26, &it.detail, th.dim, detail_room);
            }
            let tc = if answer { accent } else { th.text };
            self.back.text_fit(&BOLD, row.x + 16, row.y + 26, &it.title, tc, row.w - cw - 60);
        }
    }

    fn erase_pointer(&mut self) {
        if self.ptr_drawn {
            let r = Rect::new(self.ptr.0, self.ptr.1, POINTER_W, POINTER_H);
            self.display.present(&self.back, r);
            self.ptr_drawn = false;
        }
    }

    fn draw_pointer(&mut self) {
        let (o, f) = if self.mode == Mode::Dark { (rgb(10, 10, 20), rgb(255, 255, 255)) } else { (rgb(255, 255, 255), rgb(20, 22, 44)) };
        self.display.draw_pointer(self.ptr.0, self.ptr.1, o, f);
        self.ptr_drawn = true;
    }
}

// ---- behaviour --------------------------------------------------------------------------

impl Desk {
    fn focused_mut(&mut self) -> Option<&mut Window> {
        let f = self.focus?;
        self.windows.iter_mut().find(|w| w.id == f)
    }

    fn launch(&mut self, name: &str, command: Option<String>) -> Option<u32> {
        self.launch_arg(name, command, 0)
    }

    fn launch_arg(&mut self, name: &str, command: Option<String>, arg: u64) -> Option<u32> {
        if self.windows.len() >= SPACES as usize * MAX_PER_SPACE {
            self.toast = Some((String::from("All spaces are full: close a window first"), self.now() + 3000));
            return None;
        }
        let app = apps::create(name, command, arg)?;
        // Current space if it has room, otherwise the next one that does.
        let mut space = self.space;
        for k in 0..SPACES {
            let s = (self.space + k) % SPACES;
            if self.windows.iter().filter(|w| w.space == s).count() < MAX_PER_SPACE {
                space = s;
                break;
            }
            if k == SPACES - 1 {
                self.toast = Some((String::from("All spaces are full: close a window first"), self.now() + 3000));
                return None;
            }
        }
        let id = self.next_id;
        self.next_id += 1;
        self.windows.push(Window { id, space, app, rect: Rect::new(0, 0, 0, 0), content: Canvas::new(1, 1), dirty: true, next_tick: 0 });
        self.space = space;
        self.focus = Some(id);
        Some(id)
    }

    fn close(&mut self, id: u32) {
        if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) {
            w.app.on_close();
        }
        self.windows.retain(|w| w.id != id);
        if self.focus == Some(id) {
            let space = self.space;
            self.focus = self.windows.iter().rev().find(|w| w.space == space).map(|w| w.id);
        }
    }

    fn switch_space(&mut self, s: u8) {
        self.space = s;
        self.focus = self.windows.iter().rev().find(|w| w.space == s).map(|w| w.id);
    }

    fn cycle_focus(&mut self, backwards: bool) {
        let ids: Vec<u32> = self.windows.iter().filter(|w| w.space == self.space).map(|w| w.id).collect();
        if ids.is_empty() {
            return;
        }
        let n = ids.len();
        let pos = self.focus.and_then(|f| ids.iter().position(|&i| i == f)).unwrap_or(n - 1);
        self.focus = Some(ids[if backwards { (pos + n - 1) % n } else { (pos + 1) % n }]);
    }

    fn now(&self) -> u64 {
        crate::time::now_us() / 1000
    }

    fn apply(&mut self, _from: Option<u32>, actions: Vec<Action>, deferred: &mut Vec<Deferred>) {
        for a in actions {
            match a {
                Action::Launch(name) => {
                    self.launch(&name, None);
                }
                Action::LaunchCommand(cmd) => {
                    self.launch("terminal", Some(cmd));
                }
                Action::Browse(url) => {
                    self.launch("darwood", Some(url));
                }
                Action::Notify(m) => self.toast = Some((m, self.now() + 4000)),
                Action::SetMode(m) => self.set_mode(m),
                Action::SetAccent(i) => {
                    self.accent_idx = i % ACCENTS.len();
                    self.windows.iter_mut().for_each(|w| w.dirty = true);
                }
                Action::ShiftTz(t) => {
                    self.tz_min = (self.tz_min + t).clamp(-12 * 60, 14 * 60);
                    self.windows.iter_mut().for_each(|w| w.dirty = true);
                }
                Action::SetPointerSpeed(s) => {
                    self.pointer_speed = s.clamp(1, 4);
                    self.windows.iter_mut().for_each(|w| w.dirty = true);
                }
                Action::Reboot => deferred.push(Deferred::Reboot),
            }
        }
        // Collect task requests and queued actions from any app.
        let mut queued = Vec::new();
        for w in self.windows.iter_mut() {
            if let Some((app, arg)) = w.app.take_task() {
                deferred.push(Deferred::RunTask { window: w.id, app, arg });
            }
            if let Some(source) = w.app.take_compile() {
                deferred.push(Deferred::Compile { window: w.id, source });
            }
            if let Some((volume, request)) = w.app.take_browse() {
                deferred.push(Deferred::Browse { window: w.id, volume, request });
            }
            if let Some((volume, path)) = w.app.take_view() {
                deferred.push(Deferred::View { window: w.id, volume, path });
            }
            if let Some(job) = w.app.take_device_job() {
                deferred.push(Deferred::DeviceJob { window: w.id, job });
            }
            let a = w.app.take_actions();
            if !a.is_empty() {
                queued.push((w.id, a));
            }
        }
        for (id, a) in queued {
            self.apply(Some(id), a, deferred);
        }
    }

    fn set_mode(&mut self, m: Mode) {
        if self.mode != m {
            self.mode = m;
            self.render_wall();
            self.windows.iter_mut().for_each(|w| w.dirty = true);
        }
    }

    fn on_key(&mut self, ev: KeyEvent, deferred: &mut Vec<Deferred>) {
        // Global shortcuts first.
        let toggle_palette = ev.key == Key::Super || (ev.ctrl && ev.key == Key::Char(' '));
        if toggle_palette {
            self.palette = if self.palette.is_some() { None } else { Some(Palette { query: String::new(), sel: 0 }) };
            return self.compose();
        }
        let old_palette = self.palette_rect(self.palette_items().len());
        if let Some(p) = self.palette.as_mut() {
            match ev.key {
                Key::Esc => self.palette = None,
                Key::Up => p.sel = p.sel.saturating_sub(1),
                Key::Down => p.sel += 1,
                Key::Backspace => {
                    p.query.pop();
                    p.sel = 0;
                }
                Key::Enter => {
                    let items = self.palette_items();
                    let p = self.palette.take().unwrap();
                    let pick = items.get(p.sel.min(items.len().saturating_sub(1))).map(|i| i.act.clone());
                    self.palette = Some(p);
                    let keep = match pick {
                        Some(act) => {
                            let keep_open = matches!(act, crate::intent::Act::Chain(_));
                            if !keep_open {
                                self.palette = None;
                            }
                            self.run_intent(act, deferred)
                        }
                        None => false,
                    };
                    if !keep {
                        self.palette = None;
                    }
                }
                Key::Char(c) if !ev.ctrl && p.query.len() < 80 => {
                    p.query.push(c);
                    p.sel = 0;
                }
                _ => {}
            }
            let n = self.palette_items().len();
            if let Some(p) = self.palette.as_mut() {
                p.sel = p.sel.min(n.saturating_sub(1));
            }
            // Typing in the launcher only redraws the launcher (and its shadow).
            if self.palette.is_some() && self.windows.len() == self.window_count_seen {
                let new = self.palette_rect(n);
                let grow = |r: Rect| Rect::new(r.x - 20, r.y - 20, r.w + 40, r.h + 40);
                return self.compose_rect(union(Some(grow(old_palette)), Some(grow(new))));
            }
            self.window_count_seen = self.windows.len();
            return self.compose();
        }
        // A terminal takes Ctrl+W (delete a word), Ctrl+T and Ctrl+1–4: with it focused, the
        // desktop's shortcuts are Ctrl+Shift+W and so on.
        let app_takes = self.focus.and_then(|f| self.windows.iter().find(|w| w.id == f)).is_some_and(|w| w.app.takes_ctrl_keys());
        let shortcut = !app_takes || ev.shift;
        let ev_key = if app_takes && ev.shift {
            match ev.key {
                Key::Char(c) => Key::Char(c.to_ascii_lowercase()),
                k => k,
            }
        } else {
            ev.key
        };
        match ev_key {
            Key::Char(c @ '1'..='4') if ev.ctrl && shortcut => return {
                self.switch_space(c as u8 - b'1');
                self.compose()
            },
            Key::Char('w') if ev.ctrl && shortcut => return {
                if let Some(f) = self.focus {
                    self.close(f);
                }
                self.compose()
            },
            Key::Char('t') if ev.ctrl && shortcut => return {
                self.launch("terminal", None);
                self.compose()
            },
            _ => {}
        }
        match ev.key {
            Key::Tab if ev.alt || ev.ctrl => return {
                self.cycle_focus(ev.shift);
                self.compose()
            },
            Key::F(1) => return {
                self.launch("about", None);
                self.compose()
            },
            _ => {}
        }
        let mut out = Vec::new();
        let from = self.focus;
        let changed = match self.focused_mut() {
            Some(w) => {
                let c = w.app.key(&ev, &mut out);
                w.dirty |= c;
                c
            }
            None => false,
        };
        let had_actions = !out.is_empty();
        self.apply(from, out, deferred);
        if changed && !had_actions && self.focus == from {
            // Only this window's content changed: update just that.
            if let Some(id) = from {
                self.update_window(id);
            }
        } else if changed || had_actions {
            self.compose();
        }
    }

    fn on_click(&mut self, x: i32, y: i32, deferred: &mut Vec<Deferred>) {
        if self.palette.is_some() {
            let items = self.palette_items();
            let r = self.palette_rect(items.len());
            if inside(r, x, y) {
                let i = (y - (r.y + 70)) / 46;
                if i >= 0 && (i as usize) < items.len() {
                    let act = items[i as usize].act.clone();
                    if !matches!(act, crate::intent::Act::Chain(_)) {
                        self.palette = None;
                    }
                    self.run_intent(act, deferred);
                }
            } else {
                self.palette = None;
            }
            return self.compose();
        }
        if y < BAR_H {
            let hit = self.bar_hits.iter().find(|(r, _)| inside(*r, x, y)).map(|h| h.1);
            match hit {
                Some(BarHit::Launcher) => self.palette = Some(Palette { query: String::new(), sel: 0 }),
                Some(BarHit::Space(s)) => self.switch_space(s),
                Some(BarHit::Security) => {
                    self.launch("security", None);
                }
                None => return,
            }
            return self.compose();
        }
        let space = self.space;
        let Some(idx) = self.windows.iter().position(|w| w.space == space && inside(w.rect, x, y)) else { return };
        let id = self.windows[idx].id;
        let r = self.windows[idx].rect;
        let focus_changed = self.focus != Some(id);
        let mut changed = focus_changed;
        self.focus = Some(id);
        let (cx, cy) = close_center(r);
        if (x - cx).pow(2) + (y - cy).pow(2) <= 11 * 11 {
            self.close(id);
            return self.compose();
        }
        let c = content_rect(r);
        let mut out = Vec::new();
        if inside(c, x, y) {
            let w = &mut self.windows[idx];
            let ch = w.app.click(x - c.x, y - c.y, &mut out);
            w.dirty |= ch;
            changed |= ch;
        }
        let had_actions = !out.is_empty();
        changed |= had_actions;
        self.apply(Some(id), out, deferred);
        if changed && !focus_changed && !had_actions && self.windows.iter().any(|w| w.id == id) {
            self.update_window(id);
        } else if changed {
            self.compose();
        }
    }

    fn on_tick(&mut self, now: u64) {
        let mut damage: Option<Rect> = None;
        let mut new_toast = false;
        for msg in core::mem::take(&mut *PENDING_TOASTS.lock()) {
            self.toast = Some((msg, now + 4000));
            new_toast = true;
        }
        if matches!(&self.toast, Some((_, until)) if now >= *until) {
            self.toast = None;
            new_toast = true;
        }
        if new_toast {
            damage = union(damage, union(self.last_toast_rect, self.toast_rect()));
        }
        let space = self.space;
        for i in 0..self.windows.len() {
            let w = &mut self.windows[i];
            if w.space != space {
                continue;
            }
            let Some(every) = w.app.tick_interval_ms() else { continue };
            if now >= w.next_tick {
                w.next_tick = now + every;
                if w.app.tick(now) {
                    w.dirty = true;
                    let c = content_rect(w.rect);
                    damage = union(damage, Some(c));
                }
            }
        }
        let minute = crate::time::unix_now().map(|t| t / 60).unwrap_or((now / 60_000) as i64);
        if minute != self.last_minute {
            self.last_minute = minute;
            damage = union(damage, Some(self.bar_rect()));
        }
        if damage.is_some() {
            self.compose_rect(damage);
        }
    }

    /// The next moment the desktop needs the CPU, absent input (ms since boot).
    fn next_wake(&self, now: u64) -> u64 {
        let mut t = now + 60_000;
        if let Some((_, until)) = &self.toast {
            t = t.min(*until);
        }
        for w in self.windows.iter().filter(|w| w.space == self.space) {
            if w.app.tick_interval_ms().is_some() {
                t = t.min(w.next_tick);
            }
        }
        // The top-bar clock changes on the minute.
        let us = crate::time::now_us();
        if let Some(unix) = crate::time::unix_now() {
            let into_minute_ms = (unix.rem_euclid(60) as u64) * 1000 + (us / 1000) % 1000;
            t = t.min(now + 60_000 - into_minute_ms.min(59_999));
        }
        t.max(now + 1)
    }
}

// ---- public API (called from the main loop, the agent port and syscalls) -------------------

pub fn init(display: Display, info: Info) {
    *INFO.lock() = Some(info);
    let mut d = Desk {
        back: Canvas::new(display.w, display.h),
        wall: Canvas::new(display.w, display.h),
        display,
        mode: Mode::Dark,
        accent_idx: 0,
        tz_min: 0,
        pointer_speed: 2,
        windows: Vec::new(),
        focus: None,
        space: 0,
        palette: None,
        toast: None,
        agent: None,
        ptr: (display.w / 2, display.h / 2),
        ptr_drawn: false,
        left_down: false,
        next_id: 1,
        frames: 0,
        last_minute: -1,
        bar_hits: Vec::new(),
        compose_us: 0,
        compose_us_max: 0,
        partial_us_last: 0,
        full_frames: 0,
        partial_frames: 0,
        partial_px: 0,
        last_toast_rect: None,
        window_count_seen: 0,
        render_us_last: 0,
        fast_frames: 0,
        last_region: Rect::new(0, 0, 0, 0),
        last_window_update: (Rect::new(0, 0, 0, 0), 0, 0, 0, 0),
    };
    PENDING_TOASTS.lock().clear(); // anything posted before the desktop existed
    d.render_wall();
    d.launch("about", None);
    d.launch("terminal", None);
    d.toast = Some((String::from("Welcome to NOVA  ·  Ctrl+Space opens the launcher"), d.now() + 5000));
    d.compose();
    *DESK.lock() = Some(d);
}

fn with<R>(f: impl FnOnce(&mut Desk, &mut Vec<Deferred>) -> R) -> Option<R> {
    let mut deferred = Vec::new();
    let r = {
        let mut g = DESK.lock();
        let d = g.as_mut()?;
        f(d, &mut deferred)
    };
    run_deferred(deferred);
    Some(r)
}

fn run_deferred(list: Vec<Deferred>) {
    for d in list {
        match d {
            Deferred::RunTask { window, app, arg } => {
                let outcome = crate::task::run(&app, arg);
                let lines = crate::shell::outcome_lines(&outcome);
                with(|desk, _| {
                    if let Some(w) = desk.windows.iter_mut().find(|w| w.id == window) {
                        w.app.deliver(lines);
                        w.dirty = true;
                    }
                    desk.compose();
                });
            }
            Deferred::Compile { window, source } => {
                let report = match crate::task::compile_lumen(&source) {
                    crate::task::Compiled::Err { line, col, msg } => {
                        studio::Report { ok: false, line, col, message: msg, output: Vec::new() }
                    }
                    crate::task::Compiled::Ok { name, title, caps, windowed, wasm_bytes, us } => {
                        let what = alloc::format!(
                            "{} · {} bytes of WebAssembly in {} ms · capabilities: {}",
                            title,
                            wasm_bytes,
                            us / 1000,
                            if caps.is_empty() { "none" } else { caps.as_str() }
                        );
                        if windowed {
                            let opened = launch(&name, 0).is_some();
                            studio::Report {
                                ok: opened,
                                line: 0,
                                col: 0,
                                message: if opened { alloc::format!("Running {}", what) } else { String::from("Compiled, but the window could not open") },
                                output: Vec::new(),
                            }
                        } else {
                            let o = crate::task::run(&name, 0);
                            let mut output = o.output.clone();
                            if let Some(m) = &o.message {
                                output.push(m.clone());
                            }
                            studio::Report { ok: true, line: 0, col: 0, message: alloc::format!("Ran {}", what), output }
                        }
                    }
                };
                with(|desk, _| {
                    if let Some(w) = desk.windows.iter_mut().find(|w| w.id == window) {
                        w.app.compiled(report);
                        w.dirty = true;
                    }
                    desk.compose();
                });
            }
            Deferred::Browse { window, volume, request } => {
                let r = crate::storage::browse(&volume, &request);
                with(|desk, _| {
                    if let Some(w) = desk.windows.iter_mut().find(|w| w.id == window) {
                        w.app.browsed(r);
                        w.dirty = true;
                    }
                    desk.compose();
                });
            }
            Deferred::View { window, volume, path } => {
                let name = String::from(path.rsplit('/').next().unwrap_or(""));
                let r = crate::view::read_volume_file(&volume, &path)
                    .and_then(|bytes| crate::view::raw(&name, &bytes, 512, 512, 0))
                    .and_then(|out| crate::view::parse(&out));
                with(|desk, _| {
                    if let Some(w) = desk.windows.iter_mut().find(|w| w.id == window) {
                        w.app.viewed(r);
                        w.dirty = true;
                    }
                    desk.compose();
                });
            }
            Deferred::DeviceJob { window, job } => {
                let r = match job.as_str() {
                    j if j.starts_with("shell:") => Ok(crate::shell::job_lines(&j[6..])
                        .into_iter()
                        .map(|l| {
                            let tag = match l.tone {
                                crate::shell::Tone::Ok => "ok",
                                crate::shell::Tone::Err => "err",
                                crate::shell::Tone::Accent => "accent",
                                _ => "",
                            };
                            alloc::format!("{}\t{}", tag, l.text)
                        })
                        .collect::<Vec<_>>()
                        .join("\n")),
                    "attack" => crate::devices::dma_attack().map(|a| {
                        if a.leaked {
                            alloc::format!("LEAKED: the device read the kernel's secret ({})", a.driver_said.split("got: ").nth(1).unwrap_or(""))
                        } else if let Some(e) = a.events.first() {
                            alloc::format!("Blocked: {}", e)
                        } else {
                            String::from("Nothing came back, and nothing was recorded")
                        }
                    }),
                    "crash" => crate::devices::service::crash_demo(),
                    _ => crate::devices::run_driver("edudrv", "selftest").map(|o| {
                        let t = String::from_utf8_lossy(&o).into_owned();
                        if t.contains("round trip intact") {
                            String::from("Driver works: registers, factorial and a DMA round trip through its own buffers")
                        } else {
                            t
                        }
                    }),
                };
                with(|desk, _| {
                    if let Some(w) = desk.windows.iter_mut().find(|w| w.id == window) {
                        w.app.device_job_done(r);
                        w.dirty = true;
                    }
                    desk.compose();
                });
            }
            Deferred::Reboot => unsafe { crate::arch::outb(0x64, 0xFE) },
        }
    }
}

pub fn key(ev: KeyEvent) {
    with(|d, def| d.on_key(ev, def));
}

pub fn mouse(p: Packet) {
    with(|d, def| {
        let speed = d.pointer_speed;
        let (w, h) = (d.back.w, d.back.h);
        let nx = (d.ptr.0 + p.dx * speed / 2).clamp(0, w - 1);
        let ny = (d.ptr.1 + p.dy * speed / 2).clamp(0, h - 1);
        if (nx, ny) != d.ptr {
            d.erase_pointer();
            d.ptr = (nx, ny);
            d.draw_pointer();
        }
        if p.left && !d.left_down {
            d.left_down = true;
            d.on_click(nx, ny, def);
        } else if !p.left {
            d.left_down = false;
        }
    });
}

pub fn tick(now_ms: u64) {
    if let Some(mut g) = DESK.try_lock() {
        if let Some(d) = g.as_mut() {
            d.on_tick(now_ms);
        }
    }
}

/// Compose and present the whole screen (a new display output needs every pixel).
pub fn repaint_all() {
    with(|d, _| {
        d.compose();
    });
}

/// Post a notification. Safe to call from anywhere outside the desktop itself
/// (including system calls made by a task the desktop started).
pub fn notify(msg: &str, _now_ms: u64, _duration_ms: u64) {
    PENDING_TOASTS.lock().push(String::from(msg));
}

pub fn set_mode(m: Mode) {
    with(|d, _| {
        d.set_mode(m);
        d.compose();
    });
}

pub fn mode() -> Option<Mode> {
    DESK.try_lock().and_then(|g| g.as_ref().map(|d| d.mode))
}

pub fn set_agent(caps: Option<String>) {
    with(|d, _| {
        if d.agent != caps {
            d.agent = caps;
            let r = d.bar_rect();
            d.compose_rect(Some(r));
        }
    });
}

/// When the desktop next needs to run (ms since boot), so the CPU can sleep until then.
pub fn next_wake_ms(now_ms: u64) -> u64 {
    if !PENDING_TOASTS.lock().is_empty() {
        return now_ms;
    }
    DESK.try_lock().and_then(|g| g.as_ref().map(|d| d.next_wake(now_ms))).unwrap_or(now_ms + 50)
}

pub struct FrameStats {
    pub last_us: u64,
    pub full_max_us: u64,
    pub partial_last_us: u64,
    pub full_frames: u64,
    pub partial_frames: u64,
    pub partial_avg_px: u64,
    pub app_render_us: u64,
    pub last_region: Rect,
    /// The most recent single-window update: (bounding region, total µs, app render µs,
    /// pixels actually repainted, number of separate rectangles).
    pub last_window_update: (Rect, u64, u64, u64, u32),
}

pub fn frame_stats() -> FrameStats {
    DESK.try_lock()
        .and_then(|g| {
            g.as_ref().map(|d| FrameStats {
                last_us: d.compose_us,
                full_max_us: d.compose_us_max,
                partial_last_us: d.partial_us_last,
                full_frames: d.full_frames,
                partial_frames: d.partial_frames,
                partial_avg_px: if d.partial_frames == 0 { 0 } else { d.partial_px / d.partial_frames },
                app_render_us: d.render_us_last,
                last_region: d.last_region,
                last_window_update: d.last_window_update,
            })
        })
        .unwrap_or(FrameStats { last_us: 0, full_max_us: 0, partial_last_us: 0, full_frames: 0, partial_frames: 0, partial_avg_px: 0, app_render_us: 0, last_region: Rect::new(0, 0, 0, 0), last_window_update: (Rect::new(0, 0, 0, 0), 0, 0, 0, 0) })
}

pub fn set_ready(_us: u64) {}

pub fn stats() -> Option<(i32, i32, u64)> {
    DESK.try_lock().and_then(|g| g.as_ref().map(|d| (d.back.w, d.back.h, d.frames)))
}

pub struct WindowInfo {
    pub id: u32,
    pub app: &'static str,
    pub title: String,
    pub space: u8,
    pub focused: bool,
    pub visible: bool,
    pub rect: Rect,
    pub content: String,
    /// The provenance label NOVA draws in the title bar ("APP", "LOCAL", or none).
    pub badge: Option<&'static str>,
}

/// (last frame compose time, slowest compose time) in microseconds.
pub fn frame_times() -> (u64, u64) {
    DESK.try_lock().and_then(|g| g.as_ref().map(|d| (d.compose_us, d.compose_us_max))).unwrap_or((0, 0))
}

/// The open launcher: its query and what it shows (kind, title, detail).
pub type LauncherInfo = Option<(String, Vec<(&'static str, String, String)>)>;

pub fn windows() -> (u8, Vec<WindowInfo>, (i32, i32), LauncherInfo) {
    with(|d, _| {
        let list = d
            .windows
            .iter()
            .map(|w| WindowInfo {
                id: w.id,
                app: w.app.name(),
                title: w.app.title(),
                space: w.space,
                focused: d.focus == Some(w.id),
                visible: w.space == d.space,
                rect: w.rect,
                content: w.app.describe(),
                badge: w.app.badge(),
            })
            .collect();
        let launcher = d.palette.as_ref().map(|p| {
            let items = d.palette_items().into_iter().map(|i| (i.kind.label(), i.title, i.detail)).collect();
            (p.query.clone(), items)
        });
        (d.space, list, d.ptr, launcher)
    })
    .unwrap_or((0, Vec::new(), (0, 0), None))
}

/// Resolve a query the way the intent bar would. Returns the results and the time taken.
pub fn intent(query: &str) -> (Vec<crate::intent::Item>, u64) {
    with(|d, _| {
        let t0 = crate::time::now_us();
        let items = d.intent_items(query);
        (items, crate::time::now_us() - t0)
    })
    .unwrap_or((Vec::new(), 0))
}

/// Carry out the best *action* for a phrase (answers are skipped). Returns what was done.
pub fn intent_do(query: &str) -> Option<(String, String)> {
    with(|d, deferred| {
        let items = d.intent_items(query);
        let it = items.into_iter().find(|i| !matches!(i.act, crate::intent::Act::Chain(_)) && i.score > 1)?;
        let desc = it.act.describe();
        d.run_intent(it.act, deferred);
        d.compose();
        Some((desc, it.title))
    })
    .flatten()
}

pub fn launch(name: &str, arg: u64) -> Option<u32> {
    with(|d, _| {
        let id = d.launch_arg(name, None, arg);
        d.compose();
        id
    })
    .flatten()
}

pub fn close(id: u32) -> bool {
    with(|d, _| {
        let found = d.windows.iter().any(|w| w.id == id);
        d.close(id);
        d.compose();
        found
    })
    .unwrap_or(false)
}

/// Open an address in a window that browses (Darwood). False if it isn't one.
pub fn navigate(window: u32, url: &str) -> bool {
    with(|d, def| {
        let Some(w) = d.windows.iter_mut().find(|w| w.id == window) else { return false };
        let ok = w.app.navigate(url);
        w.dirty |= ok;
        d.apply(Some(window), Vec::new(), def);
        d.compose();
        ok
    })
    .unwrap_or(false)
}

/// Press a button in a window by its id. Returns false if there is no such window.
pub fn press(window: u32, id: u16) -> bool {
    with(|d, def| {
        let Some(w) = d.windows.iter_mut().find(|w| w.id == window) else { return false };
        let mut out = Vec::new();
        let ok = w.app.press(id);
        w.dirty |= ok;
        let _ = &mut out;
        d.apply(Some(window), out, def);
        d.update_window(window);
        ok
    })
    .unwrap_or(false)
}

/// Raw bytes into a window that takes them (a terminal): agents and tests.
pub fn send_bytes(window: u32, bytes: &[u8]) -> bool {
    with(|d, _| {
        let Some(w) = d.windows.iter_mut().find(|w| w.id == window) else { return false };
        let ok = w.app.input_bytes(bytes);
        w.dirty |= ok;
        d.compose();
        ok
    })
    .unwrap_or(false)
}

/// Send a key to a specific window (agents: semantic typing into an app).
pub fn type_into(window: u32, text: &str) -> bool {
    with(|d, def| {
        let Some(w) = d.windows.iter_mut().find(|w| w.id == window) else { return false };
        let mut out = Vec::new();
        for ch in text.chars() {
            let key = if ch == '\n' { Key::Enter } else { Key::Char(ch) };
            w.dirty |= w.app.key(&KeyEvent { key, ctrl: false, alt: false, shift: false }, &mut out);
        }
        d.apply(Some(window), out, def);
        d.compose();
        true
    })
    .unwrap_or(false)
}
