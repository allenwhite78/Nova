//! NOVA's first screen: the boot surface.
//!
//! Static content (sky, emblem, wordmark, boot trace, system panel) is rendered once
//! into `base`. Live widgets (uptime clock, notifications) are redrawn into `back`
//! over a restored patch of `base`, and only that patch is sent to the display.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::gfx::{lerp, rgb, Canvas, Display, Rect, Rgb, MONO, UI as UI_FONT, UI_SMALL, WORDMARK};
use crate::sync::SpinLock;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Dark,
    Light,
}

struct Theme {
    sky_top: Rgb,
    sky_bottom: Rgb,
    nebula: [(Rgb, u32); 3],
    stars: bool,
    core: Rgb,
    core_hot: Rgb,
    ring: Rgb,
    orbit: Rgb,
    text: Rgb,
    dim: Rgb,
    faint: Rgb,
    ok: Rgb,
    pill: Rgb,
    pill_alpha: u32,
}

const DARK: Theme = Theme {
    sky_top: rgb(5, 6, 16),
    sky_bottom: rgb(13, 11, 34),
    nebula: [(rgb(92, 72, 255), 78), (rgb(255, 86, 172), 34), (rgb(40, 170, 230), 26)],
    stars: true,
    core: rgb(120, 206, 255),
    core_hot: rgb(255, 255, 255),
    ring: rgb(176, 166, 255),
    orbit: rgb(255, 160, 214),
    text: rgb(236, 238, 255),
    dim: rgb(132, 136, 182),
    faint: rgb(82, 86, 124),
    ok: rgb(88, 226, 162),
    pill: rgb(255, 255, 255),
    pill_alpha: 22,
};

const LIGHT: Theme = Theme {
    sky_top: rgb(246, 247, 252),
    sky_bottom: rgb(228, 230, 246),
    nebula: [(rgb(140, 120, 255), 64), (rgb(255, 120, 190), 30), (rgb(80, 180, 240), 26)],
    stars: false,
    core: rgb(124, 104, 255),
    core_hot: rgb(64, 40, 214),
    ring: rgb(96, 74, 232),
    orbit: rgb(226, 70, 150),
    text: rgb(20, 22, 44),
    dim: rgb(96, 100, 140),
    faint: rgb(150, 154, 186),
    ok: rgb(20, 160, 100),
    pill: rgb(20, 22, 44),
    pill_alpha: 230,
};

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

struct Ui {
    display: Display,
    base: Canvas,
    back: Canvas,
    mode: Mode,
    info: Info,
    ready_us: Option<u64>,
    toast: Option<(String, u64)>,
    last_second: u64,
    pulse_on: bool,
    frames: u64,
}

static UI: SpinLock<Option<Ui>> = SpinLock::new(None);

fn theme(mode: Mode) -> &'static Theme {
    match mode {
        Mode::Dark => &DARK,
        Mode::Light => &LIGHT,
    }
}

// ---- geometry ---------------------------------------------------------------

struct Layout {
    cx: i32,
    cy: i32,
    r: i32,
    wordmark_y: i32,
}

fn layout(w: i32, h: i32) -> Layout {
    let cy = h * 36 / 100;
    let r = h * 85 / 1000;
    Layout { cx: w / 2, cy, r, wordmark_y: cy + r * 2 + 64 }
}

fn clock_rect(w: i32) -> Rect {
    Rect::new(w - 300, 14, 300, 40)
}

fn toast_rect(w: i32) -> Rect {
    Rect::new(w / 2 - 340, 12, 680, 44)
}

fn ready_rect(w: i32, h: i32) -> Rect {
    Rect::new(w - 420, h - 50, 420, 30)
}

// ---- static scene -----------------------------------------------------------

fn sky(c: &mut Canvas, t: &Theme) {
    let (w, h) = (c.w, c.h);
    let l = layout(w, h);
    let blobs: [(i64, i64, u64); 3] = [
        (l.cx as i64, l.cy as i64, (h as u64 * 40 / 100).pow(2)),
        ((l.cx + w * 28 / 100) as i64, (l.cy + h * 34 / 100) as i64, (h as u64 * 26 / 100).pow(2)),
        ((l.cx - w * 30 / 100) as i64, (l.cy + h * 40 / 100) as i64, (h as u64 * 24 / 100).pow(2)),
    ];
    for y in 0..h {
        let row = lerp(t.sky_top, t.sky_bottom, (y as u32 * 1024) / h as u32);
        for x in 0..w {
            let mut px = row;
            for (i, &(bx, by, r2)) in blobs.iter().enumerate() {
                let dx = x as i64 - bx;
                let dy = (y as i64 - by) * 13 / 10; // slightly flattened nebula
                let d2 = (dx * dx + dy * dy) as u64;
                let f = r2 * 1024 / (r2 + d2 * 3);
                let (colour, strength) = t.nebula[i];
                px = crate::gfx::blend(px, colour, (strength as u64 * f / 1024) as u32);
            }
            c.px[(y * w + x) as usize] = px;
        }
    }
    if t.stars {
        let mut seed: u64 = 0x4E4F5641; // "NOVA"
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let count = (w * h / 1400) as usize;
        for _ in 0..count {
            let x = (rand() % w as u64) as i32;
            let y = (rand() % h as u64) as i32;
            let b = 40 + (rand() % 180) as u32;
            let tint = lerp(rgb(255, 255, 255), rgb(170, 186, 255), (rand() % 1024) as u32);
            // Keep the sky clear behind text: header, both bottom panels, the wordmark.
            let in_text = y < 60
                || (y > h - 250 && (x < w * 58 / 100 || x > w - 400))
                || (y > l.wordmark_y - 70 && y < l.wordmark_y + 84 && (x - l.cx).abs() < 260);
            if in_text {
                continue;
            }
            c.mix(x, y, tint, b);
            if b > 196 {
                for (dx, dy) in [(1, 0), (-1, 0), (0, 1), (0, -1)] {
                    c.mix(x + dx, y + dy, tint, b / 4);
                }
            }
        }
    }
}

fn emblem(c: &mut Canvas, t: &Theme) {
    let l = layout(c.w, c.h);
    let (cx, cy, r) = (l.cx, l.cy, l.r as i64);

    // Core glow: an inverse-square falloff that reads as light, not as a gradient.
    let c2 = (r * 36 / 100).pow(2) as u64;
    let reach = (r * 3) as i32;
    for y in cy - reach..=cy + reach {
        for x in cx - reach..=cx + reach {
            let dx = (x - cx) as i64;
            let dy = (y - cy) as i64;
            let f = (c2 * 1024 / (c2 + (dx * dx + dy * dy) as u64)) as u32;
            let colour = lerp(t.core, t.core_hot, f);
            c.mix(x, y, colour, f * 250 / 1024);
        }
    }

    // Flares: the nova's diffraction spikes.
    let len_h = r * 27 / 10;
    for i in -len_h..=len_h {
        let k = 1024 - (i.abs() * 1024 / len_h);
        let a = (k * k / 1024 * 210 / 1024) as u32;
        c.mix(cx + i as i32, cy, t.core_hot, a);
        c.mix(cx + i as i32, cy - 1, t.core, a / 3);
        c.mix(cx + i as i32, cy + 1, t.core, a / 3);
    }
    let len_v = r * 16 / 10;
    for i in -len_v..=len_v {
        let k = 1024 - (i.abs() * 1024 / len_v);
        let a = (k * k / 1024 * 170 / 1024) as u32;
        c.mix(cx, cy + i as i32, t.core_hot, a);
    }

    c.disc(cx, cy, r * 16 * 13 / 100, t.core_hot, 255);
    c.ring(cx, cy, r * 16, 24, t.ring, 230);
    c.ring(cx, cy, r * 16 * 17 / 10, 14, t.ring, 70);

    // An orbiting body at -35 degrees on the outer ring (cos 0.819, sin 0.574).
    let ox = cx + (r * 17 / 10 * 819 / 1000) as i32;
    let oy = cy - (r * 17 / 10 * 574 / 1000) as i32;
    c.disc(ox, oy, 16 * 9, t.orbit, 40);
    c.disc(ox, oy, 16 * 4, t.orbit, 255);
}

fn titles(c: &mut Canvas, t: &Theme, info: &Info) {
    let l = layout(c.w, c.h);
    let word = "NOVA";
    let track = 30;
    let ww = WORDMARK.measure(word, track);
    c.text(&WORDMARK, l.cx - ww / 2, l.wordmark_y, word, t.text, track);

    let tag = "INSTANT  ·  INTELLIGENT  ·  INVISIBLE";
    let tw = UI_SMALL.measure(tag, 4);
    c.text(&UI_SMALL, l.cx - tw / 2, l.wordmark_y + 40, tag, t.dim, 4);

    let hint = "Tab switches theme   ·   agent port on COM2";
    let hw = UI_SMALL.measure(hint, 1);
    c.text(&UI_SMALL, l.cx - hw / 2, l.wordmark_y + 72, hint, t.faint, 1);

    let mut head = String::new();
    let _ = write!(head, "NOVA OS {}", info.version);
    let x = 32 + c.text(&UI_FONT, 32, 40, &head, t.text, 0);
    c.text(&UI_SMALL, x + 14, 39, "MILESTONE 1  ·  CORE", t.dim, 2);
}

fn boot_trace(c: &mut Canvas, t: &Theme, info: &Info) {
    let lh = 20;
    let bottom = c.h - 32;
    let top = bottom - (info.stages.len() as i32 - 1) * lh;
    c.text(&UI_SMALL, 32, top - 30, "BOOT TRACE", t.faint, 3);
    for (i, s) in info.stages.iter().enumerate() {
        let y = top + i as i32 * lh;
        c.disc(38, y - 4, 16 * 3, t.ok, 255);
        let mut at = String::new();
        let _ = write!(at, "{}.{:03} ms", s.at_us / 1000, s.at_us % 1000);
        let aw = MONO.measure(&at, 0);
        c.text(&MONO, 132 - aw, y, &at, t.dim, 0);
        c.text(&MONO, 148, y, &s.name, t.text, 0);
        c.text(&MONO, 254, y, &s.detail, t.dim, 0);
    }
}

fn system_panel(c: &mut Canvas, t: &Theme, info: &Info) {
    let lh = 20;
    let right = c.w - 32;
    let bottom = c.h - 32 - lh; // last line is reserved for the ready time
    let top = bottom - (info.panel.len() as i32 - 1) * lh;
    let head = "SYSTEM";
    c.text(&UI_SMALL, right - UI_SMALL.measure(head, 3), top - 30, head, t.faint, 3);
    for (i, (label, value)) in info.panel.iter().enumerate() {
        let y = top + i as i32 * lh;
        let vw = MONO.measure(value, 0);
        c.text(&MONO, right - vw, y, value, t.text, 0);
        let lw = UI_SMALL.measure(label, 2);
        c.text(&UI_SMALL, right - vw - 14 - lw, y - 1, label, t.faint, 2);
    }
}

fn ready_line(c: &mut Canvas, t: &Theme, ready_us: Option<u64>) {
    let Some(us) = ready_us else { return };
    let right = c.w - 32;
    let y = c.h - 32;
    let mut v = String::new();
    let _ = write!(v, "{}.{:03} ms", us / 1000, us % 1000);
    let vw = MONO.measure(&v, 0);
    c.text(&MONO, right - vw, y, &v, t.ok, 0);
    let label = "KERNEL READY";
    let lw = UI_SMALL.measure(label, 2);
    c.text(&UI_SMALL, right - vw - 14 - lw, y - 1, label, t.faint, 2);
}

fn render_base(ui: &mut Ui) {
    let t = theme(ui.mode);
    sky(&mut ui.base, t);
    emblem(&mut ui.base, t);
    titles(&mut ui.base, t, &ui.info);
    boot_trace(&mut ui.base, t, &ui.info);
    system_panel(&mut ui.base, t, &ui.info);
    ready_line(&mut ui.base, t, ui.ready_us);
}

// ---- live widgets -----------------------------------------------------------

fn draw_clock(ui: &mut Ui) {
    let t = theme(ui.mode);
    let r = clock_rect(ui.back.w);
    ui.back.copy_rect_from(&ui.base, r);
    let s = crate::time::now_us() / 1_000_000;
    let mut v = String::new();
    let _ = write!(v, "{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60);
    let right = ui.back.w - 32;
    let vw = MONO.measure(&v, 0);
    ui.back.text(&MONO, right - vw, 40, &v, t.text, 0);
    let lw = UI_SMALL.measure("UPTIME", 2);
    ui.back.text(&UI_SMALL, right - vw - 12 - lw, 39, "UPTIME", t.faint, 2);
    let dot_x = right - vw - 12 - lw - 16;
    ui.back.disc(dot_x, 35, 16 * 4, t.ok, if ui.pulse_on { 255 } else { 70 });
    ui.display.present(&ui.back, r);
}

fn draw_toast(ui: &mut Ui) {
    let t = theme(ui.mode);
    let r = toast_rect(ui.back.w);
    ui.back.copy_rect_from(&ui.base, r);
    if let Some((msg, _)) = &ui.toast {
        let tw = UI_FONT.measure(msg, 0).min(r.w - 48);
        let pill = Rect::new(ui.back.w / 2 - tw / 2 - 22, r.y + 4, tw + 44, 34);
        ui.back.round_rect(pill, 17, t.pill, t.pill_alpha);
        let fg = if ui.mode == Mode::Dark { t.text } else { rgb(246, 247, 252) };
        ui.back.disc(pill.x + 16, pill.y + 17, 16 * 3, t.ok, 255);
        ui.back.text(&UI_FONT, pill.x + 28, pill.y + 22, msg, fg, 0);
    }
    ui.display.present(&ui.back, r);
}

fn full_present(ui: &mut Ui) {
    let all = Rect::new(0, 0, ui.back.w, ui.back.h);
    ui.back.copy_rect_from(&ui.base, all);
    ui.display.present(&ui.back, all);
    draw_clock(ui);
    draw_toast(ui);
    ui.frames += 1;
}

// ---- public API ---------------------------------------------------------------

pub fn init(display: Display, info: Info) {
    let mut ui = Ui {
        base: Canvas::new(display.w, display.h),
        back: Canvas::new(display.w, display.h),
        display,
        mode: Mode::Dark,
        info,
        ready_us: None,
        toast: None,
        last_second: 0,
        pulse_on: true,
        frames: 0,
    };
    render_base(&mut ui);
    full_present(&mut ui);
    *UI.lock() = Some(ui);
}

pub fn set_ready(us: u64) {
    if let Some(ui) = UI.lock().as_mut() {
        ui.ready_us = Some(us);
        let t = theme(ui.mode);
        ready_line(&mut ui.base, t, ui.ready_us);
        let r = ready_rect(ui.back.w, ui.back.h);
        ui.back.copy_rect_from(&ui.base, r);
        ui.display.present(&ui.back, r);
    }
}

pub fn set_mode(mode: Mode) {
    if let Some(ui) = UI.lock().as_mut() {
        if ui.mode != mode {
            ui.mode = mode;
            render_base(ui);
            full_present(ui);
        }
    }
}

pub fn mode() -> Option<Mode> {
    UI.lock().as_ref().map(|u| u.mode)
}

pub fn notify(msg: &str, now_ms: u64, duration_ms: u64) {
    if let Some(ui) = UI.lock().as_mut() {
        ui.toast = Some((String::from(msg), now_ms + duration_ms));
        draw_toast(ui);
    }
}

/// Called from the idle loop; cheap unless something is due.
pub fn tick(now_ms: u64) {
    let mut guard = UI.lock();
    let Some(ui) = guard.as_mut() else { return };
    let half = now_ms / 500;
    if half != ui.last_second {
        ui.last_second = half;
        ui.pulse_on = half % 2 == 0;
        draw_clock(ui);
    }
    if let Some((_, until)) = &ui.toast {
        if now_ms >= *until {
            ui.toast = None;
            draw_toast(ui);
        }
    }
}

pub fn stats() -> Option<(i32, i32, u64)> {
    UI.lock().as_ref().map(|u| (u.display.w, u.display.h, u.frames))
}
