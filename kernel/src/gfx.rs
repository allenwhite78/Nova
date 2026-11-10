//! Software rendering: surfaces, alpha blending, anti-aliased shapes and text.
//! Pixels are 0x00RRGGBB everywhere inside NOVA; conversion to the display's
//! native layout happens once, at present time.

use alloc::vec;
use alloc::vec::Vec;

use crate::limine;

pub type Rgb = u32;

pub const fn rgb(r: u8, g: u8, b: u8) -> Rgb {
    ((r as u32) << 16) | ((g as u32) << 8) | b as u32
}

#[inline]
fn ch(c: Rgb, shift: u32) -> u32 {
    (c >> shift) & 0xFF
}

/// Blend `src` over `dst` with coverage `a` (0..=255).
#[inline]
pub fn blend(dst: Rgb, src: Rgb, a: u32) -> Rgb {
    if a == 0 {
        return dst;
    }
    if a >= 255 {
        return src;
    }
    let inv = 255 - a;
    let mix = |s| (ch(src, s) * a + ch(dst, s) * inv + 127) / 255;
    (mix(16) << 16) | (mix(8) << 8) | mix(0)
}

/// Linear interpolation between two colours, t in 0..=1024.
pub fn lerp(a: Rgb, b: Rgb, t: u32) -> Rgb {
    let t = t.min(1024);
    let mix = |s| (ch(a, s) * (1024 - t) + ch(b, s) * t) / 1024;
    (mix(16) << 16) | (mix(8) << 8) | mix(0)
}

pub fn isqrt(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }
}

// ---- surfaces -------------------------------------------------------------

pub struct Canvas {
    pub w: i32,
    pub h: i32,
    pub px: Vec<Rgb>,
}

impl Canvas {
    pub fn new(w: i32, h: i32) -> Self {
        Self { w, h, px: vec![0; (w * h) as usize] }
    }

    #[inline]
    pub fn get(&self, x: i32, y: i32) -> Rgb {
        self.px[(y * self.w + x) as usize]
    }

    #[inline]
    pub fn put(&mut self, x: i32, y: i32, c: Rgb) {
        if x >= 0 && y >= 0 && x < self.w && y < self.h {
            self.px[(y * self.w + x) as usize] = c;
        }
    }

    #[inline]
    pub fn mix(&mut self, x: i32, y: i32, c: Rgb, a: u32) {
        if x >= 0 && y >= 0 && x < self.w && y < self.h && a > 0 {
            let i = (y * self.w + x) as usize;
            self.px[i] = blend(self.px[i], c, a);
        }
    }

    pub fn copy_rect_from(&mut self, src: &Canvas, r: Rect) {
        let r = self.clip(r);
        for y in r.y..r.y + r.h {
            let a = (y * self.w + r.x) as usize;
            self.px[a..a + r.w as usize].copy_from_slice(&src.px[a..a + r.w as usize]);
        }
    }

    pub fn clip(&self, r: Rect) -> Rect {
        let x0 = r.x.max(0);
        let y0 = r.y.max(0);
        let x1 = (r.x + r.w).min(self.w);
        let y1 = (r.y + r.h).min(self.h);
        Rect::new(x0, y0, (x1 - x0).max(0), (y1 - y0).max(0))
    }

    pub fn fill(&mut self, r: Rect, c: Rgb, a: u32) {
        let r = self.clip(r);
        for y in r.y..r.y + r.h {
            for x in r.x..r.x + r.w {
                self.mix(x, y, c, a);
            }
        }
    }

    /// Anti-aliased rounded rectangle (a pill when radius = h/2).
    pub fn round_rect(&mut self, r: Rect, radius: i32, c: Rgb, a: u32) {
        let rad = radius.min(r.h / 2).min(r.w / 2).max(0);
        for y in r.y..r.y + r.h {
            for x in r.x..r.x + r.w {
                // Distance to the nearest corner centre, in 1/16 px.
                let cx = if x < r.x + rad { r.x + rad } else if x >= r.x + r.w - rad { r.x + r.w - rad - 1 } else { x };
                let cy = if y < r.y + rad { r.y + rad } else if y >= r.y + r.h - rad { r.y + r.h - rad - 1 } else { y };
                let dx = (x - cx) as i64 * 16;
                let dy = (y - cy) as i64 * 16;
                let d = isqrt((dx * dx + dy * dy) as u64) as i64;
                let edge = rad as i64 * 16 + 8;
                let cov = (edge - d).clamp(0, 16) as u32;
                self.mix(x, y, c, a * cov / 16);
            }
        }
    }

    /// Anti-aliased ring of radius `r` and stroke `width`, both in 1/16 px.
    pub fn ring(&mut self, cx: i32, cy: i32, r16: i64, width16: i64, c: Rgb, a: u32) {
        let reach = ((r16 + width16) / 16 + 2) as i32;
        for y in cy - reach..=cy + reach {
            for x in cx - reach..=cx + reach {
                let dx = (x - cx) as i64 * 16;
                let dy = (y - cy) as i64 * 16;
                let d = isqrt((dx * dx + dy * dy) as u64) as i64;
                let off = (d - r16).abs();
                let cov = (width16 / 2 + 8 - off).clamp(0, 16) as u32;
                self.mix(x, y, c, a * cov / 16);
            }
        }
    }

    pub fn disc(&mut self, cx: i32, cy: i32, r16: i64, c: Rgb, a: u32) {
        let reach = (r16 / 16 + 2) as i32;
        for y in cy - reach..=cy + reach {
            for x in cx - reach..=cx + reach {
                let dx = (x - cx) as i64 * 16;
                let dy = (y - cy) as i64 * 16;
                let d = isqrt((dx * dx + dy * dy) as u64) as i64;
                let cov = (r16 + 8 - d).clamp(0, 16) as u32;
                self.mix(x, y, c, a * cov / 16);
            }
        }
    }

    /// Draw `text` with its baseline at `y`. Returns the advance width.
    pub fn text(&mut self, font: &Font, x: i32, y: i32, text: &str, c: Rgb, tracking: i32) -> i32 {
        let mut pen = x;
        for chr in text.chars() {
            let Some(g) = font.glyph(chr as u32).or_else(|| font.glyph('?' as u32)) else { continue };
            let gx = pen + g.bx as i32;
            let gy = y + g.by as i32;
            for row in 0..g.h as i32 {
                for col in 0..g.w as i32 {
                    let cov = g.bitmap[(row * g.w as i32 + col) as usize] as u32;
                    if cov != 0 {
                        self.mix(gx + col, gy + row, c, cov);
                    }
                }
            }
            pen += g.adv as i32 + tracking;
        }
        pen - x - if text.is_empty() { 0 } else { tracking }
    }
}

// ---- fonts ------------------------------------------------------------------

pub struct Font {
    data: &'static [u8],
    pub size: u16,
    pub line: u16,
    pub ascent: u16,
    count: usize,
}

pub struct Glyph {
    pub bx: i16,
    pub by: i16,
    pub w: u16,
    pub h: u16,
    pub adv: u16,
    pub bitmap: &'static [u8],
}

const fn u16_at(d: &[u8], o: usize) -> u16 {
    (d[o] as u16) | ((d[o + 1] as u16) << 8)
}

impl Font {
    pub const fn new(data: &'static [u8]) -> Self {
        Self { data, size: u16_at(data, 4), line: u16_at(data, 6), ascent: u16_at(data, 8), count: u16_at(data, 10) as usize }
    }

    fn rec(&self, i: usize) -> &[u8] {
        &self.data[12 + i * 20..12 + i * 20 + 20]
    }

    pub fn glyph(&self, cp: u32) -> Option<Glyph> {
        let (mut lo, mut hi) = (0usize, self.count);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let r = self.rec(mid);
            let c = u32::from_le_bytes([r[0], r[1], r[2], r[3]]);
            if c == cp {
                let w = u16::from_le_bytes([r[8], r[9]]);
                let h = u16::from_le_bytes([r[10], r[11]]);
                let off = u32::from_le_bytes([r[16], r[17], r[18], r[19]]) as usize;
                let base = 12 + self.count * 20 + off;
                return Some(Glyph {
                    bx: i16::from_le_bytes([r[4], r[5]]),
                    by: i16::from_le_bytes([r[6], r[7]]),
                    w,
                    h,
                    adv: u16::from_le_bytes([r[12], r[13]]),
                    bitmap: &self.data[base..base + w as usize * h as usize],
                });
            } else if c < cp {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    pub fn measure(&self, text: &str, tracking: i32) -> i32 {
        let mut w = 0;
        let mut n = 0;
        for chr in text.chars() {
            if let Some(g) = self.glyph(chr as u32).or_else(|| self.glyph('?' as u32)) {
                w += g.adv as i32 + tracking;
                n += 1;
            }
        }
        if n > 0 { w - tracking } else { 0 }
    }
}

pub static WORDMARK: Font = Font::new(include_bytes!("../assets/fonts/wordmark.nfnt"));
pub static UI: Font = Font::new(include_bytes!("../assets/fonts/ui.nfnt"));
pub static UI_SMALL: Font = Font::new(include_bytes!("../assets/fonts/ui_medium.nfnt"));
pub static MONO: Font = Font::new(include_bytes!("../assets/fonts/mono.nfnt"));

// ---- the physical display --------------------------------------------------------

#[derive(Clone, Copy)]
pub struct Display {
    pub base: *mut u8,
    pub w: i32,
    pub h: i32,
    pub pitch: usize,
    pub bpp: u16,
    rs: u8,
    gs: u8,
    bs: u8,
}

unsafe impl Send for Display {}
unsafe impl Sync for Display {}

impl Display {
    pub fn from_limine(fb: &limine::Framebuffer) -> Option<Self> {
        if fb.bpp != 32 || fb.memory_model != 1 {
            return None;
        }
        Some(Self {
            base: fb.address,
            w: fb.width as i32,
            h: fb.height as i32,
            pitch: fb.pitch as usize,
            bpp: fb.bpp,
            rs: fb.red_mask_shift,
            gs: fb.green_mask_shift,
            bs: fb.blue_mask_shift,
        })
    }

    #[inline]
    fn native(&self, c: Rgb) -> u32 {
        if self.rs == 16 && self.gs == 8 && self.bs == 0 {
            c
        } else {
            (ch(c, 16) << self.rs) | (ch(c, 8) << self.gs) | (ch(c, 0) << self.bs)
        }
    }

    /// Copy a region of a full-screen canvas to the display.
    pub fn present(&self, src: &Canvas, r: Rect) {
        let r = src.clip(r);
        for y in r.y..r.y + r.h {
            let row = unsafe { self.base.add(y as usize * self.pitch) as *mut u32 };
            for x in r.x..r.x + r.w {
                unsafe { row.add(x as usize).write_volatile(self.native(src.get(x, y))) };
            }
        }
    }

    /// Direct, allocation-free drawing for the panic screen.
    pub fn fill_direct(&self, r: Rect, c: Rgb) {
        for y in r.y.max(0)..(r.y + r.h).min(self.h) {
            let row = unsafe { self.base.add(y as usize * self.pitch) as *mut u32 };
            for x in r.x.max(0)..(r.x + r.w).min(self.w) {
                unsafe { row.add(x as usize).write_volatile(self.native(c)) };
            }
        }
    }

    pub fn text_direct(&self, font: &Font, x: i32, y: i32, text: &str, fg: Rgb, bg: Rgb) {
        let mut pen = x;
        for chr in text.chars() {
            let Some(g) = font.glyph(chr as u32).or_else(|| font.glyph('?' as u32)) else { continue };
            for row in 0..g.h as i32 {
                let py = y + g.by as i32 + row;
                if py < 0 || py >= self.h {
                    continue;
                }
                let line = unsafe { self.base.add(py as usize * self.pitch) as *mut u32 };
                for col in 0..g.w as i32 {
                    let px = pen + g.bx as i32 + col;
                    let cov = g.bitmap[(row * g.w as i32 + col) as usize] as u32;
                    if px >= 0 && px < self.w && cov > 0 {
                        unsafe { line.add(px as usize).write_volatile(self.native(blend(bg, fg, cov))) };
                    }
                }
            }
            pen += g.adv as i32;
        }
    }
}
