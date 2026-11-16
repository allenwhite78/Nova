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
    /// Every drawing operation is clipped to this rectangle (damage-limited redraws).
    scissor: Rect,
}

impl Canvas {
    pub fn new(w: i32, h: i32) -> Self {
        Self { w, h, px: vec![0; (w * h) as usize], scissor: Rect::new(0, 0, w, h) }
    }

    /// Restrict drawing to `r` (intersected with the canvas).
    pub fn set_scissor(&mut self, r: Rect) {
        self.scissor = Rect::new(0, 0, self.w, self.h);
        self.scissor = self.clip(r);
    }

    pub fn reset_scissor(&mut self) {
        self.scissor = Rect::new(0, 0, self.w, self.h);
    }

    #[inline]
    fn in_scissor(&self, x: i32, y: i32) -> bool {
        let s = self.scissor;
        x >= s.x && y >= s.y && x < s.x + s.w && y < s.y + s.h
    }

    #[inline]
    pub fn get(&self, x: i32, y: i32) -> Rgb {
        self.px[(y * self.w + x) as usize]
    }

    #[inline]
    pub fn put(&mut self, x: i32, y: i32, c: Rgb) {
        if self.in_scissor(x, y) {
            self.px[(y * self.w + x) as usize] = c;
        }
    }

    #[inline]
    pub fn mix(&mut self, x: i32, y: i32, c: Rgb, a: u32) {
        if a > 0 && self.in_scissor(x, y) {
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
        let s = self.scissor;
        let x0 = r.x.max(s.x);
        let y0 = r.y.max(s.y);
        let x1 = (r.x + r.w).min(s.x + s.w);
        let y1 = (r.y + r.h).min(s.y + s.h);
        if x1 <= x0 || y1 <= y0 {
            return Rect::new(x0, y0, 0, 0); // no overlap: nothing to touch in either axis
        }
        Rect::new(x0, y0, x1 - x0, y1 - y0)
    }

    pub fn fill(&mut self, r: Rect, c: Rgb, a: u32) {
        if a >= 255 {
            return self.fill_opaque(r, c);
        }
        let r = self.clip(r);
        for y in r.y..r.y + r.h {
            for x in r.x..r.x + r.w {
                self.mix(x, y, c, a);
            }
        }
    }

    /// Opaque fill: a slice fill per row.
    pub fn fill_opaque(&mut self, r: Rect, c: Rgb) {
        let r = self.clip(r);
        for y in r.y..r.y + r.h {
            let a = (y * self.w + r.x) as usize;
            self.px[a..a + r.w as usize].fill(c);
        }
    }

    /// Draw an RGBA picture (w x h) scaled into `dst` (nearest neighbour), blended over what
    /// is there by its alpha, clipped. Used for previews of decoded images.
    pub fn image(&mut self, dst: Rect, w: u32, h: u32, rgba: &[u8]) {
        if w == 0 || h == 0 || dst.w <= 0 || dst.h <= 0 || rgba.len() < w as usize * h as usize * 4 {
            return;
        }
        let r = self.clip(dst);
        for y in r.y..r.y + r.h {
            let sy = ((y - dst.y) as u64 * h as u64 / dst.h as u64) as usize;
            for x in r.x..r.x + r.w {
                let sx = ((x - dst.x) as u64 * w as u64 / dst.w as u64) as usize;
                let o = (sy * w as usize + sx) * 4;
                self.mix(x, y, rgb(rgba[o], rgba[o + 1], rgba[o + 2]), rgba[o + 3] as u32);
            }
        }
    }

    /// Copy another canvas in at (dx, dy), clipped.
    pub fn blit(&mut self, src: &Canvas, dx: i32, dy: i32) {
        let d = self.clip(Rect::new(dx, dy, src.w, src.h));
        if d.w <= 0 || d.h <= 0 {
            return;
        }
        for y in d.y..d.y + d.h {
            let s = ((y - dy) * src.w + (d.x - dx)) as usize;
            let o = (y * self.w + d.x) as usize;
            self.px[o..o + d.w as usize].copy_from_slice(&src.px[s..s + d.w as usize]);
        }
    }

    fn corner_cov(dx: i64, dy: i64, rad: i64) -> u32 {
        let d = isqrt(((dx * 16) * (dx * 16) + (dy * 16) * (dy * 16)) as u64) as i64;
        (rad * 16 + 8 - d).clamp(0, 16) as u32
    }

    /// Rounded rectangle: plain fills for the body, anti-aliasing only in the corners.
    pub fn rrect(&mut self, r: Rect, radius: i32, c: Rgb, a: u32) {
        let rad = radius.min(r.w / 2).min(r.h / 2).max(0);
        let fill = |s: &mut Self, rr: Rect| if a >= 255 { s.fill_opaque(rr, c) } else { s.fill(rr, c, a) };
        fill(self, Rect::new(r.x, r.y + rad, r.w, r.h - 2 * rad));
        fill(self, Rect::new(r.x + rad, r.y, r.w - 2 * rad, rad));
        fill(self, Rect::new(r.x + rad, r.y + r.h - rad, r.w - 2 * rad, rad));
        let corners = [
            (r.x + rad, r.y + rad, r.x, r.y),
            (r.x + r.w - rad - 1, r.y + rad, r.x + r.w - rad, r.y),
            (r.x + rad, r.y + r.h - rad - 1, r.x, r.y + r.h - rad),
            (r.x + r.w - rad - 1, r.y + r.h - rad - 1, r.x + r.w - rad, r.y + r.h - rad),
        ];
        for (cx, cy, x0, y0) in corners {
            for y in y0..y0 + rad {
                for x in x0..x0 + rad {
                    if !self.in_scissor(x, y) {
                        continue;
                    }
                    let cov = Self::corner_cov((x - cx) as i64, (y - cy) as i64, rad as i64);
                    self.mix(x, y, c, a * cov / 16);
                }
            }
        }
    }

    /// 1 px anti-aliased outline of a rounded rectangle.
    pub fn rrect_outline(&mut self, r: Rect, radius: i32, c: Rgb, a: u32) {
        let rad = radius.min(r.w / 2).min(r.h / 2).max(0);
        self.fill(Rect::new(r.x + rad, r.y, r.w - 2 * rad, 1), c, a);
        self.fill(Rect::new(r.x + rad, r.y + r.h - 1, r.w - 2 * rad, 1), c, a);
        self.fill(Rect::new(r.x, r.y + rad, 1, r.h - 2 * rad), c, a);
        self.fill(Rect::new(r.x + r.w - 1, r.y + rad, 1, r.h - 2 * rad), c, a);
        let corners = [
            (r.x + rad, r.y + rad, r.x, r.y),
            (r.x + r.w - rad - 1, r.y + rad, r.x + r.w - rad, r.y),
            (r.x + rad, r.y + r.h - rad - 1, r.x, r.y + r.h - rad),
            (r.x + r.w - rad - 1, r.y + r.h - rad - 1, r.x + r.w - rad, r.y + r.h - rad),
        ];
        for (cx, cy, x0, y0) in corners {
            for y in y0..y0 + rad {
                for x in x0..x0 + rad {
                    if !self.in_scissor(x, y) {
                        continue;
                    }
                    let dx = (x - cx) as i64 * 16;
                    let dy = (y - cy) as i64 * 16;
                    let d = isqrt((dx * dx + dy * dy) as u64) as i64;
                    let off = (d - rad as i64 * 16).abs();
                    let cov = (16 - off).clamp(0, 16) as u32;
                    self.mix(x, y, c, a * cov / 16);
                }
            }
        }
    }

    /// Soft drop shadow drawn as fading outlines around `r` (edges only, so it is cheap).
    pub fn shadow(&mut self, r: Rect, radius: i32, depth: i32, strength: u32) {
        for i in 1..=depth {
            let a = strength * (depth - i + 1) as u32 / (depth as u32 * 2);
            self.rrect_outline(Rect::new(r.x - i, r.y - i + 2, r.w + 2 * i, r.h + 2 * i), radius + i, 0, a);
        }
    }

    /// Text clipped to `max_w`, with an ellipsis when it does not fit. Returns width drawn.
    pub fn text_fit(&mut self, font: &Font, x: i32, y: i32, text: &str, c: Rgb, max_w: i32) -> i32 {
        if font.measure(text, 0) <= max_w {
            return self.text(font, x, y, text, c, 0);
        }
        let ell = font.measure("…", 0);
        let mut end = 0;
        for (i, ch) in text.char_indices() {
            let next = i + ch.len_utf8();
            if font.measure(&text[..next], 0) + ell > max_w {
                break;
            }
            end = next;
        }
        let w = self.text(font, x, y, &text[..end], c, 0);
        w + self.text(font, x + w, y, "…", c, 0)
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
            let Some(g) = font.glyph(chr as u32).or_else(|| font.glyph(0x25A1)).or_else(|| font.glyph('?' as u32)) else { continue };
            let gx = pen + g.bx as i32;
            let gy = y + g.by as i32;
            let s = self.scissor;
            if gx >= s.x + s.w || gy >= s.y + s.h || gx + g.w as i32 <= s.x || gy + g.h as i32 <= s.y {
                pen += g.adv as i32 + tracking;
                continue;
            }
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
            if let Some(g) = self.glyph(chr as u32).or_else(|| self.glyph(0x25A1)).or_else(|| self.glyph('?' as u32)) {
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
pub static BODY: Font = Font::new(include_bytes!("../assets/fonts/body.nfnt"));
pub static BOLD: Font = Font::new(include_bytes!("../assets/fonts/bold.nfnt"));
pub static TITLE: Font = Font::new(include_bytes!("../assets/fonts/title.nfnt"));
pub static DISPLAY: Font = Font::new(include_bytes!("../assets/fonts/display.nfnt"));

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
        // The GPU (if its driver runs) shows the same pixels: copy them to its surface.
        crate::devices::display::mirror(src, r);
        if self.rs == 16 && self.gs == 8 && self.bs == 0 {
            // Native layout: whole rows at a time.
            for y in r.y..r.y + r.h {
                unsafe {
                    let dst = (self.base.add(y as usize * self.pitch) as *mut u32).add(r.x as usize);
                    let s = src.px.as_ptr().add((y * src.w + r.x) as usize);
                    core::ptr::copy_nonoverlapping(s, dst, r.w as usize);
                }
            }
            return;
        }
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
            let Some(g) = font.glyph(chr as u32).or_else(|| font.glyph(0x25A1)).or_else(|| font.glyph('?' as u32)) else { continue };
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

/// The NOVA pointer: 'X' = outline, '.' = fill.
pub const POINTER: [&str; 19] = [
    "X           ",
    "XX          ",
    "X.X         ",
    "X..X        ",
    "X...X       ",
    "X....X      ",
    "X.....X     ",
    "X......X    ",
    "X.......X   ",
    "X........X  ",
    "X.........X ",
    "X......XXXXX",
    "X...X..X    ",
    "X..XX..X    ",
    "X.X  X..X   ",
    "XX   X..X   ",
    "X     X..X  ",
    "      X..X  ",
    "       XX   ",
];
pub const POINTER_W: i32 = 12;
pub const POINTER_H: i32 = 19;

impl Display {
    /// Draw the pointer straight onto the screen (it is never part of any canvas).
    pub fn draw_pointer(&self, x: i32, y: i32, outline: Rgb, fill: Rgb) {
        crate::devices::display::cursor_at(x, y, outline, fill);
        for (row, line) in POINTER.iter().enumerate() {
            let py = y + row as i32;
            if py < 0 || py >= self.h {
                continue;
            }
            let base = unsafe { self.base.add(py as usize * self.pitch) as *mut u32 };
            for (col, ch) in line.bytes().enumerate() {
                let px = x + col as i32;
                if px < 0 || px >= self.w {
                    continue;
                }
                let c = match ch {
                    b'X' => outline,
                    b'.' => fill,
                    _ => continue,
                };
                unsafe { base.add(px as usize).write_volatile(self.native(c)) };
            }
        }
    }
}
