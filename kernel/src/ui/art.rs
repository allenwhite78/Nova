//! NOVA's visual identity: the nebula sky and the nova emblem.

use crate::gfx::{blend, lerp, rgb, Canvas};

use super::Theme;

/// Nebula sky with stars (dark) or soft gradients (light), centred on (cx, cy).
pub fn sky(c: &mut Canvas, t: &Theme, cx: i32, cy: i32) {
    let (w, h) = (c.w, c.h);
    let blobs: [(i64, i64, u64); 3] = [
        (cx as i64, cy as i64, (h as u64 * 40 / 100).pow(2)),
        ((cx + w * 28 / 100) as i64, (cy + h * 34 / 100) as i64, (h as u64 * 26 / 100).pow(2)),
        ((cx - w * 30 / 100) as i64, (cy + h * 40 / 100) as i64, (h as u64 * 24 / 100).pow(2)),
    ];
    for y in 0..h {
        let row = lerp(t.sky_top, t.sky_bottom, (y as u32 * 1024) / h as u32);
        for x in 0..w {
            let mut px = row;
            for (i, &(bx, by, r2)) in blobs.iter().enumerate() {
                let dx = x as i64 - bx;
                let dy = (y as i64 - by) * 13 / 10;
                let d2 = (dx * dx + dy * dy) as u64;
                let f = r2 * 1024 / (r2 + d2 * 3);
                let (colour, strength) = t.nebula[i];
                px = blend(px, colour, (strength as u64 * f / 1024) as u32);
            }
            c.px[(y * w + x) as usize] = px;
        }
    }
    if t.stars {
        let mut seed: u64 = 0x4E4F5641;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..(w * h / 1400) {
            let x = (rand() % w as u64) as i32;
            let y = (rand() % h as u64) as i32;
            let b = 40 + (rand() % 180) as u32;
            let tint = lerp(rgb(255, 255, 255), rgb(170, 186, 255), (rand() % 1024) as u32);
            c.mix(x, y, tint, b);
            if b > 196 {
                for (dx, dy) in [(1, 0), (-1, 0), (0, 1), (0, -1)] {
                    c.mix(x + dx, y + dy, tint, b / 4);
                }
            }
        }
    }
}

/// The nova emblem: glowing core, diffraction spikes, two rings and an orbiting body.
pub fn emblem(c: &mut Canvas, t: &Theme, cx: i32, cy: i32, r: i64) {
    let c2 = (r * 36 / 100).pow(2) as u64;
    let reach = (r * 3) as i32;
    for y in cy - reach..=cy + reach {
        for x in cx - reach..=cx + reach {
            let dx = (x - cx) as i64;
            let dy = (y - cy) as i64;
            let f = (c2 * 1024 / (c2 + (dx * dx + dy * dy) as u64)) as u32;
            if f > 8 {
                c.mix(x, y, lerp(t.core, t.core_hot, f), f * 250 / 1024);
            }
        }
    }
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
        c.mix(cx, cy + i as i32, t.core_hot, (k * k / 1024 * 170 / 1024) as u32);
    }
    c.disc(cx, cy, r * 16 * 13 / 100, t.core_hot, 255);
    c.ring(cx, cy, r * 16, 24, t.ring, 230);
    c.ring(cx, cy, r * 16 * 17 / 10, 14, t.ring, 70);
    let ox = cx + (r * 17 / 10 * 819 / 1000) as i32;
    let oy = cy - (r * 17 / 10 * 574 / 1000) as i32;
    c.disc(ox, oy, 16 * (r / 8).max(3), t.orbit, 40);
    c.disc(ox, oy, 16 * (r / 16).max(2), t.orbit, 255);
}
