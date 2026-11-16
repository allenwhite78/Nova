//! GIF: LZW decoding, global and local palettes, transparency, interlacing. Animated GIFs
//! show their first frame (and say how many frames there are).

use super::inflate::R;
use super::png::Image;
use alloc::vec;
use alloc::vec::Vec;

pub struct Gif {
    pub image: Image,
    pub frames: usize,
}

fn le16(d: &[u8], at: usize) -> usize {
    *d.get(at).unwrap_or(&0) as usize | (*d.get(at + 1).unwrap_or(&0) as usize) << 8
}

/// Concatenate data sub-blocks starting at `at`; returns (data, position after).
fn blocks(d: &[u8], mut at: usize, keep: bool) -> R<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    loop {
        let n = *d.get(at).ok_or("GIF ends early")? as usize;
        at += 1;
        if n == 0 {
            return Ok((out, at));
        }
        let b = d.get(at..at + n).ok_or("GIF ends early")?;
        if keep {
            out.extend_from_slice(b);
        }
        at += n;
    }
}

/// GIF LZW: variable-width codes (LSB first) from `min` + 1 bits up to 12.
fn lzw(data: &[u8], min: u32, need: usize) -> R<Vec<u8>> {
    if !(2..=11).contains(&min) {
        return Err("bad GIF code size");
    }
    let clear = 1usize << min;
    let end = clear + 1;
    let mut prefix = vec![0u16; 4096];
    let mut suffix = vec![0u8; 4096];
    let mut first = vec![0u8; 4096];
    let mut len = vec![0u16; 4096];
    for i in 0..clear {
        suffix[i] = i as u8;
        first[i] = i as u8;
        len[i] = 1;
    }
    let mut out = Vec::with_capacity(need);
    let mut size = min + 1;
    let mut next = clear + 2;
    let mut prev: Option<usize> = None;
    let (mut acc, mut nb, mut pos) = (0u32, 0u32, 0usize);
    let mut stack = vec![0u8; 4096];
    loop {
        while nb < size {
            let Some(&b) = data.get(pos) else { return Ok(out) };
            acc |= (b as u32) << nb;
            nb += 8;
            pos += 1;
        }
        let code = (acc & ((1 << size) - 1)) as usize;
        acc >>= size;
        nb -= size;
        if code == clear {
            size = min + 1;
            next = clear + 2;
            prev = None;
            continue;
        }
        if code == end {
            return Ok(out);
        }
        let Some(p) = prev else {
            if code >= clear {
                return Err("bad GIF data");
            }
            out.push(code as u8);
            prev = Some(code);
            continue;
        };
        let (emit, fc) = if code < next {
            (code, first[code])
        } else if code == next {
            (usize::MAX, first[p])
        } else {
            return Err("bad GIF data");
        };
        if next < 4096 {
            prefix[next] = p as u16;
            suffix[next] = fc;
            first[next] = first[p];
            len[next] = len[p] + 1;
            next += 1;
            if next == (1 << size) && size < 12 {
                size += 1;
            }
        }
        let c = if emit == usize::MAX { next - 1 } else { emit };
        // Unwind the string for code c.
        let n = len[c] as usize;
        let mut k = c;
        for i in (0..n).rev() {
            stack[i] = suffix[k];
            k = prefix[k] as usize;
        }
        out.extend_from_slice(&stack[..n]);
        if out.len() >= need {
            out.truncate(need);
            return Ok(out);
        }
        prev = Some(c);
    }
}

pub fn decode(d: &[u8], max_pixels: u64) -> R<Gif> {
    if d.len() < 13 || !(d.starts_with(b"GIF87a") || d.starts_with(b"GIF89a")) {
        return Err("not a GIF image");
    }
    let (sw, sh) = (le16(d, 6), le16(d, 8));
    if sw == 0 || sh == 0 || (sw * sh) as u64 > max_pixels {
        return Err("image too large to show");
    }
    let flags = d[10];
    let mut at = 13;
    let mut global: Vec<[u8; 3]> = Vec::new();
    if flags & 0x80 != 0 {
        let n = 2usize << (flags & 7);
        let t = d.get(at..at + 3 * n).ok_or("GIF ends early")?;
        global = t.chunks(3).map(|c| [c[0], c[1], c[2]]).collect();
        at += 3 * n;
    }
    let mut canvas = vec![0u8; sw * sh * 4];
    let mut transparent: Option<u8> = None;
    let mut frames = 0usize;
    let mut drawn = false;
    while at < d.len() {
        match d[at] {
            0x3B => break,
            0x21 => {
                let label = *d.get(at + 1).ok_or("GIF ends early")?;
                if label == 0xF9 && d.get(at + 2) == Some(&4) && !drawn {
                    let f = *d.get(at + 3).unwrap_or(&0);
                    transparent = if f & 1 != 0 { d.get(at + 6).copied() } else { None };
                }
                at = blocks(d, at + 2, false)?.1;
            }
            0x2C => {
                frames += 1;
                let (fx, fy, fw, fh) = (le16(d, at + 1), le16(d, at + 3), le16(d, at + 5), le16(d, at + 7));
                let f = *d.get(at + 9).ok_or("GIF ends early")?;
                at += 10;
                let mut local: Vec<[u8; 3]> = Vec::new();
                if f & 0x80 != 0 {
                    let n = 2usize << (f & 7);
                    let t = d.get(at..at + 3 * n).ok_or("GIF ends early")?;
                    local = t.chunks(3).map(|c| [c[0], c[1], c[2]]).collect();
                    at += 3 * n;
                }
                let min = *d.get(at).ok_or("GIF ends early")? as u32;
                let (data, after) = blocks(d, at + 1, !drawn)?;
                at = after;
                if drawn {
                    if frames > 10_000 {
                        break;
                    }
                    continue; // later animation frames are counted, not drawn
                }
                drawn = true;
                if fw * fh > 0 && (fw * fh) as u64 <= max_pixels {
                    let idx = lzw(&data, min, fw * fh)?;
                    let pal = if local.is_empty() { &global } else { &local };
                    if pal.is_empty() {
                        return Err("GIF has no palette");
                    }
                    let rows: Vec<usize> = if f & 0x40 != 0 {
                        let mut r = Vec::with_capacity(fh);
                        for (start, step) in [(0, 8), (4, 8), (2, 4), (1, 2)] {
                            r.extend((start..fh).step_by(step));
                        }
                        r
                    } else {
                        (0..fh).collect()
                    };
                    for (i, &v) in idx.iter().enumerate() {
                        let (row, col) = (rows[i / fw], i % fw);
                        let (x, y) = (fx + col, fy + row);
                        if x >= sw || y >= sh {
                            continue;
                        }
                        // Transparent pixels keep their palette colour with alpha 0 (as Pillow does).
                        let c = pal.get(v as usize).copied().unwrap_or([0, 0, 0]);
                        let a = if Some(v) == transparent { 0 } else { 255 };
                        let o = (y * sw + x) * 4;
                        canvas[o..o + 4].copy_from_slice(&[c[0], c[1], c[2], a]);
                    }
                }
            }
            _ => return if drawn { Ok(Gif { image: Image { w: sw as u32, h: sh as u32, rgba: canvas }, frames }) } else { Err("bad GIF block") },
        }
    }
    if !drawn {
        return Err("GIF has no image");
    }
    Ok(Gif { image: Image { w: sw as u32, h: sh as u32, rgba: canvas }, frames })
}
