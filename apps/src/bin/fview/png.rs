//! PNG decoding to 8-bit RGBA: all colour types and bit depths, palettes, tRNS
//! transparency, Adam7 interlacing. Every chunk's CRC is checked; sizes are bounded.
//! Conversion to 8 bits matches the PNG spec's recommendation (and pypng): rescale with
//! rounding, so 16-bit v becomes round(v / 257).

use super::inflate::{crc32, zlib, R};
use alloc::vec;
use alloc::vec::Vec;

pub struct Image {
    pub w: u32,
    pub h: u32,
    pub rgba: Vec<u8>,
}


fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub fn decode(d: &[u8], max_pixels: u64) -> R<Image> {
    if d.len() < 8 || &d[..8] != b"\x89PNG\r\n\x1a\n" {
        return Err("not a PNG image");
    }
    let mut at = 8;
    let (mut w, mut h, mut depth, mut ctype, mut interlace) = (0u32, 0u32, 0u8, 0u8, 0u8);
    let mut seen_ihdr = false;
    let mut palette: Vec<[u8; 4]> = Vec::new();
    let mut trns: Option<Vec<u8>> = None;
    let mut idat: Vec<u8> = Vec::new();
    let mut ended = false;
    while at + 12 <= d.len() {
        let len = be32(d, at) as usize;
        if len > 0x7FFF_FFFF || at + 12 + len > d.len() {
            return Err("PNG chunk runs past the end of the file");
        }
        let ty = &d[at + 4..at + 8];
        let body = &d[at + 8..at + 8 + len];
        if crc32(&d[at + 4..at + 8 + len]) != be32(d, at + 8 + len) {
            return Err("PNG chunk checksum mismatch");
        }
        if !ty.iter().all(|c| c.is_ascii_alphabetic()) {
            return Err("bad PNG chunk type");
        }
        if !seen_ihdr && ty != b"IHDR" {
            return Err("PNG does not start with IHDR");
        }
        match ty {
            b"IHDR" => {
                if seen_ihdr || len != 13 {
                    return Err("bad PNG header");
                }
                seen_ihdr = true;
                w = be32(body, 0);
                h = be32(body, 4);
                depth = body[8];
                ctype = body[9];
                interlace = body[12];
                let ok_depth = match ctype {
                    0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
                    3 => matches!(depth, 1 | 2 | 4 | 8),
                    2 | 4 | 6 => matches!(depth, 8 | 16),
                    _ => false,
                };
                if !ok_depth || body[10] != 0 || body[11] != 0 || interlace > 1 {
                    return Err("unsupported or invalid PNG format");
                }
                if w == 0 || h == 0 || w > 1 << 24 || h > 1 << 24 || (w as u64) * (h as u64) > max_pixels {
                    return Err("image too large to show");
                }
            }
            b"PLTE" => {
                if len % 3 != 0 || len / 3 > 256 || len == 0 {
                    return Err("bad PNG palette");
                }
                palette = body.chunks(3).map(|c| [c[0], c[1], c[2], 255]).collect();
            }
            b"tRNS" => trns = Some(body.to_vec()),
            b"IDAT" => {
                if idat.len() + len > 256 << 20 {
                    return Err("PNG data too large");
                }
                idat.extend_from_slice(body);
            }
            b"IEND" => {
                ended = true;
                break;
            }
            _ => {
                // Unknown critical chunks (uppercase first letter) can't be skipped safely.
                if ty[0].is_ascii_uppercase() {
                    return Err("unknown critical PNG chunk");
                }
            }
        }
        at += 12 + len;
    }
    if !seen_ihdr || idat.is_empty() {
        return Err("PNG has no image data");
    }
    let _ = ended; // a missing IEND is tolerated, as most decoders do
    if ctype == 3 {
        if palette.is_empty() {
            return Err("palette image without a palette");
        }
        if let Some(t) = &trns {
            for (i, a) in t.iter().enumerate().take(palette.len()) {
                palette[i][3] = *a;
            }
        }
    }
    let channels: usize = match ctype {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        _ => 4,
    };
    let bpp_bits = channels * depth as usize;
    let bpp = bpp_bits.div_ceil(8).max(1);
    // Passes: Adam7 or the whole image.
    let passes: &[(u32, u32, u32, u32)] = if interlace == 1 {
        &[(0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)]
    } else {
        &[(0, 0, 1, 1)]
    };
    let mut need = 0usize;
    for &(x0, y0, dx, dy) in passes {
        let pw = if w > x0 { (w - x0).div_ceil(dx) } else { 0 } as usize;
        let ph = if h > y0 { (h - y0).div_ceil(dy) } else { 0 } as usize;
        if pw > 0 && ph > 0 {
            need += ph * (1 + (pw * bpp_bits).div_ceil(8));
        }
    }
    let raw = zlib(&idat, need + 1)?;
    if raw.len() < need {
        return Err("PNG image data is too short");
    }
    let mut rgba = vec![0u8; w as usize * h as usize * 4];
    let maxv: u32 = (1u32 << depth) - 1;
    let scale = |v: u32| -> u8 {
        if depth == 16 {
            ((v * 255 + 32767) / 65535) as u8
        } else {
            ((v * 255 + maxv / 2) / maxv) as u8
        }
    };
    let key: Option<[u32; 3]> = match (&trns, ctype) {
        (Some(t), 0) if t.len() >= 2 => Some([u16::from_be_bytes([t[0], t[1]]) as u32; 3]),
        (Some(t), 2) if t.len() >= 6 => Some([
            u16::from_be_bytes([t[0], t[1]]) as u32,
            u16::from_be_bytes([t[2], t[3]]) as u32,
            u16::from_be_bytes([t[4], t[5]]) as u32,
        ]),
        _ => None,
    };
    let mut pos = 0usize;
    for &(x0, y0, dx, dy) in passes {
        let pw = if w > x0 { (w - x0).div_ceil(dx) } else { 0 } as usize;
        let ph = if h > y0 { (h - y0).div_ceil(dy) } else { 0 } as usize;
        if pw == 0 || ph == 0 {
            continue;
        }
        let stride = (pw * bpp_bits).div_ceil(8);
        let mut prev = vec![0u8; stride];
        let mut cur = vec![0u8; stride];
        for row in 0..ph {
            let f = raw[pos];
            cur.copy_from_slice(&raw[pos + 1..pos + 1 + stride]);
            pos += 1 + stride;
            for i in 0..stride {
                let a = if i >= bpp { cur[i - bpp] as i16 } else { 0 };
                let b = prev[i] as i16;
                let c = if i >= bpp { prev[i - bpp] as i16 } else { 0 };
                let add = match f {
                    0 => 0,
                    1 => a,
                    2 => b,
                    3 => (a + b) / 2,
                    4 => {
                        let p = a + b - c;
                        let (pa, pb, pc) = ((p - a).abs(), (p - b).abs(), (p - c).abs());
                        if pa <= pb && pa <= pc {
                            a
                        } else if pb <= pc {
                            b
                        } else {
                            c
                        }
                    }
                    _ => return Err("bad PNG filter type"),
                };
                cur[i] = cur[i].wrapping_add(add as u8);
            }
            // Unpack samples of this row.
            let sample = |k: usize| -> u32 {
                match depth {
                    16 => u16::from_be_bytes([cur[2 * k], cur[2 * k + 1]]) as u32,
                    8 => cur[k] as u32,
                    _ => {
                        let bit = k * depth as usize;
                        ((cur[bit / 8] >> (8 - depth as usize - bit % 8)) as u32) & maxv
                    }
                }
            };
            let y = y0 as usize + row * dy as usize;
            for col in 0..pw {
                let x = x0 as usize + col * dx as usize;
                let o = (y * w as usize + x) * 4;
                let px: [u8; 4] = match ctype {
                    0 => {
                        let v = sample(col);
                        let g = scale(v);
                        [g, g, g, if key.map_or(false, |k| k[0] == v) { 0 } else { 255 }]
                    }
                    2 => {
                        let (r, g, b) = (sample(col * 3), sample(col * 3 + 1), sample(col * 3 + 2));
                        [scale(r), scale(g), scale(b), if key == Some([r, g, b]) { 0 } else { 255 }]
                    }
                    3 => {
                        let i = sample(col) as usize;
                        *palette.get(i).ok_or("palette index out of range")?
                    }
                    4 => {
                        let g = scale(sample(col * 2));
                        [g, g, g, scale(sample(col * 2 + 1))]
                    }
                    _ => [scale(sample(col * 4)), scale(sample(col * 4 + 1)), scale(sample(col * 4 + 2)), scale(sample(col * 4 + 3))],
                };
                rgba[o..o + 4].copy_from_slice(&px);
            }
            core::mem::swap(&mut prev, &mut cur);
        }
    }
    Ok(Image { w, h, rgba })
}
