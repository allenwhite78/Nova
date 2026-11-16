//! JPEG decoding: baseline and progressive Huffman JPEGs, 8-bit, grayscale / YCbCr / RGB /
//! CMYK / YCCK, any sampling factors, restart markers, EXIF orientation.
//!
//! The arithmetic follows libjpeg-turbo exactly (the decoder most systems use): the
//! "islow" integer inverse DCT, "fancy" triangle-filter chroma upsampling and the same
//! fixed-point YCbCr→RGB tables. So NOVA's pixels are expected to be identical, not just
//! close, and the test checks that against Pillow (which uses libjpeg-turbo).
//!
//! Memory: samples are kept per component at their own resolution (1.5 bytes/pixel for
//! typical 4:2:0 photos); RGB is produced one row at a time (`rows`), so a large photo
//! is never held as full-size RGBA. Progressive images also keep coefficients until the
//! last scan.

use super::inflate::R;
use alloc::vec;
use alloc::vec::Vec;

pub const MAX_PIXELS_BASELINE: u64 = 32_000_000;
pub const MAX_PIXELS_PROGRESSIVE: u64 = 12_000_000;

#[derive(Clone)]
struct Huff {
    lookup: Vec<u16>, // 9-bit fast table: (len << 8) | symbol, 0 = slow path
    maxcode: [i32; 18],
    valptr: [i32; 17],
    mincode: [i32; 17],
    vals: Vec<u8>,
}

impl Huff {
    fn new(counts: &[u8; 16], vals: &[u8]) -> R<Huff> {
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        if total > 256 || total > vals.len() {
            return Err("bad JPEG Huffman table");
        }
        let mut h = Huff { lookup: vec![0; 512], maxcode: [-1; 18], valptr: [0; 17], mincode: [0; 17], vals: vals[..total].to_vec() };
        let mut code = 0i32;
        let mut k = 0usize;
        for len in 1..=16 {
            let n = counts[len - 1] as i32;
            h.valptr[len] = k as i32;
            h.mincode[len] = code;
            for _ in 0..n {
                if len <= 9 {
                    let shift = 9 - len;
                    for fill in 0..(1 << shift) {
                        let idx = ((code << shift) | fill) as usize;
                        if idx < 512 {
                            h.lookup[idx] = ((len as u16) << 8) | h.vals[k] as u16;
                        }
                    }
                }
                code += 1;
                k += 1;
            }
            h.maxcode[len] = if n > 0 { code - 1 } else { -1 };
            if code > (1 << len) {
                return Err("bad JPEG Huffman table");
            }
            code <<= 1;
        }
        h.maxcode[17] = i32::MAX;
        Ok(h)
    }
}

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    acc: u64,
    n: u32,
    marker: bool,
}

impl<'a> Bits<'a> {
    fn fill(&mut self) {
        while self.n <= 56 {
            let mut b = 0u8;
            if !self.marker && self.pos < self.d.len() {
                b = self.d[self.pos];
                if b == 0xFF {
                    let nx = *self.d.get(self.pos + 1).unwrap_or(&0);
                    if nx == 0 {
                        self.pos += 2;
                    } else {
                        // A marker: feed zeros from here on, as libjpeg does.
                        self.marker = true;
                        b = 0;
                    }
                } else {
                    self.pos += 1;
                }
            }
            self.acc |= (b as u64) << (56 - self.n);
            self.n += 8;
        }
    }
    fn bits(&mut self, k: u32) -> u32 {
        if k == 0 {
            return 0;
        }
        if self.n < k {
            self.fill();
        }
        let v = (self.acc >> (64 - k)) as u32;
        self.acc <<= k;
        self.n -= k;
        v
    }
    fn bit(&mut self) -> u32 {
        self.bits(1)
    }
    /// A k-bit signed magnitude (JPEG's EXTEND).
    fn receive(&mut self, k: u32) -> i32 {
        if k == 0 {
            return 0;
        }
        let v = self.bits(k) as i32;
        if v < (1 << (k - 1)) {
            v - (1 << k) + 1
        } else {
            v
        }
    }
    fn decode(&mut self, h: &Huff) -> R<u8> {
        if self.n < 16 {
            self.fill();
        }
        let peek = (self.acc >> 55) as usize;
        let e = h.lookup[peek];
        if e != 0 {
            let len = (e >> 8) as u32;
            self.acc <<= len;
            self.n -= len;
            return Ok(e as u8);
        }
        let mut code = 0i32;
        for len in 1..=16 {
            code = (code << 1) | self.bit() as i32;
            if code <= h.maxcode[len] {
                let i = h.valptr[len] + code - h.mincode[len];
                return h.vals.get(i as usize).copied().ok_or("bad JPEG Huffman code");
            }
        }
        Err("bad JPEG Huffman code")
    }
    /// Skip to the next restart marker.
    fn restart(&mut self) -> R<()> {
        self.acc = 0;
        self.n = 0;
        self.marker = false;
        // Find FF Dx.
        while self.pos + 1 < self.d.len() {
            if self.d[self.pos] == 0xFF && (0xD0..=0xD7).contains(&self.d[self.pos + 1]) {
                self.pos += 2;
                return Ok(());
            }
            if self.d[self.pos] == 0xFF && self.d[self.pos + 1] != 0 && self.d[self.pos + 1] != 0xFF {
                return Ok(()); // some other marker: leave it for the caller (libjpeg resyncs)
            }
            self.pos += 1;
        }
        Ok(())
    }
}

struct Comp {
    id: u8,
    h: usize,
    v: usize,
    tq: usize,
    bw: usize, // blocks per row (MCU-padded)
    bh: usize,
    dw: usize, // downsampled size in samples
    dh: usize,
    coefs: Vec<i16>,
    plane: Vec<u8>, // bw*8 x bh*8
    pred: i32,
    td: usize,
    ta: usize,
    done: bool, // samples computed
}

pub struct Jpeg {
    pub w: u32,
    pub h: u32,
    comps: Vec<Comp>,
    hmax: usize,
    vmax: usize,
    adobe: Option<u8>,
    jfif: bool,
    pub orientation: u8,
}

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

// ---- libjpeg-turbo jidctint.c (islow), exactly --------------------------------------------
const CONST_BITS: i32 = 13;
const PASS1_BITS: i32 = 2;
const F0_298: i64 = 2446;
const F0_390: i64 = 3196;
const F0_541: i64 = 4433;
const F0_765: i64 = 6270;
const F0_899: i64 = 7373;
const F1_175: i64 = 9633;
const F1_501: i64 = 12299;
const F1_847: i64 = 15137;
const F1_961: i64 = 16069;
const F2_053: i64 = 16819;
const F2_562: i64 = 20995;
const F3_072: i64 = 25172;

fn descale(x: i64, n: i32) -> i64 {
    (x + (1 << (n - 1))) >> n
}

/// libjpeg's range limit for IDCT output: value v (before +128), masked to 10 bits.
fn limit(v: i64) -> u8 {
    let i = (v & 1023) as i32;
    if i < 128 {
        (i + 128) as u8
    } else if i < 512 {
        255
    } else if i < 896 {
        0
    } else {
        (i - 896) as u8
    }
}

fn idct(coef: &[i16], q: &[u16; 64], out: &mut [u8], stride: usize) {
    let mut ws = [0i64; 64];
    for col in 0..8 {
        let c = |r: usize| coef[r * 8 + col] as i64 * q[r * 8 + col] as i64;
        if (1..8).all(|r| coef[r * 8 + col] == 0) {
            let dc = c(0) << PASS1_BITS;
            for r in 0..8 {
                ws[r * 8 + col] = dc;
            }
            continue;
        }
        let (z2, z3) = (c(2), c(6));
        let z1 = (z2 + z3) * F0_541;
        let tmp2 = z1 + z3 * -F1_847;
        let tmp3 = z1 + z2 * F0_765;
        let (z2, z3) = (c(0), c(4));
        let tmp0 = (z2 + z3) << CONST_BITS;
        let tmp1 = (z2 - z3) << CONST_BITS;
        let (t10, t13, t11, t12) = (tmp0 + tmp3, tmp0 - tmp3, tmp1 + tmp2, tmp1 - tmp2);
        let (mut t0, mut t1, mut t2, mut t3) = (c(7), c(5), c(3), c(1));
        let (z1, z2, z3, z4) = (t0 + t3, t1 + t2, t0 + t2, t1 + t3);
        let z5 = (z3 + z4) * F1_175;
        t0 *= F0_298;
        t1 *= F2_053;
        t2 *= F3_072;
        t3 *= F1_501;
        let z1 = z1 * -F0_899;
        let z2 = z2 * -F2_562;
        let z3 = z3 * -F1_961 + z5;
        let z4 = z4 * -F0_390 + z5;
        t0 += z1 + z3;
        t1 += z2 + z4;
        t2 += z2 + z3;
        t3 += z1 + z4;
        let s = CONST_BITS - PASS1_BITS;
        ws[col] = descale(t10 + t3, s);
        ws[56 + col] = descale(t10 - t3, s);
        ws[8 + col] = descale(t11 + t2, s);
        ws[48 + col] = descale(t11 - t2, s);
        ws[16 + col] = descale(t12 + t1, s);
        ws[40 + col] = descale(t12 - t1, s);
        ws[24 + col] = descale(t13 + t0, s);
        ws[32 + col] = descale(t13 - t0, s);
    }
    for row in 0..8 {
        let w = &ws[row * 8..row * 8 + 8];
        let o = &mut out[row * stride..row * stride + 8];
        let s = CONST_BITS + PASS1_BITS + 3;
        let (z2, z3) = (w[2], w[6]);
        let z1 = (z2 + z3) * F0_541;
        let tmp2 = z1 + z3 * -F1_847;
        let tmp3 = z1 + z2 * F0_765;
        let tmp0 = (w[0] + w[4]) << CONST_BITS;
        let tmp1 = (w[0] - w[4]) << CONST_BITS;
        let (t10, t13, t11, t12) = (tmp0 + tmp3, tmp0 - tmp3, tmp1 + tmp2, tmp1 - tmp2);
        let (mut t0, mut t1, mut t2, mut t3) = (w[7], w[5], w[3], w[1]);
        let (z1, z2, z3, z4) = (t0 + t3, t1 + t2, t0 + t2, t1 + t3);
        let z5 = (z3 + z4) * F1_175;
        t0 *= F0_298;
        t1 *= F2_053;
        t2 *= F3_072;
        t3 *= F1_501;
        let z1 = z1 * -F0_899;
        let z2 = z2 * -F2_562;
        let z3 = z3 * -F1_961 + z5;
        let z4 = z4 * -F0_390 + z5;
        t0 += z1 + z3;
        t1 += z2 + z4;
        t2 += z2 + z3;
        t3 += z1 + z4;
        o[0] = limit(descale(t10 + t3, s));
        o[7] = limit(descale(t10 - t3, s));
        o[1] = limit(descale(t11 + t2, s));
        o[6] = limit(descale(t11 - t2, s));
        o[2] = limit(descale(t12 + t1, s));
        o[5] = limit(descale(t12 - t1, s));
        o[3] = limit(descale(t13 + t0, s));
        o[4] = limit(descale(t13 - t0, s));
    }
}

fn be16(d: &[u8], at: usize) -> usize {
    ((*d.get(at).unwrap_or(&0) as usize) << 8) | *d.get(at + 1).unwrap_or(&0) as usize
}

fn exif_orientation(seg: &[u8]) -> Option<u8> {
    let t = seg.strip_prefix(b"Exif\0\0")?;
    let le = match t.get(0..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let rd = |at: usize, n: usize| -> Option<usize> {
        let b = t.get(at..at + n)?;
        Some(if le { b.iter().rev().fold(0, |a, &x| a << 8 | x as usize) } else { b.iter().fold(0, |a, &x| a << 8 | x as usize) })
    };
    let ifd = rd(4, 4)?;
    let n = rd(ifd, 2)?;
    for i in 0..n.min(512) {
        let e = ifd + 2 + 12 * i;
        if rd(e, 2)? == 0x0112 {
            let v = rd(e + 8, 2)? as u8;
            return (1..=8).contains(&v).then_some(v);
        }
    }
    None
}

pub fn decode(d: &[u8]) -> R<Jpeg> {
    if !d.starts_with(b"\xFF\xD8") {
        return Err("not a JPEG");
    }
    let mut qt = [[0u16; 64]; 4];
    let mut dc: Vec<Option<Huff>> = vec![None, None, None, None];
    let mut ac: Vec<Option<Huff>> = vec![None, None, None, None];
    let mut j = Jpeg { w: 0, h: 0, comps: Vec::new(), hmax: 1, vmax: 1, adobe: None, jfif: false, orientation: 1 };
    let mut progressive = false;
    let mut restart = 0usize;
    let mut frame = false;
    let (mut mcux, mut mcuy) = (0usize, 0usize);
    let mut pos = 2;
    let mut eob_run = 0u32;
    loop {
        // Find the next marker (skipping fill bytes).
        while pos < d.len() && d[pos] != 0xFF {
            pos += 1;
        }
        while pos < d.len() && d[pos] == 0xFF {
            pos += 1;
        }
        let Some(&m) = d.get(pos) else { break };
        pos += 1;
        if m == 0xD9 {
            break;
        }
        if (0xD0..=0xD7).contains(&m) || m == 0x01 {
            continue;
        }
        let len = be16(d, pos);
        if len < 2 || pos + len > d.len() {
            if frame && j.comps.iter().any(|c| c.done || !c.coefs.is_empty()) {
                break; // truncated after some data: show what we have
            }
            return Err("JPEG segment runs past the end of the file");
        }
        let seg = &d[pos + 2..pos + len];
        let next = pos + len;
        match m {
            0xE0 if seg.starts_with(b"JFIF\0") => j.jfif = true,
            0xE1 => {
                if let Some(o) = exif_orientation(seg) {
                    j.orientation = o;
                }
            }
            0xEE if seg.starts_with(b"Adobe") && seg.len() >= 12 => j.adobe = Some(seg[11]),
            0xDB => {
                let mut at = 0;
                while at < seg.len() {
                    let (pq, tq) = (seg[at] >> 4, (seg[at] & 15) as usize);
                    if tq > 3 || pq > 1 {
                        return Err("bad JPEG quantization table");
                    }
                    let n = if pq == 1 { 128 } else { 64 };
                    if at + 1 + n > seg.len() {
                        return Err("bad JPEG quantization table");
                    }
                    for k in 0..64 {
                        qt[tq][ZIGZAG[k]] = if pq == 1 { be16(seg, at + 1 + 2 * k) as u16 } else { seg[at + 1 + k] as u16 };
                    }
                    at += 1 + n;
                }
            }
            0xC4 => {
                let mut at = 0;
                while at + 17 <= seg.len() {
                    let (tc, th) = (seg[at] >> 4, (seg[at] & 15) as usize);
                    if tc > 1 || th > 3 {
                        return Err("bad JPEG Huffman table");
                    }
                    let counts: [u8; 16] = seg[at + 1..at + 17].try_into().unwrap();
                    let total: usize = counts.iter().map(|&c| c as usize).sum();
                    let vals = seg.get(at + 17..at + 17 + total).ok_or("bad JPEG Huffman table")?;
                    let h = Huff::new(&counts, vals)?;
                    if tc == 0 {
                        dc[th] = Some(h);
                    } else {
                        ac[th] = Some(h);
                    }
                    at += 17 + total;
                }
            }
            0xDD => restart = be16(seg, 0),
            0xC0 | 0xC1 | 0xC2 => {
                if frame {
                    return Err("JPEG has two frames");
                }
                frame = true;
                progressive = m == 0xC2;
                if seg.len() < 6 || seg[0] != 8 {
                    return Err("only 8-bit JPEGs are supported");
                }
                j.h = be16(seg, 1) as u32;
                j.w = be16(seg, 3) as u32;
                let n = seg[5] as usize;
                if j.w == 0 || j.h == 0 {
                    return Err("JPEG without a size (DNL) is not supported");
                }
                if !matches!(n, 1 | 3 | 4) || seg.len() < 6 + 3 * n {
                    return Err("unsupported JPEG component count");
                }
                let px = j.w as u64 * j.h as u64;
                if px > if progressive { MAX_PIXELS_PROGRESSIVE } else { MAX_PIXELS_BASELINE } {
                    return Err("photo too large to show");
                }
                for i in 0..n {
                    let c = &seg[6 + 3 * i..9 + 3 * i];
                    let (h, v) = ((c[1] >> 4) as usize, (c[1] & 15) as usize);
                    if !(1..=4).contains(&h) || !(1..=4).contains(&v) || c[2] > 3 {
                        return Err("bad JPEG sampling factors");
                    }
                    j.comps.push(Comp { id: c[0], h, v, tq: c[2] as usize, bw: 0, bh: 0, dw: 0, dh: 0, coefs: Vec::new(), plane: Vec::new(), pred: 0, td: 0, ta: 0, done: false });
                }
                j.hmax = j.comps.iter().map(|c| c.h).max().unwrap();
                j.vmax = j.comps.iter().map(|c| c.v).max().unwrap();
                mcux = (j.w as usize).div_ceil(8 * j.hmax);
                mcuy = (j.h as usize).div_ceil(8 * j.vmax);
                let (hm, vm) = (j.hmax, j.vmax);
                for c in j.comps.iter_mut() {
                    c.bw = mcux * c.h;
                    c.bh = mcuy * c.v;
                    c.dw = (j.w as usize * c.h).div_ceil(hm);
                    c.dh = (j.h as usize * c.v).div_ceil(vm);
                    c.plane = vec![0u8; c.bw * 8 * c.bh * 8];
                    if progressive {
                        c.coefs = vec![0i16; c.bw * c.bh * 64];
                    }
                }
            }
            0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => return Err("this kind of JPEG (lossless or arithmetic-coded) is not supported"),
            0xDA => {
                if !frame {
                    return Err("JPEG scan before its frame");
                }
                let ns = *seg.first().ok_or("bad JPEG scan")? as usize;
                if ns == 0 || ns > 4 || seg.len() < 1 + 2 * ns + 3 {
                    return Err("bad JPEG scan");
                }
                let mut sc: Vec<usize> = Vec::new();
                for i in 0..ns {
                    let id = seg[1 + 2 * i];
                    let t = seg[2 + 2 * i];
                    let ci = j.comps.iter().position(|c| c.id == id).ok_or("JPEG scan names an unknown component")?;
                    j.comps[ci].td = (t >> 4) as usize & 3;
                    j.comps[ci].ta = (t & 15) as usize & 3;
                    sc.push(ci);
                }
                let ss = seg[1 + 2 * ns] as usize;
                let se = seg[2 + 2 * ns] as usize;
                let ah = (seg[3 + 2 * ns] >> 4) as u32;
                let al = (seg[3 + 2 * ns] & 15) as u32;
                if progressive {
                    if ss > 63 || se > 63 || ss > se || (ss == 0 && se != 0) || (ss > 0 && ns != 1) || al > 13 {
                        return Err("bad progressive JPEG scan");
                    }
                } else if ss != 0 || se != 63 {
                    return Err("bad JPEG scan");
                }
                let mut b = Bits { d, pos: next, acc: 0, n: 0, marker: false };
                for &ci in &sc {
                    j.comps[ci].pred = 0;
                }
                eob_run = 0;
                // Units: MCUs for interleaved scans, blocks for single-component scans.
                let single = sc.len() == 1;
                let (ux, uy) = if single {
                    let c = &j.comps[sc[0]];
                    (c.dw.div_ceil(8), c.dh.div_ceil(8))
                } else {
                    (mcux, mcuy)
                };
                let mut todo = restart;
                for uyi in 0..uy {
                    for uxi in 0..ux {
                        if restart > 0 {
                            if todo == 0 {
                                b.restart()?;
                                for &ci in &sc {
                                    j.comps[ci].pred = 0;
                                }
                                eob_run = 0;
                                todo = restart;
                            }
                            todo -= 1;
                        }
                        for &ci in &sc {
                            let (bh, bv) = if single { (1, 1) } else { (j.comps[ci].h, j.comps[ci].v) };
                            for by in 0..bv {
                                for bx in 0..bh {
                                    let (gx, gy) = if single { (uxi, uyi) } else { (uxi * j.comps[ci].h + bx, uyi * j.comps[ci].v + by) };
                                    let c = &mut j.comps[ci];
                                    let bi = gy * c.bw + gx;
                                    if !progressive {
                                        let mut zz = [0i16; 64];
                                        let dct = dc[c.td].as_ref().ok_or("missing JPEG Huffman table")?;
                                        let act = ac[c.ta].as_ref().ok_or("missing JPEG Huffman table")?;
                                        let s = b.decode(dct)? as u32;
                                        if s > 11 {
                                            return Err("bad JPEG DC value");
                                        }
                                        c.pred = c.pred.wrapping_add(b.receive(s));
                                        zz[0] = c.pred as i16;
                                        let mut k = 1;
                                        while k < 64 {
                                            let rs = b.decode(act)?;
                                            let (r, s) = ((rs >> 4) as usize, (rs & 15) as u32);
                                            if s == 0 {
                                                if r == 15 {
                                                    k += 16;
                                                    continue;
                                                }
                                                break;
                                            }
                                            k += r;
                                            if k > 63 {
                                                return Err("bad JPEG AC run");
                                            }
                                            zz[ZIGZAG[k]] = b.receive(s) as i16;
                                            k += 1;
                                        }
                                        let stride = c.bw * 8;
                                        let at = gy * 8 * stride + gx * 8;
                                        let q = qt[c.tq];
                                        idct(&zz, &q, &mut c.plane[at..], stride);
                                    } else {
                                        let blk = &mut c.coefs[bi * 64..bi * 64 + 64];
                                        if ss == 0 {
                                            if ah == 0 {
                                                let dct = dc[c.td].as_ref().ok_or("missing JPEG Huffman table")?;
                                                let s = b.decode(dct)? as u32;
                                                if s > 11 {
                                                    return Err("bad JPEG DC value");
                                                }
                                                c.pred = c.pred.wrapping_add(b.receive(s));
                                                blk[0] = (c.pred << al) as i16;
                                            } else if b.bit() == 1 {
                                                blk[0] |= (1 << al) as i16;
                                            }
                                        } else if ah == 0 {
                                            if eob_run > 0 {
                                                eob_run -= 1;
                                            } else {
                                                let act = ac[c.ta].as_ref().ok_or("missing JPEG Huffman table")?;
                                                let mut k = ss;
                                                while k <= se {
                                                    let rs = b.decode(act)?;
                                                    let (r, s) = ((rs >> 4) as u32, (rs & 15) as u32);
                                                    if s == 0 {
                                                        if r < 15 {
                                                            eob_run = (1 << r) - 1 + b.bits(r);
                                                            break;
                                                        }
                                                        k += 16;
                                                        continue;
                                                    }
                                                    k += r as usize;
                                                    if k > 63 {
                                                        return Err("bad JPEG AC run");
                                                    }
                                                    blk[ZIGZAG[k]] = (b.receive(s) * (1 << al)) as i16;
                                                    k += 1;
                                                }
                                            }
                                        } else {
                                            // AC refinement (successive approximation).
                                            let p1 = (1i32 << al) as i16;
                                            let m1 = (-1i32 << al) as i16;
                                            let mut k = ss;
                                            let act = ac[c.ta].as_ref().ok_or("missing JPEG Huffman table")?;
                                            let refine = |b: &mut Bits, v: &mut i16| {
                                                if b.bit() == 1 && (*v & p1) == 0 {
                                                    *v = if *v >= 0 { v.wrapping_add(p1) } else { v.wrapping_add(m1) };
                                                }
                                            };
                                            if eob_run == 0 {
                                                while k <= se {
                                                    let rs = b.decode(act)?;
                                                    let (mut r, s) = ((rs >> 4) as i32, (rs & 15) as u32);
                                                    let mut val = 0i16;
                                                    if s == 0 {
                                                        if r < 15 {
                                                            eob_run = (1 << r) + b.bits(r as u32);
                                                            break;
                                                        }
                                                    } else {
                                                        if s != 1 {
                                                            return Err("bad progressive JPEG refinement");
                                                        }
                                                        val = if b.bit() == 1 { p1 } else { m1 };
                                                    }
                                                    while k <= se {
                                                        let z = ZIGZAG[k];
                                                        if blk[z] != 0 {
                                                            refine(&mut b, &mut blk[z]);
                                                        } else {
                                                            if r == 0 {
                                                                if val != 0 {
                                                                    blk[z] = val;
                                                                }
                                                                k += 1;
                                                                break;
                                                            }
                                                            r -= 1;
                                                        }
                                                        k += 1;
                                                    }
                                                }
                                            }
                                            if eob_run > 0 {
                                                while k <= se {
                                                    let z = ZIGZAG[k];
                                                    if blk[z] != 0 {
                                                        refine(&mut b, &mut blk[z]);
                                                    }
                                                    k += 1;
                                                }
                                                eob_run -= 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                for &ci in &sc {
                    j.comps[ci].done = true;
                }
                pos = b.pos;
                // Resume marker search from where the entropy data stopped.
                continue;
            }
            _ => {}
        }
        pos = next;
    }
    if !frame {
        return Err("JPEG has no image");
    }
    if j.comps.iter().any(|c| !c.done) {
        return Err("JPEG is missing image data");
    }
    if progressive {
        for c in j.comps.iter_mut() {
            let q = qt[c.tq];
            let stride = c.bw * 8;
            let coefs = core::mem::take(&mut c.coefs);
            for by in 0..c.bh {
                for bx in 0..c.bw {
                    let bi = by * c.bw + bx;
                    idct(&coefs[bi * 64..bi * 64 + 64], &q, &mut c.plane[by * 8 * stride + bx * 8..], stride);
                }
            }
        }
    }
    let _ = eob_run;
    Ok(j)
}

// ---- upsampling (libjpeg-turbo jdsample.c, fancy) and colour (jdcolor.c) -----------------

impl Jpeg {
    fn sample(c: &Comp, x: usize, y: usize) -> i32 {
        c.plane[y * c.bw * 8 + x] as i32
    }

    /// One component's row `y` (output resolution), upsampled to the image width.
    fn comp_row(&self, ci: usize, y: usize, out: &mut [u8]) {
        let c = &self.comps[ci];
        let (fx, fy) = (self.hmax / c.h, self.vmax / c.v);
        let w = self.w as usize;
        let fancy_ok = c.dw > 2;
        let integral = self.hmax % c.h == 0 && self.vmax % c.v == 0;
        let dw = c.dw;
        let dh = c.dh;
        if integral && fx == 1 && fy == 1 {
            for x in 0..w {
                out[x] = Self::sample(c, x, y) as u8;
            }
        } else if fx == 2 && fy == 1 && integral {
            let sy = y;
            if !fancy_ok {
                for x in 0..w {
                    out[x] = Self::sample(c, x / 2, sy) as u8;
                }
                return;
            }
            for x in 0..w {
                let i = x / 2;
                let v = Self::sample(c, i, sy);
                out[x] = if x % 2 == 0 {
                    if i == 0 {
                        v
                    } else {
                        (v * 3 + Self::sample(c, i - 1, sy) + 1) >> 2
                    }
                } else if i + 1 >= dw {
                    v
                } else {
                    (v * 3 + Self::sample(c, i + 1, sy) + 2) >> 2
                } as u8;
            }
        } else if fx == 2 && fy == 2 && integral {
            let sy = y / 2;
            // The nearer neighbour row: above for even output rows, below for odd ones;
            // the image edges repeat their own row (libjpeg's context rows).
            let ny = if y % 2 == 0 { sy.saturating_sub(1) } else { (sy + 1).min(dh - 1) };
            if !fancy_ok {
                for x in 0..w {
                    out[x] = Self::sample(c, x / 2, sy) as u8;
                }
                return;
            }
            let col = |i: usize| Self::sample(c, i, sy) * 3 + Self::sample(c, i, ny);
            for x in 0..w {
                let i = x / 2;
                let this = col(i);
                out[x] = if x % 2 == 0 {
                    if i == 0 {
                        (this * 4 + 8) >> 4
                    } else {
                        (this * 3 + col(i - 1) + 8) >> 4
                    }
                } else if i + 1 >= dw {
                    (this * 4 + 7) >> 4
                } else {
                    (this * 3 + col(i + 1) + 7) >> 4
                } as u8;
            }
        } else if fx == 1 && fy == 2 && integral && fancy_ok {
            let sy = y / 2;
            let (ny, bias) = if y % 2 == 0 { (sy.saturating_sub(1), 1) } else { ((sy + 1).min(dh - 1), 2) };
            for x in 0..w {
                out[x] = ((Self::sample(c, x, sy) * 3 + Self::sample(c, x, ny) + bias) >> 2) as u8;
            }
        } else {
            // Replication (libjpeg's int_upsample, and the fallback for odd factors).
            let sy = (y * c.v / self.vmax).min(c.bh * 8 - 1);
            for x in 0..w {
                out[x] = Self::sample(c, (x * c.h / self.hmax).min(c.bw * 8 - 1), sy) as u8;
            }
        }
    }

    /// Calls `f(y, rgba_row)` for each row, top to bottom.
    pub fn rows(&self, mut f: impl FnMut(usize, &[u8])) {
        let w = self.w as usize;
        let n = self.comps.len();
        let mut planes: Vec<Vec<u8>> = (0..n).map(|_| vec![0u8; w]).collect();
        let mut row = vec![0u8; w * 4];
        const ONE_HALF: i64 = 1 << 15;
        let fix = |x: f64| (x * 65536.0 + 0.5) as i64;
        let (f140, f177, f071, f034) = (fix(1.40200), fix(1.77200), fix(0.71414), fix(0.34414));
        let cr_r = |cr: i32| ((f140 * (cr as i64 - 128) + ONE_HALF) >> 16) as i32;
        let cb_b = |cb: i32| ((f177 * (cb as i64 - 128) + ONE_HALF) >> 16) as i32;
        let cg = |cb: i32, cr: i32| ((-f034 * (cb as i64 - 128) + ONE_HALF + -f071 * (cr as i64 - 128)) >> 16) as i32;
        let clamp = |v: i32| v.clamp(0, 255) as u8;
        // Colour space, as libjpeg's jpeg_read_header decides it.
        let ids: Vec<u8> = self.comps.iter().map(|c| c.id).collect();
        let rgb_space = n == 3 && (if self.jfif { false } else if let Some(t) = self.adobe { t == 0 } else { ids == [b'R', b'G', b'B'] });
        let ycck = n == 4 && self.adobe == Some(2);
        let inverted = n == 4 && self.adobe.is_some(); // Adobe CMYK is stored inverted
        for y in 0..self.h as usize {
            for ci in 0..n {
                self.comp_row(ci, y, &mut planes[ci]);
            }
            for x in 0..w {
                let px: [u8; 4] = match n {
                    1 => {
                        let g = planes[0][x];
                        [g, g, g, 255]
                    }
                    3 if rgb_space => [planes[0][x], planes[1][x], planes[2][x], 255],
                    3 => {
                        let (yy, cb, cr) = (planes[0][x] as i32, planes[1][x] as i32, planes[2][x] as i32);
                        [clamp(yy + cr_r(cr)), clamp(yy + cg(cb, cr)), clamp(yy + cb_b(cb)), 255]
                    }
                    _ => {
                        let (mut c, mut m, mut yl, mut k) = (planes[0][x] as i32, planes[1][x] as i32, planes[2][x] as i32, planes[3][x] as i32);
                        if ycck {
                            let (yy, cb, cr) = (c, m, yl);
                            c = 255 - clamp(yy + cr_r(cr)) as i32;
                            m = 255 - clamp(yy + cg(cb, cr)) as i32;
                            yl = 255 - clamp(yy + cb_b(cb)) as i32;
                        }
                        if inverted {
                            c = 255 - c;
                            m = 255 - m;
                            yl = 255 - yl;
                            k = 255 - k;
                        }
                        // Pillow's CMYK→RGB conversion.
                        [clamp(255 - (c + k)), clamp(255 - (m + k)), clamp(255 - (yl + k)), 255]
                    }
                };
                row[x * 4..x * 4 + 4].copy_from_slice(&px);
            }
            f(y, &row);
        }
    }
}
