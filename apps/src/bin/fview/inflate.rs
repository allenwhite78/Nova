//! Deflate (RFC 1951) and zlib (RFC 1950) decompression with a hard output limit, for PNG,
//! ZIP-based Office files and PDF streams. Input is hostile: every table is validated and
//! the output can never exceed `limit` (decompression bombs stop there).

use alloc::vec::Vec;

pub type R<T> = Result<T, &'static str>;

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    bit: u64,
    n: u32,
}

impl<'a> Bits<'a> {
    fn need(&mut self, k: u32) -> R<()> {
        while self.n < k {
            let b = *self.d.get(self.pos).ok_or("compressed data ends early")?;
            self.pos += 1;
            self.bit |= (b as u64) << self.n;
            self.n += 8;
        }
        Ok(())
    }
    fn get(&mut self, k: u32) -> R<u32> {
        if k == 0 {
            return Ok(0);
        }
        self.need(k)?;
        let v = (self.bit & ((1u64 << k) - 1)) as u32;
        self.bit >>= k;
        self.n -= k;
        Ok(v)
    }
    fn align(&mut self) {
        let r = self.n % 8;
        self.bit >>= r;
        self.n -= r;
    }
}

/// Canonical Huffman decoding table: counts per length and symbols sorted by code.
struct Huff {
    count: [u16; 16],
    sym: Vec<u16>,
}

impl Huff {
    fn new(lengths: &[u8]) -> R<Huff> {
        let mut count = [0u16; 16];
        for &l in lengths {
            count[l as usize] += 1;
        }
        count[0] = 0;
        // Reject over-subscribed codes (incomplete ones are allowed, as zlib does).
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= count[len] as i32;
            if left < 0 {
                return Err("bad Huffman table");
            }
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut sym = alloc::vec![0u16; lengths.len()];
        for (s, &l) in lengths.iter().enumerate() {
            if l != 0 {
                sym[offs[l as usize] as usize] = s as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Huff { count, sym })
    }

    fn decode(&self, b: &mut Bits) -> R<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= b.get(1)? as i32;
            let c = self.count[len] as i32;
            if code - c < first {
                return self.sym.get((index + (code - first)) as usize).copied().ok_or("bad Huffman code");
            }
            index += c;
            first += c;
            first <<= 1;
            code <<= 1;
        }
        Err("bad Huffman code")
    }
}

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

/// Raw deflate. Returns the data and how many input bytes were used.
pub fn inflate(d: &[u8], limit: usize) -> R<(Vec<u8>, usize)> {
    let mut out: Vec<u8> = Vec::new();
    let used = inflate_into(d, limit, &mut out)?;
    Ok((out, used))
}

/// Deflate data that may stop without a final block (a "sync flush", which PDF writers
/// use for incremental updates): everything decoded before the end is kept.
pub fn inflate_lenient(d: &[u8], limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = inflate_into(d, limit, &mut out);
    out.truncate(limit);
    out
}

fn inflate_into(d: &[u8], limit: usize, out: &mut Vec<u8>) -> R<usize> {
    let mut b = Bits { d, pos: 0, bit: 0, n: 0 };
    loop {
        let last = b.get(1)?;
        match b.get(2)? {
            0 => {
                b.align();
                let len = b.get(16)? as usize;
                let nlen = b.get(16)? as usize;
                if len != !nlen & 0xFFFF {
                    return Err("bad stored block length");
                }
                // Any whole bytes still buffered come first (n is a multiple of 8 here).
                for _ in 0..len {
                    let v = b.get(8)? as u8;
                    out.push(v);
                }
                if out.len() > limit {
                    return Err("decompressed data too large");
                }
            }
            t @ (1 | 2) => {
                let (lit, dist) = if t == 1 {
                    let mut l = [0u8; 288];
                    l[..144].fill(8);
                    l[144..256].fill(9);
                    l[256..280].fill(7);
                    l[280..].fill(8);
                    (Huff::new(&l)?, Huff::new(&[5u8; 30])?)
                } else {
                    let hlit = b.get(5)? as usize + 257;
                    let hdist = b.get(5)? as usize + 1;
                    let hclen = b.get(4)? as usize + 4;
                    if hlit > 286 || hdist > 30 {
                        return Err("bad dynamic block header");
                    }
                    const ORD: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
                    let mut cl = [0u8; 19];
                    for &o in ORD.iter().take(hclen) {
                        cl[o] = b.get(3)? as u8;
                    }
                    let ch = Huff::new(&cl)?;
                    let mut lens = alloc::vec![0u8; hlit + hdist];
                    let mut i = 0;
                    while i < hlit + hdist {
                        let s = ch.decode(&mut b)?;
                        let (val, rep) = match s {
                            0..=15 => (s as u8, 1),
                            16 => {
                                if i == 0 {
                                    return Err("repeat with no previous length");
                                }
                                (lens[i - 1], 3 + b.get(2)? as usize)
                            }
                            17 => (0, 3 + b.get(3)? as usize),
                            _ => (0, 11 + b.get(7)? as usize),
                        };
                        if i + rep > hlit + hdist {
                            return Err("code lengths overflow");
                        }
                        lens[i..i + rep].fill(val);
                        i += rep;
                    }
                    if lens[256] == 0 {
                        return Err("no end-of-block code");
                    }
                    (Huff::new(&lens[..hlit])?, Huff::new(&lens[hlit..])?)
                };
                loop {
                    let s = lit.decode(&mut b)? as usize;
                    if s < 256 {
                        out.push(s as u8);
                    } else if s == 256 {
                        break;
                    } else {
                        let s = s - 257;
                        if s >= 29 {
                            return Err("bad length code");
                        }
                        let len = LBASE[s] as usize + b.get(LEXT[s] as u32)? as usize;
                        let ds = dist.decode(&mut b)? as usize;
                        if ds >= 30 {
                            return Err("bad distance code");
                        }
                        let dd = DBASE[ds] as usize + b.get(DEXT[ds] as u32)? as usize;
                        if dd > out.len() {
                            return Err("distance before the start of the data");
                        }
                        let start = out.len() - dd;
                        for k in 0..len {
                            let v = out[start + k];
                            out.push(v);
                        }
                    }
                    if out.len() > limit {
                        return Err("decompressed data too large");
                    }
                }
            }
            _ => return Err("bad block type"),
        }
        if last == 1 {
            break;
        }
    }
    Ok(b.pos - (b.n / 8) as usize)
}

pub fn adler32(d: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in d.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

/// zlib: header, deflate data, Adler-32 check.
pub fn zlib(d: &[u8], limit: usize) -> R<Vec<u8>> {
    if d.len() < 6 || d[0] & 0x0F != 8 || ((d[0] as u16) << 8 | d[1] as u16) % 31 != 0 {
        return Err("not zlib data");
    }
    if d[1] & 0x20 != 0 {
        return Err("zlib preset dictionaries are not supported");
    }
    let (out, used) = inflate(&d[2..], limit)?;
    let at = 2 + used;
    if let Some(t) = d.get(at..at + 4) {
        if u32::from_be_bytes([t[0], t[1], t[2], t[3]]) != adler32(&out) {
            return Err("zlib checksum mismatch");
        }
    }
    Ok(out)
}

pub fn crc32(d: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in d {
        c ^= b as u32;
        for _ in 0..8 {
            c = (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg());
        }
    }
    !c
}
