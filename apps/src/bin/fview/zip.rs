//! ZIP archives (the container of .docx, .xlsx, .pptx, .odt…): central directory, stored
//! and deflated members, CRC-checked. Bounded against zip bombs: per-member and total
//! output limits, and a maximum compression ratio.

use super::inflate::{crc32, inflate, R};
use alloc::string::String;
use alloc::vec::Vec;

pub struct Zip<'a> {
    d: &'a [u8],
    pub entries: Vec<(String, usize, u16, usize, usize, u32)>, // name, local offset, method, csize, usize, crc
}

fn le(b: &[u8], at: usize, n: usize) -> usize {
    let mut v = 0usize;
    for i in 0..n {
        v |= (*b.get(at + i).unwrap_or(&0) as usize) << (8 * i);
    }
    v
}

pub const MAX_MEMBER: usize = 32 << 20;

impl<'a> Zip<'a> {
    pub fn open(d: &'a [u8]) -> R<Zip<'a>> {
        // End of central directory: in the last 64 KiB + 22 bytes.
        let lo = d.len().saturating_sub(65_557);
        let eocd = (lo..d.len().saturating_sub(21)).rev().find(|&i| &d[i..i + 4] == b"PK\x05\x06").ok_or("not a ZIP archive")?;
        let count = le(d, eocd + 10, 2);
        let size = le(d, eocd + 12, 4);
        let off = le(d, eocd + 16, 4);
        if off.checked_add(size).map_or(true, |e| e > d.len()) || count > 65_535 {
            return Err("bad ZIP directory");
        }
        let mut entries = Vec::new();
        let mut at = off;
        for _ in 0..count {
            if at + 46 > d.len() || &d[at..at + 4] != b"PK\x01\x02" {
                return Err("bad ZIP directory entry");
            }
            let method = le(d, at + 10, 2) as u16;
            let crc = le(d, at + 16, 4) as u32;
            let csize = le(d, at + 20, 4);
            let usize_ = le(d, at + 24, 4);
            let nlen = le(d, at + 28, 2);
            let xlen = le(d, at + 30, 2);
            let clen = le(d, at + 32, 2);
            let local = le(d, at + 42, 4);
            if at + 46 + nlen > d.len() {
                return Err("bad ZIP name");
            }
            if le(d, at + 8, 2) & 1 != 0 {
                return Err("this file is password-protected");
            }
            let name = String::from_utf8_lossy(&d[at + 46..at + 46 + nlen]).into_owned();
            entries.push((name, local, method, csize, usize_, crc));
            at += 46 + nlen + xlen + clen;
        }
        Ok(Zip { d, entries })
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|e| e.0.as_str())
    }

    pub fn read(&self, name: &str) -> R<Vec<u8>> {
        let e = self.entries.iter().find(|e| e.0 == name).ok_or("missing part in the document")?;
        let (_, local, method, csize, usize_, crc) = e.clone();
        let d = self.d;
        if local + 30 > d.len() || &d[local..local + 4] != b"PK\x03\x04" {
            return Err("bad ZIP member");
        }
        let start = local + 30 + le(d, local + 26, 2) + le(d, local + 28, 2);
        let data = d.get(start..start.checked_add(csize).ok_or("bad ZIP member")?).ok_or("ZIP member runs past the end")?;
        if usize_ > MAX_MEMBER || (csize > 0 && usize_ / csize.max(1) > 1000) {
            return Err("ZIP member too large (possible zip bomb)");
        }
        let out = match method {
            0 => data.to_vec(),
            8 => inflate(data, usize_)?.0,
            _ => return Err("unsupported ZIP compression"),
        };
        if out.len() != usize_ || crc32(&out) != crc {
            return Err("ZIP member checksum mismatch");
        }
        Ok(out)
    }
}
