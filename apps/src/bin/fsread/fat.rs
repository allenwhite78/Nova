//! FAT12, FAT16 and FAT32 (USB sticks, SD cards, EFI system partitions), with long names.

use super::vfs::*;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub struct Fat {
    bits: u8,
    cluster: u64, // bytes per cluster
    fat_off: u64,
    root_off: u64, // FAT12/16 fixed root directory
    root_len: u64,
    data_off: u64,
    clusters: u64,
    root_cluster: u64,
    label: String,
    fat: Vec<u8>,
}

impl Fat {
    pub fn open(v: &mut dyn Volume) -> R<Fat> {
        let b = read_vec(v, 0, 512)?;
        let bps = le(&b, 11, 2);
        let spc = le(&b, 13, 1);
        let reserved = le(&b, 14, 2);
        let nfats = le(&b, 16, 1);
        let root_entries = le(&b, 17, 2);
        let total = if le(&b, 19, 2) != 0 { le(&b, 19, 2) } else { le(&b, 32, 4) };
        let fat_size = if le(&b, 22, 2) != 0 { le(&b, 22, 2) } else { le(&b, 36, 4) };
        if !bps.is_power_of_two() || !(512..=4096).contains(&bps) || spc == 0 || !spc.is_power_of_two() || nfats == 0 || reserved == 0 {
            return Err("not a valid FAT boot sector");
        }
        let root_secs = (root_entries * 32 + bps - 1) / bps;
        let data_sec = reserved + nfats * fat_size + root_secs;
        if data_sec >= total {
            return Err("FAT layout does not fit");
        }
        let clusters = (total - data_sec) / spc;
        let bits = if clusters < 4085 {
            12
        } else if clusters < 65525 {
            16
        } else {
            32
        };
        let fat_off = reserved * bps;
        let fat_bytes = (fat_size * bps).min(64 << 20);
        let fat = read_vec(v, fat_off, fat_bytes as usize)?;
        let label_at = if bits == 32 { 71 } else { 43 };
        let label = String::from_utf8_lossy(&b[label_at..label_at + 11]).trim().to_string();
        Ok(Fat {
            bits,
            cluster: spc * bps,
            fat_off,
            root_off: (reserved + nfats * fat_size) * bps,
            root_len: root_secs * bps,
            data_off: data_sec * bps,
            clusters,
            root_cluster: if bits == 32 { le(&b, 44, 4) } else { 0 },
            label,
            fat,
        })
    }

    fn next(&self, c: u64) -> Option<u64> {
        let n = match self.bits {
            12 => {
                let at = (c * 3 / 2) as usize;
                let v = le(&self.fat, at, 2);
                if c & 1 == 1 {
                    v >> 4
                } else {
                    v & 0xFFF
                }
            }
            16 => le(&self.fat, (c * 2) as usize, 2),
            _ => le(&self.fat, (c * 4) as usize, 4) & 0x0FFF_FFFF,
        };
        let end = match self.bits {
            12 => 0xFF8,
            16 => 0xFFF8,
            _ => 0x0FFF_FFF8,
        };
        if n < 2 || n >= end || n >= self.clusters + 2 {
            None
        } else {
            Some(n)
        }
    }

    fn chain(&self, first: u64) -> Vec<u64> {
        let mut out = Vec::new();
        let mut c = first;
        while c >= 2 && c < self.clusters + 2 && out.len() < self.clusters as usize + 1 {
            out.push(c);
            match self.next(c) {
                Some(n) => c = n,
                None => break,
            }
        }
        out
    }

    fn cluster_off(&self, c: u64) -> u64 {
        self.data_off + (c - 2) * self.cluster
    }

    fn dir_bytes(&self, v: &mut dyn Volume, dir: &Entry) -> R<Vec<u8>> {
        if dir.id == 0 && self.bits != 32 {
            return read_vec(v, self.root_off, self.root_len as usize);
        }
        let first = if dir.id == 0 { self.root_cluster } else { dir.id };
        let mut out = Vec::new();
        for c in self.chain(first) {
            if out.len() > 8 << 20 {
                return Err("directory too large");
            }
            out.extend_from_slice(&read_vec(v, self.cluster_off(c), self.cluster as usize)?);
        }
        Ok(out)
    }
}

impl Fs for Fat {
    fn kind(&self) -> &'static str {
        match self.bits {
            12 => "FAT12",
            16 => "FAT16",
            _ => "FAT32",
        }
    }
    fn label(&self) -> String {
        self.label.clone()
    }
    fn root(&self) -> Entry {
        Entry { name: String::from("/"), kind: Kind::Dir, size: 0, id: 0, aux: Vec::new() }
    }

    fn list(&mut self, v: &mut dyn Volume, dir: &Entry) -> R<Vec<Entry>> {
        let d = self.dir_bytes(v, dir)?;
        let mut out = Vec::new();
        let mut lfn: Vec<(u8, [u16; 13])> = Vec::new();
        for e in d.chunks_exact(32) {
            if e[0] == 0 {
                break;
            }
            if e[0] == 0xE5 {
                lfn.clear();
                continue;
            }
            let attr = e[11];
            if attr == 0x0F {
                let mut part = [0u16; 13];
                let pos = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
                for (k, p) in pos.iter().enumerate() {
                    part[k] = le(e, *p, 2) as u16;
                }
                lfn.push((e[13], part));
                continue;
            }
            if attr & 0x08 != 0 {
                lfn.clear();
                continue; // volume label
            }
            // Short name, and its checksum to validate any long name before it.
            let mut sum: u8 = 0;
            for &ch in &e[0..11] {
                sum = sum.rotate_right(1).wrapping_add(ch);
            }
            let long = if !lfn.is_empty() && lfn.iter().all(|(c, _)| *c == sum) {
                let mut units: Vec<u16> = Vec::new();
                for (_, p) in lfn.iter().rev() {
                    units.extend(p.iter().copied().take_while(|&u| u != 0 && u != 0xFFFF));
                }
                Some(char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect::<String>())
            } else {
                None
            };
            lfn.clear();
            let name = long.unwrap_or_else(|| {
                let base = String::from_utf8_lossy(&e[0..8]).trim_end().to_string();
                let ext = String::from_utf8_lossy(&e[8..11]).trim_end().to_string();
                let lower = |s: String, flag: u8| if e[12] & flag != 0 { s.to_ascii_lowercase() } else { s };
                let base = lower(base, 0x08);
                let ext = lower(ext, 0x10);
                if ext.is_empty() {
                    base
                } else {
                    alloc::format!("{}.{}", base, ext)
                }
            });
            if name == "." || name == ".." {
                continue;
            }
            let cluster = le(e, 26, 2) | if self.bits == 32 { le(e, 20, 2) << 16 } else { 0 };
            let kind = if attr & 0x10 != 0 { Kind::Dir } else { Kind::File };
            out.push(Entry { name, kind, size: if kind == Kind::Dir { 0 } else { le(e, 28, 4) }, id: cluster, aux: Vec::new() });
            if out.len() > MAX_ENTRIES {
                return Err("too many entries");
            }
        }
        Ok(out)
    }

    fn read(&mut self, v: &mut dyn Volume, f: &Entry, off: u64, buf: &mut [u8]) -> R<usize> {
        if off >= f.size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(f.size - off) as usize;
        let chain = self.chain(f.id);
        let mut done = 0;
        while done < want {
            let pos = off + done as u64;
            let ci = (pos / self.cluster) as usize;
            let c = *chain.get(ci).ok_or("file is shorter than its size says")?;
            let within = pos % self.cluster;
            let n = ((self.cluster - within) as usize).min(want - done);
            v.read_at(self.cluster_off(c) + within, &mut buf[done..done + n])?;
            done += n;
        }
        let _ = self.fat_off;
        Ok(done)
    }
}
