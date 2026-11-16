//! ext2, ext3 and ext4 (Linux): extents and block maps, 64-bit layouts, inline data.

use super::vfs::*;
use alloc::string::String;
use alloc::vec::Vec;

pub struct Ext {
    block: u64,
    inode_size: u64,
    inodes_per_group: u64,
    desc_size: u64,
    desc_off: u64,
    groups: u64,
    label: String,
    version: &'static str,
}

const EXTENTS: u64 = 0x80000;
const INLINE: u64 = 0x1000_0000;

impl Ext {
    pub fn open(v: &mut dyn Volume) -> R<Ext> {
        let s = read_vec(v, 1024, 1024)?;
        let log = le(&s, 24, 4);
        if log > 6 {
            return Err("bad ext block size");
        }
        let block = 1024u64 << log;
        let blocks = le(&s, 4, 4) | if le(&s, 0x60, 4) & 0x80 != 0 { le(&s, 0x150, 4) << 32 } else { 0 };
        let bpg = le(&s, 32, 4);
        let ipg = le(&s, 40, 4);
        let first_data = le(&s, 20, 4);
        let rev = le(&s, 76, 4);
        let inode_size = if rev >= 1 { le(&s, 88, 2) } else { 128 };
        let incompat = le(&s, 0x60, 4);
        let desc_size = if incompat & 0x80 != 0 { le(&s, 0xFE, 2).max(32) } else { 32 };
        if bpg == 0 || ipg == 0 || inode_size < 128 || inode_size > block || desc_size > 1024 {
            return Err("bad ext superblock");
        }
        if first_data >= blocks {
            return Err("bad ext superblock");
        }
        let groups = (blocks - first_data).div_ceil(bpg);
        if groups == 0 || groups > 1 << 24 {
            return Err("bad ext group count");
        }
        let label = String::from_utf8_lossy(&s[120..136]).trim_end_matches('\0').into();
        let version = if incompat & 0x40 != 0 {
            "ext4"
        } else if le(&s, 0x5C, 4) & 0x4 != 0 {
            "ext3"
        } else {
            "ext2"
        };
        Ok(Ext { block, inode_size, inodes_per_group: ipg, desc_size, desc_off: (first_data + 1) * block, groups, label, version })
    }

    fn inode(&self, v: &mut dyn Volume, n: u64) -> R<Vec<u8>> {
        if n == 0 {
            return Err("bad inode number");
        }
        let g = (n - 1) / self.inodes_per_group;
        if g >= self.groups {
            return Err("inode out of range");
        }
        let d = read_vec(v, self.desc_off + g * self.desc_size, self.desc_size as usize)?;
        let table = le(&d, 8, 4) | if self.desc_size >= 64 { le(&d, 0x28, 4) << 32 } else { 0 };
        let idx = (n - 1) % self.inodes_per_group;
        let off = table.checked_mul(self.block).and_then(|t| t.checked_add(idx * self.inode_size)).ok_or("bad inode table")?;
        read_vec(v, off, self.inode_size as usize)
    }

    fn size(i: &[u8]) -> u64 {
        le(i, 4, 4) | le(i, 108, 4) << 32
    }

    /// Map a file's logical block to a physical block (0 = a hole).
    fn map(&self, v: &mut dyn Volume, i: &[u8], lblock: u64) -> R<u64> {
        let flags = le(i, 32, 4);
        if flags & EXTENTS != 0 {
            let mut node: Vec<u8> = i[40..100].to_vec();
            for _ in 0..8 {
                if le(&node, 0, 2) != 0xF30A {
                    return Err("bad extent header");
                }
                let entries = le(&node, 2, 2) as usize;
                let depth = le(&node, 6, 2);
                if 12 + entries * 12 > node.len() {
                    return Err("bad extent entry count");
                }
                if depth == 0 {
                    for k in 0..entries {
                        let e = &node[12 + 12 * k..24 + 12 * k];
                        let first = le(e, 0, 4);
                        let mut len = le(e, 4, 2);
                        let uninit = len > 32768;
                        if uninit {
                            len -= 32768;
                        }
                        if lblock >= first && lblock < first + len {
                            if uninit {
                                return Ok(0);
                            }
                            return (le(e, 6, 2) << 32 | le(e, 8, 4)).checked_add(lblock - first).ok_or("bad extent");
                        }
                    }
                    return Ok(0);
                }
                let mut child = None;
                for k in 0..entries {
                    let e = &node[12 + 12 * k..24 + 12 * k];
                    if le(e, 0, 4) <= lblock {
                        child = Some(le(e, 4, 4) | le(e, 8, 2) << 32);
                    }
                }
                let Some(c) = child else { return Ok(0) };
                node = read_vec(v, c.checked_mul(self.block).ok_or("bad extent")?, self.block as usize)?;
            }
            Err("extent tree too deep")
        } else {
            let per = self.block / 4;
            let ptr = |v: &mut dyn Volume, blk: u64, idx: u64| -> R<u64> {
                if blk == 0 {
                    return Ok(0);
                }
                let b = read_vec(v, blk.checked_mul(self.block).ok_or("bad block")? + idx * 4, 4)?;
                Ok(le(&b, 0, 4))
            };
            if lblock < 12 {
                return Ok(le(i, 40 + 4 * lblock as usize, 4));
            }
            let l = lblock - 12;
            if l < per {
                return ptr(v, le(i, 88, 4), l);
            }
            let l = l - per;
            if l < per * per {
                let mid = ptr(v, le(i, 92, 4), l / per)?;
                return ptr(v, mid, l % per);
            }
            let l = l - per * per;
            if l < per * per * per {
                let a = ptr(v, le(i, 96, 4), l / (per * per))?;
                let b = ptr(v, a, (l / per) % per)?;
                return ptr(v, b, l % per);
            }
            Err("file too large for block maps")
        }
    }

    fn read_inode_data(&self, v: &mut dyn Volume, i: &[u8], off: u64, buf: &mut [u8]) -> R<usize> {
        let size = Ext::size(i);
        if off >= size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - off) as usize;
        if le(i, 32, 4) & INLINE != 0 {
            let n = want.min(60usize.saturating_sub(off as usize));
            buf[..n].copy_from_slice(&i[40 + off as usize..40 + off as usize + n]);
            return Ok(n);
        }
        let mut done = 0;
        while done < want {
            let pos = off + done as u64;
            let lb = pos / self.block;
            let within = pos % self.block;
            let n = ((self.block - within) as usize).min(want - done);
            let pb = self.map(v, i, lb)?;
            if pb == 0 {
                buf[done..done + n].fill(0);
            } else {
                v.read_at(pb.checked_mul(self.block).ok_or("bad block")? + within, &mut buf[done..done + n])?;
            }
            done += n;
        }
        Ok(done)
    }
}

impl Fs for Ext {
    fn kind(&self) -> &'static str {
        self.version
    }
    fn label(&self) -> String {
        self.label.clone()
    }
    fn root(&self) -> Entry {
        Entry { name: String::from("/"), kind: Kind::Dir, size: 0, id: 2, aux: Vec::new() }
    }

    fn list(&mut self, v: &mut dyn Volume, dir: &Entry) -> R<Vec<Entry>> {
        let i = self.inode(v, dir.id)?;
        let size = Ext::size(&i);
        if size > 64 << 20 {
            return Err("directory too large");
        }
        let mut data = alloc::vec![0u8; size as usize];
        let n = self.read_inode_data(v, &i, 0, &mut data)?;
        data.truncate(n);
        let mut out = Vec::new();
        let mut at = 0usize;
        while at + 8 <= data.len() {
            let ino = le(&data, at, 4);
            let rec = le(&data, at + 4, 2) as usize;
            let nlen = data[at + 6] as usize;
            let ftype = data[at + 7];
            if rec < 8 || at + rec > data.len() {
                break;
            }
            if ino != 0 && nlen > 0 && at + 8 + nlen <= at + rec {
                let name = String::from_utf8_lossy(&data[at + 8..at + 8 + nlen]).into_owned();
                if name != "." && name != ".." {
                    let child = self.inode(v, ino)?;
                    let mode = le(&child, 0, 2) & 0xF000;
                    let kind = match (mode, ftype) {
                        (0x4000, _) | (_, 2) => Kind::Dir,
                        (0x8000, _) | (_, 1) => Kind::File,
                        (0xA000, _) | (_, 7) => Kind::Link,
                        _ => Kind::Other,
                    };
                    out.push(Entry { name, kind, size: if kind == Kind::Dir { 0 } else { Ext::size(&child) }, id: ino, aux: Vec::new() });
                    if out.len() > MAX_ENTRIES {
                        return Err("too many entries");
                    }
                }
            }
            at += rec;
        }
        Ok(out)
    }

    fn read(&mut self, v: &mut dyn Volume, f: &Entry, off: u64, buf: &mut [u8]) -> R<usize> {
        let i = self.inode(v, f.id)?;
        self.read_inode_data(v, &i, off, buf)
    }
}
