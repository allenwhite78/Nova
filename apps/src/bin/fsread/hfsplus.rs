//! HFS+ and HFSX (macOS before 2017, many external Mac drives): the catalog B-tree,
//! big-endian throughout, data forks with up to eight extents plus the overflow file.

use super::vfs::*;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

#[derive(Clone)]
struct Fork {
    size: u64,
    extents: Vec<(u64, u64)>, // (start block, blocks)
    total_blocks: u64,
}

pub struct HfsPlus {
    block: u64,
    catalog: Fork,
    overflow: Fork,
    node: u64,
    root_node: u64,
    ov_node: u64,
    ov_root: u64,
    hfsx: bool,
}

fn fork(b: &[u8]) -> Fork {
    let mut ex = Vec::new();
    for i in 0..8 {
        let s = be(b, 16 + 8 * i, 4);
        let n = be(b, 20 + 8 * i, 4);
        if n != 0 {
            ex.push((s, n));
        }
    }
    Fork { size: be(b, 0, 8), extents: ex, total_blocks: be(b, 12, 4) }
}

const CNID_CATALOG: u32 = 4;

impl HfsPlus {
    pub fn open(v: &mut dyn Volume) -> R<HfsPlus> {
        let h = read_vec(v, 1024, 512)?;
        let block = be(&h, 40, 4);
        if !block.is_power_of_two() || !(512..=1 << 20).contains(&block) {
            return Err("bad HFS+ block size");
        }
        let mut fs = HfsPlus {
            block,
            catalog: fork(&h[0x110..0x160]),
            overflow: fork(&h[0xC0..0x110]),
            node: 0,
            root_node: 0,
            ov_node: 0,
            ov_root: 0,
            hfsx: &h[0..2] == b"HX",
        };
        let (n, r) = fs.header(v, &fs.overflow.clone(), 512)?;
        fs.ov_node = n;
        fs.ov_root = r;
        // The catalog itself may be fragmented beyond 8 extents.
        let cat = fs.catalog.clone();
        fs.catalog = fs.full_fork(v, CNID_CATALOG, 0, &cat)?;
        let (n, r) = fs.header(v, &fs.catalog.clone(), 512)?;
        fs.node = n;
        fs.root_node = r;
        Ok(fs)
    }

    fn header(&self, v: &mut dyn Volume, f: &Fork, min: u64) -> R<(u64, u64)> {
        if f.extents.is_empty() {
            return Ok((min, 0));
        }
        let mut hdr = vec![0u8; 512];
        self.read_fork(v, f, 0, &mut hdr)?;
        let node = be(&hdr, 14 + 18, 2);
        if !node.is_power_of_two() || !(512..=32768).contains(&node) {
            return Err("bad HFS+ B-tree node size");
        }
        Ok((node, be(&hdr, 14 + 2, 4)))
    }

    fn read_fork(&self, v: &mut dyn Volume, f: &Fork, off: u64, buf: &mut [u8]) -> R<usize> {
        if off >= f.size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(f.size - off) as usize;
        let mut done = 0;
        while done < want {
            let pos = off + done as u64;
            let mut fb = pos / self.block;
            let mut phys = None;
            for &(s, n) in &f.extents {
                if fb < n {
                    phys = Some(s + fb);
                    break;
                }
                fb -= n;
            }
            let p = phys.ok_or("file data beyond its extents")?;
            let within = pos % self.block;
            let n = ((self.block - within) as usize).min(want - done);
            v.read_at(p * self.block + within, &mut buf[done..done + n])?;
            done += n;
        }
        Ok(done)
    }

    fn read_node(&self, v: &mut dyn Volume, f: &Fork, size: u64, n: u64) -> R<Vec<u8>> {
        let mut b = vec![0u8; size as usize];
        let off = n.checked_mul(size).ok_or("bad node")?;
        if self.read_fork(v, f, off, &mut b)? != b.len() {
            return Err("B-tree node outside the file");
        }
        Ok(b)
    }

    /// Records in a node: (start, end) of each.
    fn records(node: &[u8]) -> R<Vec<(usize, usize)>> {
        let n = be(node, 10, 2) as usize;
        let len = node.len();
        if 14 + 2 * (n + 1) > len {
            return Err("bad HFS+ node record count");
        }
        let mut out = Vec::new();
        for i in 0..n {
            let s = be(node, len - 2 * (i + 1), 2) as usize;
            let e = be(node, len - 2 * (i + 2), 2) as usize;
            if s < 14 || e > len || s >= e {
                return Err("bad HFS+ record offset");
            }
            out.push((s, e));
        }
        Ok(out)
    }

    /// Complete a fork's extent list from the extents-overflow B-tree.
    fn full_fork(&self, v: &mut dyn Volume, cnid: u32, ftype: u8, f: &Fork) -> R<Fork> {
        let have: u64 = f.extents.iter().map(|e| e.1).sum();
        if have >= f.total_blocks || self.ov_root == 0 {
            return Ok(f.clone());
        }
        let mut out = f.clone();
        let ov = self.overflow.clone();
        // Walk from the root down to the leaves, then along the leaf chain.
        let mut n = self.ov_root;
        for _ in 0..16 {
            let node = self.read_node(v, &ov, self.ov_node, n)?;
            let kind = node[8] as i8;
            let recs = HfsPlus::records(&node)?;
            if kind == -1 {
                let mut cur = node;
                for _ in 0..100_000 {
                    for (s, e) in HfsPlus::records(&cur)? {
                        let r = &cur[s..e];
                        // key: len 2, forkType 1, pad 1, fileID 4, startBlock 4; then 8 extents
                        if r.len() < 12 + 64 {
                            continue;
                        }
                        if r[2] == ftype && be(r, 4, 4) as u32 == cnid && be(r, 8, 4) == out.extents.iter().map(|e| e.1).sum::<u64>() {
                            for i in 0..8 {
                                let (s, c) = (be(r, 12 + 8 * i, 4), be(r, 16 + 8 * i, 4));
                                if c != 0 {
                                    out.extents.push((s, c));
                                }
                            }
                        }
                    }
                    if out.extents.iter().map(|e| e.1).sum::<u64>() >= f.total_blocks {
                        return Ok(out);
                    }
                    let next = be(&cur, 0, 4);
                    if next == 0 {
                        break;
                    }
                    cur = self.read_node(v, &ov, self.ov_node, next)?;
                }
                return Err("HFS+ extents overflow is incomplete");
            }
            // Index node: follow the last key <= (ftype, cnid, 0).
            let mut child = None;
            for (s, e) in recs {
                let r = &node[s..e];
                if r.len() < 16 {
                    continue;
                }
                let klen = be(r, 0, 2) as usize;
                let key = (r[2], be(r, 4, 4) as u32);
                if key <= (ftype, cnid) || child.is_none() {
                    child = Some(be(r, 2 + klen, 4));
                }
            }
            n = child.ok_or("empty HFS+ index node")?;
        }
        Err("HFS+ B-tree too deep")
    }
}

impl Fs for HfsPlus {
    fn kind(&self) -> &'static str {
        if self.hfsx {
            "HFSX"
        } else {
            "HFS+"
        }
    }
    fn label(&self) -> String {
        String::new()
    }
    fn root(&self) -> Entry {
        Entry { name: String::from("/"), kind: Kind::Dir, size: 0, id: 2, aux: Vec::new() }
    }

    fn list(&mut self, v: &mut dyn Volume, dir: &Entry) -> R<Vec<Entry>> {
        let pid = dir.id as u32;
        let cat = self.catalog.clone();
        let mut n = self.root_node;
        // Descend to the first leaf that can hold keys with this parent.
        for _ in 0..16 {
            let node = self.read_node(v, &cat, self.node, n)?;
            if node[8] as i8 == -1 {
                break;
            }
            if node[8] as i8 != 0 {
                return Err("bad HFS+ catalog node");
            }
            let mut child = None;
            for (s, e) in HfsPlus::records(&node)? {
                let r = &node[s..e];
                let klen = be(r, 0, 2) as usize;
                if klen < 6 || 2 + klen + 4 > r.len() {
                    return Err("bad HFS+ index record");
                }
                if (be(r, 2, 4) as u32) < pid || child.is_none() {
                    child = Some(be(r, 2 + klen, 4));
                }
            }
            n = child.ok_or("empty HFS+ index node")?;
        }
        let mut out = Vec::new();
        let mut node = self.read_node(v, &cat, self.node, n)?;
        for _ in 0..1_000_000 {
            let mut past = false;
            for (s, e) in HfsPlus::records(&node)? {
                let r = &node[s..e];
                let klen = be(r, 0, 2) as usize;
                if klen < 6 || 2 + klen > r.len() {
                    return Err("bad HFS+ catalog key");
                }
                let parent = be(r, 2, 4) as u32;
                if parent > pid {
                    past = true;
                    break;
                }
                if parent != pid {
                    continue;
                }
                let nl = be(r, 6, 2) as usize;
                if 8 + 2 * nl > 2 + klen {
                    return Err("bad HFS+ name length");
                }
                let raw = &r[8..8 + 2 * nl];
                let d = &r[2 + klen..];
                let ty = be(d, 0, 2);
                if raw.len() >= 2 && raw[0] == 0 && raw[1] == 0 {
                    continue; // hidden metadata folders ("\0\0\0\0HFS+ Private Data")
                }
                let name = utf16be(raw);
                // macOS's own hidden metadata (hard-link store, journal) at the root.
                if pid == 2 && (name.starts_with(".HFS+ Private Directory Data") || name == ".journal" || name == ".journal_info_block") {
                    continue;
                }
                match ty {
                    1 if d.len() >= 12 => out.push(Entry { name, kind: Kind::Dir, size: 0, id: be(d, 8, 4), aux: Vec::new() }),
                    2 if d.len() >= 248 => {
                        let f = fork(&d[88..168]);
                        let mode = be(d, 32 + 10, 2) & 0xF000;
                        let kind = if mode == 0xA000 { Kind::Link } else { Kind::File };
                        let mut aux = vec![f.size, f.total_blocks];
                        for (s, c) in &f.extents {
                            aux.push(*s);
                            aux.push(*c);
                        }
                        // ownerFlags UF_COMPRESSED: the data lives in a decmpfs attribute.
                        if d[32 + 9] & 0x20 != 0 {
                            aux[0] = u64::MAX;
                        }
                        out.push(Entry { name, kind, size: f.size, id: be(d, 8, 4), aux });
                    }
                    _ => {}
                }
                if out.len() > MAX_ENTRIES {
                    return Err("too many entries");
                }
            }
            let next = be(&node, 0, 4);
            if past || next == 0 {
                break;
            }
            node = self.read_node(v, &cat, self.node, next)?;
        }
        Ok(out)
    }

    fn read(&mut self, v: &mut dyn Volume, f: &Entry, off: u64, buf: &mut [u8]) -> R<usize> {
        if f.aux.len() < 2 {
            return Err("not a file");
        }
        if f.aux[0] == u64::MAX {
            return Err("this file is stored compressed by macOS (not supported yet)");
        }
        let mut fk = Fork { size: f.aux[0], total_blocks: f.aux[1], extents: Vec::new() };
        for p in f.aux[2..].chunks_exact(2) {
            fk.extents.push((p[0], p[1]));
        }
        let fk = self.full_fork(v, f.id as u32, 0, &fk)?;
        self.read_fork(v, &fk, off, buf)
    }
}
