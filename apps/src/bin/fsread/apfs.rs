//! APFS (macOS since 2017, iOS): container checkpoints with Fletcher-64 checksums, object
//! maps, the file-system B-tree, directory records (plain and hashed), inodes and extents.
//! Unencrypted volumes only; the first volume in the container.

use super::vfs::*;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub struct Apfs {
    block: u64,
    xid: u64,
    vol_omap_tree: u64,
    root_tree: u64,
    hashed: bool,
    label: String,
}

const T_INODE: u64 = 3;
const T_EXTENT: u64 = 8;
const T_DREC: u64 = 9;

pub fn fletcher64(b: &[u8]) -> u64 {
    let m = 0xFFFF_FFFFu64;
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in b[8..].chunks_exact(4) {
        s1 = (s1 + u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as u64) % m;
        s2 = (s2 + s1) % m;
    }
    let c1 = m - ((s1 + s2) % m);
    let c2 = m - ((s1 + c1) % m);
    (c2 << 32) | c1
}

fn valid(b: &[u8]) -> bool {
    b.len() >= 64 && fletcher64(b) == le(b, 0, 8)
}

impl Apfs {
    fn block(&self, v: &mut dyn Volume, n: u64) -> R<Vec<u8>> {
        let off = n.checked_mul(self.block).ok_or("bad block")?;
        let b = read_vec(v, off, self.block as usize)?;
        if !valid(&b) {
            return Err("APFS object checksum mismatch");
        }
        Ok(b)
    }

    pub fn open(v: &mut dyn Volume) -> R<Apfs> {
        let b0 = read_vec(v, 0, 4096)?;
        let block = le(&b0, 36, 4);
        if !block.is_power_of_two() || !(4096..=65536).contains(&block) {
            return Err("bad APFS block size");
        }
        let mut fs = Apfs { block, xid: 0, vol_omap_tree: 0, root_tree: 0, hashed: false, label: String::new() };
        let mut sb = fs.block(v, 0)?;
        // Find the newest valid superblock in the checkpoint descriptor area.
        let desc_blocks = le(&sb, 104, 4);
        let desc_base = le(&sb, 112, 8);
        if desc_blocks & 0x8000_0000 == 0 && desc_blocks <= 4096 {
            for i in 0..desc_blocks {
                if let Ok(c) = fs.block(v, desc_base + i) {
                    if le(&c, 24, 4) & 0xFFFF == 1 && &c[32..36] == b"NXSB" && le(&c, 16, 8) > le(&sb, 16, 8) {
                        sb = c;
                    }
                }
            }
        }
        fs.xid = le(&sb, 16, 8);
        let omap = fs.block(v, le(&sb, 160, 8))?;
        let nx_tree = le(&omap, 48, 8);
        let vol_oid = le(&sb, 184, 8);
        if vol_oid == 0 {
            return Err("APFS container has no volumes");
        }
        let vol_paddr = fs.omap_lookup(v, nx_tree, vol_oid)?;
        let vsb = fs.block(v, vol_paddr)?;
        if &vsb[32..36] != b"APSB" {
            return Err("bad APFS volume superblock");
        }
        if le(&vsb, 264, 8) & 1 == 0 {
            return Err("this APFS volume is encrypted (FileVault)");
        }
        let incompat = le(&vsb, 56, 8);
        fs.hashed = incompat & 0x9 != 0; // case-insensitive or normalization-insensitive
        let vomap = fs.block(v, le(&vsb, 128, 8))?;
        fs.vol_omap_tree = le(&vomap, 48, 8);
        fs.root_tree = fs.omap_lookup(v, fs.vol_omap_tree, le(&vsb, 136, 8))?;
        let name = &vsb[704..960];
        let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        fs.label = String::from_utf8_lossy(&name[..end]).into_owned();
        Ok(fs)
    }

    /// (toc entries as (key off, key len, val off, val len)), key area start, value area end.
    fn node_layout(&self, n: &[u8]) -> R<(Vec<(usize, usize, usize, usize)>, usize, usize, bool, u16)> {
        let flags = le(n, 32, 2) as u16;
        let level = le(n, 34, 2) as u16;
        let nkeys = le(n, 36, 4) as usize;
        let toff = le(n, 40, 2) as usize;
        let tlen = le(n, 42, 2) as usize;
        let toc = 56 + toff;
        let kstart = toc + tlen;
        let vend = if flags & 1 != 0 { n.len() - 40 } else { n.len() };
        let fixed = flags & 4 != 0;
        if kstart > vend || nkeys > 10_000 {
            return Err("bad APFS node");
        }
        let mut out = Vec::new();
        for i in 0..nkeys {
            let e = if fixed {
                let at = toc + 4 * i;
                if at + 4 > kstart {
                    return Err("bad APFS table of contents");
                }
                let (k, val) = (le(n, at, 2) as usize, le(n, at + 2, 2) as usize);
                (k, 16, val, if level == 0 { 16 } else { 8 })
            } else {
                let at = toc + 8 * i;
                if at + 8 > kstart {
                    return Err("bad APFS table of contents");
                }
                (le(n, at, 2) as usize, le(n, at + 2, 2) as usize, le(n, at + 4, 2) as usize, le(n, at + 6, 2) as usize)
            };
            if kstart + e.0 + e.1 > vend || e.2 > vend || e.2 < e.3 || vend - e.2 < kstart {
                return Err("bad APFS key or value location");
            }
            out.push(e);
        }
        Ok((out, kstart, vend, level == 0, level))
    }

    /// Object map lookup: the newest mapping of `oid` not newer than our transaction.
    fn omap_lookup(&self, v: &mut dyn Volume, tree: u64, oid: u64) -> R<u64> {
        let mut n = tree;
        for _ in 0..16 {
            let node = self.block(v, n)?;
            let (toc, ks, ve, leaf, _) = self.node_layout(&node)?;
            let mut best: Option<usize> = None;
            for (i, e) in toc.iter().enumerate() {
                let k = &node[ks + e.0..ks + e.0 + e.1];
                let (koid, kxid) = (le(k, 0, 8), le(k, 8, 8));
                if (koid, kxid) <= (oid, self.xid) {
                    best = Some(i);
                }
            }
            let i = best.ok_or("object not found in APFS object map")?;
            let e = toc[i];
            let val = &node[ve - e.2..ve - e.2 + e.3];
            if leaf {
                let k = &node[ks + e.0..ks + e.0 + 16];
                if le(k, 0, 8) != oid {
                    return Err("object not found in APFS object map");
                }
                return Ok(le(val, 8, 8));
            }
            n = le(val, 0, 8);
        }
        Err("APFS object map too deep")
    }

    /// All file-system records whose (object id, type) equals the target.
    fn scan(&self, v: &mut dyn Volume, oid: u64, ty: u64, out: &mut Vec<(Vec<u8>, Vec<u8>)>) -> R<()> {
        self.scan_node(v, self.root_tree, oid, ty, out, 0)
    }

    fn scan_node(&self, v: &mut dyn Volume, n: u64, oid: u64, ty: u64, out: &mut Vec<(Vec<u8>, Vec<u8>)>, depth: usize) -> R<()> {
        if depth > 12 {
            return Err("APFS tree too deep");
        }
        let node = self.block(v, n)?;
        let (toc, ks, ve, leaf, _) = self.node_layout(&node)?;
        let key_of = |e: &(usize, usize, usize, usize)| {
            let h = le(&node, ks + e.0, 8);
            (h & 0x0FFF_FFFF_FFFF_FFFF, h >> 60)
        };
        let target = (oid, ty);
        for (i, e) in toc.iter().enumerate() {
            let k = key_of(e);
            if leaf {
                if k == target {
                    out.push((node[ks + e.0..ks + e.0 + e.1].to_vec(), node[ve - e.2..ve - e.2 + e.3].to_vec()));
                    if out.len() > MAX_ENTRIES {
                        return Err("too many entries");
                    }
                }
                continue;
            }
            let next = toc.get(i + 1).map(key_of);
            if k <= target && next.map_or(true, |nk| nk >= target) {
                let child_v = le(&node, ve - e.2, 8);
                let child = self.omap_lookup(v, self.vol_omap_tree, child_v)?;
                self.scan_node(v, child, oid, ty, out, depth + 1)?;
            }
        }
        Ok(())
    }

    /// (mode, size, dstream id, compressed)
    fn inode(&self, v: &mut dyn Volume, id: u64) -> R<(u16, u64, u64, bool)> {
        let mut r = Vec::new();
        self.scan(v, id, T_INODE, &mut r)?;
        let (_, val) = r.first().ok_or("APFS inode not found")?;
        if val.len() < 92 {
            return Err("bad APFS inode");
        }
        let private = le(val, 8, 8);
        let bsd_flags = le(val, 68, 4);
        let mode = le(val, 80, 2) as u16;
        let mut size = 0;
        // Extended fields: find the data stream (type 8).
        if val.len() >= 96 {
            let num = le(val, 92, 2) as usize;
            let hdr = 96;
            let mut data = hdr + 4 * num;
            for i in 0..num.min(64) {
                let (t, sz) = (val.get(hdr + 4 * i).copied().unwrap_or(0), le(val, hdr + 4 * i + 2, 2) as usize);
                if t == 8 && data + 8 <= val.len() {
                    size = le(val, data, 8);
                }
                data += (sz + 7) & !7;
            }
        }
        Ok((mode, size, private, bsd_flags & 0x20 != 0))
    }
}

impl Fs for Apfs {
    fn kind(&self) -> &'static str {
        "APFS"
    }
    fn label(&self) -> String {
        self.label.clone()
    }
    fn root(&self) -> Entry {
        Entry { name: String::from("/"), kind: Kind::Dir, size: 0, id: 2, aux: Vec::new() }
    }

    fn list(&mut self, v: &mut dyn Volume, dir: &Entry) -> R<Vec<Entry>> {
        let mut recs = Vec::new();
        self.scan(v, dir.id, T_DREC, &mut recs)?;
        let mut out = Vec::new();
        for (k, val) in recs {
            let (nlen, nat) = if self.hashed { ((le(&k, 8, 4) & 0x3FF) as usize, 12) } else { (le(&k, 8, 2) as usize, 10) };
            if nat + nlen > k.len() || val.len() < 18 {
                continue;
            }
            let raw = &k[nat..nat + nlen];
            let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
            let name = String::from_utf8_lossy(raw).into_owned();
            let id = le(&val, 0, 8);
            let dtype = le(&val, 16, 2) & 0xF;
            let kind = match dtype {
                4 => Kind::Dir,
                8 => Kind::File,
                10 => Kind::Link,
                _ => Kind::Other,
            };
            let (size, aux) = if kind == Kind::Dir {
                (0, Vec::new())
            } else {
                match self.inode(v, id) {
                    Ok((_, size, stream, compressed)) => (size, vec![stream, compressed as u64]),
                    Err(_) => continue,
                }
            };
            out.push(Entry { name, kind, size, id, aux });
        }
        Ok(out)
    }

    fn read(&mut self, v: &mut dyn Volume, f: &Entry, off: u64, buf: &mut [u8]) -> R<usize> {
        if f.aux.len() < 2 {
            return Err("not a file");
        }
        if f.aux[1] != 0 {
            return Err("this file is stored compressed by macOS (not supported yet)");
        }
        if off >= f.size {
            return Ok(0);
        }
        let mut ex = Vec::new();
        self.scan(v, f.aux[0], T_EXTENT, &mut ex)?;
        let mut extents: Vec<(u64, u64, u64)> = ex
            .iter()
            .filter(|(k, val)| k.len() >= 16 && val.len() >= 16)
            .map(|(k, val)| (le(k, 8, 8), le(val, 0, 8) & 0x00FF_FFFF_FFFF_FFFF, le(val, 8, 8)))
            .collect();
        extents.sort();
        let want = (buf.len() as u64).min(f.size - off) as usize;
        let mut done = 0;
        while done < want {
            let pos = off + done as u64;
            let e = extents.iter().find(|e| pos >= e.0 && pos < e.0 + e.1);
            let within = pos % self.block;
            let mut n = ((self.block - within) as usize).min(want - done);
            match e {
                None => buf[done..done + n].fill(0),
                Some(&(start, len, phys)) => {
                    n = n.min((start + len - pos) as usize);
                    if phys == 0 {
                        buf[done..done + n].fill(0);
                    } else {
                        v.read_at(phys * self.block + (pos - start), &mut buf[done..done + n])?;
                    }
                }
            }
            done += n;
        }
        Ok(done)
    }
}
