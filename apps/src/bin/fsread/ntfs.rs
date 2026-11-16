//! NTFS (Windows): MFT records with update-sequence fixups, attribute runlists, $I30
//! directory indexes (root and allocation), resident and non-resident data, sparse runs.

use super::vfs::*;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub struct Ntfs {
    cluster: u64,
    record: u64,
    index_record: u64,
    sector: u64,
    mft_runs: Vec<(u64, u64, u64)>, // (first vcn, clusters, lcn)
    label: String,
}

struct Attr {
    ty: u32,
    name: String,
    resident: bool,
    flags: u16,
    value: Vec<u8>,            // resident value
    runs: Vec<(u64, u64, u64)>, // (vcn, clusters, lcn; u64::MAX = sparse)
    size: u64,
    initialized: u64,
}

const DATA: u32 = 0x80;
const INDEX_ROOT: u32 = 0x90;
const INDEX_ALLOC: u32 = 0xA0;
const BITMAP: u32 = 0xB0;
const ATTR_LIST: u32 = 0x20;
const VOLUME_NAME: u32 = 0x60;

fn decode_runs(b: &[u8], mut at: usize, start_vcn: u64) -> R<Vec<(u64, u64, u64)>> {
    let mut out = Vec::new();
    let mut lcn: i64 = 0;
    let mut vcn = start_vcn;
    while at < b.len() && b[at] != 0 {
        let h = b[at];
        let ln = (h & 0xF) as usize;
        let on = (h >> 4) as usize;
        if ln == 0 || ln > 8 || on > 8 || at + 1 + ln + on > b.len() {
            return Err("bad NTFS runlist");
        }
        let len = le(b, at + 1, ln);
        if on == 0 {
            out.push((vcn, len, u64::MAX));
        } else {
            let mut d = le(b, at + 1 + ln, on) as i64;
            if on < 8 && b[at + ln + on] & 0x80 != 0 {
                d -= 1i64 << (8 * on);
            }
            lcn = lcn.checked_add(d).ok_or("bad NTFS runlist")?;
            if lcn < 0 {
                return Err("bad NTFS runlist");
            }
            out.push((vcn, len, lcn as u64));
        }
        vcn = vcn.checked_add(len).ok_or("bad NTFS runlist")?;
        at += 1 + ln + on;
        if out.len() > 100_000 {
            return Err("runlist too long");
        }
    }
    Ok(out)
}

/// Apply the update-sequence fixups that protect multi-sector records against torn writes.
fn fixup(b: &mut [u8], magic: &[u8; 4], sector: usize) -> R<()> {
    if &b[0..4] != magic {
        return Err("bad NTFS record signature");
    }
    let off = le(b, 4, 2) as usize;
    let n = le(b, 6, 2) as usize;
    if n == 0 || off + 2 * n > b.len() || (n - 1) * sector > b.len() {
        return Err("bad NTFS fixup array");
    }
    let usn = [b[off], b[off + 1]];
    for i in 1..n {
        let end = i * sector - 2;
        if b[end..end + 2] != usn {
            return Err("torn NTFS record (fixup mismatch)");
        }
        b[end] = b[off + 2 * i];
        b[end + 1] = b[off + 2 * i + 1];
    }
    Ok(())
}

impl Ntfs {
    pub fn open(v: &mut dyn Volume) -> R<Ntfs> {
        let b = read_vec(v, 0, 512)?;
        let sector = le(&b, 11, 2);
        let spc = b[13] as u64;
        if !sector.is_power_of_two() || !(256..=4096).contains(&sector) {
            return Err("bad NTFS sector size");
        }
        let spc = if spc > 0x80 { 1u64 << (256 - spc).min(31) } else { spc };
        if spc == 0 {
            return Err("bad NTFS cluster size");
        }
        let cluster = sector * spc;
        let size_of = |x: u8| -> u64 {
            let s = x as i8;
            if s < 0 {
                1u64 << ((-(s as i64)) as u32).min(31)
            } else {
                s as u64 * cluster
            }
        };
        let record = size_of(b[64]);
        let index_record = size_of(b[68]);
        if !(256..=65536).contains(&record) || !(256..=65536).contains(&index_record) {
            return Err("bad NTFS record size");
        }
        let mft = le(&b, 48, 8);
        let mut fs = Ntfs {
            cluster,
            record,
            index_record,
            sector,
            mft_runs: vec![(0, (record + cluster - 1) / cluster * 16, mft)],
            label: String::new(),
        };
        // Record 0 is $MFT itself: its $DATA says where the rest of the MFT is.
        let rec0 = fs.record(v, 0)?;
        let attrs = fs.attrs(&rec0)?;
        if let Some(a) = attrs.iter().find(|a| a.ty == DATA && a.name.is_empty() && !a.resident) {
            fs.mft_runs = a.runs.clone();
        }
        if let Ok(r3) = fs.record(v, 3) {
            if let Ok(at) = fs.attrs(&r3) {
                if let Some(a) = at.iter().find(|a| a.ty == VOLUME_NAME) {
                    fs.label = utf16le(&a.value);
                }
            }
        }
        Ok(fs)
    }

    fn vcn_to_off(runs: &[(u64, u64, u64)], cluster: u64, byte: u64) -> Option<u64> {
        let vcn = byte / cluster;
        for &(start, len, lcn) in runs {
            if vcn >= start && vcn - start < len {
                if lcn == u64::MAX {
                    return Some(u64::MAX);
                }
                let off = lcn.checked_add(vcn - start)?.checked_mul(cluster)?.checked_add(byte % cluster)?;
                return if off == u64::MAX { None } else { Some(off) };
            }
        }
        None
    }

    fn record(&self, v: &mut dyn Volume, n: u64) -> R<Vec<u8>> {
        let mut out = vec![0u8; self.record as usize];
        let mut done = 0u64;
        while done < self.record {
            let byte = n.checked_mul(self.record).ok_or("bad record")? + done;
            let off = Ntfs::vcn_to_off(&self.mft_runs, self.cluster, byte).ok_or("MFT record outside the MFT")?;
            if off == u64::MAX {
                return Err("MFT record in a sparse run");
            }
            let n = (self.cluster - byte % self.cluster).min(self.record - done);
            v.read_at(off, &mut out[done as usize..(done + n) as usize])?;
            done += n;
        }
        fixup(&mut out, b"FILE", self.sector as usize)?;
        if le(&out, 22, 2) & 1 == 0 {
            return Err("MFT record not in use");
        }
        Ok(out)
    }

    fn attrs(&self, r: &[u8]) -> R<Vec<Attr>> {
        let mut out = Vec::new();
        let mut at = le(r, 20, 2) as usize;
        let used = (le(r, 24, 4) as usize).min(r.len());
        for _ in 0..256 {
            if at + 16 > used {
                break;
            }
            let ty = le(r, at, 4) as u32;
            if ty == 0xFFFF_FFFF {
                break;
            }
            let len = le(r, at + 4, 4) as usize;
            if len < 16 || at + len > used {
                return Err("bad NTFS attribute length");
            }
            let a = &r[at..at + len];
            let nonres = a[8] != 0;
            let nlen = a[9] as usize;
            let noff = le(a, 10, 2) as usize;
            if noff + 2 * nlen > len {
                return Err("bad NTFS attribute name");
            }
            let name = utf16le(&a[noff..noff + 2 * nlen]);
            let flags = le(a, 12, 2) as u16;
            if nonres {
                if len < 64 {
                    return Err("bad NTFS attribute");
                }
                let runs = decode_runs(a, le(a, 32, 2) as usize, le(a, 16, 8))?;
                out.push(Attr { ty, name, resident: false, flags, value: Vec::new(), runs, size: le(a, 48, 8), initialized: le(a, 56, 8) });
            } else {
                let vl = le(a, 16, 4) as usize;
                let vo = le(a, 20, 2) as usize;
                if vo + vl > len {
                    return Err("bad NTFS resident value");
                }
                out.push(Attr { ty, name, resident: true, flags, value: a[vo..vo + vl].to_vec(), runs: Vec::new(), size: vl as u64, initialized: vl as u64 });
            }
            at += len;
        }
        Ok(out)
    }

    fn read_attr(&self, v: &mut dyn Volume, a: &Attr, off: u64, buf: &mut [u8]) -> R<usize> {
        if off >= a.size {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(a.size - off) as usize;
        if a.resident {
            buf[..want].copy_from_slice(&a.value[off as usize..off as usize + want]);
            return Ok(want);
        }
        if a.flags & 0x0001 != 0 {
            return Err("NTFS-compressed files are not supported yet");
        }
        if a.flags & 0x4000 != 0 {
            return Err("this file is encrypted (EFS)");
        }
        let mut done = 0usize;
        while done < want {
            let pos = off + done as u64;
            let n = ((self.cluster - pos % self.cluster) as usize).min(want - done);
            if pos >= a.initialized {
                buf[done..done + n].fill(0);
            } else {
                match Ntfs::vcn_to_off(&a.runs, self.cluster, pos) {
                    Some(u64::MAX) => buf[done..done + n].fill(0),
                    Some(o) => v.read_at(o, &mut buf[done..done + n])?,
                    None => return Err("file data outside its runlist"),
                }
                let init_left = (a.initialized - pos) as usize;
                if init_left < n {
                    buf[done + init_left..done + n].fill(0);
                }
            }
            done += n;
        }
        Ok(done)
    }

    fn entry_for(&self, v: &mut dyn Volume, n: u64, name: String) -> R<Entry> {
        let r = self.record(v, n)?;
        let dir = le(&r, 22, 2) & 2 != 0;
        let attrs = self.attrs(&r)?;
        let size = attrs.iter().find(|a| a.ty == DATA && a.name.is_empty()).map(|a| a.size).unwrap_or(0);
        let reparse = attrs.iter().any(|a| a.ty == 0xC0);
        let kind = if dir {
            Kind::Dir
        } else if reparse && attrs.iter().all(|a| a.ty != DATA) {
            Kind::Link
        } else {
            Kind::File
        };
        Ok(Entry { name, kind, size: if dir { 0 } else { size }, id: n, aux: Vec::new() })
    }

    /// Index entries in one node (root or INDX); `node` starts at the index node header.
    fn index_entries(node: &[u8], out: &mut BTreeMap<u64, (u8, String)>) -> R<()> {
        let first = le(node, 0, 4) as usize;
        let total = (le(node, 4, 4) as usize).min(node.len());
        let mut at = first;
        for _ in 0..4096 {
            if at + 16 > total {
                break;
            }
            let elen = le(node, at + 8, 2) as usize;
            let klen = le(node, at + 10, 2) as usize;
            let flags = le(node, at + 12, 2);
            if elen < 16 || at + elen > total {
                return Err("bad NTFS index entry");
            }
            if flags & 2 != 0 {
                break;
            }
            if klen >= 66 && at + 16 + klen <= total {
                let k = &node[at + 16..at + 16 + klen];
                let nl = k[64] as usize;
                let ns = k[65];
                if 66 + 2 * nl <= k.len() && ns != 2 {
                    let rec = le(node, at, 6);
                    let name = utf16le(&k[66..66 + 2 * nl]);
                    // Prefer the Win32 (long) name over a DOS 8.3 alias for the same record.
                    let better = match out.get(&rec) {
                        None => true,
                        Some((old_ns, _)) => *old_ns == 3 && ns != 3 || *old_ns == 2,
                    };
                    if better {
                        out.insert(rec, (ns, name));
                    }
                }
            }
            at += elen;
        }
        Ok(())
    }
}

impl Fs for Ntfs {
    fn kind(&self) -> &'static str {
        "NTFS"
    }
    fn label(&self) -> String {
        self.label.clone()
    }
    fn root(&self) -> Entry {
        Entry { name: String::from("/"), kind: Kind::Dir, size: 0, id: 5, aux: Vec::new() }
    }

    fn list(&mut self, v: &mut dyn Volume, dir: &Entry) -> R<Vec<Entry>> {
        let r = self.record(v, dir.id)?;
        let attrs = self.attrs(&r)?;
        if attrs.iter().any(|a| a.ty == ATTR_LIST) && !attrs.iter().any(|a| a.ty == INDEX_ROOT) {
            return Err("very large NTFS folders (attribute lists) are not supported yet");
        }
        let mut found = BTreeMap::new();
        let root = attrs.iter().find(|a| a.ty == INDEX_ROOT && a.name == "$I30").ok_or("not an NTFS folder")?;
        if root.value.len() < 32 {
            return Err("bad NTFS index root");
        }
        Ntfs::index_entries(&root.value[16..], &mut found)?;
        if let Some(alloc) = attrs.iter().find(|a| a.ty == INDEX_ALLOC && a.name == "$I30") {
            let bitmap = match attrs.iter().find(|a| a.ty == BITMAP && a.name == "$I30") {
                Some(b) if b.resident => b.value.clone(),
                Some(b) => {
                    let mut x = vec![0u8; (b.size as usize).min(1 << 20)];
                    let n = self.read_attr(v, b, 0, &mut x)?;
                    x.truncate(n);
                    x
                }
                None => Vec::new(),
            };
            let count = (alloc.size / self.index_record).min(1 << 16);
            for i in 0..count {
                if bitmap.get((i / 8) as usize).map(|b| b >> (i % 8) & 1 == 0).unwrap_or(true) {
                    continue;
                }
                let mut node = vec![0u8; self.index_record as usize];
                if self.read_attr(v, alloc, i * self.index_record, &mut node)? != node.len() {
                    continue;
                }
                if fixup(&mut node, b"INDX", self.sector as usize).is_err() {
                    continue;
                }
                Ntfs::index_entries(&node[24..], &mut found)?;
            }
        }
        let mut out = Vec::new();
        for (rec, (_, name)) in found {
            if rec == dir.id || name == "." || name == ".." || (rec < 24 && name.starts_with('$')) {
                continue;
            }
            if let Ok(e) = self.entry_for(v, rec, name) {
                out.push(e);
            }
            if out.len() > MAX_ENTRIES {
                return Err("too many entries");
            }
        }
        Ok(out)
    }

    fn read(&mut self, v: &mut dyn Volume, f: &Entry, off: u64, buf: &mut [u8]) -> R<usize> {
        let r = self.record(v, f.id)?;
        let attrs = self.attrs(&r)?;
        let a = attrs.iter().find(|a| a.ty == DATA && a.name.is_empty()).ok_or("file has no data")?;
        self.read_attr(v, a, off, buf)
    }
}
