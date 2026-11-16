//! exFAT (USB sticks and SD cards above 32 GB, cameras): entry sets with checksums,
//! contiguous ("no FAT chain") and chained files, valid-data length.

use super::vfs::*;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub struct ExFat {
    fat: Vec<u8>,
    heap: u64,
    cluster: u64,
    clusters: u64,
    root: u64,
    label: String,
}

impl ExFat {
    pub fn open(v: &mut dyn Volume) -> R<ExFat> {
        let b = read_vec(v, 0, 512)?;
        let bps_shift = b[108] as u64;
        let spc_shift = b[109] as u64;
        if !(9..=12).contains(&bps_shift) || bps_shift + spc_shift > 25 {
            return Err("bad exFAT geometry");
        }
        let sector = 1u64 << bps_shift;
        let fat_off = le(&b, 80, 4) * sector;
        let fat_len = le(&b, 84, 4) * sector;
        let heap = le(&b, 88, 4) * sector;
        let clusters = le(&b, 92, 4);
        let root = le(&b, 96, 4);
        if fat_len > 64 << 20 || clusters < 1 || root < 2 || root >= clusters + 2 {
            return Err("bad exFAT layout");
        }
        let fat = read_vec(v, fat_off, fat_len as usize)?;
        let mut fs = ExFat { fat, heap, cluster: sector << spc_shift, clusters, root, label: String::new() };
        let r = fs.root();
        if let Ok(d) = fs.dir_bytes(v, &r) {
            for e in d.chunks_exact(32) {
                if e[0] == 0 {
                    break;
                }
                if e[0] == 0x83 {
                    let n = (e[1] as usize).min(11);
                    fs.label = utf16le(&e[2..2 + 2 * n]);
                }
            }
        }
        Ok(fs)
    }

    fn clusters_of(&self, first: u64, contiguous: bool, bytes: u64) -> R<Vec<u64>> {
        let need = bytes.div_ceil(self.cluster);
        if need > self.clusters {
            return Err("file larger than the volume");
        }
        let mut out = Vec::new();
        if first == 0 {
            return Ok(out);
        }
        if contiguous {
            if first < 2 || first.checked_add(need).map_or(true, |e| e > self.clusters + 2) {
                return Err("file outside the cluster heap");
            }
            return Ok((first..first + need).collect());
        }
        let mut c = first;
        while out.len() < need as usize {
            if c < 2 || c >= self.clusters + 2 {
                return Err("broken exFAT cluster chain");
            }
            out.push(c);
            c = le(&self.fat, (c * 4) as usize, 4);
        }
        Ok(out)
    }

    fn off(&self, c: u64) -> u64 {
        self.heap + (c - 2) * self.cluster
    }

    fn dir_bytes(&self, v: &mut dyn Volume, d: &Entry) -> R<Vec<u8>> {
        let (contig, len) = if d.id == self.root && d.aux.is_empty() {
            // The root has no stream entry: follow its chain to the end.
            let mut n = 0u64;
            let mut c = self.root;
            while c >= 2 && c < self.clusters + 2 && n < 4096 {
                n += 1;
                c = le(&self.fat, (c * 4) as usize, 4);
            }
            (false, n * self.cluster)
        } else {
            (d.aux.first().copied().unwrap_or(0) != 0, d.aux.get(2).copied().unwrap_or(0))
        };
        if len > 32 << 20 {
            return Err("directory too large");
        }
        let mut out = Vec::new();
        for c in self.clusters_of(d.id, contig, len)? {
            out.extend_from_slice(&read_vec(v, self.off(c), self.cluster as usize)?);
        }
        out.truncate(len as usize);
        Ok(out)
    }
}

impl Fs for ExFat {
    fn kind(&self) -> &'static str {
        "exFAT"
    }
    fn label(&self) -> String {
        self.label.clone()
    }
    fn root(&self) -> Entry {
        Entry { name: String::from("/"), kind: Kind::Dir, size: 0, id: self.root, aux: Vec::new() }
    }

    fn list(&mut self, v: &mut dyn Volume, dir: &Entry) -> R<Vec<Entry>> {
        let d = self.dir_bytes(v, dir)?;
        let n = d.len() / 32;
        let mut out = Vec::new();
        let mut i = 0;
        while i < n {
            let e = &d[32 * i..32 * i + 32];
            if e[0] == 0 {
                break;
            }
            if e[0] != 0x85 {
                i += 1;
                continue;
            }
            let secondary = e[1] as usize;
            if secondary < 2 || i + secondary >= n {
                i += 1;
                continue;
            }
            let set = &d[32 * i..32 * (i + 1 + secondary)];
            // The set checksum covers every byte except the checksum field itself.
            let mut sum: u16 = 0;
            for (k, &byte) in set.iter().enumerate() {
                if k == 2 || k == 3 {
                    continue;
                }
                sum = sum.rotate_right(1).wrapping_add(byte as u16);
            }
            let stream = &set[32..64];
            if sum != le(e, 2, 2) as u16 || stream[0] != 0xC0 {
                i += 1;
                continue;
            }
            let attrs = le(e, 4, 2);
            let name_len = stream[3] as usize;
            let mut units = Vec::new();
            for k in 2..=secondary {
                let ne = &set[32 * k..32 * k + 32];
                if ne[0] == 0xC1 {
                    units.extend_from_slice(&ne[2..32]);
                }
            }
            units.truncate(2 * name_len);
            let name = utf16le(&units);
            let contiguous = stream[1] & 2 != 0;
            let valid = le(stream, 8, 8);
            let size = le(stream, 24, 8);
            let first = le(stream, 20, 4);
            let kind = if attrs & 0x10 != 0 { Kind::Dir } else { Kind::File };
            if !name.is_empty() {
                // Folders keep their allocated length in `aux` (needed to read them) and show size 0.
                let shown = if kind == Kind::Dir { 0 } else { size };
                out.push(Entry { name, kind, size: shown, id: first, aux: vec![contiguous as u64, valid.min(size), size] });
            }
            if out.len() > MAX_ENTRIES {
                return Err("too many entries");
            }
            i += 1 + secondary;
        }
        Ok(out)
    }

    fn read(&mut self, v: &mut dyn Volume, f: &Entry, off: u64, buf: &mut [u8]) -> R<usize> {
        if off >= f.size || f.aux.len() < 2 {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(f.size - off) as usize;
        let chain = self.clusters_of(f.id, f.aux[0] != 0, f.size)?;
        let valid = f.aux[1];
        let mut done = 0;
        while done < want {
            let pos = off + done as u64;
            let within = pos % self.cluster;
            let n = ((self.cluster - within) as usize).min(want - done);
            if pos >= valid {
                buf[done..done + n].fill(0);
            } else {
                let c = *chain.get((pos / self.cluster) as usize).ok_or("file is shorter than its size says")?;
                v.read_at(self.off(c) + within, &mut buf[done..done + n])?;
                let left = (valid - pos) as usize;
                if left < n {
                    buf[done + left..done + n].fill(0);
                }
            }
            done += n;
        }
        Ok(done)
    }
}
