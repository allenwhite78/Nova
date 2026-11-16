//! The NOVA store: a key → value object store on NOVA's own partition.
//!
//! Layout (512-byte sectors, relative to the partition):
//!   0–7    superblock copy A        8–15   superblock copy B
//!   16…    half A of the log        then   half B of the log
//! Writes append checksummed records to the active half. A torn write is detected by its
//! checksum and the log ends there. When a half fills, the live records are copied into the
//! other half and the superblock copy with the older generation is overwritten to point at
//! it: until that one sector lands, the old half is still the truth, so compaction is
//! crash-safe. Values are read from disk on demand; only the index lives in RAM.

use super::blk::{BlockDev, SECTOR};
use crate::crypto::sha512;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

const MAGIC: &[u8; 8] = b"NOVASTOR";
const REC_MAGIC: u32 = 0x4345_524E; // "NREC"
const HDR: usize = 64;
pub const MAX_KEY: usize = 255;
pub const MAX_VALUE: usize = 4 << 20;
const DATA_START: u64 = 16;

pub struct Store {
    pub first: u64,   // partition start (disk LBA)
    pub sectors: u64, // partition length
    half: u64,        // sectors per half
    active: u8,
    generation: u64,
    next: u64, // next free sector within the active half
    seq: u64,
    index: BTreeMap<String, (u64, u32)>, // key → (sector within half, value length)
    pub live_bytes: u64,
    pub compactions: u64,
}

fn check(data: &[u8]) -> [u8; 32] {
    let h = sha512(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]);
    out
}

fn superblock(generation: u64, active: u8, sectors: u64, half: u64) -> Vec<u8> {
    let mut b = vec![0u8; 8 * SECTOR];
    b[0..8].copy_from_slice(MAGIC);
    b[8..12].copy_from_slice(&1u32.to_le_bytes());
    b[16..24].copy_from_slice(&generation.to_le_bytes());
    b[24] = active;
    b[32..40].copy_from_slice(&sectors.to_le_bytes());
    b[40..48].copy_from_slice(&half.to_le_bytes());
    let c = check(&b[0..64]);
    b[64..96].copy_from_slice(&c);
    b
}

fn parse_superblock(b: &[u8]) -> Option<(u64, u8, u64, u64)> {
    if &b[0..8] != MAGIC || check(&b[0..64]) != b[64..96] {
        return None;
    }
    let g = u64::from_le_bytes(b[16..24].try_into().ok()?);
    let a = b[24];
    let s = u64::from_le_bytes(b[32..40].try_into().ok()?);
    let h = u64::from_le_bytes(b[40..48].try_into().ok()?);
    (a <= 1).then_some((g, a, s, h))
}

fn rec_sectors(key: usize, val: usize) -> u64 {
    ((HDR + key + val + SECTOR - 1) / SECTOR) as u64
}

impl Store {
    /// Write a fresh, empty store over the whole partition.
    pub fn format(dev: &mut BlockDev, first: u64, sectors: u64) -> Result<Store, &'static str> {
        if sectors < 2048 {
            return Err("partition too small for a store (1 MiB at least)");
        }
        let half = ((sectors - DATA_START) / 2) & !7;
        let zero = vec![0u8; 8 * SECTOR];
        dev.write(first + DATA_START, &zero).map_err(|_| "write failed")?;
        dev.write(first + DATA_START + half, &zero).map_err(|_| "write failed")?;
        dev.write(first, &superblock(1, 0, sectors, half)).map_err(|_| "write failed")?;
        dev.write(first + 8, &superblock(0, 0, sectors, half)).map_err(|_| "write failed")?;
        Store::mount(dev, first, sectors)
    }

    /// Open an existing store, replaying its log.
    pub fn mount(dev: &mut BlockDev, first: u64, sectors: u64) -> Result<Store, &'static str> {
        let mut a = vec![0u8; 8 * SECTOR];
        let mut b = vec![0u8; 8 * SECTOR];
        dev.read(first, &mut a).map_err(|_| "read failed")?;
        dev.read(first + 8, &mut b).map_err(|_| "read failed")?;
        let best = [parse_superblock(&a), parse_superblock(&b)].into_iter().flatten().max_by_key(|x| x.0);
        let Some((generation, active, s, half)) = best else { return Err("no NOVA store here") };
        if s != sectors || half == 0 || DATA_START + 2 * half > sectors {
            return Err("store superblock does not match its partition");
        }
        let mut st = Store {
            first,
            sectors,
            half,
            active,
            generation,
            next: 0,
            seq: 0,
            index: BTreeMap::new(),
            live_bytes: 0,
            compactions: 0,
        };
        st.replay(dev)?;
        Ok(st)
    }

    fn half_base(&self, which: u8) -> u64 {
        self.first + DATA_START + which as u64 * self.half
    }

    fn replay(&mut self, dev: &mut BlockDev) -> Result<(), &'static str> {
        let base = self.half_base(self.active);
        let mut at = 0u64;
        let mut first = vec![0u8; SECTOR];
        while at < self.half {
            dev.read(base + at, &mut first).map_err(|_| "read failed")?;
            if u32::from_le_bytes(first[0..4].try_into().unwrap()) != REC_MAGIC {
                break;
            }
            let kind = first[5];
            let klen = u16::from_le_bytes(first[6..8].try_into().unwrap()) as usize;
            let vlen = u32::from_le_bytes(first[8..12].try_into().unwrap()) as usize;
            let seq = u64::from_le_bytes(first[16..24].try_into().unwrap());
            if klen == 0 || klen > MAX_KEY || vlen > MAX_VALUE || !(kind == 1 || kind == 2) {
                break;
            }
            let n = rec_sectors(klen, vlen);
            if at + n > self.half {
                break;
            }
            let mut rec = vec![0u8; n as usize * SECTOR];
            dev.read(base + at, &mut rec).map_err(|_| "read failed")?;
            let mut c = rec[0..24].to_vec();
            c.extend_from_slice(&rec[HDR..HDR + klen + vlen]);
            if check(&c) != rec[24..56] {
                break; // torn or stale write: the log ends here
            }
            let Ok(key) = core::str::from_utf8(&rec[HDR..HDR + klen]) else { break };
            if kind == 1 {
                self.index.insert(String::from(key), (at, vlen as u32));
            } else {
                self.index.remove(key);
            }
            self.seq = self.seq.max(seq);
            at += n;
        }
        self.next = at;
        self.live_bytes = self.index.values().map(|v| v.1 as u64).sum();
        Ok(())
    }

    fn append(&mut self, dev: &mut BlockDev, kind: u8, key: &str, val: &[u8]) -> Result<u64, &'static str> {
        let n = rec_sectors(key.len(), val.len());
        if self.next + n + 1 > self.half {
            return Err("full");
        }
        self.seq += 1;
        let mut rec = vec![0u8; n as usize * SECTOR];
        rec[0..4].copy_from_slice(&REC_MAGIC.to_le_bytes());
        rec[4] = 1;
        rec[5] = kind;
        rec[6..8].copy_from_slice(&(key.len() as u16).to_le_bytes());
        rec[8..12].copy_from_slice(&(val.len() as u32).to_le_bytes());
        rec[16..24].copy_from_slice(&self.seq.to_le_bytes());
        rec[HDR..HDR + key.len()].copy_from_slice(key.as_bytes());
        rec[HDR + key.len()..HDR + key.len() + val.len()].copy_from_slice(val);
        let mut c = rec[0..24].to_vec();
        c.extend_from_slice(&rec[HDR..HDR + key.len() + val.len()]);
        let ck = check(&c);
        rec[24..56].copy_from_slice(&ck);
        let at = self.next;
        // The sector after the record is cleared first, so the log always ends cleanly.
        dev.write(self.half_base(self.active) + at + n, &vec![0u8; SECTOR]).map_err(|_| "write failed")?;
        dev.write(self.half_base(self.active) + at, &rec).map_err(|_| "write failed")?;
        self.next += n;
        Ok(at)
    }

    pub fn put(&mut self, dev: &mut BlockDev, key: &str, val: &[u8]) -> Result<(), &'static str> {
        if key.is_empty() || key.len() > MAX_KEY || val.len() > MAX_VALUE {
            return Err("key or value too large");
        }
        let at = match self.append(dev, 1, key, val) {
            Ok(a) => a,
            Err("full") => {
                self.compact(dev)?;
                self.append(dev, 1, key, val).map_err(|_| "the NOVA store is full")?
            }
            Err(e) => return Err(e),
        };
        if let Some(old) = self.index.insert(String::from(key), (at, val.len() as u32)) {
            self.live_bytes -= old.1 as u64;
        }
        self.live_bytes += val.len() as u64;
        Ok(())
    }

    pub fn get(&self, dev: &mut BlockDev, key: &str) -> Option<Vec<u8>> {
        let &(at, len) = self.index.get(key)?;
        let n = rec_sectors(key.len(), len as usize);
        let mut rec = vec![0u8; n as usize * SECTOR];
        dev.read(self.half_base(self.active) + at, &mut rec).ok()?;
        let s = HDR + key.len();
        Some(rec[s..s + len as usize].to_vec())
    }

    pub fn delete(&mut self, dev: &mut BlockDev, key: &str) -> Result<bool, &'static str> {
        if !self.index.contains_key(key) {
            return Ok(false);
        }
        if self.append(dev, 2, key, &[]).is_err() {
            self.compact(dev)?;
            self.append(dev, 2, key, &[])?;
        }
        if let Some(old) = self.index.remove(key) {
            self.live_bytes -= old.1 as u64;
        }
        Ok(true)
    }

    pub fn keys(&self, prefix: &str) -> Vec<(String, u32)> {
        self.index.range(String::from(prefix)..).take_while(|(k, _)| k.starts_with(prefix)).map(|(k, v)| (k.clone(), v.1)).collect()
    }

    /// Copy live records into the other half, then flip the superblock.
    pub fn compact(&mut self, dev: &mut BlockDev) -> Result<(), &'static str> {
        let keys: Vec<String> = self.index.keys().cloned().collect();
        let other = 1 - self.active;
        let zero = vec![0u8; SECTOR];
        dev.write(self.half_base(other), &zero).map_err(|_| "write failed")?;
        let mut fresh = Store {
            first: self.first,
            sectors: self.sectors,
            half: self.half,
            active: other,
            generation: self.generation,
            next: 0,
            seq: self.seq,
            index: BTreeMap::new(),
            live_bytes: 0,
            compactions: 0,
        };
        for k in &keys {
            let v = self.get(dev, k).ok_or("read failed during compaction")?;
            let at = fresh.append(dev, 1, k, &v).map_err(|_| "the NOVA store is full")?;
            fresh.index.insert(k.clone(), (at, v.len() as u32));
        }
        // The flip: overwrite the older superblock copy.
        let generation = self.generation + 1;
        let slot = if generation % 2 == 1 { 0 } else { 8 };
        dev.write(self.first + slot, &superblock(generation, other, self.sectors, self.half)).map_err(|_| "write failed")?;
        self.active = other;
        self.generation = generation;
        self.next = fresh.next;
        self.seq = fresh.seq;
        self.index = fresh.index;
        self.compactions += 1;
        Ok(())
    }

    pub fn used_sectors(&self) -> u64 {
        self.next
    }
    pub fn half_sectors(&self) -> u64 {
        self.half
    }
    pub fn count(&self) -> usize {
        self.index.len()
    }
}

