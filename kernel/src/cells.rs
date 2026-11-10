//! RAM cells: NOVA's unit of deployable software.
//!
//! A cell is a sealed, checksummed bundle the bootloader places in RAM next to the
//! kernel. Milestone 1 ships one (`system`) holding data files; later milestones add
//! WebAssembly code, capability manifests and signatures (see docs/ARCHITECTURE.md).
//!
//! Wire format (little-endian):
//!   b"NOVACELL" u32 format_version u32 entry_count
//!   entry_count x { u16 name_len, u32 data_len, name bytes, data bytes }
//!   u64 FNV-1a of every preceding byte

use alloc::string::String;
use alloc::vec::Vec;

use crate::sync::SpinLock;

pub struct Entry {
    pub name: &'static str,
    pub data: &'static [u8],
}

pub struct Cell {
    pub name: String,
    pub path: String,
    pub size: usize,
    pub checksum: u64,
    pub entries: Vec<Entry>,
}

static CELLS: SpinLock<Vec<Cell>> = SpinLock::new(Vec::new());

pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

pub fn parse(name: &str, path: &str, bytes: &'static [u8]) -> Result<Cell, &'static str> {
    if bytes.len() < 24 || &bytes[..8] != b"NOVACELL" {
        return Err("bad magic");
    }
    let body = &bytes[..bytes.len() - 8];
    let stored = rd64(bytes, bytes.len() - 8).ok_or("truncated")?;
    if fnv1a(body) != stored {
        return Err("checksum mismatch");
    }
    if rd32(bytes, 8) != Some(1) {
        return Err("unsupported cell format");
    }
    let count = rd32(bytes, 12).ok_or("truncated")? as usize;
    let mut off = 16;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let nlen = rd16(body, off).ok_or("truncated entry")? as usize;
        let dlen = rd32(body, off + 2).ok_or("truncated entry")? as usize;
        off += 6;
        let n = body.get(off..off + nlen).ok_or("truncated name")?;
        off += nlen;
        let d = body.get(off..off + dlen).ok_or("truncated data")?;
        off += dlen;
        entries.push(Entry { name: core::str::from_utf8(n).map_err(|_| "name not utf-8")?, data: d });
    }
    Ok(Cell { name: name.into(), path: path.into(), size: bytes.len(), checksum: stored, entries })
}

pub fn register(cell: Cell) {
    CELLS.lock().push(cell);
}

pub fn with_cells<R>(f: impl FnOnce(&[Cell]) -> R) -> R {
    f(&CELLS.lock())
}

/// Look up "cell/entry" (or just "entry" in any cell).
pub fn read(path: &str) -> Option<&'static [u8]> {
    let cells = CELLS.lock();
    let (cell, entry) = match path.split_once('/') {
        Some((c, e)) => (Some(c), e),
        None => (None, path),
    };
    cells
        .iter()
        .filter(|c| cell.map_or(true, |n| c.name == n))
        .flat_map(|c| c.entries.iter())
        .find(|e| e.name == entry)
        .map(|e| e.data)
}
