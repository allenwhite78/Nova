//! RAM cells: NOVA's unit of deployable software.
//!
//! A cell is a sealed, **signed** bundle the bootloader places in RAM next to the
//! kernel. The kernel trusts exactly one signing key (compiled in at build time)
//! and refuses any cell that is unsigned, signed by another key, altered by even
//! one bit, or structurally suspicious. Each accepted cell is measured (SHA-512)
//! and the measurement is reported, so what is running can always be identified.
//!
//! Wire format v2 (little-endian):
//!   b"NOVACELL" u32 version(=2) u32 entry_count
//!   entry_count x { u16 name_len, u32 data_len, name, data }
//!   b"SIG1" key_id[8] signature[64]
//! key_id = SHA-512(public key)[..8]. The Ed25519 signature covers every byte
//! before the signature itself (so the key id is bound too).

use alloc::string::String;
use alloc::vec::Vec;

use ed25519_compact::{PublicKey, Signature};

use crate::crypto::{ct_eq, hex, sha512};
use crate::sync::SpinLock;

pub const TRUSTED_KEY: &[u8; 32] = include_bytes!(concat!(env!("OUT_DIR"), "/trusted_key.bin"));

const MAGIC: &[u8; 8] = b"NOVACELL";
const VERSION: u32 = 2;
const TRAILER: usize = 4 + 8 + 64;
const MAX_CELL: usize = 512 << 20; // Claude Code's cell is 371 MB (ADR-0025)
const MAX_ENTRIES: usize = 4096;
const MAX_NAME: usize = 255;

pub struct Entry {
    pub name: &'static str,
    pub data: &'static [u8],
}

pub struct Cell {
    pub name: String,
    pub path: String,
    pub size: usize,
    pub measurement: [u8; 64],
    pub signer: [u8; 8],
    pub entries: Vec<Entry>,
    raw: &'static [u8],
}

pub struct Rejected {
    pub name: String,
    pub reason: &'static str,
}

static CELLS: SpinLock<Vec<Cell>> = SpinLock::new(Vec::new());
static REJECTED: SpinLock<Vec<Rejected>> = SpinLock::new(Vec::new());

pub fn trusted_key_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    id.copy_from_slice(&sha512(TRUSTED_KEY)[..8]);
    id
}

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn valid_name(n: &[u8]) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NAME
        && n[0] != b'/'
        && n.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'/'))
        && !n.split(|&c| c == b'/').any(|seg| seg.is_empty() || seg == b"." || seg == b"..")
}

/// Verify signature first, then structure. Nothing from the body is trusted (or
/// even parsed) until the signature over it has been checked.
pub fn verify(bytes: &[u8]) -> Result<Vec<(usize, usize, usize, usize)>, &'static str> {
    if bytes.len() > MAX_CELL {
        return Err("cell too large");
    }
    if bytes.len() < 16 + TRAILER || &bytes[..8] != MAGIC {
        return Err("not a NOVA cell");
    }
    if rd32(bytes, 8) != Some(VERSION) {
        return Err("unsigned or unsupported cell format");
    }
    let t = bytes.len() - TRAILER;
    if &bytes[t..t + 4] != b"SIG1" {
        return Err("missing signature");
    }
    if !ct_eq(&bytes[t + 4..t + 12], &trusted_key_id()) {
        return Err("signed by an untrusted key");
    }
    let key = PublicKey::from_slice(TRUSTED_KEY).map_err(|_| "trusted key invalid")?;
    let sig = Signature::from_slice(&bytes[t + 12..]).map_err(|_| "malformed signature")?;
    key.verify(&bytes[..t + 12], &sig).map_err(|_| "signature does not verify")?;

    // Authentic. Still parse defensively: a trusted signer can make mistakes.
    let count = rd32(bytes, 12).ok_or("truncated")? as usize;
    if count > MAX_ENTRIES {
        return Err("too many entries");
    }
    let body = &bytes[..t];
    let mut off = 16;
    let mut spans = Vec::with_capacity(count);
    for _ in 0..count {
        let nlen = rd16(body, off).ok_or("truncated entry")? as usize;
        let dlen = rd32(body, off + 2).ok_or("truncated entry")? as usize;
        off += 6;
        let name = body.get(off..off.checked_add(nlen).ok_or("overflow")?).ok_or("truncated name")?;
        if !valid_name(name) {
            return Err("invalid entry name");
        }
        let d0 = off + nlen;
        let d1 = d0.checked_add(dlen).ok_or("overflow")?;
        if d1 > body.len() {
            return Err("truncated data");
        }
        if spans.iter().any(|&(n0, n1, _, _)| &body[n0..n1] == name) {
            return Err("duplicate entry name");
        }
        spans.push((off, d0, d0, d1));
        off = d1;
    }
    if off != body.len() {
        return Err("trailing bytes before signature");
    }
    Ok(spans)
}

pub fn load(name: &str, path: &str, bytes: &'static [u8]) -> Result<(), &'static str> {
    let result = verify(bytes).map(|spans| {
        let entries = spans
            .into_iter()
            .map(|(n0, n1, d0, d1)| Entry {
                // verify() admitted only ASCII names.
                name: core::str::from_utf8(&bytes[n0..n1]).unwrap_or("?"),
                data: &bytes[d0..d1],
            })
            .collect();
        let mut signer = [0u8; 8];
        signer.copy_from_slice(&bytes[bytes.len() - TRAILER + 4..bytes.len() - TRAILER + 12]);
        Cell { name: name.into(), path: path.into(), size: bytes.len(), measurement: sha512(bytes), signer, entries, raw: bytes }
    });
    match result {
        Ok(cell) => {
            CELLS.lock().push(cell);
            Ok(())
        }
        Err(reason) => {
            REJECTED.lock().push(Rejected { name: name.into(), reason });
            Err(reason)
        }
    }
}

pub fn with_cells<R>(f: impl FnOnce(&[Cell], &[Rejected]) -> R) -> R {
    f(&CELLS.lock(), &REJECTED.lock())
}

pub fn count() -> (usize, usize, usize) {
    let c = CELLS.lock();
    (c.len(), c.iter().map(|c| c.entries.len()).sum(), REJECTED.lock().len())
}

pub fn measurement_hex(cell: &Cell) -> String {
    hex(&cell.measurement)
}

/// The names of a cell's files.
pub fn entries(cell: &str) -> Vec<&'static str> {
    CELLS.lock().iter().find(|c| c.name == cell).map(|c| c.entries.iter().map(|e| e.name).collect()).unwrap_or_default()
}

/// Look up "cell/entry".
pub fn read(path: &str) -> Option<&'static [u8]> {
    let (cell, entry) = path.split_once('/')?;
    let cells = CELLS.lock();
    cells.iter().find(|c| c.name == cell)?.entries.iter().find(|e| e.name == entry).map(|e| e.data)
}

/// Tamper test: take a genuine signed cell, alter it, and confirm every altered copy
/// is rejected while the original still verifies. `full` tries 35 alterations; the
/// boot-time set covers each region once (header, name, data, key id, signature,
/// truncation, extension) because every signature check costs time at boot.
pub fn self_test(full: bool) -> Result<usize, &'static str> {
    let original: Vec<u8> = CELLS.lock().first().ok_or("no cell to test against")?.raw.to_vec();
    if verify(&original).is_err() {
        return Err("genuine cell failed to verify");
    }
    let mut tried = 0;
    let n = original.len();
    let all = [0, 9, 13, 16, 20, n / 3, n / 2, n - TRAILER - 1, n - TRAILER + 5, n - 40, n - 1];
    let quick = [9, 22, n - TRAILER - 1, n - TRAILER + 5, n - 1];
    let positions: &[usize] = if full { &all } else { &quick };
    let bits: &[u8] = if full { &[0, 3, 7] } else { &[0] };
    for &pos in positions {
        for &bit in bits {
            let mut copy = original.clone();
            copy[pos] ^= 1 << bit;
            tried += 1;
            if verify(&copy).is_ok() {
                return Err("an altered cell was accepted");
            }
        }
    }
    // Truncation and extension.
    tried += 2;
    if verify(&original[..n - 1]).is_ok() {
        return Err("truncated cell accepted");
    }
    let mut longer = original.clone();
    longer.insert(n - TRAILER, 0);
    if verify(&longer).is_ok() {
        return Err("extended cell accepted");
    }
    Ok(tried)
}
