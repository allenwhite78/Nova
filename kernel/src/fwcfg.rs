//! QEMU firmware configuration (fw_cfg) reader.
//!
//! The host uses fw_cfg to hand NOVA a per-boot secret (the agent key) without it
//! ever touching the ISO or a disk: `-fw_cfg name=opt/nova/agent-key,file=...`.
//! On hardware without fw_cfg nothing is found and the agent port stays locked.

use crate::arch::{inb, outw};

const SELECTOR: u16 = 0x510;
const DATA: u16 = 0x511;
const SIGNATURE: u16 = 0x0000;
const FILE_DIR: u16 = 0x0019;

fn select(key: u16) {
    unsafe { outw(SELECTOR, key) };
}

fn read(buf: &mut [u8]) {
    for b in buf {
        *b = unsafe { inb(DATA) };
    }
}

pub fn present() -> bool {
    select(SIGNATURE);
    let mut sig = [0u8; 4];
    read(&mut sig);
    &sig == b"QEMU"
}

/// Copy the named fw_cfg file into `out`. Returns its full size (which may exceed
/// `out.len()`; only the first `out.len()` bytes are copied).
pub fn read_file(name: &str, out: &mut [u8]) -> Option<usize> {
    if !present() {
        return None;
    }
    select(FILE_DIR);
    let mut count = [0u8; 4];
    read(&mut count);
    let count = u32::from_be_bytes(count).min(1024);
    for _ in 0..count {
        let mut entry = [0u8; 64];
        read(&mut entry);
        let size = u32::from_be_bytes(entry[0..4].try_into().ok()?) as usize;
        let sel = u16::from_be_bytes(entry[4..6].try_into().ok()?);
        let raw = &entry[8..64];
        let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
        if &raw[..end] == name.as_bytes() {
            select(sel);
            let n = size.min(out.len());
            read(&mut out[..n]);
            return Some(size);
        }
    }
    None
}
