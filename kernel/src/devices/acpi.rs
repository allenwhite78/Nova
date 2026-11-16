//! Just enough ACPI to find hardware the kernel needs at boot: the RSDP from the boot
//! loader, the XSDT (or RSDT), and tables by signature with their checksums verified.
//! Firmware tables are treated as untrusted input: lengths are bounded and checked.

use crate::limine;
use crate::memory::phys_to_virt;
use alloc::vec::Vec;

fn bytes(phys: u64, len: usize) -> Option<&'static [u8]> {
    // ACPI tables live in RAM the direct map covers; refuse anything it doesn't.
    let v = phys_to_virt(phys);
    let space = crate::memory::vmm::kernel_space();
    let end = phys.checked_add(len as u64)?;
    let mut p = phys & !0xFFF;
    while p < end {
        space.translate(phys_to_virt(p))?;
        p += 0x1000;
    }
    Some(unsafe { core::slice::from_raw_parts(v as *const u8, len) })
}

fn checksum_ok(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, &x| a.wrapping_add(x)) == 0
}

fn table_at(phys: u64) -> Option<&'static [u8]> {
    let head = bytes(phys, 36)?;
    let len = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
    if !(36..=1 << 20).contains(&len) {
        return None;
    }
    let t = bytes(phys, len)?;
    checksum_ok(t).then_some(t)
}

/// Physical addresses of every table listed by the XSDT (or RSDT).
fn tables() -> Vec<u64> {
    let mut out = Vec::new();
    let Some(r) = limine::RSDP.response() else { return out };
    let mut rsdp = r.address;
    if rsdp >= crate::memory::hhdm_offset() {
        rsdp -= crate::memory::hhdm_offset();
    }
    let Some(p) = bytes(rsdp, 36) else { return out };
    if &p[0..8] != b"RSD PTR " || !checksum_ok(&p[..20]) {
        return out;
    }
    let xsdt = u64::from_le_bytes(p[24..32].try_into().unwrap());
    let (root, wide) = if p[15] >= 2 && xsdt != 0 { (xsdt, true) } else { (u32::from_le_bytes(p[16..20].try_into().unwrap()) as u64, false) };
    let Some(t) = table_at(root) else { return out };
    let step = if wide { 8 } else { 4 };
    for e in t[36..].chunks_exact(step).take(256) {
        out.push(if wide { u64::from_le_bytes(e.try_into().unwrap()) } else { u32::from_le_bytes(e.try_into().unwrap()) as u64 });
    }
    out
}

/// The first table with this signature, checksum verified.
pub fn find(sig: &[u8; 4]) -> Option<&'static [u8]> {
    tables().into_iter().filter_map(table_at).find(|t| &t[0..4] == sig)
}

/// Intel VT-d remapping units from the DMAR table: (register base, segment, include-all).
pub fn dmar_units() -> Vec<(u64, u16, bool)> {
    let mut out = Vec::new();
    let Some(t) = find(b"DMAR") else { return out };
    let mut at = 48;
    while at + 4 <= t.len() && out.len() < 16 {
        let ty = u16::from_le_bytes([t[at], t[at + 1]]);
        let len = u16::from_le_bytes([t[at + 2], t[at + 3]]) as usize;
        if len < 4 || at + len > t.len() {
            break;
        }
        if ty == 0 && len >= 16 {
            let flags = t[at + 4];
            let seg = u16::from_le_bytes([t[at + 6], t[at + 7]]);
            let base = u64::from_le_bytes(t[at + 8..at + 16].try_into().unwrap());
            out.push((base, seg, flags & 1 != 0));
        }
        at += len;
    }
    out
}
