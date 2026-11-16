//! PCI configuration space through the legacy I/O ports (0xCF8/0xCFC). Enough to find
//! devices and enable them; drivers live in their own modules.

use crate::arch::{inl, outl};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug)]
pub struct Device {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub vendor: u16,
    pub device: u16,
    pub class: u8,
    pub subclass: u8,
}

fn addr(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
    0x8000_0000 | (bus as u32) << 16 | (dev as u32) << 11 | (func as u32) << 8 | (off as u32 & 0xFC)
}

pub fn read32(d: &Device, off: u8) -> u32 {
    unsafe {
        outl(0xCF8, addr(d.bus, d.dev, d.func, off));
        inl(0xCFC)
    }
}

pub fn write32(d: &Device, off: u8, v: u32) {
    unsafe {
        outl(0xCF8, addr(d.bus, d.dev, d.func, off));
        outl(0xCFC, v);
    }
}

fn probe(bus: u8, dev: u8, func: u8) -> Option<Device> {
    let id = unsafe {
        outl(0xCF8, addr(bus, dev, func, 0));
        inl(0xCFC)
    };
    if id & 0xFFFF == 0xFFFF {
        return None;
    }
    let class = unsafe {
        outl(0xCF8, addr(bus, dev, func, 8));
        inl(0xCFC)
    };
    Some(Device { bus, dev, func, vendor: id as u16, device: (id >> 16) as u16, class: (class >> 24) as u8, subclass: (class >> 16) as u8 })
}

/// Every function on every bus (a brute-force scan: 256 buses × 32 devices, fast enough at boot).
pub fn scan() -> Vec<Device> {
    let mut out = Vec::new();
    for bus in 0..=255u8 {
        for dev in 0..32u8 {
            let Some(d) = probe(bus, dev, 0) else { continue };
            out.push(d);
            let header = (read32(&d, 0x0C) >> 16) as u8;
            if header & 0x80 != 0 {
                for func in 1..8u8 {
                    if let Some(f) = probe(bus, dev, func) {
                        out.push(f);
                    }
                }
            }
        }
    }
    out
}

/// BAR `n` as a memory range (physical base, size), if it is a memory BAR. Sizing writes
/// all ones to the BAR with memory decoding off, then restores both.
pub fn mem_bar(d: &Device, n: u8) -> Option<(u64, u64)> {
    if n > 5 {
        return None;
    }
    let off = 0x10 + 4 * n;
    let lo = read32(d, off);
    if lo & 1 != 0 {
        return None;
    }
    let wide = (lo >> 1) & 3 == 2;
    if wide && n == 5 {
        return None;
    }
    let cmd = read32(d, 0x04);
    write32(d, 0x04, cmd & !0x2);
    write32(d, off, 0xFFFF_FFFF);
    let mut mask = (read32(d, off) & !0xF) as u64;
    write32(d, off, lo);
    let mut base = (lo & !0xF) as u64;
    if wide {
        let hi = read32(d, off + 4);
        write32(d, off + 4, 0xFFFF_FFFF);
        let hmask = read32(d, off + 4) as u64;
        write32(d, off + 4, hi);
        mask |= hmask << 32;
        base |= (hi as u64) << 32;
    } else {
        mask |= 0xFFFF_FFFF_0000_0000;
    }
    write32(d, 0x04, cmd);
    let size = (!mask).wrapping_add(1);
    (base != 0 && size != 0 && size <= 1 << 40).then_some((base, size))
}

/// Bus mastering (DMA) on or off.
pub fn bus_master(d: &Device, on: bool) {
    let cmd = read32(d, 0x04);
    let v = if on { cmd | 0x6 } else { cmd & !0x4 };
    write32(d, 0x04, (v & 0xFFFF) | (cmd & 0xFFFF_0000));
}

/// Bus/device/function packed as the IOMMU's source id.
pub fn bdf(d: &Device) -> u16 {
    (d.bus as u16) << 8 | (d.dev as u16) << 3 | d.func as u16
}
