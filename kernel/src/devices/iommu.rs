//! Intel VT-d DMA remapping: the hardware fence between devices and memory.
//!
//! Policy (default deny):
//!   * a device nobody drives has no context entry, so any DMA it attempts is blocked
//!     and recorded as a fault;
//!   * devices the kernel itself drives (virtio-blk today) are passed through;
//!   * a device handed to a driver cell gets its own domain: a private second-level page
//!     table containing only that driver's DMA buffers, at I/O virtual addresses (IOVAs)
//!     the driver is told instead of physical addresses.
//!
//! Faults are read from the unit's fault-recording registers and kept as security events.

use crate::memory::{phys_to_virt, pmm};
use crate::sync::SpinLock;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

const VER: usize = 0x00;
const CAP: usize = 0x08;
const ECAP: usize = 0x10;
const GCMD: usize = 0x18;
const GSTS: usize = 0x1C;
const RTADDR: usize = 0x20;
const CCMD: usize = 0x28;
const FSTS: usize = 0x34;

const GCMD_TE: u32 = 1 << 31;
const GCMD_SRTP: u32 = 1 << 30;
const GCMD_WBF: u32 = 1 << 27;

/// A fault the IOMMU recorded: a device tried to reach memory it wasn't given.
#[derive(Clone, Debug)]
pub struct Fault {
    pub source: u16, // bus:dev.fn
    pub addr: u64,
    pub read: bool,
    pub reason: u8,
}

struct Unit {
    regs: u64, // kernel virtual address of the registers
    levels: usize,
    aw: u64,
    coherent: bool,
    root: u64,
    ctx: BTreeMap<u8, u64>, // bus -> context table (phys)
    domains: BTreeMap<u16, Domain>,
    next_did: u16,
    faults: Vec<Fault>,
    fault_count: u64,
    version: u32,
}

struct Domain {
    did: u16,
    table: u64,
    pages: u64,
}

static UNIT: SpinLock<Option<Unit>> = SpinLock::new(None);

fn r32(u: &Unit, off: usize) -> u32 {
    unsafe { core::ptr::read_volatile((u.regs + off as u64) as *const u32) }
}
fn r64(u: &Unit, off: usize) -> u64 {
    unsafe { core::ptr::read_volatile((u.regs + off as u64) as *const u64) }
}
fn w32(u: &Unit, off: usize, v: u32) {
    unsafe { core::ptr::write_volatile((u.regs + off as u64) as *mut u32, v) }
}
fn w64(u: &Unit, off: usize, v: u64) {
    unsafe { core::ptr::write_volatile((u.regs + off as u64) as *mut u64, v) }
}

fn wait(mut f: impl FnMut() -> bool) -> Result<(), &'static str> {
    for _ in 0..10_000_000 {
        if f() {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err("IOMMU did not respond")
}

/// Make table writes visible to a non-coherent IOMMU.
fn flush(u: &Unit, phys: u64, len: usize) {
    if u.coherent {
        return;
    }
    let v = phys_to_virt(phys);
    let mut p = v & !63;
    while p < v + len as u64 {
        unsafe { core::arch::asm!("clflush [{}]", in(reg) p, options(nostack)) };
        p += 64;
    }
    unsafe { core::arch::asm!("mfence", options(nostack)) };
}

fn zeroed() -> Result<u64, &'static str> {
    let f = pmm::alloc(1).ok_or("out of memory for IOMMU tables")?;
    unsafe { core::ptr::write_bytes(phys_to_virt(f) as *mut u8, 0, 4096) };
    Ok(f)
}

fn gcmd(u: &Unit, bit: u32, on: bool) -> Result<(), &'static str> {
    // GSTS reports the current state; GCMD takes one command at a time.
    let status = r32(u, GSTS) & (GCMD_TE | (1 << 26) | (1 << 25) | (1 << 23));
    w32(u, GCMD, if on { status | bit } else { status & !bit });
    wait(|| (r32(u, GSTS) & bit != 0) == on)
}

fn invalidate(u: &Unit) -> Result<(), &'static str> {
    let cap = r64(u, CAP);
    if cap & (1 << 4) != 0 {
        // Required write-buffer flush.
        let status = r32(u, GSTS) & GCMD_TE;
        w32(u, GCMD, status | GCMD_WBF);
        wait(|| r32(u, GSTS) & GCMD_WBF == 0)?;
    }
    // Context cache, then IOTLB: global invalidation.
    w64(u, CCMD, (1 << 63) | (1 << 61));
    wait(|| r64(u, CCMD) & (1 << 63) == 0)?;
    let iro = ((r64(u, ECAP) >> 8) & 0x3FF) as usize * 16;
    let drain = if cap & (1 << 54) != 0 { 3 << 48 } else { 0 };
    w64(u, iro + 8, (1 << 63) | (1 << 60) | drain);
    wait(|| r64(u, iro + 8) & (1 << 63) == 0)
}

/// Find and enable the IOMMU. Returns a description, or why there is none.
pub fn init(enable: bool) -> Result<String, String> {
    let units = super::acpi::dmar_units();
    let Some(&(base, _seg, _all)) = units.first() else {
        return Err(String::from("no IOMMU (no ACPI DMAR table): device DMA is not fenced"));
    };
    let regs = crate::memory::vmm::map_mmio(base, 0x1000).map_err(String::from)?;
    let mut u = Unit { regs, levels: 3, aw: 1, coherent: true, root: 0, ctx: BTreeMap::new(), domains: BTreeMap::new(), next_did: 2, faults: Vec::new(), fault_count: 0, version: 0 };
    u.version = r32(&u, VER);
    let cap = r64(&u, CAP);
    let ecap = r64(&u, ECAP);
    let sagaw = (cap >> 8) & 0x1F;
    (u.aw, u.levels) = if sagaw & 0b010 != 0 {
        (1, 3)
    } else if sagaw & 0b100 != 0 {
        (2, 4)
    } else {
        return Err(String::from("IOMMU supports no usable page-table depth"));
    };
    u.coherent = ecap & 1 != 0;
    let pass_through = ecap & (1 << 6) != 0;
    u.root = zeroed().map_err(String::from)?;
    if !enable {
        let d = alloc::format!("VT-d {}.{} found at {:#x} but left OFF (opt/nova/iommu=off): device DMA is NOT fenced", u.version >> 4 & 15, u.version & 15, base);
        *UNIT.lock() = None;
        return Err(d);
    }
    if !pass_through {
        return Err(String::from("IOMMU lacks pass-through; NOVA needs it for kernel-driven devices"));
    }
    w64(&u, RTADDR, u.root);
    gcmd(&u, GCMD_SRTP, true).map_err(String::from)?;
    invalidate(&u).map_err(String::from)?;
    gcmd(&u, GCMD_TE, true).map_err(String::from)?;
    let d = alloc::format!(
        "VT-d {}.{} at {:#x} · {}-level tables · DMA default-deny",
        u.version >> 4 & 15,
        u.version & 15,
        base,
        u.levels
    );
    *UNIT.lock() = Some(u);
    Ok(d)
}

pub fn active() -> bool {
    UNIT.lock().is_some()
}

fn context_slot(u: &mut Unit, bdf: u16) -> Result<u64, &'static str> {
    let bus = (bdf >> 8) as u8;
    let ctx = match u.ctx.get(&bus) {
        Some(&c) => c,
        None => {
            let c = zeroed()?;
            u.ctx.insert(bus, c);
            let re = phys_to_virt(u.root + bus as u64 * 16) as *mut u64;
            unsafe { core::ptr::write_volatile(re, c | 1) };
            flush(u, u.root + bus as u64 * 16, 16);
            c
        }
    };
    Ok(ctx + (bdf & 0xFF) as u64 * 16)
}

fn write_context(u: &mut Unit, bdf: u16, lo: u64, hi: u64) -> Result<(), &'static str> {
    let slot = context_slot(u, bdf)?;
    let p = phys_to_virt(slot) as *mut u64;
    unsafe {
        // Clear present first, then write the high half, then the low half with P.
        core::ptr::write_volatile(p, 0);
        core::ptr::write_volatile(p.add(1), hi);
        core::ptr::write_volatile(p, lo);
    }
    flush(u, slot, 16);
    invalidate(u)
}

/// A device the kernel drives itself: pass-through (it sees physical memory).
pub fn pass_through(bdf: u16) -> Result<(), &'static str> {
    let mut g = UNIT.lock();
    let Some(u) = g.as_mut() else { return Ok(()) };
    let aw = u.aw;
    write_context(u, bdf, (0b10 << 2) | 1, aw | (1 << 8))
}

/// Give a device its own empty domain (for a driver cell). DMA reaches nothing until
/// buffers are mapped into it.
pub fn attach(bdf: u16) -> Result<(), &'static str> {
    let mut g = UNIT.lock();
    let Some(u) = g.as_mut() else { return Ok(()) };
    if u.domains.contains_key(&bdf) {
        return Err("device already has a domain");
    }
    let table = zeroed()?;
    let did = u.next_did;
    u.next_did = u.next_did.wrapping_add(1).max(2);
    u.domains.insert(bdf, Domain { did, table, pages: 0 });
    let aw = u.aw;
    write_context(u, bdf, table | 1, aw | ((did as u64) << 8))
}

/// Map one 4 KiB page at `iova` to `phys` in the device's domain (read and write).
pub fn map(bdf: u16, iova: u64, phys: u64) -> Result<(), &'static str> {
    let mut g = UNIT.lock();
    let Some(u) = g.as_mut() else { return Ok(()) };
    let levels = u.levels;
    let coherent = u.coherent;
    let dom = u.domains.get_mut(&bdf).ok_or("device has no domain")?;
    let mut table = dom.table;
    for level in (1..levels).rev() {
        let idx = (iova >> (12 + 9 * level)) & 511;
        let e = phys_to_virt(table + idx * 8) as *mut u64;
        let cur = unsafe { core::ptr::read_volatile(e) };
        table = if cur & 3 != 0 {
            cur & 0x000F_FFFF_FFFF_F000
        } else {
            let t = zeroed()?;
            unsafe { core::ptr::write_volatile(e, t | 3) };
            t
        };
    }
    let idx = (iova >> 12) & 511;
    unsafe { core::ptr::write_volatile(phys_to_virt(table + idx * 8) as *mut u64, phys | 3) };
    dom.pages += 1;
    let _ = coherent;
    let u2: &Unit = u;
    flush(u2, table + idx * 8, 8);
    invalidate(u2)
}

/// Take a device's domain away: its context entry goes (so it is blocked again), the
/// IOTLB is flushed, and only then are the tables freed. Callers free the DMA buffers
/// themselves, after this returns, so a device can never write into reused memory.
pub fn detach(bdf: u16) -> Result<(), &'static str> {
    let mut g = UNIT.lock();
    let Some(u) = g.as_mut() else { return Ok(()) };
    let Some(dom) = u.domains.remove(&bdf) else { return Ok(()) };
    write_context(u, bdf, 0, 0)?;
    fn free(t: u64, level: usize) {
        if level > 1 {
            for i in 0..512 {
                let e = unsafe { core::ptr::read_volatile(phys_to_virt(t + i * 8) as *const u64) };
                if e & 3 != 0 {
                    free(e & 0x000F_FFFF_FFFF_F000, level - 1);
                }
            }
        }
        pmm::free(t, 1);
    }
    free(dom.table, u.levels);
    let _ = dom.did;
    Ok(())
}

/// Read and clear the fault-recording registers; returns the new faults.
pub fn poll_faults() -> Vec<Fault> {
    let mut g = UNIT.lock();
    let Some(u) = g.as_mut() else { return Vec::new() };
    let cap = r64(u, CAP);
    let fro = ((cap >> 24) & 0x3FF) as usize * 16;
    let nfr = ((cap >> 40) & 0xFF) as usize + 1;
    let mut new = Vec::new();
    for i in 0..nfr.min(256) {
        let off = fro + i * 16;
        let hi = r64(u, off + 8);
        if hi & (1 << 63) == 0 {
            continue;
        }
        let lo = r64(u, off);
        new.push(Fault { source: hi as u16, addr: lo & !0xFFF, read: hi & (1 << 62) != 0, reason: (hi >> 32) as u8 });
        w64(u, off + 8, 1 << 63); // write-1-to-clear
    }
    // Clear overflow / pending flags.
    let fs = r32(u, FSTS);
    w32(u, FSTS, fs & 0x7F);
    u.fault_count += new.len() as u64;
    u.faults.extend(new.iter().cloned());
    let keep = u.faults.len().saturating_sub(64);
    u.faults.drain(..keep);
    new
}

pub struct Status {
    pub on: bool,
    pub levels: usize,
    pub domains: Vec<(u16, u16, u64)>, // bdf, domain id, mapped pages
    pub passthrough: Vec<u16>,
    pub faults: Vec<Fault>,
    pub fault_count: u64,
}

pub fn status() -> Status {
    let _ = poll_faults();
    let g = UNIT.lock();
    let Some(u) = g.as_ref() else {
        return Status { on: false, levels: 0, domains: Vec::new(), passthrough: Vec::new(), faults: Vec::new(), fault_count: 0 };
    };
    let mut pt = Vec::new();
    for (&bus, &c) in &u.ctx {
        for f in 0..256u64 {
            let lo = unsafe { core::ptr::read_volatile(phys_to_virt(c + f * 16) as *const u64) };
            if lo & 1 != 0 && (lo >> 2) & 3 == 2 {
                pt.push(((bus as u16) << 8) | f as u16);
            }
        }
    }
    Status {
        on: true,
        levels: u.levels,
        domains: u.domains.iter().map(|(&b, d)| (b, d.did, d.pages)).collect(),
        passthrough: pt,
        faults: u.faults.clone(),
        fault_count: u.fault_count,
    }
}

/// Plain-language reason for a VT-d fault code.
pub fn reason(r: u8) -> &'static str {
    match r {
        0x1 => "no root entry for its bus",
        0x2 => "no context entry: the device is not allowed any DMA",
        0x5 => "write to read-only memory",
        0x6 => "read from memory it may not read",
        0x4 | 0x7 => "address not mapped for this device",
        0x3 => "invalid context entry",
        _ => "translation refused",
    }
}
