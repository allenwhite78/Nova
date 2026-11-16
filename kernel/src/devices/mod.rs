//! NOVA's view of the hardware: a device graph with plain-language descriptions, the
//! IOMMU policy (default deny), and grants that hand one device to one sandboxed driver
//! cell (docs/HARDWARE.md, ADR-0018).
//!
//! A driver cell holding the `device` capability can, for the device it was granted:
//!   * map the device's registers (memory BARs) into its own address space, uncached;
//!   * allocate DMA buffers, which it receives with an I/O virtual address (IOVA): the
//!     address the *device* uses. It never learns a physical address.
//!   * sleep until its device interrupts (MSI-X, which the kernel programs and keeps:
//!     the interrupt table's pages are never mapped into the driver).
//! Nothing else: no other device, no other memory.
//! When the driver ends, the kernel stops the device's DMA (bus mastering off), removes
//! its IOMMU domain, and only then frees the buffers, so the device can never write into
//! memory that has been reused.

pub mod acpi;
pub mod iommu;
pub mod display;
pub mod net;
pub mod sound;
pub mod service;
pub mod usb;

use crate::storage::pci::{self, Device};
use crate::sync::SpinLock;
use core::sync::atomic::{AtomicU64, Ordering};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Where driver DMA buffers appear to devices when the IOMMU is on.
pub const IOVA_BASE: u64 = 0x10_0000_0000;

/// Drivers NOVA knows: cell name, vendor, device.
const DRIVERS: &[(&str, u16, u16)] = &[("edudrv", 0x1234, 0x11e8), ("blkdrv", 0x1af4, 0x1042), ("xhcidrv", 0x1b36, 0x000d), ("nvmedrv", 0x1b36, 0x0010), ("ahcidrv", 0x8086, 0x2922), ("gpudrv", 0x1af4, 0x1050), ("hdadrv", 0x8086, 0x293e), ("netdrv", 0x1af4, 0x1041)];

/// The driver cell for a device: by exact id, or by class for standard interfaces
/// (every HD Audio controller, including NVIDIA's and AMD's HDMI/DisplayPort audio).
fn driver_for(d: &Device) -> Option<&'static str> {
    if let Some(x) = DRIVERS.iter().find(|(_, v, i)| *v == d.vendor && *i == d.device) {
        return Some(x.0);
    }
    match (d.class, d.subclass) {
        (0x04, 0x03) => Some("hdadrv"),
        _ => None,
    }
}

/// Devices the kernel drives itself (they get IOMMU pass-through). None today: the disk
/// driver moved into a cell (H1b). Kept so a future boot-critical device has one place.
fn kernel_driven(_d: &Device) -> Option<&'static str> {
    None
}

/// Interrupt vectors for driver cells: one slot per granted device.
pub const IRQ_VECTOR_BASE: u8 = 52;
pub const IRQ_SLOTS: usize = 8;
/// Interrupts taken per slot (written only by the interrupt handler: atomics, no locks).
pub static IRQ_COUNT: [AtomicU64; IRQ_SLOTS] = [const { AtomicU64::new(0) }; IRQ_SLOTS];

/// Interrupt handler for driver vectors (EOI is sent by the caller).
pub fn irq_fired(vector: u8) {
    let i = vector.wrapping_sub(IRQ_VECTOR_BASE) as usize;
    if i < IRQ_SLOTS {
        IRQ_COUNT[i].fetch_add(1, Ordering::Relaxed);
    }
}

/// Sleep (halted, interrupts on) until slot `slot` has seen more than `seen` interrupts or
/// `timeout_us` passes. Returns the interrupt count.
pub fn wait_irq(slot: usize, seen: u64, timeout_us: u64) -> u64 {
    let end = crate::time::now_us() + timeout_us;
    loop {
        let c = IRQ_COUNT[slot].load(Ordering::Relaxed);
        if c != seen {
            return c;
        }
        let now = crate::time::now_us();
        if now >= end {
            return c;
        }
        crate::timer::arm_at_us(end.min(now + 250_000));
        crate::arch::sti_hlt();
        crate::arch::cli();
    }
}

/// A PCI capability's offset in configuration space.
fn find_cap(d: &Device, id: u8) -> Option<u8> {
    if pci::read32(d, 0x04) & (1 << 20) == 0 {
        return None;
    }
    let mut at = (pci::read32(d, 0x34) & 0xFC) as u8;
    for _ in 0..48 {
        if at < 0x40 {
            return None;
        }
        let v = pci::read32(d, at);
        if v as u8 == id {
            return Some(at);
        }
        at = ((v >> 8) as u8) & 0xFC;
    }
    None
}

/// MSI-X: (capability offset, table BAR, table offset, entries, PBA BAR, PBA offset).
fn msix(d: &Device) -> Option<(u8, u8, u64, u64, u8, u64)> {
    let cap = find_cap(d, 0x11)?;
    let ctl = pci::read32(d, cap) >> 16;
    let t = pci::read32(d, cap + 4);
    let pba = pci::read32(d, cap + 8);
    Some((cap, (t & 7) as u8, (t & !7) as u64, (ctl & 0x7FF) as u64 + 1, (pba & 7) as u8, (pba & !7) as u64))
}

/// Physical ranges of BAR `n` a driver must never map: the MSI-X table and pending bits.
pub fn withheld(g: &DeviceGrant, n: u8) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if let Some((_, tb, toff, entries, pb, poff)) = msix(&g.dev) {
        if let Some((base, _)) = pci::mem_bar(&g.dev, n) {
            if tb == n {
                out.push((base + toff, base + toff + entries * 16));
            }
            if pb == n {
                out.push((base + poff, base + poff + entries.div_ceil(64) * 8));
            }
        }
    }
    out
}

/// Route the device's MSI-X entry 0 to `vector` on this CPU and mask the rest.
fn msix_route(d: &Device, vector: u8) -> bool {
    if !crate::timer::lapic_ready() {
        return false; // the local APIC isn't running: no MSI delivery, drivers poll
    }
    let Some((cap, bir, toff, entries, _, _)) = msix(d) else { return false };
    let Some((base, size)) = pci::mem_bar(d, bir) else { return false };
    if toff + entries * 16 > size {
        return false;
    }
    let Ok(va) = crate::memory::vmm::map_mmio(base + toff, entries * 16) else { return false };
    let w = |o: u64, v: u32| unsafe { core::ptr::write_volatile((va + o) as *mut u32, v) };
    let ctl = pci::read32(d, cap);
    pci::write32(d, cap, ctl | (1 << 30)); // function mask while we write the table
    for i in 0..entries {
        w(i * 16 + 12, 1);
    }
    w(0, 0xFEE0_0000 | (crate::timer::apic_id() << 12));
    w(4, 0);
    w(8, vector as u32);
    w(12, 0);
    pci::write32(d, cap, (ctl | (1 << 31)) & !(1 << 30));
    true
}

/// Plain MSI (no table: everything is in configuration space, which drivers never see).
fn msi_route(d: &Device, vector: u8) -> bool {
    if !crate::timer::lapic_ready() {
        return false;
    }
    let Some(cap) = find_cap(d, 0x05) else { return false };
    let ctl = (pci::read32(d, cap) >> 16) as u16;
    let wide = ctl & (1 << 7) != 0;
    pci::write32(d, cap + 4, 0xFEE0_0000 | (crate::timer::apic_id() << 12));
    let data_at = if wide {
        pci::write32(d, cap + 8, 0);
        cap + 12
    } else {
        cap + 8
    };
    let old = pci::read32(d, data_at);
    pci::write32(d, data_at, (old & 0xFFFF_0000) | vector as u32);
    // One message, enabled.
    let v = pci::read32(d, cap);
    pci::write32(d, cap, (v & !(0x70 << 16)) | (1 << 16));
    true
}

fn msix_off(d: &Device) {
    if let Some(cap) = find_cap(d, 0x05) {
        let v = pci::read32(d, cap);
        pci::write32(d, cap, v & !(1 << 16));
    }
    if let Some((cap, ..)) = msix(d) {
        let ctl = pci::read32(d, cap);
        pci::write32(d, cap, ctl & !(1 << 31));
    }
}

/// Every PCI function NOVA found.
pub fn list_devices() -> Vec<Device> {
    STATE.lock().as_ref().map(|s| s.devices.clone()).unwrap_or_default()
}

/// Start a USB driver service for every xHCI controller. Returns a boot-trace summary.
pub fn start_usb() -> String {
    let ctrls: Vec<Device> = STATE.lock().as_ref().map(|s| s.devices.iter().filter(|d| (d.class, d.subclass, (pci::read32(d, 8) >> 8) as u8) == (0x0C, 0x03, 0x30)).copied().collect()).unwrap_or_default();
    if ctrls.is_empty() {
        return String::from("no USB 3 (xHCI) controller");
    }
    let mut parts = Vec::new();
    for d in &ctrls {
        match service::start_usb(d) {
            Ok(_) => {
                let n = usb::list().len();
                parts.push(format!("{}: driver cell 'xhcidrv' running, {} device(s) attached", describe(d), n));
            }
            Err(e) => parts.push(format!("{}: driver did not start: {}", describe(d), e)),
        }
    }
    parts.push(format!("keyboard gate {}", if usb::gate_enabled() { "on" } else { "OFF (negative control)" }));
    parts.join(" · ")
}

/// The interrupt slot of a granted device, if its interrupts are routed.
pub fn irq_slot(g: &DeviceGrant) -> Option<usize> {
    g.irq
}

pub fn describe(d: &Device) -> String {
    let named = match (d.vendor, d.device) {
        (0x1234, 0x1111) => Some("QEMU standard VGA display"),
        (0x1234, 0x11e8) => Some("QEMU 'edu' teaching device (has a DMA engine)"),
        (0x1af4, 0x1001) | (0x1af4, 0x1042) => Some("virtio disk"),
        (0x1af4, 0x1000) | (0x1af4, 0x1041) => Some("virtio network card"),
        (0x1af4, 0x1050) => Some("virtio GPU (2D)"),
        (0x1b36, 0x000d) => Some("USB 3 controller (xHCI)"),
        (0x8086, 0x293e) => Some("Intel ICH9 HD Audio (sound)"),
        (0x8086, 0x2668) => Some("Intel ICH6 HD Audio (sound)"),
        (0x1b36, 0x0010) => Some("NVMe SSD (QEMU)"),
        (0x8086, 0x29c0) => Some("Intel Q35 host bridge"),
        (0x8086, 0x10d3) => Some("Intel 82574L Gigabit network card (e1000e)"),
        (0x8086, 0x100e) => Some("Intel 82540EM Gigabit network card (e1000)"),
        (0x8086, 0x2918) => Some("Intel ICH9 LPC bridge (keyboard, timers)"),
        (0x8086, 0x2922) => Some("Intel ICH9 SATA controller (AHCI)"),
        (0x8086, 0x2930) => Some("Intel ICH9 SMBus controller"),
        _ => None,
    };
    if let Some(n) = named {
        return String::from(n);
    }
    // The two big graphics vendors: named, with what NOVA does for them today.
    match (d.vendor, d.class, d.subclass) {
        (0x10de, 0x03, _) => return String::from("NVIDIA graphics card (shown through the firmware framebuffer)"),
        (0x1002, 0x03, _) => return String::from("AMD Radeon graphics card (shown through the firmware framebuffer)"),
        (0x10de, 0x04, 0x03) => return String::from("NVIDIA HDMI/DisplayPort audio (HD Audio)"),
        (0x1002, 0x04, 0x03) => return String::from("AMD HDMI/DisplayPort audio (HD Audio)"),
        _ => {}
    }
    String::from(match (d.class, d.subclass) {
        (0x01, 0x06) => "SATA disk controller (AHCI)",
        (0x01, 0x08) => "NVMe SSD",
        (0x01, _) => "storage controller",
        (0x02, _) => "network card",
        (0x03, _) => "display / GPU",
        (0x04, 0x03) => "audio (HD Audio)",
        (0x04, _) => "multimedia device",
        (0x06, _) => "bridge",
        (0x0C, 0x03) => "USB controller",
        (0x0C, _) => "serial bus controller",
        _ => "device",
    })
}

struct State {
    /// Stop a released device's DMA and revoke its domain (off only for a negative control).
    quarantine: bool,
    /// Physical pages of the last driver's DMA buffers, after they were freed.
    last_freed: Vec<u64>,
    devices: Vec<Device>,
    busy: Vec<u16>,
    irq_used: [bool; IRQ_SLOTS],
    iommu: Result<String, String>,
    secret: (u64, [u8; 64]),
}

static STATE: SpinLock<Option<State>> = SpinLock::new(None);

/// One device, lent to one run of one driver cell. Only this module can make one.
pub struct DeviceGrant {
    pub dev: Device,
    pub bdf: u16,
    pub driver: &'static str,
    next_iova: u64,
    irq: Option<usize>,
}

/// Boot: find the IOMMU (unless turned off for a test), enable default-deny DMA, pass
/// through the devices the kernel drives, and plant a secret page for the DMA attack test.
pub fn init() -> String {
    let want = {
        let mut b = [0u8; 8];
        let n = crate::fwcfg::read_file("opt/nova/iommu", &mut b).unwrap_or(0);
        &b[..n] != b"off"
    };
    let quarantine = {
        let mut b = [0u8; 8];
        let n = crate::fwcfg::read_file("opt/nova/quarantine", &mut b).unwrap_or(0);
        &b[..n] != b"off"
    };
    let iommu = iommu::init(want);
    crate::timer::lapic_on(); // device interrupts (MSI-X) are delivered through it
    let devices = pci::scan();
    let mut kernel = 0;
    for d in &devices {
        if kernel_driven(d).is_some() {
            if iommu::pass_through(pci::bdf(d)).is_ok() {
                kernel += 1;
            }
        }
    }
    // A page of kernel memory no device was ever given: what a malicious driver would
    // try to read through DMA.
    let mut secret = [0u8; 64];
    let mut r = [0u8; 22];
    crate::random::fill(&mut r);
    let s = format!("NOVA-KERNEL-SECRET:{}", crate::crypto::hex(&r));
    secret[..s.len().min(64)].copy_from_slice(&s.as_bytes()[..s.len().min(64)]);
    let page = crate::memory::pmm::alloc(1).unwrap_or(0);
    if page != 0 {
        unsafe {
            let p = crate::memory::phys_to_virt(page) as *mut u8;
            core::ptr::write_bytes(p, 0, 4096);
            core::ptr::copy_nonoverlapping(secret.as_ptr(), p, 64);
        }
    }
    let summary = match &iommu {
        Ok(d) => format!("{} devices · {} · {} kernel-driven passed through, the rest blocked until a driver is granted", devices.len(), d, kernel),
        Err(e) => format!("{} devices · {}", devices.len(), e),
    };
    *STATE.lock() = Some(State { quarantine, last_freed: Vec::new(), devices, busy: Vec::new(), irq_used: [false; IRQ_SLOTS], iommu, secret: (page, secret) });
    summary
}

pub fn iommu_on() -> bool {
    STATE.lock().as_ref().map_or(false, |s| s.iommu.is_ok())
}

pub struct Info {
    pub bdf: u16,
    pub vendor: u16,
    pub device: u16,
    pub class: (u8, u8),
    pub name: String,
    pub driver: String,
    pub dma: &'static str,
}

/// The device graph (PCI functions today).
pub fn list() -> Vec<Info> {
    let st = STATE.lock();
    let Some(s) = st.as_ref() else { return Vec::new() };
    let on = s.iommu.is_ok();
    s.devices
        .iter()
        .map(|d| {
            let b = pci::bdf(d);
            let cell = driver_for(d);
            let (driver, dma) = if let Some(k) = kernel_driven(d) {
                (String::from(k), if on { "pass-through" } else { "unfenced" })
            } else if let Some(c) = cell {
                let svc = service::describe(b).or_else(|| display::describe(b)).or_else(|| sound::describe(b)).or_else(|| net::describe(b));
                let state = if let Some(t) = &svc { format!(" ({})", t) } else if s.busy.contains(&b) { String::from(" (running)") } else { String::from(" (on demand)") };
                (format!("driver cell '{}'{}", c, state), if !on { "unfenced" } else if s.busy.contains(&b) { "own domain" } else { "blocked" })
            } else {
                (String::from("none"), if on { "blocked" } else { "unfenced" })
            };
            Info { bdf: b, vendor: d.vendor, device: d.device, class: (d.class, d.subclass), name: describe(d), driver, dma }
        })
        .collect()
}

pub fn name_of(bdf: u16) -> String {
    let st = STATE.lock();
    st.as_ref()
        .and_then(|s| s.devices.iter().find(|d| pci::bdf(d) == bdf))
        .map(describe)
        .unwrap_or_else(|| format!("device {:02x}:{:02x}.{}", bdf >> 8, (bdf >> 3) & 31, bdf & 7))
}

/// Lend the device a driver cell drives to one run of it.
pub fn grant(driver: &str) -> Result<DeviceGrant, String> {
    let (v, i) = DRIVERS.iter().find(|(n, _, _)| *n == driver).map(|x| (x.1, x.2)).ok_or_else(|| format!("no driver called '{}'", driver))?;
    let dev = STATE
        .lock()
        .as_ref()
        .and_then(|s| s.devices.iter().find(|d| d.vendor == v && d.device == i).copied())
        .ok_or_else(|| format!("no device for driver '{}'", driver))?;
    grant_device(driver, &dev)
}

/// Lend one specific device to a driver cell (there may be several of a kind: disks).
pub fn grant_device(driver: &str, dev: &Device) -> Result<DeviceGrant, String> {
    let mut st = STATE.lock();
    let s = st.as_mut().ok_or("devices not initialised")?;
    let (name, v, i) = *DRIVERS.iter().find(|(n, _, _)| *n == driver).ok_or_else(|| format!("no driver called '{}'", driver))?;
    if (dev.vendor, dev.device) != (v, i) && driver_for(dev) != Some(name) {
        return Err(format!("'{}' doesn't drive {}", name, describe(dev)));
    }
    let dev = *dev;
    let bdf = pci::bdf(&dev);
    if s.busy.contains(&bdf) {
        return Err(String::from("that device is already being driven"));
    }
    iommu::attach(bdf).map_err(String::from)?;
    pci::bus_master(&dev, true);
    s.busy.push(bdf);
    // Interrupts: a free slot, and the device's MSI-X entry 0 aimed at its vector.
    let mut irq = None;
    if let Some(slot) = s.irq_used.iter().position(|u| !u) {
        if msix_route(&dev, IRQ_VECTOR_BASE + slot as u8) || msi_route(&dev, IRQ_VECTOR_BASE + slot as u8) {
            s.irq_used[slot] = true;
            irq = Some(slot);
        }
    }
    Ok(DeviceGrant { dev, bdf, driver: name, next_iova: IOVA_BASE, irq })
}

/// A memory BAR of the granted device: (physical base, size).
pub fn bar(g: &DeviceGrant, n: u8) -> Option<(u64, u64)> {
    pci::mem_bar(&g.dev, n)
}

/// Make one page usable by the device; returns the address the device must use for it.
pub fn dma_map(g: &mut DeviceGrant, phys: u64) -> Result<u64, &'static str> {
    if !iommu::active() {
        // No IOMMU: the device sees physical memory, so the driver has to be told it.
        return Ok(phys);
    }
    let iova = g.next_iova;
    g.next_iova += 4096;
    iommu::map(g.bdf, iova, phys)?;
    Ok(iova)
}

/// The driver run is over: stop the device's DMA, then remove its domain. The caller
/// frees the buffers afterwards.
pub fn release(g: DeviceGrant) {
    let quarantine = STATE.lock().as_ref().map_or(true, |s| s.quarantine);
    if !quarantine {
        crate::klog!("devices: QUARANTINE OFF (negative-control boot): {} keeps its DMA", describe(&g.dev));
        if let Some(s) = STATE.lock().as_mut() {
            s.busy.retain(|&b| b != g.bdf);
        }
        return;
    }
    pci::bus_master(&g.dev, false);
    msix_off(&g.dev);
    let _ = iommu::detach(g.bdf);
    if let (Some(slot), Some(s)) = (g.irq, STATE.lock().as_mut()) {
        s.irq_used[slot] = false;
    }
    crate::klog!("devices: driver '{}' finished; {} stopped (no DMA) and fenced again", g.driver, describe(&g.dev));
    if let Some(s) = STATE.lock().as_mut() {
        s.busy.retain(|&b| b != g.bdf);
    }
}

/// Note the pages a finished driver's buffers occupied (for the after-death DMA test).
pub fn note_freed(pages: Vec<u64>) {
    if let Some(s) = STATE.lock().as_mut() {
        s.last_freed = pages;
    }
}

pub fn last_freed() -> Vec<u64> {
    STATE.lock().as_ref().map_or(Vec::new(), |s| s.last_freed.clone())
}

/// (physical address, contents) of the secret page, for the DMA attack test only.
pub fn secret() -> (u64, [u8; 64]) {
    STATE.lock().as_ref().map_or((0, [0; 64]), |s| s.secret)
}

pub struct AttackReport {
    pub iommu: bool,
    pub target: u64,
    pub leaked: bool,
    pub driver_said: String,
    pub blocked: u64,
    pub events: Vec<String>,
}

/// The DMA attack: the edu driver points its device's DMA engine at the kernel's secret
/// page and copies whatever comes back into its own buffer.
pub fn dma_attack() -> Result<AttackReport, String> {
    let before = iommu::status().fault_count;
    let (phys, secret) = secret();
    let out = run_driver("edudrv", &format!("steal {:x}", phys))?;
    let text = String::from_utf8_lossy(&out).into_owned();
    let got = text.split("got: ").nth(1).unwrap_or("").as_bytes();
    let secret_text = &secret[..secret.iter().position(|&c| c == 0).unwrap_or(64)];
    let leaked = secret_text.len() >= 19 && got.len() >= 19 && got.starts_with(&secret_text[..19]);
    let st = iommu::status();
    let n = (st.fault_count - before) as usize;
    let events = st
        .faults
        .iter()
        .rev()
        .take(n)
        .map(|f| format!("{} tried to {} {:#x}: blocked ({})", name_of(f.source), if f.read { "read" } else { "write" }, f.addr, iommu::reason(f.reason)))
        .collect();
    Ok(AttackReport { iommu: st.on, target: phys, leaked, driver_said: text, blocked: st.fault_count - before, events })
}

/// Run a driver cell with its device granted.
pub fn run_driver(driver: &str, request: &str) -> Result<Vec<u8>, String> {
    let o = run_driver_outcome(driver, request)?;
    match &o.ending {
        crate::task::Ending::Exited(0) => Ok(o.emitted),
        crate::task::Ending::Exited(c) => Err(format!("the driver stopped (exit {})", c)),
        crate::task::Ending::Killed { reason, .. } => Err(format!("the driver was stopped: {}", reason)),
        crate::task::Ending::Refused(r) => Err(format!("the driver could not start: {}", r)),
    }
}

pub fn run_driver_outcome(driver: &str, request: &str) -> Result<crate::task::Outcome, String> {
    let g = grant(driver)?;
    Ok(crate::task::run_with_device(driver, request.as_bytes(), g))
}
