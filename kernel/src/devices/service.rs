//! Driver services: driver cells that stay running and serve the kernel's requests
//! (H1b, ADR-0018). The first is the disk driver, `blkdrv`: the kernel has no disk
//! driver of its own, so every sector (the NOVA store, other systems' volumes) goes
//! through a sandboxed ring-3 program.
//!
//! A request: the kernel writes it into the driver's mailbox (a DMA page the driver
//! registered), copies any data into the driver's data pages, and wakes the driver with
//! an event. The driver performs it and waits again; the kernel reads the status and data.
//!
//! **Restart and replay.** If the driver dies mid-request (a bug, a fault, the watchdog),
//! the kernel has already stopped and fenced its device (`task::finish` → release order).
//! It starts a fresh copy, which resets the device, and replays the request. Block
//! requests are idempotent, so the program that asked sees only a slower read. Every
//! crash is recorded. The `opt/nova/replay=off` switch turns this off for the negative
//! control.

use super::pci::{self, Device};
use crate::memory::phys_to_virt;
use crate::sync::SpinLock;
use crate::task::{self, Event, State};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

// Mailbox layout (shared with apps/src/bin/blkdrv.rs).
const MB_OP: u64 = 0;
const MB_FLAGS: u64 = 4;
const MB_LBA: u64 = 8;
const MB_COUNT: u64 = 16;
const MB_STATUS: u64 = 20;
const MB_SECTORS: u64 = 24;
const MB_RO: u64 = 32;
const MB_IRQ: u64 = 36;
const MB_IRQS: u64 = 40;
const MB_SLEEPS: u64 = 48;
const MB_READY: u64 = 56;
const READY: u32 = 0x4E42_4C4B; // blkdrv: "NBLK"
const READY_USB: u32 = 0x4E55_5342; // xhcidrv: "NUSB"
const MB_PORTS: u64 = 60;

/// Event kind for "a request is in your mailbox".
pub const EV_REQUEST: u32 = 100;

pub const DATA_BYTES: usize = task::MAILBOX_DATA_PAGES as usize * 4096;

struct Service {
    dev: Device,
    driver: &'static str,
    pid: u32,
    mailbox: u64,
    data: Vec<u64>,
    sectors: u64,
    read_only: bool,
    interrupts: bool,
    requests: u64,
    restarts: u32,
    crashes: Vec<String>,
    dead: Option<String>,
    /// Event-driven services (USB): their interrupt slot and the count last handled.
    irq: Option<usize>,
    seen: u64,
    usb: bool,
}

static SERVICES: SpinLock<Vec<Service>> = SpinLock::new(Vec::new());
/// Fault injection for tests: the next request makes the driver crash mid-transfer.
static CRASH_NEXT: AtomicBool = AtomicBool::new(false);
static SEQ: AtomicU32 = AtomicU32::new(1);
/// Fault injection for tests: the USB driver crashes the next time it is woken.
static USB_CRASH_NEXT: AtomicBool = AtomicBool::new(false);

fn replay_on() -> bool {
    let mut b = [0u8; 8];
    let n = crate::fwcfg::read_file("opt/nova/replay", &mut b).unwrap_or(0);
    &b[..n] != b"off"
}

fn rd32(phys: u64, off: u64) -> u32 {
    unsafe { core::ptr::read_volatile((phys_to_virt(phys) + off) as *const u32) }
}
fn rd64(phys: u64, off: u64) -> u64 {
    unsafe { core::ptr::read_volatile((phys_to_virt(phys) + off) as *const u64) }
}
fn wr32(phys: u64, off: u64, v: u32) {
    unsafe { core::ptr::write_volatile((phys_to_virt(phys) + off) as *mut u32, v) }
}
fn wr64(phys: u64, off: u64, v: u64) {
    unsafe { core::ptr::write_volatile((phys_to_virt(phys) + off) as *mut u64, v) }
}

/// Start the driver cell for `dev` and wait until it is ready. Returns (pid, mailbox, data).
fn launch(driver: &'static str, dev: &Device) -> Result<(u32, u64, Vec<u64>), String> {
    launch_with(driver, dev, &[])
}

/// Start a driver cell; `extra` follows the configuration-space copy in its input.
pub fn launch_with(driver: &'static str, dev: &Device, extra: &[u8]) -> Result<(u32, u64, Vec<u64>), String> {
    let g = super::grant_device(driver, dev)?;
    // The driver's only view of its device's identity: a read-only copy of its
    // configuration space (it finds its registers there).
    let mut cfg = alloc::vec![0u8; 256];
    for i in 0..64u8 {
        cfg[i as usize * 4..i as usize * 4 + 4].copy_from_slice(&pci::read32(dev, i * 4).to_le_bytes());
    }
    cfg.extend_from_slice(extra);
    let pid = task::start_driver(driver, &cfg, g)?;
    let Some((mb, data)) = task::driver_mailbox(pid) else {
        task::stop_driver(pid);
        return Err(String::from("the driver registered no mailbox"));
    };
    let ready = match driver {
        "xhcidrv" => READY_USB,
        "gpudrv" => 0x4E47_5055, // "NGPU"
        "hdadrv" => 0x4E53_4E44, // "NSND"
        "netdrv" => 0x4E4E_4554, // "NNET"
        _ => READY,
    };
    if rd32(mb, MB_READY) != ready || data.len() * 4096 != DATA_BYTES {
        task::stop_driver(pid);
        return Err(String::from("the driver did not report ready"));
    }
    Ok((pid, mb, data))
}

/// Which driver cell serves a disk controller (all speak the same mailbox protocol).
pub fn disk_driver(dev: &Device) -> Option<&'static str> {
    match (dev.vendor, dev.device, dev.class, dev.subclass) {
        (0x1af4, 0x1042, ..) => Some("blkdrv"),
        (_, _, 0x01, 0x08) => Some("nvmedrv"),
        (0x8086, 0x2922, 0x01, 0x06) => Some("ahcidrv"),
        _ => None,
    }
}

/// Start a disk driver service. Returns its index.
pub fn start_disk(dev: &Device) -> Result<usize, String> {
    let driver = disk_driver(dev).ok_or("no driver for this disk controller")?;
    let (pid, mb, data) = launch(driver, dev)?;
    let sectors = rd64(mb, MB_SECTORS);
    let read_only = rd32(mb, MB_RO) != 0;
    let interrupts = rd32(mb, MB_IRQ) != 0;
    let mut s = SERVICES.lock();
    s.push(Service {
        dev: *dev,
        driver,
        pid,
        mailbox: mb,
        data,
        sectors,
        read_only,
        interrupts,
        requests: 0,
        restarts: 0,
        crashes: Vec::new(),
        dead: None,
        irq: None,
        seen: 0,
        usb: false,
    });
    Ok(s.len() - 1)
}

/// Stop a service whose device turned out to have nothing to serve (an empty SATA
/// controller): its device is fenced again and no disk appears.
pub fn retire(i: usize, why: &str) {
    let pid = {
        let mut s = SERVICES.lock();
        let Some(x) = s.get_mut(i) else { return };
        x.dead = Some(String::from(why));
        x.pid
    };
    task::stop_driver(pid);
}

/// (sectors, read-only) as the driver reported them.
pub fn geometry(i: usize) -> (u64, bool) {
    SERVICES.lock().get(i).map_or((0, true), |s| (s.sectors, s.read_only))
}

pub enum Failure {
    Device,
    Timeout,
    Bad,
    DriverGone,
}

/// One block request through the driver service: up to DATA_BYTES. Restarts and replays
/// if the driver dies.
pub fn request(i: usize, write: bool, lba: u64, count: u32, buf: &mut [u8]) -> Result<(), Failure> {
    let bytes = count as usize * 512;
    if count == 0 || bytes > DATA_BYTES || buf.len() < bytes {
        return Err(Failure::Bad);
    }
    for _attempt in 0..3 {
        let (pid, mb, data) = {
            let s = SERVICES.lock();
            let Some(svc) = s.get(i) else { return Err(Failure::Bad) };
            if svc.dead.is_some() {
                return Err(Failure::DriverGone);
            }
            (svc.pid, svc.mailbox, svc.data.clone())
        };
        let crash = CRASH_NEXT.swap(false, Ordering::Relaxed);
        wr32(mb, MB_OP, if write { 2 } else { 1 });
        wr32(mb, MB_FLAGS, crash as u32);
        wr64(mb, MB_LBA, lba);
        wr32(mb, MB_COUNT, count);
        wr32(mb, MB_STATUS, 0xFFFF_FFFF);
        if write {
            copy_pages(&data, bytes, |page, off, n| unsafe {
                core::ptr::copy_nonoverlapping(buf[off..].as_ptr(), phys_to_virt(page) as *mut u8, n)
            });
        }
        let ev = Event { kind: EV_REQUEST, id: SEQ.fetch_add(1, Ordering::Relaxed), key: crash as u32 };
        match task::call_driver(pid, ev) {
            State::Waiting => {
                let status = rd32(mb, MB_STATUS);
                if status == 0 && !write {
                    copy_pages(&data, bytes, |page, off, n| unsafe {
                        core::ptr::copy_nonoverlapping(phys_to_virt(page) as *const u8, buf[off..].as_mut_ptr(), n)
                    });
                }
                if let Some(s) = SERVICES.lock().get_mut(i) {
                    s.requests += 1;
                }
                return match status {
                    0 => Ok(()),
                    2 => Err(Failure::Timeout),
                    3 => Err(Failure::Bad),
                    _ => Err(Failure::Device),
                };
            }
            State::Ended(o) => {
                let why = match (&o.ending, &o.message) {
                    (_, Some(m)) => m.clone(),
                    (task::Ending::Killed { reason, .. }, _) => reason.clone(),
                    (task::Ending::Refused(r), _) => String::from(*r),
                    (task::Ending::Exited(c), _) => format!("exited with {}", c),
                };
                let dev = SERVICES.lock().get(i).map(|s| s.dev);
                let Some(dev) = dev else { return Err(Failure::Bad) };
                let name = super::describe(&dev);
                crate::klog!("devices: driver for {} STOPPED mid-request ({}); device fenced", name, why);
                if !replay_on() {
                    if let Some(s) = SERVICES.lock().get_mut(i) {
                        s.crashes.push(why);
                        s.dead = Some(String::from("crashed; restart is off (negative-control boot)"));
                    }
                    return Err(Failure::DriverGone);
                }
                let t0 = crate::time::now_us();
                let driver = SERVICES.lock().get(i).map_or("blkdrv", |s| s.driver);
                let fresh = launch(driver, &dev);
                let mut s = SERVICES.lock();
                let Some(svc) = s.get_mut(i) else { return Err(Failure::Bad) };
                svc.crashes.push(format!("{} (during a {})", why, if write { "write" } else { "read" }));
                match fresh {
                    Ok((pid, mb, data)) => {
                        svc.pid = pid;
                        svc.mailbox = mb;
                        svc.data = data;
                        svc.restarts += 1;
                        crate::klog!("devices: driver for {} restarted in {} ms; replaying the request", name, (crate::time::now_us() - t0) / 1000);
                    }
                    Err(e) => {
                        svc.dead = Some(format!("restart failed: {}", e));
                        return Err(Failure::DriverGone);
                    }
                }
            }
        }
    }
    Err(Failure::DriverGone)
}

/// Visit the first `bytes` of the data pages: (page, offset into the request, length).
fn copy_pages(pages: &[u64], bytes: usize, mut f: impl FnMut(u64, usize, usize)) {
    let mut off = 0;
    for &p in pages {
        if off >= bytes {
            break;
        }
        let n = (bytes - off).min(4096);
        f(p, off, n);
        off += n;
    }
}

/// Make the next request's driver crash mid-transfer (tests only; agent `blk-crash`).
pub fn crash_next() {
    CRASH_NEXT.store(true, Ordering::Relaxed);
}

pub struct Info {
    pub name: String,
    pub driver: &'static str,
    pub pid: u32,
    pub interrupts: bool,
    pub irqs: u64,
    pub sleeps: u64,
    pub requests: u64,
    pub restarts: u32,
    pub crashes: Vec<String>,
    pub dead: Option<String>,
}

pub fn list() -> Vec<Info> {
    SERVICES
        .lock()
        .iter()
        .map(|s| Info {
            name: super::describe(&s.dev),
            driver: s.driver,
            pid: s.pid,
            interrupts: s.interrupts,
            irqs: match (s.usb, s.irq) {
                (true, Some(k)) => super::IRQ_COUNT[k].load(Ordering::Relaxed),
                _ if s.dead.is_none() => rd64(s.mailbox, MB_IRQS),
                _ => 0,
            },
            sleeps: if s.dead.is_none() { rd64(s.mailbox, MB_SLEEPS) } else { 0 },
            requests: s.requests,
            restarts: s.restarts,
            crashes: s.crashes.clone(),
            dead: s.dead.clone(),
        })
        .collect()
}

/// A line for the device graph, if `bdf` is served.
pub fn describe(bdf: u16) -> Option<String> {
    let s = SERVICES.try_lock()?;
    let svc = s.iter().find(|x| pci::bdf(&x.dev) == bdf)?;
    Some(match &svc.dead {
        Some(d) => format!("stopped: {}", d),
        None => format!(
            "running, pid {}, {}, {} restart{}",
            svc.pid,
            if svc.interrupts { "interrupt-driven" } else { "polling" },
            svc.restarts,
            if svc.restarts == 1 { "" } else { "s" }
        ),
    })
}

/// The Devices app's demonstration: crash the first disk's driver in the middle of a
/// 1 MiB read, and show that the read completed with the same data.
pub fn crash_demo() -> Result<String, String> {
    if SERVICES.lock().is_empty() {
        return Err(String::from("No disk attached"));
    }
    let (_, before, _) = crate::storage::read_span(0, 1 << 20)?;
    let restarts = SERVICES.lock().first().map_or(0, |s| s.restarts);
    crash_next();
    let (_, after, us) = crate::storage::read_span(0, 1 << 20)?;
    let now = SERVICES.lock().first().map_or(0, |s| s.restarts);
    if now == restarts {
        return Err(String::from("The driver did not crash"));
    }
    if before != after {
        return Err(String::from("The read came back different"));
    }
    Ok(format!("The disk driver crashed mid-read; NOVA fenced the disk, restarted the driver and replayed. 1 MiB read intact in {} ms", us / 1000))
}

// ---- event-driven services: USB ------------------------------------------------------

/// Read the records a USB driver left in its data pages.
fn usb_records(mb: u64, data: &[u64]) -> Vec<[u8; 64]> {
    let n = (rd32(mb, MB_COUNT) as usize).min(DATA_BYTES / 64);
    let mut out = Vec::with_capacity(n);
    for k in 0..n {
        let (page, off) = (data[k * 64 / 4096], (k * 64 % 4096) as u64);
        let mut r = [0u8; 64];
        for (j, b) in r.iter_mut().enumerate() {
            *b = unsafe { core::ptr::read_volatile((phys_to_virt(page) + off + j as u64) as *const u8) };
        }
        out.push(r);
    }
    wr32(mb, MB_COUNT, 0);
    out
}

/// Start the USB driver service for an xHCI controller. Whatever is plugged in at boot
/// is reported straight away.
pub fn start_usb(dev: &Device) -> Result<usize, String> {
    let (pid, mb, data) = launch("xhcidrv", dev)?;
    let recs = usb_records(mb, &data);
    let irq = task::driver_irq(pid);
    let seen = irq.map_or(0, |i| super::IRQ_COUNT[i].load(Ordering::Relaxed));
    let ports = rd32(mb, MB_PORTS);
    let interrupts = rd32(mb, MB_IRQ) != 0;
    let mut s = SERVICES.lock();
    s.push(Service {
        dev: *dev,
        driver: "xhcidrv",
        pid,
        mailbox: mb,
        data,
        sectors: ports as u64,
        read_only: false,
        interrupts,
        requests: 0,
        restarts: 0,
        crashes: Vec::new(),
        dead: None,
        irq,
        seen,
        usb: true,
    });
    let i = s.len() - 1;
    drop(s);
    let _ = super::usb::records(&recs);
    apply_storage(i);
    Ok(i)
}

/// Has an event-driven driver's device interrupted since we last woke it?
pub fn pending() -> bool {
    let Some(s) = SERVICES.try_lock() else { return false };
    USB_CRASH_NEXT.load(Ordering::Relaxed)
        || s.iter().any(|x| x.usb && x.dead.is_none() && x.irq.is_some_and(|i| super::IRQ_COUNT[i].load(Ordering::Relaxed) != x.seen))
}

/// Wake event-driven drivers whose devices interrupted; returns input for the desktop.
/// Called from the idle loop (never from an interrupt, never nested).
pub fn pump() -> Vec<super::usb::Input> {
    let mut input = Vec::new();
    let n = SERVICES.lock().len();
    for i in 0..n {
        let job = {
            let mut s = SERVICES.lock();
            let x = &mut s[i];
            if !x.usb || x.dead.is_some() {
                continue;
            }
            let now = x.irq.map_or(x.seen, |k| super::IRQ_COUNT[k].load(Ordering::Relaxed));
            let crash = USB_CRASH_NEXT.load(Ordering::Relaxed);
            if now == x.seen && !crash && !USB_RESTART.load(Ordering::Relaxed) {
                continue;
            }
            USB_CRASH_NEXT.store(false, Ordering::Relaxed);
            x.seen = now;
            (x.pid, x.mailbox, x.data.clone(), x.dev, crash)
        };
        let (pid, mb, data, dev, crash) = job;
        wr32(mb, MB_OP, if crash { 2 } else { 1 });
        let ev = Event { kind: EV_REQUEST, id: SEQ.fetch_add(1, Ordering::Relaxed), key: 0 };
        let state = if USB_RESTART.swap(false, Ordering::Relaxed) {
            // The driver died during a storage request; it is already gone.
            State::Ended(task::gone_outcome())
        } else {
            task::call_driver(pid, ev)
        };
        match state {
            State::Waiting => {
                let recs = usb_records(mb, &data);
                if let Some(s) = SERVICES.lock().get_mut(i) {
                    s.requests += 1;
                }
                input.extend(super::usb::records(&recs));
                apply_storage(i);
            }
            State::Ended(o) => {
                let why = match (&o.ending, &o.message) {
                    (_, Some(m)) => m.clone(),
                    (task::Ending::Killed { reason, .. }, _) => reason.clone(),
                    (task::Ending::Refused(r), _) => String::from(*r),
                    (task::Ending::Exited(c), _) => format!("exited with {}", c),
                };
                let name = super::describe(&dev);
                crate::klog!("devices: driver for {} STOPPED ({}); device fenced", name, why);
                if !replay_on() {
                    if let Some(s) = SERVICES.lock().get_mut(i) {
                        s.crashes.push(why);
                        s.dead = Some(String::from("crashed; restart is off (negative-control boot)"));
                    }
                    continue;
                }
                super::usb::driver_restarted();
                let t0 = crate::time::now_us();
                match launch("xhcidrv", &dev) {
                    Ok((pid, mb, data)) => {
                        let recs = usb_records(mb, &data);
                        let irq = task::driver_irq(pid);
                        if let Some(s) = SERVICES.lock().get_mut(i) {
                            s.crashes.push(why);
                            s.pid = pid;
                            s.mailbox = mb;
                            s.data = data;
                            s.irq = irq;
                            s.seen = irq.map_or(0, |k| super::IRQ_COUNT[k].load(Ordering::Relaxed));
                            s.restarts += 1;
                        }
                        crate::klog!("devices: driver for {} restarted in {} ms; devices re-read", name, (crate::time::now_us() - t0) / 1000);
                        input.extend(super::usb::records(&recs));
                        apply_storage(i);
                    }
                    Err(e) => {
                        if let Some(s) = SERVICES.lock().get_mut(i) {
                            s.crashes.push(why);
                            s.dead = Some(format!("restart failed: {}", e));
                        }
                    }
                }
            }
        }
    }
    input
}

/// Apply USB stick arrivals and departures to storage (idle loop only).
fn apply_storage(svc: usize) {
    for ch in super::usb::take_storage_changes() {
        match ch {
            super::usb::StorageChange::Attach { port, sectors, name } => crate::storage::usb_attach(svc, port, sectors, &name),
            super::usb::StorageChange::Detach { port } => crate::storage::usb_detach(svc, Some(port)),
            super::usb::StorageChange::DetachAll => crate::storage::usb_detach(svc, None),
        }
    }
}

/// One block request to a USB stick through the USB driver (works nested, like disks).
/// No replay: if the stick or the driver goes away mid-request, the request fails cleanly.
pub fn usb_request(i: usize, port: u8, write: bool, lba: u64, count: u32, buf: &mut [u8]) -> Result<(), Failure> {
    let bytes = count as usize * 512;
    if count == 0 || bytes > DATA_BYTES || buf.len() < bytes {
        return Err(Failure::Bad);
    }
    let (pid, mb, data) = {
        let s = SERVICES.lock();
        let Some(svc) = s.get(i) else { return Err(Failure::Bad) };
        if svc.dead.is_some() || !svc.usb {
            return Err(Failure::DriverGone);
        }
        (svc.pid, svc.mailbox, svc.data.clone())
    };
    wr32(mb, MB_OP, if write { 4 } else { 3 });
    wr32(mb, MB_FLAGS, port as u32);
    wr64(mb, MB_LBA, lba);
    wr32(mb, MB_COUNT, count);
    wr32(mb, MB_STATUS, 0xFFFF_FFFF);
    if write {
        copy_pages(&data, bytes, |page, off, n| unsafe { core::ptr::copy_nonoverlapping(buf[off..].as_ptr(), phys_to_virt(page) as *mut u8, n) });
    }
    let ev = Event { kind: EV_REQUEST, id: SEQ.fetch_add(1, Ordering::Relaxed), key: 0 };
    match task::call_driver(pid, ev) {
        State::Waiting => {
            let status = rd32(mb, MB_STATUS);
            wr32(mb, MB_COUNT, 0);
            if status == 0 && !write {
                copy_pages(&data, bytes, |page, off, n| unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(page) as *const u8, buf[off..].as_mut_ptr(), n) });
            }
            match status {
                0 => Ok(()),
                3 => Err(Failure::Bad),
                _ => Err(Failure::Device),
            }
        }
        State::Ended(_) => {
            // Restarted from the idle loop (pump), never from inside a storage request.
            USB_RESTART.store(true, Ordering::Relaxed);
            Err(Failure::DriverGone)
        }
    }
}

static USB_RESTART: AtomicBool = AtomicBool::new(false);

/// Make the USB driver crash the next time it is woken (tests only; agent `usb-crash`).
pub fn usb_crash_next() {
    USB_CRASH_NEXT.store(true, Ordering::Relaxed);
}
