//! The disk driver: virtio-blk (modern, memory-mapped interface), as a sandboxed cell.
//!
//! NOVA's kernel contains no disk driver. Every sector the system reads or writes, its own
//! store included, goes through this ring-3 program:
//!   * it sees one device: the disk the kernel lent it (`device` capability + grant);
//!   * its device can reach only this program's own DMA buffers (IOMMU domain), at I/O
//!     virtual addresses; it never learns a physical address;
//!   * it sleeps until its device interrupts (MSI-X, routed by the kernel, which keeps the
//!     interrupt table to itself) instead of spinning;
//!   * if it crashes, the kernel stops the device, starts a fresh copy and replays the
//!     request, so the program that asked never notices.
//!
//! Start-up input: a read-only copy of the device's PCI configuration space (256 bytes),
//! from which the driver finds its registers. Then it serves requests forever: the kernel
//! writes one into the mailbox (a DMA page the driver registered) and wakes it with an
//! event; the driver performs it and waits again.

#![no_std]
#![no_main]

use nova_app::*;

#[global_allocator]
static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();

const SYS_DEV_MAP: u64 = 13;
const SYS_DEV_DMA: u64 = 14;
const SYS_DEV_IRQ: u64 = 15;

/// Mailbox layout (shared with kernel/src/storage/blk.rs).
const MB_OP: u64 = 0; // u32: 1 read, 2 write, 3 flush
const MB_FLAGS: u64 = 4; // u32: bit 0 = crash mid-request (fault injection, tests only)
const MB_LBA: u64 = 8; // u64
const MB_COUNT: u64 = 16; // u32 sectors
const MB_STATUS: u64 = 20; // u32: 0 ok, 1 device error, 2 timeout, 3 bad request
const MB_SECTORS: u64 = 24; // u64 capacity
const MB_RO: u64 = 32; // u32
const MB_IRQ: u64 = 36; // u32: 1 = interrupts, 0 = polling
const MB_IRQS: u64 = 40; // u64 interrupts taken
const MB_SLEEPS: u64 = 48; // u64 times it slept waiting for the device
const MB_READY: u64 = 56; // u32 magic once initialised
const READY: u32 = 0x4E42_4C4B; // "NBLK"

const DATA_PAGES: u64 = 16;
const QSIZE: u16 = 32;

fn r<T: Copy>(a: u64) -> T {
    unsafe { core::ptr::read_volatile(a as *const T) }
}
fn w<T: Copy>(a: u64, v: T) {
    unsafe { core::ptr::write_volatile(a as *mut T, v) }
}
fn fence() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

fn dma(pages: u64) -> u64 {
    let va = unsafe { syscall3(SYS_DEV_DMA, pages, 0, 0) };
    if va < 0 {
        exit_with(3, "no DMA memory");
    }
    va as u64
}
fn iova(va: u64) -> u64 {
    let a = unsafe { syscall3(SYS_DEV_DMA, va, 1, 0) };
    if a < 0 {
        exit_with(3, "no device address");
    }
    a as u64
}

struct Caps {
    common: (u8, u32),
    notify: (u8, u32, u32),
    device: (u8, u32),
}

/// Find the virtio structures in the configuration-space copy (hostile input: bounded).
fn caps(cfg: &[u8]) -> Option<Caps> {
    let rd32 = |o: usize| cfg.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let (mut common, mut notify, mut device) = (None, None, None);
    let mut at = *cfg.get(0x34)? as usize & !3;
    for _ in 0..48 {
        if at < 0x40 || at + 16 > cfg.len() {
            break;
        }
        if cfg[at] == 0x09 {
            let (kind, bar, off) = (cfg[at + 3], cfg[at + 4], rd32(at + 8)?);
            match kind {
                1 => common = Some((bar, off)),
                2 => notify = Some((bar, off, rd32(at + 16).unwrap_or(0))),
                4 => device = Some((bar, off)),
                _ => {}
            }
        }
        at = cfg[at + 1] as usize & !3;
    }
    Some(Caps { common: common?, notify: notify?, device: device? })
}

fn bar(n: u8) -> u64 {
    let va = unsafe { syscall3(SYS_DEV_MAP, n as u64, 0, 0) };
    if va < 0 {
        exit_with(if va == -1 { 1 } else { 2 }, "could not map the disk's registers");
    }
    va as u64
}

struct Disk {
    common: u64,
    notify: u64,
    queue: u64, // driver address of the ring page
    queue_io: u64,
    data_io: [u64; DATA_PAGES as usize],
    avail_idx: u16,
    used_seen: u16,
    irq: bool,
    irq_seen: u64,
    irqs: u64,
    sleeps: u64,
}

// Ring page layout: descriptors at 0 (32 × 16), avail at 512, used at 1024,
// request header at 2048, status byte at 2064.
const AVAIL: u64 = 512;
const USED: u64 = 1024;
const HDR: u64 = 2048;
const STATUS: u64 = 2064;

impl Disk {
    fn desc(&self, i: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let d = self.queue + 16 * i as u64;
        w(d, addr);
        w(d + 8, len);
        w(d + 12, flags);
        w(d + 14, next);
    }

    /// One request; returns the status for the mailbox. `crash`: fault injection.
    fn request(&mut self, write: bool, lba: u64, count: u32, crash: bool) -> u32 {
        const NEXT: u16 = 1;
        const DEV_WRITES: u16 = 2;
        let bytes = count as u64 * 512;
        if count == 0 || bytes > DATA_PAGES * 4096 {
            return 3;
        }
        w(self.queue + HDR, if write { 1u32 } else { 0u32 });
        w(self.queue + HDR + 4, 0u32);
        w(self.queue + HDR + 8, lba);
        w(self.queue + STATUS, 0xFFu8);
        self.desc(0, self.queue_io + HDR, 16, NEXT, 1);
        let pages = bytes.div_ceil(4096) as u16;
        for i in 0..pages {
            let len = (bytes - i as u64 * 4096).min(4096) as u32;
            self.desc(1 + i, self.data_io[i as usize], len, NEXT | if write { 0 } else { DEV_WRITES }, 2 + i);
        }
        self.desc(1 + pages, self.queue_io + STATUS, 1, DEV_WRITES, 0);
        let slot = (self.avail_idx % QSIZE) as u64;
        w(self.queue + AVAIL + 4 + 2 * slot, 0u16);
        fence();
        self.avail_idx = self.avail_idx.wrapping_add(1);
        w(self.queue + AVAIL + 2, self.avail_idx);
        fence();
        w(self.notify, 0u16);
        if crash {
            // A driver bug, mid-transfer: the device is still working on our buffers.
            unsafe { core::ptr::write_volatile(8 as *mut u64, 0xDEAD) };
        }
        let start = uptime_us();
        loop {
            fence();
            let idx: u16 = r(self.queue + USED + 2);
            if idx != self.used_seen {
                self.used_seen = idx;
                break;
            }
            if uptime_us() - start > 5_000_000 {
                return 2;
            }
            if self.irq {
                // Sleep until the disk interrupts (or 1 s passes).
                self.sleeps += 1;
                let n = unsafe { syscall3(SYS_DEV_IRQ, self.irq_seen, 1_000_000, 0) };
                if n >= 0 {
                    self.irqs += (n as u64).wrapping_sub(self.irq_seen);
                    self.irq_seen = n as u64;
                }
            } else {
                core::hint::spin_loop();
            }
        }
        fence();
        match r::<u8>(self.queue + STATUS) {
            0 => 0,
            _ => 1,
        }
    }
}

fn start(cfg: &[u8], mb: u64) -> Disk {
    let Some(c) = caps(cfg) else { exit_with(4, "not a modern virtio device") };
    let common = bar(c.common.0) + c.common.1 as u64;
    let notify_base = bar(c.notify.0) + c.notify.1 as u64;
    let devcfg = bar(c.device.0) + c.device.1 as u64;
    // Reset, then ACKNOWLEDGE | DRIVER.
    w(common + 0x14, 0u8);
    for _ in 0..1_000_000 {
        if r::<u8>(common + 0x14) == 0 {
            break;
        }
    }
    w(common + 0x14, 1u8 | 2);
    w(common, 0u32);
    let f0: u32 = r(common + 4);
    w(common, 1u32);
    let f1: u32 = r(common + 4);
    if f1 & 1 == 0 {
        w(common + 0x14, 0x80u8); // FAILED
        exit_with(4, "disk does not offer VIRTIO_F_VERSION_1");
    }
    let ro = f0 & (1 << 5) != 0;
    w(common + 8, 0u32);
    w(common + 0x0C, if ro { 1u32 << 5 } else { 0 });
    // VIRTIO_F_ACCESS_PLATFORM (bit 33): the disk's DMA goes through the IOMMU, so it
    // must be accepted whenever offered; a virtio device without it would bypass the fence.
    w(common + 8, 1u32);
    w(common + 0x0C, 1u32 | (f1 & 2)); // VERSION_1 (+ ACCESS_PLATFORM)
    w(common + 0x14, 1u8 | 2 | 8); // FEATURES_OK
    if r::<u8>(common + 0x14) & 8 == 0 {
        exit_with(4, "disk refused our features");
    }
    w(common + 0x10, 0xFFFFu16); // no interrupt for configuration changes
    w(common + 0x16, 0u16); // queue 0
    let max: u16 = r(common + 0x18);
    if max == 0 {
        exit_with(4, "disk has no request queue");
    }
    let qs = QSIZE.min(max);
    w(common + 0x18, qs);
    // Interrupts: the kernel programmed MSI-X entry 0 for us; ask the disk to use it.
    w(common + 0x1A, 0u16);
    let irq = r::<u16>(common + 0x1A) == 0;
    let queue = dma(1);
    let queue_io = iova(queue);
    w(common + 0x20, queue_io);
    w(common + 0x28, queue_io + AVAIL);
    w(common + 0x30, queue_io + USED);
    let noff: u16 = r(common + 0x1E);
    let notify = notify_base + noff as u64 * c.notify.2 as u64;
    w(common + 0x1C, 1u16); // enable
    w(common + 0x14, 1u8 | 2 | 8 | 4); // DRIVER_OK
    let data = dma(DATA_PAGES);
    let mut data_io = [0u64; DATA_PAGES as usize];
    for (i, d) in data_io.iter_mut().enumerate() {
        *d = iova(data + i as u64 * 4096);
    }
    // Tell the kernel where requests and data go.
    if unsafe { syscall3(SYS_DEV_DMA, mb, 2, data) } < 0 {
        exit_with(3, "the kernel refused the mailbox");
    }
    let sectors: u64 = r(devcfg);
    w(mb + MB_SECTORS, sectors);
    w(mb + MB_RO, ro as u32);
    w(mb + MB_IRQ, irq as u32);
    Disk { common, notify, queue, queue_io, data_io, avail_idx: 0, used_seen: 0, irq, irq_seen: 0, irqs: 0, sleeps: 0 }
}

#[no_mangle]
pub extern "C" fn _start(_arg: u64, input: u64, len: u64) -> ! {
    if input == 0 || len < 64 || len > 4096 {
        exit_with(4, "no configuration space");
    }
    let cfg = unsafe { core::slice::from_raw_parts(input as *const u8, len as usize) };
    let mb = dma(1);
    let mut disk = start(cfg, mb);
    let _ = disk.common;
    w(mb + MB_READY, READY);
    loop {
        let ev = wait();
        let op: u32 = r(mb + MB_OP);
        let flags: u32 = r(mb + MB_FLAGS);
        let crash = flags & 1 != 0 && ev.key & 1 != 0;
        let status = match op {
            1 | 2 => disk.request(op == 2, r(mb + MB_LBA), r(mb + MB_COUNT), crash),
            _ => 3,
        };
        w(mb + MB_IRQS, disk.irqs);
        w(mb + MB_SLEEPS, disk.sleeps);
        w(mb + MB_STATUS, status);
    }
}
