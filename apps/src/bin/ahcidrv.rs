//! The SATA driver: an AHCI controller (SATA hard disks and SSDs), as a sandboxed driver
//! service speaking the same mailbox protocol as every NOVA disk driver. It serves the
//! first SATA disk on the controller (ATAPI devices such as CD drives are left alone).
//!
//! One device (the controller the kernel lent it), DMA only into this program's buffers
//! at I/O virtual addresses (IOMMU), interrupts by MSI routed by the kernel (the driver
//! can't reach configuration space), restart and replay by the kernel.

#![no_std]
#![no_main]

use nova_app::*;

#[global_allocator]
static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();

const SYS_DEV_MAP: u64 = 13;
const SYS_DEV_DMA: u64 = 14;
const SYS_DEV_IRQ: u64 = 15;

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
const READY: u32 = 0x4E42_4C4B;
const DATA_PAGES: u64 = 16;

fn r32(a: u64) -> u32 {
    unsafe { core::ptr::read_volatile(a as *const u32) }
}
fn w32(a: u64, v: u32) {
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}
fn w8(a: u64, v: u8) {
    unsafe { core::ptr::write_volatile(a as *mut u8, v) }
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
    let a = unsafe { syscall3(SYS_DEV_DMA, va & !0xFFF, 1, 0) };
    if a < 0 {
        exit_with(3, "no device address");
    }
    a as u64 + (va & 0xFFF)
}

struct Sata {
    port: u64, // register block of our port
    table: u64,
    data_io: [u64; DATA_PAGES as usize],
    irq: bool,
    irq_seen: u64,
    irqs: u64,
    sleeps: u64,
}

impl Sata {
    /// One ATA command through command slot 0. `bytes` of data in the data pages.
    fn command(&mut self, cmd: u8, lba: u64, count: u16, write: bool, bytes: usize, crash: bool) -> u32 {
        let t = self.table;
        for k in 0..20 {
            w32(t + 4 * k, 0);
        }
        // Register H2D FIS.
        w8(t, 0x27);
        w8(t + 1, 0x80);
        w8(t + 2, cmd);
        w8(t + 4, lba as u8);
        w8(t + 5, (lba >> 8) as u8);
        w8(t + 6, (lba >> 16) as u8);
        w8(t + 7, 0x40);
        w8(t + 8, (lba >> 24) as u8);
        w8(t + 9, (lba >> 32) as u8);
        w8(t + 10, (lba >> 40) as u8);
        w8(t + 12, count as u8);
        w8(t + 13, (count >> 8) as u8);
        // Physical region descriptors, one per 4 KiB page.
        let n = bytes.div_ceil(4096);
        for k in 0..n {
            let p = t + 0x80 + 16 * k as u64;
            let len = (bytes - k * 4096).min(4096) as u32;
            w32(p, self.data_io[k] as u32);
            w32(p + 4, (self.data_io[k] >> 32) as u32);
            w32(p + 8, 0);
            w32(p + 12, (len - 1) | if k + 1 == n { 1 << 31 } else { 0 });
        }
        // Command header 0 (the list lives in the page before the table).
        let hdr = t - 4096;
        w32(hdr, 5 | if write { 1 << 6 } else { 0 } | (n as u32) << 16);
        w32(hdr + 4, 0);
        fence();
        let p = self.port;
        w32(p + 0x10, u32::MAX); // clear interrupt status
        w32(p + 0x38, 1); // issue slot 0
        if crash {
            unsafe { core::ptr::write_volatile(8 as *mut u64, 0xDEAD) };
        }
        let start = uptime_us();
        loop {
            fence();
            if r32(p + 0x38) & 1 == 0 {
                break;
            }
            if r32(p + 0x10) & (1 << 30) != 0 {
                return 1; // task file error
            }
            if uptime_us() - start > 5_000_000 {
                return 2;
            }
            if self.irq {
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
        if r32(p + 0x20) & 1 != 0 {
            return 1;
        }
        0
    }
}

fn start(cfg: &[u8], mb: u64) -> (Sata, bool) {
    if cfg.len() < 64 || cfg[0x0B] != 0x01 || cfg[0x0A] != 0x06 {
        exit_with(4, "not a SATA (AHCI) controller");
    }
    let abar = unsafe { syscall3(SYS_DEV_MAP, 5, 0, 0) };
    if abar < 0 {
        exit_with(if abar == -1 { 1 } else { 2 }, "could not map the controller's registers");
    }
    let abar = abar as u64;
    w32(abar + 4, r32(abar + 4) | (1 << 31)); // AHCI mode
    let pi = r32(abar + 0x0C);
    let mut found = None;
    for i in 0..32u64 {
        if pi & (1 << i) == 0 {
            continue;
        }
        let p = abar + 0x100 + i * 0x80;
        if r32(p + 0x28) & 0xF == 3 && r32(p + 0x24) == 0x0000_0101 {
            found = Some(p);
            break;
        }
    }
    let probe = unsafe { syscall3(SYS_DEV_IRQ, u64::MAX, 0, 0) };
    let list = dma(2); // command list (1 KiB) + received FIS (256 B) in page 0; command table in page 1
    let data = dma(DATA_PAGES);
    let mut data_io = [0u64; DATA_PAGES as usize];
    for (k, d) in data_io.iter_mut().enumerate() {
        *d = iova(data + k as u64 * 4096);
    }
    if unsafe { syscall3(SYS_DEV_DMA, mb, 2, data) } < 0 {
        exit_with(3, "the kernel refused the mailbox");
    }
    let mut s = Sata { port: found.unwrap_or(0), table: list + 4096, data_io, irq: probe >= 0, irq_seen: probe.max(0) as u64, irqs: 0, sleeps: 0 };
    let Some(p) = found else {
        // No SATA disk on this controller: report an empty one; the kernel stops us.
        return (s, false);
    };
    // Stop the port, give it our command list and FIS area, start it.
    w32(p + 0x18, r32(p + 0x18) & !1);
    let t = uptime_us();
    while r32(p + 0x18) & (1 << 15) != 0 && uptime_us() - t < 500_000 {}
    w32(p + 0x18, r32(p + 0x18) & !(1 << 4));
    let t = uptime_us();
    while r32(p + 0x18) & (1 << 14) != 0 && uptime_us() - t < 500_000 {}
    let (l, f, tb) = (iova(list), iova(list + 1024), iova(list + 4096));
    w32(p, l as u32);
    w32(p + 4, (l >> 32) as u32);
    w32(p + 8, f as u32);
    w32(p + 12, (f >> 32) as u32);
    // Command header 0 points at the command table.
    w32(list + 8, tb as u32);
    w32(list + 12, (tb >> 32) as u32);
    w32(p + 0x30, u32::MAX);
    w32(p + 0x10, u32::MAX);
    w32(p + 0x14, 1 | (1 << 30)); // interrupt on device-to-host FIS and on errors
    w32(abar + 4, r32(abar + 4) | 2); // controller interrupts on
    w32(p + 0x18, r32(p + 0x18) | (1 << 4));
    w32(p + 0x18, r32(p + 0x18) | 1);
    // IDENTIFY DEVICE: size from words 100..103 (LBA48).
    if s.command(0xEC, 0, 0, false, 512, false) != 0 {
        exit_with(4, "the SATA disk did not identify itself");
    }
    let rd = |w: u64| unsafe { core::ptr::read_volatile((data + 2 * w) as *const u16) } as u64;
    let sectors = rd(100) | rd(101) << 16 | rd(102) << 32 | rd(103) << 48;
    unsafe { core::ptr::write_volatile((mb + MB_SECTORS) as *mut u64, sectors) };
    let _ = &mut s;
    (s, true)
}

#[no_mangle]
pub extern "C" fn _start(_arg: u64, input: u64, len: u64) -> ! {
    if input == 0 || len < 64 || len > 4096 {
        exit_with(4, "no configuration space");
    }
    let cfg = unsafe { core::slice::from_raw_parts(input as *const u8, len as usize) };
    let mb = dma(1);
    let (mut s, present) = start(cfg, mb);
    w32(mb + MB_RO, 0);
    w32(mb + MB_IRQ, s.irq as u32);
    w32(mb + MB_READY, READY);
    loop {
        let ev = wait();
        let op = r32(mb + MB_OP);
        let crash = r32(mb + MB_FLAGS) & 1 != 0 && ev.key & 1 != 0;
        let lba = unsafe { core::ptr::read_volatile((mb + MB_LBA) as *const u64) };
        let count = r32(mb + MB_COUNT);
        let status = match op {
            1 | 2 if present && count > 0 && count <= 128 => {
                let write = op == 2;
                s.command(if write { 0x35 } else { 0x25 }, lba, count as u16, write, count as usize * 512, crash)
            }
            _ => 3,
        };
        unsafe {
            core::ptr::write_volatile((mb + MB_IRQS) as *mut u64, s.irqs);
            core::ptr::write_volatile((mb + MB_SLEEPS) as *mut u64, s.sleeps);
        }
        w32(mb + MB_STATUS, status);
    }
}
