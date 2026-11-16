//! The NVMe driver: NVM Express SSDs (what most laptops and desktops boot from), as a
//! sandboxed driver service, speaking the same mailbox protocol as the virtio disk driver
//! (`blkdrv`), so the kernel treats every disk alike and restarts / replays the same way.
//!
//! One device (the SSD the kernel lent it), DMA only into this program's buffers at I/O
//! virtual addresses (IOMMU), interrupts by MSI-X (the kernel keeps the table), registers
//! from a read-only copy of configuration space. Admin queue + one I/O queue pair.

#![no_std]
#![no_main]

use nova_app::*;

#[global_allocator]
static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();

const SYS_DEV_MAP: u64 = 13;
const SYS_DEV_DMA: u64 = 14;
const SYS_DEV_IRQ: u64 = 15;

// Mailbox layout: identical to blkdrv (kernel/src/devices/service.rs).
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
const READY: u32 = 0x4E42_4C4B; // "NBLK": a block driver
const DATA_PAGES: u64 = 16;
const QDEPTH: u32 = 16;

fn r32(a: u64) -> u32 {
    unsafe { core::ptr::read_volatile(a as *const u32) }
}
fn w32(a: u64, v: u32) {
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}
fn r64(a: u64) -> u64 {
    r32(a) as u64 | (r32(a + 4) as u64) << 32
}
fn w64(a: u64, v: u64) {
    w32(a, v as u32);
    w32(a + 4, (v >> 32) as u32);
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

struct Queue {
    sq: u64,
    sq_io: u64,
    cq: u64,
    cq_io: u64,
    tail: u32,
    head: u32,
    phase: u32,
    sq_db: u64,
    cq_db: u64,
}

impl Queue {
    fn new(bar: u64, qid: u64, stride: u64) -> Queue {
        let (sq, cq) = (dma(1), dma(1));
        Queue {
            sq,
            sq_io: iova(sq),
            cq,
            cq_io: iova(cq),
            tail: 0,
            head: 0,
            phase: 1,
            sq_db: bar + 0x1000 + (2 * qid) * stride,
            cq_db: bar + 0x1000 + (2 * qid + 1) * stride,
        }
    }
}

struct Nvme {
    admin: Queue,
    io: Queue,
    cid: u16,
    irq: bool,
    irq_seen: u64,
    irqs: u64,
    sleeps: u64,
    prp_list: u64,
    prp_list_io: u64,
    data_io: [u64; DATA_PAGES as usize],
}

impl Nvme {
    /// Submit one command on `q` and wait for its completion. Returns the status field.
    fn run(&mut self, admin: bool, cmd: [u32; 16], crash: bool) -> Result<u32, u16> {
        self.cid = self.cid.wrapping_add(1);
        let cid = self.cid;
        let (irq, mut seen) = (self.irq, self.irq_seen);
        let (mut irqs, mut sleeps) = (self.irqs, self.sleeps);
        let q = if admin { &mut self.admin } else { &mut self.io };
        let e = q.sq + 64 * q.tail as u64;
        for (k, d) in cmd.iter().enumerate() {
            w32(e + 4 * k as u64, *d);
        }
        w32(e, (cmd[0] & 0xFFFF) | (cid as u32) << 16);
        q.tail = (q.tail + 1) % QDEPTH;
        fence();
        w32(q.sq_db, q.tail);
        if crash {
            // A driver bug, mid-transfer: the SSD is still working on our buffers.
            unsafe { core::ptr::write_volatile(8 as *mut u64, 0xDEAD) };
        }
        let start = uptime_us();
        let result = loop {
            let c = q.cq + 16 * q.head as u64;
            let dw3 = r32(c + 12);
            if (dw3 >> 16) & 1 == q.phase {
                fence();
                let status = ((dw3 >> 17) & 0x7FFF) as u16;
                let dw0 = r32(c);
                q.head += 1;
                if q.head == QDEPTH {
                    q.head = 0;
                    q.phase ^= 1;
                }
                w32(q.cq_db, q.head);
                if dw3 & 0xFFFF != cid as u32 {
                    continue; // a stale completion: keep looking for ours
                }
                break if status == 0 { Ok(dw0) } else { Err(status) };
            }
            if uptime_us() - start > 5_000_000 {
                break Err(0xFFFF);
            }
            if irq {
                sleeps += 1;
                let n = unsafe { syscall3(SYS_DEV_IRQ, seen, 1_000_000, 0) };
                if n >= 0 {
                    irqs += (n as u64).wrapping_sub(seen);
                    seen = n as u64;
                }
            } else {
                core::hint::spin_loop();
            }
        };
        self.irq_seen = seen;
        self.irqs = irqs;
        self.sleeps = sleeps;
        result
    }

    fn rw(&mut self, write: bool, lba: u64, count: u32, crash: bool) -> u32 {
        let bytes = count as u64 * 512;
        if count == 0 || bytes > DATA_PAGES * 4096 {
            return 3;
        }
        let pages = bytes.div_ceil(4096) as usize;
        let prp2 = match pages {
            1 => 0,
            2 => self.data_io[1],
            _ => {
                for k in 1..pages {
                    unsafe { core::ptr::write_volatile((self.prp_list + 8 * (k as u64 - 1)) as *mut u64, self.data_io[k]) };
                }
                self.prp_list_io
            }
        };
        let mut c = [0u32; 16];
        c[0] = if write { 0x01 } else { 0x02 };
        c[1] = 1; // namespace 1
        c[6] = self.data_io[0] as u32;
        c[7] = (self.data_io[0] >> 32) as u32;
        c[8] = prp2 as u32;
        c[9] = (prp2 >> 32) as u32;
        c[10] = lba as u32;
        c[11] = (lba >> 32) as u32;
        c[12] = count - 1;
        match self.run(false, c, crash) {
            Ok(_) => 0,
            Err(0xFFFF) => 2,
            Err(_) => 1,
        }
    }
}

fn start(cfg: &[u8], mb: u64) -> Nvme {
    if cfg.len() < 64 || cfg[0x0B] != 0x01 || cfg[0x0A] != 0x08 {
        exit_with(4, "not an NVMe controller");
    }
    let bar = unsafe { syscall3(SYS_DEV_MAP, 0, 0, 0) };
    if bar < 0 {
        exit_with(if bar == -1 { 1 } else { 2 }, "could not map the SSD's registers");
    }
    let bar = bar as u64;
    let cap = r64(bar);
    let stride = 4u64 << ((cap >> 32) & 0xF);
    let timeout_us = (((cap >> 24) & 0xFF).max(1)) * 500_000;
    // Disable, then wait until the controller says it stopped.
    w32(bar + 0x14, 0);
    let t = uptime_us();
    while r32(bar + 0x1C) & 1 != 0 && (uptime_us() - t) < timeout_us as i64 {}
    let admin = Queue::new(bar, 0, stride);
    let io = Queue::new(bar, 1, stride);
    w32(bar + 0x24, ((QDEPTH - 1) << 16) | (QDEPTH - 1));
    w64(bar + 0x28, admin.sq_io);
    w64(bar + 0x30, admin.cq_io);
    w32(bar + 0x14, 1 | (6 << 16) | (4 << 20)); // enable; 64-byte SQ and 16-byte CQ entries
    let t = uptime_us();
    while r32(bar + 0x1C) & 3 != 1 && (uptime_us() - t) < timeout_us as i64 {}
    if r32(bar + 0x1C) & 3 != 1 {
        exit_with(4, "the SSD did not become ready");
    }
    let probe = unsafe { syscall3(SYS_DEV_IRQ, u64::MAX, 0, 0) };
    let prp_list = dma(1);
    let data = dma(DATA_PAGES);
    let mut data_io = [0u64; DATA_PAGES as usize];
    for (k, d) in data_io.iter_mut().enumerate() {
        *d = iova(data + k as u64 * 4096);
    }
    let mut n = Nvme {
        admin,
        io,
        cid: 0,
        irq: probe >= 0,
        irq_seen: probe.max(0) as u64,
        irqs: 0,
        sleeps: 0,
        prp_list,
        prp_list_io: iova(prp_list),
        data_io,
    };
    // I/O completion queue (interrupts on vector 0), then its submission queue.
    let mut c = [0u32; 16];
    c[0] = 0x05;
    c[6] = n.io.cq_io as u32;
    c[7] = (n.io.cq_io >> 32) as u32;
    c[10] = ((QDEPTH - 1) << 16) | 1;
    c[11] = if n.irq { 0b11 } else { 0b01 };
    if n.run(true, c, false).is_err() {
        exit_with(4, "the SSD refused an I/O completion queue");
    }
    let mut c = [0u32; 16];
    c[0] = 0x01;
    c[6] = n.io.sq_io as u32;
    c[7] = (n.io.sq_io >> 32) as u32;
    c[10] = ((QDEPTH - 1) << 16) | 1;
    c[11] = (1 << 16) | 1;
    if n.run(true, c, false).is_err() {
        exit_with(4, "the SSD refused an I/O submission queue");
    }
    // Identify namespace 1 into the first data page: size and block size (hostile: checked).
    let mut c = [0u32; 16];
    c[0] = 0x06;
    c[1] = 1;
    c[6] = n.data_io[0] as u32;
    c[7] = (n.data_io[0] >> 32) as u32;
    if n.run(true, c, false).is_err() {
        exit_with(4, "the SSD has no namespace 1");
    }
    let nsze = unsafe { core::ptr::read_volatile(data as *const u64) };
    let flbas = unsafe { core::ptr::read_volatile((data + 26) as *const u8) } & 0xF;
    let lbaf = r32(data + 128 + 4 * flbas as u64);
    let lbads = (lbaf >> 16) & 0xFF;
    if lbads != 9 {
        exit_with(4, "the SSD's sectors aren't 512 bytes");
    }
    if unsafe { syscall3(SYS_DEV_DMA, mb, 2, data) } < 0 {
        exit_with(3, "the kernel refused the mailbox");
    }
    unsafe { core::ptr::write_volatile((mb + MB_SECTORS) as *mut u64, nsze) };
    w32(mb + MB_RO, 0);
    w32(mb + MB_IRQ, n.irq as u32);
    n
}

#[no_mangle]
pub extern "C" fn _start(_arg: u64, input: u64, len: u64) -> ! {
    if input == 0 || len < 64 || len > 4096 {
        exit_with(4, "no configuration space");
    }
    let cfg = unsafe { core::slice::from_raw_parts(input as *const u8, len as usize) };
    let mb = dma(1);
    let mut n = start(cfg, mb);
    w32(mb + MB_READY, READY);
    loop {
        let ev = wait();
        let op = r32(mb + MB_OP);
        let crash = r32(mb + MB_FLAGS) & 1 != 0 && ev.key & 1 != 0;
        let lba = unsafe { core::ptr::read_volatile((mb + MB_LBA) as *const u64) };
        let status = match op {
            1 | 2 => n.rw(op == 2, lba, r32(mb + MB_COUNT), crash),
            _ => 3,
        };
        unsafe {
            core::ptr::write_volatile((mb + MB_IRQS) as *mut u64, n.irqs);
            core::ptr::write_volatile((mb + MB_SLEEPS) as *mut u64, n.sleeps);
        }
        w32(mb + MB_STATUS, status);
    }
}
