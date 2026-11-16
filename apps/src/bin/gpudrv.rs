//! The display driver: virtio-gpu (2D), as a sandboxed driver service.
//!
//! The desktop is composed by the kernel; this program only moves finished pixels to the
//! graphics device and runs its hardware cursor. The pixels live in this program's own
//! DMA pages (the kernel writes damaged rectangles straight into them); the device reads
//! them through the IOMMU at I/O virtual addresses and nothing else. If this driver
//! crashes, the desktop keeps going on the firmware framebuffer and NOVA restarts it.
//!
//! Requests (mailbox op): 1 = show rect (upload + flush), 2 = set cursor image, 3 = move
//! cursor, 9 = crash (tests only). Start-up input: PCI configuration space (256 bytes)
//! followed by the surface width and height (u32 each).

#![no_std]
#![no_main]

extern crate alloc;
use alloc::vec::Vec;
use nova_app::*;

#[global_allocator]
static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();

const SYS_DEV_MAP: u64 = 13;
const SYS_DEV_DMA: u64 = 14;
const SYS_DEV_IRQ: u64 = 15;

// Mailbox (shared with kernel/src/devices/display.rs).
const MB_OP: u64 = 0;
const MB_STATUS: u64 = 20;
const MB_IRQ: u64 = 36;
const MB_IRQS: u64 = 40;
const MB_READY: u64 = 56;
const MB_X: u64 = 64;
const MB_Y: u64 = 68;
const MB_W: u64 = 72;
const MB_H: u64 = 76;
const MB_HOTX: u64 = 80;
const MB_HOTY: u64 = 84;
const MB_UPLOADED: u64 = 88; // bytes sent to the device so far (u64)
const READY: u32 = 0x4E47_5055; // "NGPU"
const DATA_PAGES: u64 = 16;
const QSIZE: u16 = 16;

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
    let a = unsafe { syscall3(SYS_DEV_DMA, va & !0xFFF, 1, 0) };
    if a < 0 {
        exit_with(3, "no device address");
    }
    a as u64 + (va & 0xFFF)
}

fn caps(cfg: &[u8]) -> Option<((u8, u32), (u8, u32, u32))> {
    let rd32 = |o: usize| cfg.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let (mut common, mut notify) = (None, None);
    let mut at = *cfg.get(0x34)? as usize & !3;
    for _ in 0..48 {
        if at < 0x40 || at + 20 > cfg.len() {
            break;
        }
        if cfg[at] == 0x09 {
            let (kind, bar, off) = (cfg[at + 3], cfg[at + 4], rd32(at + 8)?);
            match kind {
                1 => common = Some((bar, off)),
                2 => notify = Some((bar, off, rd32(at + 16).unwrap_or(0))),
                _ => {}
            }
        }
        at = cfg[at + 1] as usize & !3;
    }
    Some((common?, notify?))
}

fn bar(n: u8) -> u64 {
    let va = unsafe { syscall3(SYS_DEV_MAP, n as u64, 0, 0) };
    if va < 0 {
        exit_with(if va == -1 { 1 } else { 2 }, "could not map the GPU's registers");
    }
    va as u64
}

/// One virtqueue, with a page for its rings and a page for request/response buffers.
struct Queue {
    ring: u64,
    buf: u64,
    buf_io: u64,
    notify: u64,
    avail: u16,
    used: u16,
}

const AVAIL: u64 = 256; // 16 descriptors × 16 bytes, then the avail ring
const USED: u64 = 512;

struct Gpu {
    ctl: Queue,
    cur: Queue,
    irq: bool,
    irq_seen: u64,
    irqs: u64,
    width: u32,
    height: u32,
    cursor_ready: bool,
    uploaded: u64,
}

impl Gpu {
    /// Send one command: `parts` = (device address, length) pieces of the request, then a
    /// response of `resp` bytes into the queue's buffer page at 2048. Returns the response type.
    fn send(&mut self, cursor: bool, parts: &[(u64, u32)], resp: u32) -> u32 {
        let (irq, mut seen, mut irqs) = (self.irq, self.irq_seen, self.irqs);
        let q = if cursor { &mut self.cur } else { &mut self.ctl };
        let n = parts.len().min(QSIZE as usize - 1);
        for (i, (a, l)) in parts.iter().take(n).enumerate() {
            let d = q.ring + 16 * i as u64;
            w(d, *a);
            w(d + 8, *l);
            w(d + 12, 1u16); // NEXT
            w(d + 14, (i + 1) as u16);
        }
        let d = q.ring + 16 * n as u64;
        w(d, q.buf_io + 2048);
        w(d + 8, resp);
        w(d + 12, 2u16); // device writes
        w(d + 14, 0u16);
        w(q.buf + 2048, 0u32);
        let slot = (q.avail % QSIZE) as u64;
        w(q.ring + AVAIL + 4 + 2 * slot, 0u16);
        fence();
        q.avail = q.avail.wrapping_add(1);
        w(q.ring + AVAIL + 2, q.avail);
        fence();
        w(q.notify, if cursor { 1u16 } else { 0u16 });
        let start = uptime_us();
        loop {
            fence();
            let idx: u16 = r(q.ring + USED + 2);
            if idx != q.used {
                q.used = idx;
                break;
            }
            if uptime_us() - start > 2_000_000 {
                return 0;
            }
            if irq {
                let k = unsafe { syscall3(SYS_DEV_IRQ, seen, 200_000, 0) };
                if k >= 0 {
                    irqs += (k as u64).wrapping_sub(seen);
                    seen = k as u64;
                }
            } else {
                core::hint::spin_loop();
            }
        }
        self.irq_seen = seen;
        self.irqs = irqs;
        r(q.buf + 2048)
    }

    /// A command whose request fits in the queue's buffer page: `words` after the header.
    fn cmd(&mut self, cursor: bool, kind: u32, words: &[u32]) -> u32 {
        let q = if cursor { &self.cur } else { &self.ctl };
        let (b, io) = (q.buf, q.buf_io);
        for k in 0..6 {
            w(b + 4 * k, 0u32);
        }
        w(b, kind);
        for (i, v) in words.iter().enumerate() {
            w(b + 24 + 4 * i as u64, *v);
        }
        let len = 24 + 4 * words.len() as u32;
        self.send(cursor, &[(io, len)], 24)
    }

    fn show(&mut self, x: u32, y: u32, wd: u32, ht: u32) -> u32 {
        let (x, y) = (x.min(self.width), y.min(self.height));
        let (wd, ht) = (wd.min(self.width - x), ht.min(self.height - y));
        if wd == 0 || ht == 0 {
            return 0;
        }
        let off = (y as u64 * self.width as u64 + x as u64) * 4;
        // TRANSFER_TO_HOST_2D: rect, offset, resource 1. Then RESOURCE_FLUSH: rect, resource 1.
        let a = self.cmd(false, 0x0105, &[x, y, wd, ht, off as u32, (off >> 32) as u32, 1, 0]);
        let b = self.cmd(false, 0x0104, &[x, y, wd, ht, 1, 0]);
        self.uploaded += wd as u64 * ht as u64 * 4;
        if a == 0x1100 && b == 0x1100 {
            0
        } else {
            1
        }
    }
}

fn queue(common: u64, notify_base: u64, mult: u32, index: u16, irq: bool) -> Queue {
    w(common + 0x16, index);
    let max: u16 = r(common + 0x18);
    if max < QSIZE {
        exit_with(4, "the GPU's queues are too small");
    }
    w(common + 0x18, QSIZE);
    w(common + 0x1A, if irq { 0u16 } else { 0xFFFF });
    let ring = dma(1);
    let ring_io = iova(ring);
    let buf = dma(1);
    let buf_io = iova(buf);
    w(common + 0x20, ring_io);
    w(common + 0x28, ring_io + AVAIL);
    w(common + 0x30, ring_io + USED);
    let noff: u16 = r(common + 0x1E);
    w(common + 0x1C, 1u16);
    Queue { ring, buf, buf_io, notify: notify_base + noff as u64 * mult as u64, avail: 0, used: 0 }
}

#[no_mangle]
pub extern "C" fn _start(_arg: u64, input: u64, len: u64) -> ! {
    if input == 0 || len < 264 || len > 4096 {
        exit_with(4, "no configuration space");
    }
    let inp = unsafe { core::slice::from_raw_parts(input as *const u8, len as usize) };
    let (cfg, size) = inp.split_at(256);
    let width = u32::from_le_bytes([size[0], size[1], size[2], size[3]]).clamp(64, 4096);
    let height = u32::from_le_bytes([size[4], size[5], size[6], size[7]]).clamp(64, 4096);
    let Some(((cb, co), (nb, no, mult))) = caps(cfg) else { exit_with(4, "not a modern virtio device") };
    let common = bar(cb) + co as u64;
    let notify_base = bar(nb) + no as u64;
    w(common + 0x14, 0u8);
    for _ in 0..1_000_000 {
        if r::<u8>(common + 0x14) == 0 {
            break;
        }
    }
    w(common + 0x14, 1u8 | 2);
    w(common, 1u32);
    let f1: u32 = r(common + 4);
    if f1 & 1 == 0 {
        exit_with(4, "the GPU does not offer VIRTIO_F_VERSION_1");
    }
    w(common + 8, 0u32);
    w(common + 0x0C, 0u32);
    w(common + 8, 1u32);
    w(common + 0x0C, 1u32 | (f1 & 2)); // VERSION_1 (+ ACCESS_PLATFORM: DMA through the IOMMU)
    w(common + 0x14, 1u8 | 2 | 8);
    if r::<u8>(common + 0x14) & 8 == 0 {
        exit_with(4, "the GPU refused our features");
    }
    w(common + 0x10, 0xFFFFu16);
    let probe = unsafe { syscall3(SYS_DEV_IRQ, u64::MAX, 0, 0) };
    let irq = probe >= 0;
    let ctl = queue(common, notify_base, mult, 0, irq);
    let cur = queue(common, notify_base, mult, 1, irq);
    w(common + 0x14, 1u8 | 2 | 8 | 4); // DRIVER_OK
    let mut g = Gpu { ctl, cur, irq, irq_seen: probe.max(0) as u64, irqs: 0, width, height, cursor_ready: false, uploaded: 0 };

    // The surface: width × height × 4 bytes of our own DMA memory, in 16-page pieces.
    let bytes = width as u64 * height as u64 * 4;
    let pages = bytes.div_ceil(4096);
    let mut vas: Vec<u64> = Vec::with_capacity(pages as usize);
    let mut left = pages;
    while left > 0 {
        let n = left.min(16);
        let va = dma(n);
        for k in 0..n {
            vas.push(va + k * 4096);
        }
        left -= n;
    }
    // Tell the kernel where the pixels go (a page list: it writes damaged rectangles there).
    let list = dma(vas.len().div_ceil(512) as u64);
    for (k, v) in vas.iter().enumerate() {
        w(list + 8 * k as u64, *v);
    }
    let mb = dma(1);
    let data = dma(DATA_PAGES);
    if unsafe { syscall3(SYS_DEV_DMA, mb, 2, data) } < 0 || unsafe { syscall3(SYS_DEV_DMA, list, 3, vas.len() as u64) } < 0 {
        exit_with(3, "the kernel refused the surface");
    }
    // RESOURCE_CREATE_2D (id 1, B8G8R8X8), then attach the backing pages (adjacent device
    // addresses merged), then show it on scanout 0.
    if g.cmd(false, 0x0101, &[1, 2, width, height]) != 0x1100 {
        exit_with(4, "the GPU refused to create the surface");
    }
    let mut ents: Vec<(u64, u32)> = Vec::new();
    for v in &vas {
        let a = iova(*v);
        match ents.last_mut() {
            Some((s, l)) if *s + *l as u64 == a && *l < (1 << 30) => *l += 4096,
            _ => ents.push((a, 4096)),
        }
    }
    let epage = dma(((ents.len() * 16).div_ceil(4096)) as u64);
    for (k, (a, l)) in ents.iter().enumerate() {
        w(epage + 16 * k as u64, *a);
        w(epage + 16 * k as u64 + 8, *l);
        w(epage + 16 * k as u64 + 12, 0u32);
    }
    let b = g.ctl.buf;
    for k in 0..8 {
        w(b + 4 * k, 0u32);
    }
    w(b, 0x0106u32);
    w(b + 24, 1u32);
    w(b + 28, ents.len() as u32);
    let mut parts: Vec<(u64, u32)> = alloc::vec![(g.ctl.buf_io, 32)];
    let total = ents.len() * 16;
    let mut off = 0;
    while off < total {
        let n = (total - off).min(4096);
        parts.push((iova(epage + off as u64), n as u32));
        off += n;
    }
    if parts.len() >= QSIZE as usize || g.send(false, &parts, 24) != 0x1100 {
        exit_with(4, "the GPU refused the surface's memory");
    }
    if g.cmd(false, 0x0103, &[0, 0, width, height, 0, 1]) != 0x1100 {
        exit_with(4, "the GPU refused to show the surface");
    }
    w(mb + MB_IRQ, irq as u32);
    w(mb + MB_READY, READY);
    loop {
        let _ = wait();
        let op: u32 = r(mb + MB_OP);
        let (x, y, wd, ht) = (r::<u32>(mb + MB_X), r::<u32>(mb + MB_Y), r::<u32>(mb + MB_W), r::<u32>(mb + MB_H));
        let st = match op {
            1 => g.show(x, y, wd, ht),
            2 => {
                // Cursor image: 64×64 BGRA in the first four data pages (resource 2).
                let mut ok = true;
                if !g.cursor_ready {
                    ok = g.cmd(false, 0x0101, &[2, 1, 64, 64]) == 0x1100;
                    let b = g.ctl.buf;
                    for k in 0..8 {
                        w(b + 4 * k, 0u32);
                    }
                    w(b, 0x0106u32);
                    w(b + 24, 2u32);
                    w(b + 28, 1u32);
                    w(b + 32, iova(data));
                    w(b + 40, 16384u32);
                    w(b + 44, 0u32);
                    let io = g.ctl.buf_io;
                    ok &= g.send(false, &[(io, 48)], 24) == 0x1100;
                    g.cursor_ready = ok;
                }
                ok &= g.cmd(false, 0x0105, &[0, 0, 64, 64, 0, 0, 2, 0]) == 0x1100;
                // UPDATE_CURSOR: scanout 0 at (x, y), resource 2, hot spot.
                g.cmd(true, 0x0300, &[0, x, y, 0, 2, r(mb + MB_HOTX), r(mb + MB_HOTY), 0]);
                if ok {
                    0
                } else {
                    1
                }
            }
            3 => {
                g.cmd(true, 0x0301, &[0, x, y, 0, 2, 0, 0, 0]);
                0
            }
            9 => unsafe {
                core::ptr::write_volatile(8 as *mut u64, 0xDEAD);
                1
            },
            _ => 3,
        };
        w(mb + MB_IRQS, g.irqs);
        w(mb + MB_UPLOADED, g.uploaded);
        w(mb + MB_STATUS, st);
    }
}
