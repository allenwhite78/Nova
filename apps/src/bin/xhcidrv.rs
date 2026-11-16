//! The USB driver: an xHCI host controller (USB 1.1/2/3), as a sandboxed driver service.
//!
//! Like the disk driver, this is an ordinary ring-3 program. It may drive one device (the
//! USB controller the kernel lent it), whose DMA reaches only this program's own buffers
//! (IOMMU domain), at I/O virtual addresses. It sleeps on the controller's interrupts.
//!
//! What it does: resets and starts the controller, finds what is plugged in (at start and
//! whenever a port changes: hot-plug), enumerates each device (address, descriptors,
//! configuration) and, for HID keyboards and mice in boot protocol, keeps interrupt
//! transfers queued. It reports what happened as 64-byte records in its mailbox data
//! pages: device attached / detached, keyboard report, mouse report.
//!
//! What it does **not** decide: whether a new keyboard's keystrokes are delivered. It
//! reports raw HID reports; the kernel interprets them and holds a new keyboard's
//! keystrokes until a person proves they're at it (the keyboard gate, ADR-0018 H2).
//!
//! Every descriptor a device sends is hostile input: lengths are bounded and checked.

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

// Mailbox layout (shared with kernel/src/devices/service.rs).
const MB_OP: u64 = 0; // 1 = service the controller, 2 = crash (tests), 3 = read, 4 = write
const MB_FLAGS: u64 = 4; // read/write: the port of the USB stick
const MB_LBA: u64 = 8;
const MB_COUNT: u64 = 16; // records written to the data pages (op 1); sectors (ops 3, 4)
const MB_STATUS: u64 = 20;
const MB_IRQ: u64 = 36;
const MB_IRQS: u64 = 40;
const MB_SLEEPS: u64 = 48;
const MB_READY: u64 = 56;
const MB_PORTS: u64 = 60;
const READY: u32 = 0x4E55_5342; // "NUSB"
const DATA_PAGES: u64 = 16;
const MAX_RECORDS: usize = (DATA_PAGES as usize * 4096) / 64;

// Record kinds.
const R_ATTACH: u8 = 1;
const R_DETACH: u8 = 2;
const R_KEYS: u8 = 3;
const R_MOUSE: u8 = 4;

// Device classes we report.
const C_OTHER: u8 = 0;
const C_KEYBOARD: u8 = 1;
const C_MOUSE: u8 = 2;
const C_STORAGE: u8 = 3;
const C_HUB: u8 = 4;

fn r32(a: u64) -> u32 {
    unsafe { core::ptr::read_volatile(a as *const u32) }
}
fn w32(a: u64, v: u32) {
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}
fn w64(a: u64, v: u64) {
    // xHCI 64-bit registers may be written as two dwords, low first.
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
    let a = unsafe { syscall3(SYS_DEV_DMA, va & !0xFFF, 1, 0) };
    if a < 0 {
        exit_with(3, "no device address");
    }
    a as u64 + (va & 0xFFF)
}

/// A producer ring (command ring or transfer ring): 64 TRBs, the last one a link back.
struct Ring {
    va: u64,
    io: u64,
    idx: u64,
    cycle: u32,
}

const RING_TRBS: u64 = 64;

impl Ring {
    fn new() -> Ring {
        let va = dma(1);
        Ring { va, io: iova(va), idx: 0, cycle: 1 }
    }
    /// Enqueue one TRB; returns its device address.
    fn push(&mut self, param: u64, status: u32, control: u32) -> u64 {
        let t = self.va + self.idx * 16;
        let at = self.io + self.idx * 16;
        unsafe {
            core::ptr::write_volatile(t as *mut u64, param);
            core::ptr::write_volatile((t + 8) as *mut u32, status);
        }
        fence();
        w32(t + 12, (control & !1) | self.cycle);
        self.idx += 1;
        if self.idx == RING_TRBS - 1 {
            let l = self.va + self.idx * 16;
            unsafe { core::ptr::write_volatile(l as *mut u64, self.io) };
            w32(l + 8, 0);
            fence();
            w32(l + 12, (6 << 10) | 2 | self.cycle); // Link, toggle cycle
            self.idx = 0;
            self.cycle ^= 1;
        }
        at
    }
}

#[derive(Clone, Copy)]
struct Ev {
    param: u64,
    status: u32,
    control: u32,
}

impl Ev {
    fn kind(&self) -> u32 {
        (self.control >> 10) & 0x3F
    }
    fn code(&self) -> u32 {
        self.status >> 24
    }
    fn slot(&self) -> usize {
        (self.control >> 24) as usize
    }
}

struct Dev {
    slot: usize,
    port: u8,
    speed: u8,
    class: u8,
    vid: u16,
    pid: u16,
    name: [u8; 40],
    out_ctx: u64,
    in_ctx: u64,
    in_io: u64,
    ep0: Ring,
    buf: u64, // one page: [0..2048) descriptors, [2048..) report buffers
    buf_io: u64,
    int_ep: Option<(u8, Ring, u16)>, // (DCI, ring, max packet)
    pending_ctrl: Option<Ev>,
    /// USB mass storage (bulk-only transport): (IN DCI, IN ring, OUT DCI, OUT ring).
    bulk: Option<(u8, Ring, u8, Ring)>,
    pending_bulk: Option<Ev>,
    tag: u32,
    sectors: u64,
}

struct Hc {
    op: u64,
    rt: u64,
    db: u64,
    ports: u8,
    slots: usize,
    ctx: u64, // context size in bytes (32 or 64)
    dcbaa: u64,
    cmd: Ring,
    ev_va: u64,
    ev_io: u64,
    ev_idx: u64,
    ev_cycle: u32,
    devs: Vec<Dev>,
    cmd_done: Option<Ev>,
    port_changes: Vec<u8>,
    records: Vec<[u8; 64]>,
    irq: bool,
    irq_seen: u64,
    irqs: u64,
    sleeps: u64,
}

fn crash_here() -> ! {
    unsafe { core::ptr::write_volatile(8 as *mut u64, 0xDEAD) };
    exit(9)
}

impl Hc {
    fn portsc(&self, p: u8) -> u64 {
        self.op + 0x400 + 0x10 * (p as u64 - 1)
    }

    /// Read every pending event; dispatch transfer reports, remember the rest.
    fn drain(&mut self) {
        loop {
            let t = self.ev_va + self.ev_idx * 16;
            let control = r32(t + 12);
            if control & 1 != self.ev_cycle {
                break;
            }
            fence();
            let ev = Ev { param: unsafe { core::ptr::read_volatile(t as *const u64) }, status: r32(t + 8), control };
            self.ev_idx += 1;
            if self.ev_idx == 128 {
                self.ev_idx = 0;
                self.ev_cycle ^= 1;
            }
            self.event(ev);
        }
        // Tell the controller how far we got, clear "event handler busy" and the interrupt.
        w64(self.rt + 0x20 + 0x18, (self.ev_io + self.ev_idx * 16) | 8);
        w32(self.rt + 0x20, 3);
    }

    fn event(&mut self, ev: Ev) {
        match ev.kind() {
            33 => self.cmd_done = Some(ev),
            34 => {
                let p = (ev.param >> 24) as u8;
                if !self.port_changes.contains(&p) {
                    self.port_changes.push(p);
                }
            }
            32 => {
                let slot = ev.slot();
                let dci = ((ev.control >> 16) & 0x1F) as u8;
                let Some(i) = self.devs.iter().position(|d| d.slot == slot) else { return };
                if dci == 1 {
                    self.devs[i].pending_ctrl = Some(ev);
                    return;
                }
                if matches!(&self.devs[i].bulk, Some((a, _, b, _)) if *a == dci || *b == dci) {
                    self.devs[i].pending_bulk = Some(ev);
                    return;
                }
                let ok = matches!(ev.code(), 1 | 13);
                let (class, buf, mps) = {
                    let d = &self.devs[i];
                    match &d.int_ep {
                        Some((e, _, mps)) if *e == dci => (d.class, d.buf + 2048, *mps),
                        _ => return,
                    }
                };
                if ok && self.records.len() < MAX_RECORDS {
                    let mut r = [0u8; 64];
                    r[0] = if class == C_KEYBOARD { R_KEYS } else { R_MOUSE };
                    r[1] = slot as u8;
                    r[2] = self.devs[i].port;
                    r[3] = class;
                    let n = (mps as usize).min(16);
                    for k in 0..n {
                        r[16 + k] = unsafe { core::ptr::read_volatile((buf + k as u64) as *const u8) };
                    }
                    self.records.push(r);
                }
                self.queue_report(i);
            }
            _ => {}
        }
    }

    /// Wait (sleeping on the interrupt) until `done` returns true or 1 s passes.
    fn wait(&mut self, mut done: impl FnMut(&mut Hc) -> bool) -> bool {
        let start = uptime_us();
        loop {
            self.drain();
            if done(self) {
                return true;
            }
            if uptime_us() - start > 1_000_000 {
                return false;
            }
            if self.irq {
                self.sleeps += 1;
                let n = unsafe { syscall3(SYS_DEV_IRQ, self.irq_seen, 20_000, 0) };
                if n >= 0 {
                    self.irqs += (n as u64).wrapping_sub(self.irq_seen);
                    self.irq_seen = n as u64;
                }
            }
        }
    }

    fn command(&mut self, param: u64, status: u32, control: u32) -> Option<Ev> {
        self.cmd_done = None;
        self.cmd.push(param, status, control);
        fence();
        w32(self.db, 0);
        if self.wait(|h| h.cmd_done.is_some()) {
            self.cmd_done.take()
        } else {
            None
        }
    }

    /// A control transfer on endpoint 0. `data`: length of the IN data stage (0 = none).
    fn control(&mut self, i: usize, req: [u8; 8], data_in: u16) -> Option<usize> {
        let slot = self.devs[i].slot;
        let buf_io = self.devs[i].buf_io;
        let setup = u64::from_le_bytes(req);
        let d = &mut self.devs[i];
        d.pending_ctrl = None;
        let trt = if data_in > 0 { 3 } else { 0 };
        d.ep0.push(setup, 8, (2 << 10) | (1 << 6) | (trt << 16));
        if data_in > 0 {
            d.ep0.push(buf_io, data_in as u32, (3 << 10) | (1 << 16));
            d.ep0.push(0, 0, (4 << 10) | (1 << 5));
        } else {
            d.ep0.push(0, 0, (4 << 10) | (1 << 5) | (1 << 16));
        }
        fence();
        w32(self.db + 4 * slot as u64, 1);
        if !self.wait(|h| h.devs[i].pending_ctrl.is_some()) {
            return None;
        }
        let ev = self.devs[i].pending_ctrl.take()?;
        if !matches!(ev.code(), 1 | 13) {
            return None;
        }
        Some(data_in as usize - (ev.status & 0xFF_FFFF) as usize)
    }

    fn get_desc(&mut self, i: usize, kind: u8, index: u8, lang: u16, len: u16) -> Option<usize> {
        let v = ((kind as u16) << 8) | index as u16;
        let req = [0x80, 6, v as u8, (v >> 8) as u8, lang as u8, (lang >> 8) as u8, len as u8, (len >> 8) as u8];
        self.control(i, req, len.min(2048))
    }

    fn byte(&self, i: usize, at: usize) -> u8 {
        if at >= 2048 {
            return 0;
        }
        unsafe { core::ptr::read_volatile((self.devs[i].buf + at as u64) as *const u8) }
    }

    fn queue_report(&mut self, i: usize) {
        let slot = self.devs[i].slot;
        let buf = self.devs[i].buf_io + 2048;
        let Some((dci, ring, mps)) = self.devs[i].int_ep.as_mut() else { return };
        ring.push(buf, *mps as u32, (1 << 10) | (1 << 5) | (1 << 2));
        fence();
        w32(self.db + 4 * slot as u64, *dci as u32);
    }

    /// Bring up the device on port `p`. Returns false if it didn't answer.
    fn enumerate(&mut self, p: u8) -> bool {
        let pr = self.portsc(p);
        let sc = r32(pr);
        if sc & 1 == 0 {
            return false;
        }
        if sc & 2 == 0 {
            // USB 2 port: reset it, wait for "enabled".
            w32(pr, (sc & !(0x00FE_0002 | 1 << 16)) | (1 << 4));
            if !self.wait(|h| r32(h.portsc(p)) & 2 != 0) {
                return false;
            }
        }
        let sc = r32(pr);
        w32(pr, (sc & !(0x00FE_0002 | 1 << 16)) | (sc & 0x00FE_0000)); // clear change bits
        let speed = ((sc >> 10) & 0xF) as u8;
        let Some(ev) = self.command(0, 0, 9 << 10) else { return false };
        if ev.code() != 1 {
            return false;
        }
        let slot = ev.slot();
        if slot == 0 || slot > self.slots {
            return false;
        }
        let out_ctx = dma(1);
        let in_ctx = dma(1);
        let buf = dma(1);
        let ep0 = Ring::new();
        unsafe { core::ptr::write_volatile((self.dcbaa + 8 * slot as u64) as *mut u64, iova(out_ctx)) };
        let c = self.ctx;
        // Input control: add slot context (A0) and endpoint 0 (A1).
        w32(in_ctx + 4, 0b11);
        let sl = in_ctx + c;
        w32(sl, ((speed as u32) << 20) | (1 << 27));
        w32(sl + 4, (p as u32) << 16);
        let mps0: u32 = match speed {
            4 => 512,
            3 => 64,
            _ => 8,
        };
        let e0 = in_ctx + 2 * c;
        w32(e0 + 4, (3 << 1) | (4 << 3) | (mps0 << 16));
        w64(e0 + 8, ep0.io | 1);
        w32(e0 + 16, 8);
        let in_io = iova(in_ctx);
        self.devs.push(Dev {
            slot,
            port: p,
            speed,
            class: C_OTHER,
            vid: 0,
            pid: 0,
            name: [0; 40],
            out_ctx,
            in_ctx,
            in_io,
            ep0,
            buf,
            buf_io: iova(buf),
            int_ep: None,
            pending_ctrl: None,
            bulk: None,
            pending_bulk: None,
            tag: 1,
            sectors: 0,
        });
        let i = self.devs.len() - 1;
        let ok = matches!(self.command(in_io, 0, (11 << 10) | ((slot as u32) << 24)), Some(e) if e.code() == 1);
        if !ok {
            self.forget(i);
            return false;
        }
        // Device descriptor: the first 8 bytes tell endpoint 0's real packet size.
        if self.get_desc(i, 1, 0, 0, 8).unwrap_or(0) < 8 {
            self.forget(i);
            return false;
        }
        let real = self.byte(i, 7) as u32;
        if speed < 4 && real != mps0 && matches!(real, 8 | 16 | 32 | 64) {
            w32(in_ctx, 0);
            w32(in_ctx + 4, 0b10);
            w32(e0 + 4, (3 << 1) | (4 << 3) | (real << 16));
            let _ = self.command(in_io, 0, (13 << 10) | ((slot as u32) << 24));
        }
        if self.get_desc(i, 1, 0, 0, 18).unwrap_or(0) < 18 {
            self.forget(i);
            return false;
        }
        let rd16 = |h: &Hc, a: usize| h.byte(i, a) as u16 | (h.byte(i, a + 1) as u16) << 8;
        self.devs[i].vid = rd16(self, 8);
        self.devs[i].pid = rd16(self, 10);
        let iproduct = self.byte(i, 15);
        let dev_class = self.byte(i, 4);
        // Product name (string descriptor, UTF-16LE; we keep printable ASCII).
        if iproduct != 0 {
            if let Some(n) = self.get_desc(i, 3, iproduct, 0x0409, 255) {
                let len = (self.byte(i, 0) as usize).min(n);
                let mut k = 0;
                let mut at = 2;
                while at + 1 < len && k < 39 {
                    let ch = self.byte(i, at);
                    if self.byte(i, at + 1) == 0 && (0x20..0x7F).contains(&ch) {
                        self.devs[i].name[k] = ch;
                        k += 1;
                    }
                    at += 2;
                }
            }
        }
        // Configuration: header, then the whole thing (bounded).
        if self.get_desc(i, 2, 0, 0, 9).unwrap_or(0) < 9 {
            self.forget(i);
            return false;
        }
        let total = rd16(self, 2).clamp(9, 1024);
        let config = self.byte(i, 5);
        let got = self.get_desc(i, 2, 0, 0, total).unwrap_or(0);
        // Walk interfaces and endpoints (hostile: every length checked).
        let (mut class, mut iface, mut ep) = (if dev_class == 9 { C_HUB } else { C_OTHER }, 0u8, None);
        let mut in_hid_boot = false;
        let mut in_bot = false;
        let (mut bulk_in, mut bulk_out): (Option<(u8, u16)>, Option<(u8, u16)>) = (None, None);
        let mut at = 0usize;
        while at + 2 <= got {
            let len = self.byte(i, at) as usize;
            if len < 2 || at + len > got {
                break;
            }
            match self.byte(i, at + 1) {
                4 if len >= 9 => {
                    let (c, sub, proto) = (self.byte(i, at + 5), self.byte(i, at + 6), self.byte(i, at + 7));
                    in_hid_boot = false;
                    in_bot = false;
                    if class == C_OTHER {
                        if c == 3 && sub == 1 && (proto == 1 || proto == 2) {
                            class = if proto == 1 { C_KEYBOARD } else { C_MOUSE };
                            iface = self.byte(i, at + 2);
                            in_hid_boot = true;
                        } else if c == 8 {
                            class = C_STORAGE;
                            // SCSI commands over bulk-only transport: the one we speak.
                            in_bot = sub == 6 && proto == 0x50;
                        } else if c == 9 {
                            class = C_HUB;
                        }
                    }
                }
                5 if len >= 7 && in_bot => {
                    let addr = self.byte(i, at + 2);
                    if self.byte(i, at + 3) & 3 == 2 {
                        let e = (addr & 0xF, rd16(self, at + 4) & 0x7FF);
                        if addr & 0x80 != 0 {
                            bulk_in.get_or_insert(e);
                        } else {
                            bulk_out.get_or_insert(e);
                        }
                    }
                }
                5 if len >= 7 && in_hid_boot && ep.is_none() => {
                    let addr = self.byte(i, at + 2);
                    if addr & 0x80 != 0 && self.byte(i, at + 3) & 3 == 3 {
                        ep = Some((addr & 0xF, rd16(self, at + 4) & 0x7FF, self.byte(i, at + 6)));
                    }
                }
                _ => {}
            }
            at += len;
        }
        self.devs[i].class = class;
        // SET_CONFIGURATION.
        let _ = self.control(i, [0, 9, config, 0, 0, 0, 0, 0], 0);
        if let (C_KEYBOARD | C_MOUSE, Some((num, mps, interval))) = (class, ep) {
            // Boot protocol, no idle repeat.
            let _ = self.control(i, [0x21, 0x0B, 0, 0, iface, 0, 0, 0], 0);
            let _ = self.control(i, [0x21, 0x0A, 0, 0, iface, 0, 0, 0], 0);
            let dci = num * 2 + 1;
            let mps = mps.clamp(1, 64);
            let ivl: u32 = if speed >= 3 {
                (interval.clamp(1, 16) - 1) as u32
            } else {
                let frames = (interval.max(1) as u32) * 8;
                (31 - frames.leading_zeros()).clamp(3, 10)
            };
            let ring = Ring::new();
            for b in 0..c as u64 * 33 {
                unsafe { core::ptr::write_volatile((in_ctx + b) as *mut u8, 0) };
            }
            w32(in_ctx + 4, 1 | (1 << dci));
            w32(sl, ((speed as u32) << 20) | ((dci as u32) << 27));
            w32(sl + 4, (p as u32) << 16);
            let e = in_ctx + (dci as u64 + 1) * c;
            w32(e, ivl << 16);
            w32(e + 4, (3 << 1) | (7 << 3) | ((mps as u32) << 16));
            w64(e + 8, ring.io | 1);
            w32(e + 16, (mps as u32) | ((mps as u32) << 16));
            let ok = matches!(self.command(in_io, 0, (12 << 10) | ((slot as u32) << 24)), Some(e) if e.code() == 1);
            if ok {
                self.devs[i].int_ep = Some((dci, ring, mps));
                for _ in 0..4 {
                    self.queue_report(i);
                }
            }
        }
        if let (C_STORAGE, Some(bi), Some(bo)) = (class, bulk_in, bulk_out) {
            self.setup_storage(i, bi, bo);
        }
        let d = &self.devs[i];
        let mut r = [0u8; 64];
        r[0] = R_ATTACH;
        r[10] = d.bulk.is_some() as u8;
        r[16..24].copy_from_slice(&d.sectors.to_le_bytes());
        r[1] = d.slot as u8;
        r[2] = d.port;
        r[3] = d.class;
        r[4..6].copy_from_slice(&d.vid.to_le_bytes());
        r[6..8].copy_from_slice(&d.pid.to_le_bytes());
        r[8] = d.speed;
        r[9] = d.int_ep.is_some() as u8;
        r[24..64].copy_from_slice(&d.name);
        self.records.push(r);
        true
    }

    /// Configure the two bulk endpoints of a USB stick and find its size (SCSI).
    fn setup_storage(&mut self, i: usize, (ni, mi): (u8, u16), (no, mo): (u8, u16)) {
        let (slot, speed, port, in_ctx, in_io) = {
            let d = &self.devs[i];
            (d.slot, d.speed, d.port, d.in_ctx, d.in_io)
        };
        let c = self.ctx;
        let (dci_in, dci_out) = (ni * 2 + 1, no * 2);
        let (rin, rout) = (Ring::new(), Ring::new());
        for b in 0..c * 33 {
            unsafe { core::ptr::write_volatile((in_ctx + b) as *mut u8, 0) };
        }
        w32(in_ctx + 4, 1 | (1 << dci_in) | (1 << dci_out));
        let sl = in_ctx + c;
        w32(sl, ((speed as u32) << 20) | ((dci_in.max(dci_out) as u32) << 27));
        w32(sl + 4, (port as u32) << 16);
        for (dci, kind, mps, ring) in [(dci_in, 6u32, mi, &rin), (dci_out, 2u32, mo, &rout)] {
            let e = in_ctx + (dci as u64 + 1) * c;
            let mps = mps.clamp(8, 1024) as u32;
            w32(e + 4, (3 << 1) | (kind << 3) | (mps << 16));
            w64(e + 8, ring.io | 1);
            w32(e + 16, mps);
        }
        let ok = matches!(self.command(in_io, 0, (12 << 10) | ((slot as u32) << 24)), Some(e) if e.code() == 1);
        if !ok {
            return;
        }
        self.devs[i].bulk = Some((dci_in, rin, dci_out, rout));
        // The stick may say "not ready" or "media changed" first: ask a few times.
        for _ in 0..6 {
            if self.scsi(i, &[0; 6], false, &[], 0).is_ok() {
                break;
            }
            let buf = self.devs[i].buf_io + 1024 + 64;
            let _ = self.scsi(i, &[0x03, 0, 0, 0, 18, 0], true, &[buf], 18);
        }
        let cap = self.devs[i].buf_io + 1024 + 64;
        if self.scsi(i, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], true, &[cap], 8).is_ok() {
            let b = |k: usize| self.byte(i, 1024 + 64 + k) as u32;
            let last = b(0) << 24 | b(1) << 16 | b(2) << 8 | b(3);
            let bs = b(4) << 24 | b(5) << 16 | b(6) << 8 | b(7);
            if bs == 512 && last != u32::MAX {
                self.devs[i].sectors = last as u64 + 1;
                return;
            }
        }
        self.devs[i].bulk = None; // not a 512-byte-sector stick we can serve
    }

    /// Queue `len` bytes on a bulk ring across the given pages; one event at the end.
    fn bulk_queue(ring: &mut Ring, pages: &[u64], len: usize) {
        let mut left = len;
        let n = len.div_ceil(4096).max(1);
        for (k, &pg) in pages.iter().take(n).enumerate() {
            let this = left.min(4096);
            left -= this;
            let last = k + 1 == n;
            // Normal TRB; chain to the next, interrupt on a short packet or at the end.
            ring.push(pg, this as u32, (1 << 10) | (1 << 2) | if last { 1 << 5 } else { 1 << 4 });
        }
    }

    fn bulk_wait(&mut self, i: usize, dci: u8) -> Result<u32, ()> {
        let slot = self.devs[i].slot;
        self.devs[i].pending_bulk = None;
        fence();
        w32(self.db + 4 * slot as u64, dci as u32);
        if !self.wait(|h| h.devs.get(i).is_some_and(|d| d.pending_bulk.is_some())) {
            return Err(());
        }
        let ev = self.devs[i].pending_bulk.take().ok_or(())?;
        if matches!(ev.code(), 1 | 13) {
            Ok(ev.status & 0xFF_FFFF)
        } else {
            Err(())
        }
    }

    /// One SCSI command over bulk-only transport: command block, data, status.
    fn scsi(&mut self, i: usize, cdb: &[u8], data_in: bool, pages: &[u64], len: usize) -> Result<(), ()> {
        let (buf, buf_io) = (self.devs[i].buf, self.devs[i].buf_io);
        let tag = self.devs[i].tag;
        self.devs[i].tag = tag.wrapping_add(1);
        // Command block wrapper (31 bytes) at buf+1024; status wrapper (13 bytes) at buf+1536.
        let cbw = buf + 1024;
        for k in 0..32 {
            unsafe { core::ptr::write_volatile((cbw + k) as *mut u8, 0) };
        }
        w32(cbw, 0x4342_5355);
        w32(cbw + 4, tag);
        w32(cbw + 8, len as u32);
        unsafe {
            core::ptr::write_volatile((cbw + 12) as *mut u8, if data_in { 0x80 } else { 0 });
            core::ptr::write_volatile((cbw + 14) as *mut u8, cdb.len().min(16) as u8);
        }
        for (k, b) in cdb.iter().take(16).enumerate() {
            unsafe { core::ptr::write_volatile((cbw + 15 + k as u64) as *mut u8, *b) };
        }
        let Some((din, _, dout, _)) = self.devs[i].bulk.as_ref().map(|b| (b.0, (), b.2, ())) else { return Err(()) };
        if let Some(b) = self.devs[i].bulk.as_mut() {
            b.3.push(buf_io + 1024, 31, (1 << 10) | (1 << 5));
        }
        self.bulk_wait(i, dout)?;
        if len > 0 {
            let dci = if data_in { din } else { dout };
            if let Some(b) = self.devs[i].bulk.as_mut() {
                Self::bulk_queue(if data_in { &mut b.1 } else { &mut b.3 }, pages, len);
            }
            self.bulk_wait(i, dci)?;
        }
        if let Some(b) = self.devs[i].bulk.as_mut() {
            b.1.push(buf_io + 1536, 13, (1 << 10) | (1 << 5) | (1 << 2));
        }
        self.bulk_wait(i, din)?;
        let csw = buf + 1536;
        if r32(csw) != 0x5342_5355 || r32(csw + 4) != tag {
            return Err(());
        }
        if unsafe { core::ptr::read_volatile((csw + 12) as *const u8) } != 0 {
            return Err(());
        }
        Ok(())
    }

    /// Read or write sectors of the USB stick on `port`, through the mailbox data pages.
    fn block(&mut self, port: u8, write: bool, lba: u64, count: u32, pages: &[u64]) -> u32 {
        let Some(i) = self.devs.iter().position(|d| d.port == port && d.bulk.is_some()) else { return 1 };
        if count == 0 || count > 128 || lba + count as u64 > self.devs[i].sectors || lba > u32::MAX as u64 {
            return 3;
        }
        let l = (lba as u32).to_be_bytes();
        let n = (count as u16).to_be_bytes();
        let cdb = [if write { 0x2A } else { 0x28 }, 0, l[0], l[1], l[2], l[3], 0, n[0], n[1], 0];
        match self.scsi(i, &cdb, !write, pages, count as usize * 512) {
            Ok(()) => 0,
            Err(()) => 1,
        }
    }

    /// Drop our record of device `i` and free its slot in the controller.
    fn forget(&mut self, i: usize) {
        let d = self.devs.remove(i);
        let _ = self.command(0, 0, (10 << 10) | ((d.slot as u32) << 24));
        unsafe { core::ptr::write_volatile((self.dcbaa + 8 * d.slot as u64) as *mut u64, 0) };
        let _ = (d.out_ctx, d.in_ctx, d.in_io);
        // Its DMA pages stay ours (and fenced to this controller) until the driver exits.
    }

    /// Hot-plug: look at every port that changed.
    fn ports(&mut self) {
        let changed: Vec<u8> = core::mem::take(&mut self.port_changes);
        for p in changed {
            if p == 0 || p > self.ports {
                continue;
            }
            let pr = self.portsc(p);
            let sc = r32(pr);
            w32(pr, (sc & !(0x00FE_0002 | 1 << 16)) | (sc & 0x00FE_0000));
            let known = self.devs.iter().position(|d| d.port == p);
            let connected = sc & 1 != 0;
            match (known, connected) {
                (Some(i), false) => {
                    let d = &self.devs[i];
                    let mut r = [0u8; 64];
                    r[0] = R_DETACH;
                    r[1] = d.slot as u8;
                    r[2] = p;
                    r[3] = d.class;
                    self.records.push(r);
                    self.forget(i);
                }
                (None, true) => {
                    self.enumerate(p);
                }
                _ => {}
            }
        }
    }

    fn flush(&mut self, mb: u64, data: u64) {
        let n = self.records.len().min(MAX_RECORDS);
        for (k, r) in self.records.drain(..n).enumerate() {
            for (j, b) in r.iter().enumerate() {
                unsafe { core::ptr::write_volatile((data + k as u64 * 64 + j as u64) as *mut u8, *b) };
            }
        }
        w32(mb + MB_COUNT, n as u32);
        unsafe {
            core::ptr::write_volatile((mb + MB_IRQS) as *mut u64, self.irqs);
            core::ptr::write_volatile((mb + MB_SLEEPS) as *mut u64, self.sleeps);
        }
    }
}

fn start(cfg: &[u8]) -> Hc {
    // BAR 0 holds every xHCI register (the kernel withholds its MSI-X table pages).
    if cfg.len() < 64 || cfg[0x0A] != 0x03 || cfg[0x0B] != 0x0C {
        exit_with(4, "not a USB controller");
    }
    let base = unsafe { syscall3(SYS_DEV_MAP, 0, 0, 0) };
    if base < 0 {
        exit_with(if base == -1 { 1 } else { 2 }, "could not map the controller's registers");
    }
    let base = base as u64;
    let caplen = (r32(base) & 0xFF) as u64;
    let hcs1 = r32(base + 4);
    let hcs2 = r32(base + 8);
    let hcc1 = r32(base + 0x10);
    let op = base + caplen;
    let db = base + (r32(base + 0x14) & !3) as u64;
    let rt = base + (r32(base + 0x18) & !0x1F) as u64;
    let slots = ((hcs1 & 0xFF) as usize).min(32);
    let ports = (hcs1 >> 24) as u8;
    let ctx = if hcc1 & 4 != 0 { 64 } else { 32 };
    // Reset.
    w32(op, r32(op) & !1);
    let t = uptime_us();
    while r32(op + 4) & 1 == 0 && uptime_us() - t < 100_000 {}
    w32(op, 2);
    let t = uptime_us();
    while (r32(op) & 2 != 0 || r32(op + 4) & (1 << 11) != 0) && uptime_us() - t < 1_000_000 {}
    if r32(op) & 2 != 0 {
        exit_with(4, "the controller did not reset");
    }
    w32(op + 0x38, slots as u32);
    let dcbaa = dma(1);
    let scratch = ((hcs2 >> 27) & 0x1F) | (((hcs2 >> 21) & 0x1F) << 5);
    if scratch > 0 {
        let arr = dma(1);
        for k in 0..(scratch as u64).min(64) {
            let pg = dma(1);
            unsafe { core::ptr::write_volatile((arr + 8 * k) as *mut u64, iova(pg)) };
        }
        unsafe { core::ptr::write_volatile(dcbaa as *mut u64, iova(arr)) };
    }
    w64(op + 0x30, iova(dcbaa));
    let cmd = Ring::new();
    w64(op + 0x18, cmd.io | 1);
    // Event ring: 128 TRBs, with its one-entry segment table in the same page.
    let ev_va = dma(1);
    let ev_io = iova(ev_va);
    unsafe { core::ptr::write_volatile((ev_va + 2048) as *mut u64, ev_io) };
    w32(ev_va + 2056, 128);
    let ir = rt + 0x20;
    w32(ir + 8, 1);
    w64(ir + 0x18, ev_io);
    w64(ir + 0x10, ev_io + 2048);
    w32(ir + 4, 0); // no interrupt moderation
    w32(ir, 2); // interrupts enabled
    w32(op, 1 | 4); // run, interrupts on
    let t = uptime_us();
    while r32(op + 4) & 1 != 0 && uptime_us() - t < 1_000_000 {}
    // Do interrupts reach us? The kernel routes MSI-X entry 0 if it can; ask with a probe.
    let probe = unsafe { syscall3(SYS_DEV_IRQ, u64::MAX, 0, 0) };
    Hc {
        op,
        rt,
        db,
        ports,
        slots,
        ctx,
        dcbaa,
        cmd,
        ev_va,
        ev_io,
        ev_idx: 0,
        ev_cycle: 1,
        devs: Vec::new(),
        cmd_done: None,
        port_changes: Vec::new(),
        records: Vec::new(),
        irq: probe >= 0,
        irq_seen: probe.max(0) as u64,
        irqs: 0,
        sleeps: 0,
    }
}

#[no_mangle]
pub extern "C" fn _start(_arg: u64, input: u64, len: u64) -> ! {
    if input == 0 || len < 64 || len > 4096 {
        exit_with(4, "no configuration space");
    }
    let cfg = unsafe { core::slice::from_raw_parts(input as *const u8, len as usize) };
    let mb = dma(1);
    let data = dma(DATA_PAGES);
    if unsafe { syscall3(SYS_DEV_DMA, mb, 2, data) } < 0 {
        exit_with(3, "the kernel refused the mailbox");
    }
    let mut hc = start(cfg);
    let pages: Vec<u64> = (0..DATA_PAGES).map(|k| iova(data + k * 4096)).collect();
    // Whatever is already plugged in.
    for p in 1..=hc.ports {
        if r32(hc.portsc(p)) & 1 != 0 && !hc.port_changes.contains(&p) {
            hc.port_changes.push(p);
        }
    }
    hc.drain();
    hc.ports();
    w32(mb + MB_IRQ, hc.irq as u32);
    w32(mb + MB_PORTS, hc.ports as u32);
    hc.flush(mb, data);
    w32(mb + MB_READY, READY);
    loop {
        let _ = wait();
        match r32(mb + MB_OP) {
            2 => crash_here(),
            op @ (3 | 4) => {
                // Storage request: data lives in the data pages, so records wait until the
                // next service call (op 1).
                hc.drain();
                let lba = unsafe { core::ptr::read_volatile((mb + MB_LBA) as *const u64) };
                let st = hc.block(r32(mb + MB_FLAGS) as u8, op == 4, lba, r32(mb + MB_COUNT), &pages);
                w32(mb + MB_STATUS, st);
            }
            _ => {
                hc.drain();
                hc.ports();
                hc.flush(mb, data);
                w32(mb + MB_STATUS, 0);
            }
        }
    }
}
