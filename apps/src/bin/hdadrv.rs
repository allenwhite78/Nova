//! The sound driver: Intel High Definition Audio (HDA), as a sandboxed driver service.
//!
//! HDA is the sound hardware in nearly every PC since 2004, and it is also how NVIDIA and
//! AMD graphics cards carry sound over HDMI/DisplayPort (their audio functions are HDA
//! controllers). One device, DMA only into this program's own buffers (IOMMU), interrupts
//! by MSI routed by the kernel; codec commands through the immediate command registers.
//!
//! Requests (mailbox op): 1 = play the first `len` bytes of the sound ring (48 kHz,
//! 16-bit, stereo), 2 = service (the stream interrupted: stop at the end of the clip),
//! 3 = stop, 9 = crash (tests only).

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

const MB_OP: u64 = 0;
const MB_COUNT: u64 = 16; // bytes to play
const MB_STATUS: u64 = 20;
const MB_IRQ: u64 = 36;
const MB_READY: u64 = 56;
const MB_PLAYING: u64 = 64;
const MB_CODEC: u64 = 68; // codec vendor/device id
const MB_PATH: u64 = 72; // DAC nid << 8 | pin nid
const READY: u32 = 0x4E53_4E44; // "NSND"
const DATA_PAGES: u64 = 16;
pub const RING_PAGES: u64 = 256; // 1 MiB: ~5.4 s of 48 kHz stereo 16-bit

fn r32(a: u64) -> u32 {
    unsafe { core::ptr::read_volatile(a as *const u32) }
}
fn w32(a: u64, v: u32) {
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}
fn r16(a: u64) -> u16 {
    unsafe { core::ptr::read_volatile(a as *const u16) }
}
fn w16(a: u64, v: u16) {
    unsafe { core::ptr::write_volatile(a as *mut u16, v) }
}
fn r8(a: u64) -> u8 {
    unsafe { core::ptr::read_volatile(a as *const u8) }
}
fn w8(a: u64, v: u8) {
    unsafe { core::ptr::write_volatile(a as *mut u8, v) }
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
fn spin_us(us: i64) {
    let t = uptime_us();
    while uptime_us() - t < us {
        core::hint::spin_loop();
    }
}

struct Hda {
    bar: u64,
    cad: u32,
    sd: u64, // our output stream descriptor's registers
    sd_index: u32,
    bdl: u64,
    bdl_io: u64,
    ring_io: Vec<u64>,
}

impl Hda {
    /// One codec verb through the immediate command interface. None if it timed out.
    fn verb(&self, nid: u32, verb: u32, payload: u32) -> Option<u32> {
        let cmd = if verb >= 0x100 { (self.cad << 28) | (nid << 20) | (verb << 8) | (payload & 0xFF) } else { (self.cad << 28) | (nid << 20) | (verb << 16) | (payload & 0xFFFF) };
        let t = uptime_us();
        while r16(self.bar + 0x68) & 1 != 0 {
            if uptime_us() - t > 100_000 {
                return None;
            }
        }
        w16(self.bar + 0x68, 2); // clear "result valid"
        w32(self.bar + 0x60, cmd);
        w16(self.bar + 0x68, 1); // busy: send
        let t = uptime_us();
        loop {
            let s = r16(self.bar + 0x68);
            if s & 1 == 0 && s & 2 != 0 {
                break;
            }
            if uptime_us() - t > 100_000 {
                return None;
            }
        }
        let v = r32(self.bar + 0x64);
        w16(self.bar + 0x68, 2);
        Some(v)
    }
    fn param(&self, nid: u32, p: u32) -> u32 {
        self.verb(nid, 0xF00, p).unwrap_or(0)
    }

    fn stop(&self) {
        w8(self.sd, r8(self.sd) & !0x06); // RUN and IOCE off
        let t = uptime_us();
        while r8(self.sd) & 2 != 0 && uptime_us() - t < 10_000 {}
        w8(self.sd + 3, 0x1C); // clear status bits
    }

    fn play(&mut self, len: u32) -> u32 {
        self.stop();
        let len = (len as u64).clamp(256, RING_PAGES * 4096) & !127;
        // Stream reset, then the buffer list: one entry per page, interrupt on the last.
        w8(self.sd, 1);
        let t = uptime_us();
        while r8(self.sd) & 1 == 0 && uptime_us() - t < 10_000 {}
        w8(self.sd, 0);
        let t = uptime_us();
        while r8(self.sd) & 1 != 0 && uptime_us() - t < 10_000 {}
        let n = len.div_ceil(4096);
        for k in 0..n {
            let e = self.bdl + 16 * k;
            let l = (len - k * 4096).min(4096) as u32;
            unsafe { core::ptr::write_volatile(e as *mut u64, self.ring_io[k as usize]) };
            w32(e + 8, l);
            w32(e + 12, if k + 1 == n { 1 } else { 0 });
        }
        w32(self.sd + 0x18, self.bdl_io as u32);
        w32(self.sd + 0x1C, (self.bdl_io >> 32) as u32);
        w32(self.sd + 8, len as u32);
        w16(self.sd + 0x0C, (n - 1) as u16);
        w16(self.sd + 0x12, 0x0011); // 48 kHz, 16-bit, 2 channels
        // Stream tag 1 in bits 20..23; interrupt on completion; run.
        let ctl2 = (r8(self.sd + 2) & 0x0F) | (1 << 4);
        w8(self.sd + 2, ctl2);
        w32(self.bar + 0x20, r32(self.bar + 0x20) | (1 << 31) | (1 << self.sd_index));
        w8(self.sd, 0x04 | 0x02);
        0
    }
}

fn start(cfg: &[u8], mb: u64, ring: &[u64]) -> Hda {
    if cfg.len() < 64 || cfg[0x0B] != 0x04 || cfg[0x0A] != 0x03 {
        exit_with(4, "not an HD Audio controller");
    }
    let bar = unsafe { syscall3(SYS_DEV_MAP, 0, 0, 0) };
    if bar < 0 {
        exit_with(if bar == -1 { 1 } else { 2 }, "could not map the controller's registers");
    }
    let bar = bar as u64;
    // Controller reset (enter, then leave), then give codecs time to announce themselves.
    w32(bar + 8, r32(bar + 8) & !1);
    let t = uptime_us();
    while r32(bar + 8) & 1 != 0 && uptime_us() - t < 100_000 {}
    spin_us(100);
    w32(bar + 8, r32(bar + 8) | 1);
    let t = uptime_us();
    while r32(bar + 8) & 1 == 0 && uptime_us() - t < 100_000 {}
    spin_us(2000);
    let codecs = r16(bar + 0x0E);
    if codecs == 0 {
        exit_with(4, "no audio codec on this controller");
    }
    let gcap = r16(bar);
    let iss = ((gcap >> 8) & 0xF) as u32;
    let oss = ((gcap >> 12) & 0xF) as u32;
    if oss == 0 {
        exit_with(4, "the controller has no output streams");
    }
    let bdl = dma(1);
    let h = Hda {
        bar,
        cad: codecs.trailing_zeros(),
        sd: bar + 0x80 + 0x20 * iss as u64,
        sd_index: iss,
        bdl,
        bdl_io: iova(bdl),
        ring_io: ring.iter().map(|&v| iova(v)).collect(),
    };
    // Find the audio function group, a DAC (output converter) and an output-capable pin.
    let vendor = h.param(0, 0x00);
    let (fg_start, fg_n) = {
        let s = h.param(0, 0x04);
        ((s >> 16) & 0xFF, s & 0xFF)
    };
    let mut afg = None;
    for fg in fg_start..fg_start + fg_n.min(8) {
        if h.param(fg, 0x05) & 0xFF == 1 {
            afg = Some(fg);
            break;
        }
    }
    let Some(afg) = afg else { exit_with(4, "the codec has no audio function") };
    h.verb(afg, 0x705, 0); // power on (D0)
    let s = h.param(afg, 0x04);
    let (w0, wn) = ((s >> 16) & 0xFF, (s & 0xFF).min(64));
    let (mut dac, mut pins) = (None, Vec::new());
    for nid in w0..w0 + wn {
        let caps = h.param(nid, 0x09);
        match (caps >> 20) & 0xF {
            0 if dac.is_none() => dac = Some(nid),
            4 if h.param(nid, 0x0C) & (1 << 4) != 0 => pins.push(nid),
            _ => {}
        }
    }
    let Some(dac) = dac else { exit_with(4, "the codec has no output converter") };
    // Converter: stream 1, channel 0, 48 kHz 16-bit stereo, amplifier on.
    h.verb(dac, 0x705, 0);
    h.verb(dac, 0x706, 1 << 4);
    h.verb(dac, 0x2, 0x0011);
    // Amplifier: the 0 dB step ("offset"), or the top step if the offset reads as 0;
    // widgets without their own caps use the function group's.
    let amp = |nid: u32| {
        let c = h.param(nid, 0x12);
        let c = if c == 0 { h.param(afg, 0x12) } else { c };
        let (offset, steps) = (c & 0x7F, (c >> 8) & 0x7F);
        if offset != 0 { offset } else if steps != 0 { steps } else { 0x7F }
    };
    h.verb(dac, 0x3, 0xB000 | amp(dac));
    for &p in &pins {
        h.verb(p, 0x705, 0);
        h.verb(p, 0x707, 0x40); // output enabled
        h.verb(p, 0x70C, 0x02); // external amplifier on
        h.verb(p, 0x3, 0xB000 | amp(p));
        h.verb(p, 0x701, 0); // first connection (the DAC on simple codecs)
    }
    w32(mb + MB_CODEC, vendor);
    w32(mb + MB_PATH, (dac << 8) | pins.first().copied().unwrap_or(0));
    h
}

#[no_mangle]
pub extern "C" fn _start(_arg: u64, input: u64, len: u64) -> ! {
    if input == 0 || len < 64 || len > 4096 {
        exit_with(4, "no configuration space");
    }
    let cfg = unsafe { core::slice::from_raw_parts(input as *const u8, len as usize) };
    // The sound ring: the kernel writes samples here (registered as a page list).
    let mut ring: Vec<u64> = Vec::new();
    for _ in 0..RING_PAGES / 16 {
        let va = dma(16);
        for k in 0..16 {
            ring.push(va + k * 4096);
        }
    }
    let list = dma(1);
    for (k, v) in ring.iter().enumerate() {
        unsafe { core::ptr::write_volatile((list + 8 * k as u64) as *mut u64, *v) };
    }
    let mb = dma(1);
    let data = dma(DATA_PAGES);
    if unsafe { syscall3(SYS_DEV_DMA, mb, 2, data) } < 0 || unsafe { syscall3(SYS_DEV_DMA, list, 3, ring.len() as u64) } < 0 {
        exit_with(3, "the kernel refused the sound ring");
    }
    let probe = unsafe { syscall3(SYS_DEV_IRQ, u64::MAX, 0, 0) };
    let mut h = start(cfg, mb, &ring);
    w32(mb + MB_IRQ, (probe >= 0) as u32);
    w32(mb + MB_READY, READY);
    loop {
        let _ = wait();
        let st = match r32(mb + MB_OP) {
            1 => {
                let s = h.play(r32(mb + MB_COUNT));
                w32(mb + MB_PLAYING, 1);
                s
            }
            2 => {
                // Interrupt: the last buffer finished (BCIS) → stop before it loops.
                let sts = r8(h.sd + 3);
                w8(h.sd + 3, sts & 0x1C);
                if sts & 0x04 != 0 {
                    h.stop();
                    w32(mb + MB_PLAYING, 0);
                }
                0
            }
            3 => {
                h.stop();
                w32(mb + MB_PLAYING, 0);
                0
            }
            9 => unsafe {
                core::ptr::write_volatile(8 as *mut u64, 0xDEAD);
                1
            },
            _ => 3,
        };
        w32(mb + MB_STATUS, st);
    }
}
