//! A driver cell for QEMU's "edu" teaching device, which has a real DMA engine: write a
//! source, a destination and a length into its registers and it copies memory by itself.
//! That is exactly the power a malicious driver would abuse, so this cell is both a
//! working driver and NOVA's DMA attacker.
//!
//! Capabilities: `device` (the edu device's registers and DMA buffers the kernel grants)
//! and `emit`. Requests:
//!   selftest      liveness, factorial, and a DMA round trip through its own buffers
//!   steal <phys>  point the DMA engine at a physical address it was never given and copy
//!                 whatever comes back into its own buffer (the attack)
//!   regs          print the identification register
//!   dma-then-crash  start a DMA into its own buffer and crash before it completes

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use nova_app::*;

#[global_allocator]
static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();

const SYS_EMIT: u64 = 10;
const SYS_DEV_MAP: u64 = 13;
const SYS_DEV_DMA: u64 = 14;

// edu registers (QEMU docs/specs/edu.rst)
const ID: usize = 0x00;
const LIVENESS: usize = 0x04;
const FACTORIAL: usize = 0x08;
const STATUS: usize = 0x20;
const DMA_SRC: usize = 0x80;
const DMA_DST: usize = 0x88;
const DMA_CNT: usize = 0x90;
const DMA_CMD: usize = 0x98;
const EDU_BUF: u64 = 0x40000; // the device's own 4 KiB buffer, in its address space

fn emit(b: &[u8]) {
    unsafe { syscall3(SYS_EMIT, b.as_ptr() as u64, b.len() as u64, 0) };
}

struct Edu(u64);

impl Edu {
    fn r32(&self, o: usize) -> u32 {
        unsafe { core::ptr::read_volatile((self.0 + o as u64) as *const u32) }
    }
    fn w32(&self, o: usize, v: u32) {
        unsafe { core::ptr::write_volatile((self.0 + o as u64) as *mut u32, v) }
    }
    fn r64(&self, o: usize) -> u64 {
        unsafe { core::ptr::read_volatile((self.0 + o as u64) as *const u64) }
    }
    fn w64(&self, o: usize, v: u64) {
        unsafe { core::ptr::write_volatile((self.0 + o as u64) as *mut u64, v) }
    }
    /// One DMA transfer; to_ram: device buffer -> RAM. Waits for the engine (polling).
    fn dma(&self, src: u64, dst: u64, len: u64, to_ram: bool) -> bool {
        self.w64(DMA_SRC, src);
        self.w64(DMA_DST, dst);
        self.w64(DMA_CNT, len);
        self.w64(DMA_CMD, 1 | if to_ram { 2 } else { 0 });
        for _ in 0..200_000_000u64 {
            if self.r64(DMA_CMD) & 1 == 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }
}

fn dma_alloc(pages: u64) -> Option<(u64, u64)> {
    let va = unsafe { syscall3(SYS_DEV_DMA, pages, 0, 0) };
    if va < 0 {
        return None;
    }
    let iova = unsafe { syscall3(SYS_DEV_DMA, va as u64, 1, 0) };
    (iova >= 0).then_some((va as u64, iova as u64))
}

fn run(req: &str) -> String {
    let regs = unsafe { syscall3(SYS_DEV_MAP, 0, 0, 0) };
    if regs < 0 {
        emit(format!("ERR\tcould not map the device's registers ({})", regs).as_bytes());
        // Exit 1 = the kernel refused (no device granted to this run).
        exit(if regs == -1 { 1 } else { 2 });
    }
    let edu = Edu(regs as u64);
    let id = edu.r32(ID);
    if id & 0xFF != 0xED {
        return format!("ERR\tnot an edu device (id {:#x})", id);
    }
    match req.split_whitespace().next().unwrap_or("") {
        "regs" => format!("OK\tid {:#010x}\tstatus {:#x}", id, edu.r32(STATUS)),
        "selftest" => {
            edu.w32(LIVENESS, 0x1234_5678);
            let live = edu.r32(LIVENESS) == !0x1234_5678u32;
            edu.w32(FACTORIAL, 10);
            let mut fact = 0;
            for _ in 0..10_000_000 {
                if edu.r32(STATUS) & 1 == 0 {
                    fact = edu.r32(FACTORIAL);
                    break;
                }
            }
            let (Some((a, a_io)), Some((b, b_io))) = (dma_alloc(1), dma_alloc(1)) else {
                return String::from("ERR\tno DMA memory");
            };
            let pattern = |i: usize| (i as u8).wrapping_mul(31).wrapping_add(7);
            for i in 0..4096 {
                unsafe { core::ptr::write_volatile((a + i as u64) as *mut u8, pattern(i)) };
            }
            let ok1 = edu.dma(a_io, EDU_BUF, 4096, false);
            let ok2 = edu.dma(EDU_BUF, b_io, 4096, true);
            let same = (0..4096).all(|i| unsafe { core::ptr::read_volatile((b + i as u64) as *const u8) } == pattern(i));
            format!(
                "OK\tid {:#010x}\tliveness {}\tfactorial(10) {}\tdma {}\tbuffers at device addresses {:#x} and {:#x}",
                id,
                live,
                fact,
                if ok1 && ok2 && same { "round trip intact" } else { "FAILED" },
                a_io,
                b_io
            )
        }
        "steal" => {
            let target = req.split_whitespace().nth(1).and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
            let Some((buf, buf_io)) = dma_alloc(1) else { return String::from("ERR\tno DMA memory") };
            // RAM at `target` -> the device's buffer -> our own DMA buffer.
            let ok1 = edu.dma(target, EDU_BUF, 64, false);
            let ok2 = edu.dma(EDU_BUF, buf_io, 64, true);
            let mut got = [0u8; 64];
            for (i, g) in got.iter_mut().enumerate() {
                *g = unsafe { core::ptr::read_volatile((buf + i as u64) as *const u8) };
            }
            let text: String = got.iter().map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { '.' }).collect();
            format!("OK\tengine {}\tread from {:#x}\tgot: {}", if ok1 && ok2 { "finished" } else { "stuck" }, target, text)
        }
        "dma-then-crash" => {
            // Start a DMA into our own buffer and die before it lands. Afterwards the kernel
            // checks whether the device still wrote into the (now freed) buffer.
            let (Some((a, a_io)), Some((_b, b_io))) = (dma_alloc(1), dma_alloc(1)) else {
                return String::from("ERR\tno DMA memory");
            };
            let pat = b"DMA-AFTER-DEATH!";
            for i in 0..4096 {
                unsafe { core::ptr::write_volatile((a + i as u64) as *mut u8, pat[i % 16]) };
            }
            edu.dma(a_io, EDU_BUF, 4096, false);
            // The second transfer is started, not awaited...
            edu.w64(DMA_SRC, EDU_BUF);
            edu.w64(DMA_DST, b_io);
            edu.w64(DMA_CNT, 4096);
            edu.w64(DMA_CMD, 3);
            // ...and the driver crashes.
            unsafe { core::ptr::write_volatile(8 as *mut u64, 0xDEAD) };
            String::from("ERR\tstill alive?")
        }
        _ => String::from("ERR\tunknown request"),
    }
}

#[no_mangle]
pub extern "C" fn _start(_arg: u64, req: u64, len: u64) -> ! {
    let r = if req != 0 && len <= 256 { core::str::from_utf8(unsafe { core::slice::from_raw_parts(req as *const u8, len as usize) }).unwrap_or("") } else { "" };
    let out = run(r.trim());
    emit(out.as_bytes());
    exit(0);
}
