//! Shows what is inside a file: text in any common encoding, CSV tables, PNG pictures,
//! and the text of Word, Excel, PowerPoint and OpenDocument files. File formats are
//! attacker-controlled (an email attachment, a download), so the decoders run here, in
//! ring 3, with exactly one capability: `emit`, to hand back the result. The file arrives
//! read-only in this program's memory; it cannot open anything, show anything or keep
//! anything.
//!
//! Input: "<max width> <max height> <sheet> <file name>\n" followed by the file's bytes.

#![no_std]
#![no_main]

extern crate alloc;

mod fmath;
mod gif;
mod inflate;
mod jpeg;
mod numfmt;
mod office;
mod pdf;
mod png;
mod rtf;
mod text;
mod view;
mod xml;
mod zip;

use nova_app::*;

#[global_allocator]
static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();

/// Decoded pictures are bounded by the 64 MiB memory quota: 8 megapixels of RGBA.
const MAX_PIXELS: u64 = 8 << 20;

fn emit(bytes: &[u8]) {
    unsafe { syscall3(10, bytes.as_ptr() as u64, bytes.len() as u64, 0) };
}

#[no_mangle]
pub extern "C" fn _start(_arg: u64, input: u64, len: u64) -> ! {
    const STACK: usize = 1 << 20;
    let base = map(STACK);
    if base < 0 {
        emit(b"ERR\tnot enough memory");
        exit(0);
    }
    let top = (base as usize + STACK) & !15;
    unsafe {
        core::arch::asm!("mov rsp, {top}", "call {f}", top = in(reg) top, f = sym main,
            in("rdi") input, in("rsi") len, options(noreturn));
    }
}

extern "C" fn main(input: u64, len: u64) -> ! {
    if input == 0 || len == 0 {
        emit(b"ERR\tnothing to show");
        exit(0);
    }
    let all = unsafe { core::slice::from_raw_parts(input as *const u8, len as usize) };
    let nl = all.iter().take(1024).position(|&b| b == b'\n').unwrap_or(0);
    let head = core::str::from_utf8(&all[..nl]).unwrap_or("");
    let mut it = head.splitn(4, ' ');
    let mw = it.next().and_then(|s| s.parse().ok()).unwrap_or(512);
    let mh = it.next().and_then(|s| s.parse().ok()).unwrap_or(512);
    let sheet = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let name = it.next().unwrap_or("");
    let out = view::view(name, &all[(nl + 1).min(all.len())..], mw, mh, sheet, MAX_PIXELS);
    emit(&out);
    exit(0);
}
