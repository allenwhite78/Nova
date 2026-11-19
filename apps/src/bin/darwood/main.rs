//! darwood-engine (ADR-0028): Darwood's page engine. A web server's response is hostile, so
//! it is read here, in ring 3, with exactly one capability: `emit`, to hand back the page.
//! It has no network, no files and no window; it never runs scripts.

#![no_std]
#![no_main]

extern crate alloc;

mod engine;
mod html;
mod http;
#[allow(dead_code)]
#[path = "../fview/inflate.rs"]
mod inflate;
#[allow(dead_code)]
#[path = "../../../../kernel/src/weburl.rs"]
mod weburl;

use nova_app::*;

#[global_allocator]
static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();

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
        emit(b"ERR\tnothing to read");
        exit(0);
    }
    let all = unsafe { core::slice::from_raw_parts(input as *const u8, len as usize) };
    emit(&engine::run(all));
    exit(0);
}
