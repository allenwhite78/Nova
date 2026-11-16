//! The Lumen compiler as a NOVA program. It holds one capability, `emit`: the source arrives
//! read-only in its address space (rsi, rdx), and the result goes back through SYS_EMIT:
//!   "OK\n<title>\n<caps>\n<w|p>\n" followed by the WebAssembly module, or
//!   "ERR\n<line>\n<col>\n<message>".
//! It cannot open windows, read the clock, or log: a hostile program can at worst make it
//! fail, and its output is only ever loaded as a sandboxed Wasm module.

#![no_std]
#![no_main]

extern crate alloc;

mod lumen;

use alloc::format;
use alloc::vec::Vec;
use nova_app::*;

#[global_allocator]
static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();

fn emit(bytes: &[u8]) {
    unsafe { syscall3(10, bytes.as_ptr() as u64, bytes.len() as u64, 0) };
}

/// The compiler recurses over nested code, so it runs on a 1 MiB stack of its own (the
/// default ring-3 stack is 64 KiB). The parser's depth limit keeps it well inside that.
#[no_mangle]
pub extern "C" fn _start(_arg: u64, src: u64, len: u64) -> ! {
    const STACK: usize = 1 << 20;
    let base = map(STACK);
    if base < 0 {
        emit(b"ERR\n0\n0\nnot enough memory to compile");
        exit(0);
    }
    let top = (base as usize + STACK) & !15;
    unsafe {
        core::arch::asm!("mov rsp, {top}", "call {f}", top = in(reg) top, f = sym compile_entry,
            in("rdi") src, in("rsi") len, options(noreturn));
    }
}

extern "C" fn compile_entry(src: u64, len: u64) -> ! {
    if src == 0 || len as usize > lumen::MAX_SOURCE {
        emit(b"ERR\n0\n0\nno source, or source over 64 KiB");
        exit(0);
    }
    let bytes = unsafe { core::slice::from_raw_parts(src as *const u8, len as usize) };
    let Ok(text) = core::str::from_utf8(bytes) else {
        emit(b"ERR\n0\n0\nthe source is not valid UTF-8");
        exit(0)
    };
    match lumen::compile(text) {
        Ok(out) => {
            let mut v: Vec<u8> = Vec::new();
            v.extend_from_slice(format!("OK\n{}\n{}\n{}\n", out.name, out.caps.join(","), if out.windowed { "w" } else { "p" }).as_bytes());
            v.extend_from_slice(&out.wasm);
            emit(&v);
        }
        Err(e) => emit(format!("ERR\n{}\n{}\n{}", e.pos.line, e.pos.col, e.msg).as_bytes()),
    }
    exit(0)
}
