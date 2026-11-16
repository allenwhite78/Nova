//! NOVA's WebAssembly runtime: a ring-3 program.
//!
//! The kernel starts this program for any cell that contains `app.wasm`, in a fresh
//! address space and with *that cell's* capabilities. The module (behind an 80-byte
//! header) is mapped read-only and never executable. So two walls stand between a
//! Wasm program and the system: the interpreter's checks, and then the hardware
//! process boundary and syscall capability checks, which hold even if the
//! interpreter has a bug.
//!
//! Started directly (`run wasm`) with no module, it runs its malformed-module self-test.

#![no_std]
#![no_main]

extern crate alloc;

mod asm;
mod engine;
mod jit;
mod selftest;
mod wasi;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use engine::{parse, Host, Instance, Limits, Trap, DEFAULT_LIMITS};
use nova_app::*;
use wasi::{Runtime, Sys};

#[global_allocator]
static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();

// ---- the system, as WASI and NOVA imports see it --------------------------------------------

struct NovaSys {
    arg: u64,
}

fn res(r: i64) -> Result<(), i64> {
    if r < 0 {
        Err(r)
    } else {
        Ok(())
    }
}

impl Sys for NovaSys {
    fn write_line(&mut self, line: &str) -> Result<(), i64> {
        // Keep within the kernel's per-line limit, on a character boundary.
        let mut end = line.len().min(500);
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        res(log(&line[..end]))
    }
    fn random(&mut self, buf: &mut [u8]) -> Result<(), i64> {
        for chunk in buf.chunks_mut(256) {
            res(random(chunk))?;
        }
        Ok(())
    }
    fn uptime_us(&mut self) -> Result<u64, i64> {
        let r = uptime_us();
        res(r).map(|_| r as u64)
    }
    fn notify(&mut self, text: &str) -> i64 {
        let mut end = text.len().min(500);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        notify(&text[..end])
    }
    fn ui(&mut self, desc: &[u8]) -> i64 {
        unsafe { syscall3(SYS_UI, desc.as_ptr() as u64, desc.len() as u64, 0) }
    }
    fn wait(&mut self) -> Option<[u8; 16]> {
        let mut ev = [0u8; 16];
        let r = unsafe { syscall3(SYS_WAIT, ev.as_mut_ptr() as u64, 0, 0) };
        if r < 0 {
            None
        } else {
            Some(ev)
        }
    }
    fn arg(&self) -> u64 {
        self.arg
    }
    fn store_get(&mut self, key: &str, buf: &mut [u8]) -> i64 {
        let a = 0 | (key.len().min(255) as u64) << 8 | (buf.len() as u64) << 16;
        unsafe { syscall3(11, a, key.as_ptr() as u64, buf.as_mut_ptr() as u64) }
    }
    fn store_put(&mut self, key: &str, val: &[u8]) -> i64 {
        let a = 1 | (key.len().min(255) as u64) << 8 | (val.len() as u64) << 16;
        unsafe { syscall3(11, a, key.as_ptr() as u64, val.as_ptr() as u64) }
    }
}

/// Code pages: staged writable in the code region, then sealed executable (never both).
struct NovaCode {
    next: usize,
}
impl jit::CodeMemory for NovaCode {
    fn alloc(&mut self, len: usize) -> Option<*mut u8> {
        if self.next + len > CODE_REGION.1 || map_at(self.next, len) < 0 {
            return None;
        }
        let p = self.next;
        self.next += len + 4096;
        Some(p as *mut u8)
    }
    fn seal(&mut self, p: *mut u8, len: usize) -> bool {
        seal(p as usize, len) == 0
    }
}

/// Attacks on the code region, run with `run wasm <n>`. The runtime holds the capability to
/// seal code, so these show what even it cannot do.
fn code_attack(mode: u64) -> ! {
    if mode == 78 {
        jit_escape();
    }
    let mut mem = NovaCode { next: CODE_REGION.0 };
    let Some(p) = jit::CodeMemory::alloc(&mut mem, 4096) else { exit_with(90, "could not stage a code page") };
    unsafe { core::ptr::write_volatile(p, 0xC3) }; // ret
    match mode {
        1 => {
            log("attack: run code before it is sealed (page is writable, so not executable)");
            let f: extern "C" fn() = unsafe { core::mem::transmute(p) };
            f();
            exit_with(91, "unsealed code ran")
        }
        2 => {
            log("attack: write to code after sealing it");
            jit::CodeMemory::seal(&mut mem, p, 4096);
            let f: extern "C" fn() = unsafe { core::mem::transmute(p) };
            f(); // sealed code runs...
            unsafe { core::ptr::write_volatile(p, 0x90) }; // ...but can never be written again
            exit_with(92, "sealed code was modified")
        }
        _ => {
            log("attack: map writable memory over sealed code, seal ordinary data, unmap code");
            jit::CodeMemory::seal(&mut mem, p, 4096);
            let over = map_at(p as usize, 4096);
            let heap = map(4096);
            let data = seal(heap as usize, 4096);
            let gone = unmap(p as usize, 4096);
            let ok = over < 0 && data < 0 && gone < 0;
            exit_with(if ok { 0 } else { 93 }, &format!("refused: remap {}, seal data {}, unmap code {}", over, data, gone))
        }
    }
}

/// Give [addr, addr+len) the sandbox's protection key (key 1). See jit.rs.
fn protect(addr: u64, len: usize) -> bool {
    unsafe { syscall3(16, addr, len as u64, 1) >= 0 }
}

/// The JIT-escape test (`run wasm 78`): compile a tiny module with an injected compiler bug
/// (no bounds check), then make it store into a block of the runtime's own memory. With
/// memory keys the CPU refuses the store (NOVA stops the runtime: a protection-key
/// violation); without them, the runtime's memory is silently overwritten.
fn jit_escape() -> ! {
    unsafe { jit::PROTECT = Some(protect as fn(u64, usize) -> bool) };
    fn sec(out: &mut Vec<u8>, id: u8, body: &[u8]) {
        out.push(id);
        out.push(body.len() as u8);
        out.extend_from_slice(body);
    }
    let mut m = Vec::from(&b"\0asm\x01\0\0\0"[..]);
    sec(&mut m, 1, &[1, 0x60, 1, 0x7F, 0]); // type (i32) -> ()
    sec(&mut m, 3, &[1, 0]); // one function
    sec(&mut m, 5, &[1, 0, 1]); // memory: 1 page
    // (func (param i32) (i64.store (local.get 0) (i64.const 0x0BADC0DE)))
    let body = [0u8, 0x20, 0, 0x42, 0xDE, 0x81, 0xB7, 0xDD, 0x00, 0x37, 3, 0, 0x0B];
    let mut code = alloc::vec![1u8, body.len() as u8];
    code.extend_from_slice(&body);
    sec(&mut m, 10, &code);
    let module = match parse(&m, &LIMITS) {
        Ok(x) => x,
        Err(e) => exit_with(95, &format!("test module: {}", e)),
    };
    let mut inst = match Instance::new(module, LIMITS, 1_000_000) {
        Ok(i) => i,
        Err(e) => exit_with(95, &format!("test module: {}", e)),
    };
    unsafe { jit::BUG_NO_BOUNDS = true };
    if jit::compile(&mut inst, &mut NovaCode { next: CODE_REGION.0 }, &|| 0).is_err() || inst.jit.is_none() {
        exit_with(95, "could not compile the test module");
    }
    // The target: a block of the runtime's own memory (a large block, near linear memory).
    let target: Vec<u64> = alloc::vec![0x5AFE_5AFE_5AFE_5AFE; 64 * 1024];
    let delta = target.as_ptr() as i64 + 8 * 1000 - inst.memory.as_ptr() as i64;
    if delta < i32::MIN as i64 || delta > i32::MAX as i64 {
        exit_with(96, "the target is out of a 32-bit store's reach");
    }
    log(&format!("attack: a compiler bug lets Wasm store {:+} bytes from its memory, into the runtime's (memory keys {})", delta, if jit::keys_on() { "on" } else { "off" }));
    let mut rt = Runtime::new(NovaSys { arg: 0 }, "jit-escape", 1_000_000);
    let host: &mut dyn Host = &mut rt;
    let r = inst.invoke(host, 0, &[delta as u32 as u64]);
    if target[1000] != 0x5AFE_5AFE_5AFE_5AFE {
        exit_with(66, &format!("the runtime's memory was overwritten: {:#x}", target[1000]));
    }
    exit_with(67, &format!("the store did not land ({:?})", r.err().map(|t| t.message())))
}

/// NOVA's limits for Wasm programs: 24 MiB of linear memory fits the 64 MiB process quota
/// with room for the interpreter itself.
const LIMITS: Limits = Limits { max_memory_pages: 384, ..DEFAULT_LIMITS };

fn fail(code: u64, what: &str, detail: &str) -> ! {
    let mut m = format!("{}: {}", what, detail);
    m.truncate(150);
    exit_with(code, &m)
}

/// Stress the allocator across every size-class boundary, including growing and shrinking
/// large blocks in place. Returns a description of the first problem.
fn allocator_test() -> Result<String, String> {
    use alloc::vec::Vec;
    let sizes = [1usize, 15, 16, 17, 4095, 4096, 4097, 65536, 131071, 131072, 131073, 200_000, 262_143, 262_144, 262_145, 1 << 20, 3 << 20];
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    for (i, &n) in sizes.iter().enumerate() {
        let mut v = Vec::new();
        v.try_reserve_exact(n).map_err(|_| format!("could not allocate {} bytes", n))?;
        v.resize(n, i as u8 + 1);
        blocks.push(v);
    }
    for (i, v) in blocks.iter_mut().enumerate() {
        let tag = i as u8 + 1;
        if v.iter().any(|&b| b != tag) {
            return Err(format!("block {} ({} bytes) was overwritten", i, v.len()));
        }
        let before = v.as_ptr();
        let grow = v.len() * 3 + 4096;
        v.try_reserve_exact(grow).map_err(|_| format!("could not grow block {}", i))?;
        v.resize(v.len() + grow, tag);
        if v.len() >= 1 << 20 && v.as_ptr() != before {
            return Err(format!("a large block moved when growing ({} bytes)", v.len()));
        }
        if v.iter().any(|&b| b != tag) {
            return Err(format!("block {} lost data when growing", i));
        }
        v.truncate(v.len() / 4);
        v.shrink_to_fit();
        if v.iter().any(|&b| b != tag) {
            return Err(format!("block {} lost data when shrinking", i));
        }
    }
    let used = blocks.iter().map(|v| v.len()).sum::<usize>();
    drop(blocks);
    Ok(format!("{} sizes, {} KiB live at peak, large blocks grew in place", sizes.len(), used >> 10))
}

fn self_test() -> ! {
    let mut failed = 0;
    let mut n = 1;
    match allocator_test() {
        Ok(d) => {
            log(&format!("PASS allocator: {}", d));
        }
        Err(e) => {
            log(&format!("FAIL allocator: {}", e));
            failed += 1;
        }
    }
    for (name, ok, detail) in selftest::run() {
        n += 1;
        let mut line = format!("{} {}: {}", if ok { "PASS" } else { "FAIL" }, name, detail);
        line.truncate(200);
        log(&line);
        if !ok {
            failed += 1;
        }
    }
    if failed == 0 {
        exit_with(0, &format!("runtime self-test: {} of {} cases behaved correctly", n, n))
    } else {
        exit_with(1, &format!("runtime self-test: {} of {} cases FAILED", failed, n))
    }
}

#[no_mangle]
pub extern "C" fn _start(arg: u64, blob: u64, len: u64) -> ! {
    if blob == 0 || len < 80 {
        if arg != 0 {
            code_attack(arg);
        }
        self_test();
    }
    // The kernel mapped this read-only; we only ever read it.
    let bytes: &[u8] = unsafe { core::slice::from_raw_parts(blob as *const u8, len as usize) };
    if &bytes[..8] != b"NOVAWASM" {
        fail(2, "wasm", "bad module header from the kernel");
    }
    let fuel = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let interpreter_only = u64::from_le_bytes(bytes[72..80].try_into().unwrap()) & 1 != 0;
    let name_len = (u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize).min(48);
    let name = String::from_utf8_lossy(&bytes[24..24 + name_len]).into_owned();
    let module = &bytes[80..];

    let m = match parse(module, &LIMITS) {
        Ok(m) => m,
        Err(e) => fail(2, "invalid WebAssembly module", &e),
    };
    let mut rt = Runtime::new(NovaSys { arg }, &name, fuel);
    for imp in &m.imports {
        let ty = m.types[imp.type_idx as usize].clone();
        if let Err(e) = rt.bind(&imp.module, &imp.name, &ty) {
            fail(3, "wasm", &e);
        }
    }
    let start = m.start;
    let Some(entry) = m.export_func("_start") else { fail(3, "wasm", "the module exports no _start function") };
    unsafe {
        jit::PROTECT = Some(protect as fn(u64, usize) -> bool);
        jit::IMAGE_IN_DOMAIN = syscall3(16, 0, 0, 1) > 0;
    }
    let mut inst = match Instance::new(m, LIMITS, fuel) {
        Ok(i) => i,
        Err(e) => fail(4, "wasm", &e),
    };
    if !interpreter_only {
        // Compile to native code; if that fails for any reason, the interpreter still runs it.
        // (No timing here: reading the clock would need a capability the app may not have.)
        let _ = jit::compile(&mut inst, &mut NovaCode { next: CODE_REGION.0 }, &|| 0);
        if inst.jit.is_none() {
            log("wasm: compiling failed; using the interpreter");
        }
    }
    let mut result: Result<(), Trap> = Ok(());
    for f in start.into_iter().chain(core::iter::once(entry)) {
        let host: &mut dyn Host = &mut rt;
        if let Err(t) = inst.invoke(host, f, &[]) {
            result = Err(t);
            break;
        }
    }
    rt.flush();
    match result {
        Ok(()) => exit(0),
        Err(Trap::Exit(c)) => exit(c as u32 as u64),
        Err(t) => fail(70, "WebAssembly trap", &t.message()),
    }
}
