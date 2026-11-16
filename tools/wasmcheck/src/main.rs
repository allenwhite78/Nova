//! Runs NOVA's WebAssembly engine on the host (the same source files the NOVA runtime
//! is built from) so its behaviour can be compared with wasmtime.
//!
//!   wasmcheck <module.wasm> [arg]    run a WASI program; stdout = its output
//!   wasmcheck --selftest             the malformed-module suite

extern crate alloc;

// The runtime's own source files, compiled unchanged for the host.
#[allow(dead_code)]
#[path = "../../../apps/src/bin/wasm/asm.rs"]
mod asm;
#[allow(dead_code)]
#[path = "../../../apps/src/bin/wasm/engine.rs"]
mod engine;
#[allow(dead_code)]
#[path = "../../../apps/src/bin/wasm/jit.rs"]
mod jit;
#[allow(dead_code)]
#[path = "../../../apps/src/bin/wasm/selftest.rs"]
mod selftest;
#[allow(dead_code)]
#[path = "../../../apps/src/bin/wasm/wasi.rs"]
mod wasi;

use engine::{parse, Host, Instance, Trap, DEFAULT_LIMITS};
use std::io::Write;
use wasi::{Runtime, Sys};

struct HostSys {
    store: std::collections::HashMap<String, Vec<u8>>,
    arg: u64,
    start: std::time::Instant,
}

impl Sys for HostSys {
    fn write_line(&mut self, line: &str) -> Result<(), i64> {
        println!("{}", line);
        Ok(())
    }
    fn random(&mut self, buf: &mut [u8]) -> Result<(), i64> {
        // Deterministic on the host: differential tests must not depend on randomness.
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        Ok(())
    }
    fn uptime_us(&mut self) -> Result<u64, i64> {
        Ok(self.start.elapsed().as_micros() as u64)
    }
    fn notify(&mut self, t: &str) -> i64 {
        eprintln!("notify: {}", t);
        0
    }
    fn ui(&mut self, d: &[u8]) -> i64 {
        if std::env::var("WASM_UI").is_ok() {
            eprintln!("--- ui ---\n{}", String::from_utf8_lossy(d));
        }
        0
    }
    fn wait(&mut self) -> Option<[u8; 16]> {
        None
    }
    fn arg(&self) -> u64 {
        self.arg
    }
    fn store_get(&mut self, key: &str, buf: &mut [u8]) -> i64 {
        match self.store.get(key) {
            Some(v) => {
                let n = v.len().min(buf.len());
                buf[..n].copy_from_slice(&v[..n]);
                v.len() as i64
            }
            None => -2,
        }
    }
    fn store_put(&mut self, key: &str, val: &[u8]) -> i64 {
        self.store.insert(key.to_string(), val.to_vec());
        val.len() as i64
    }
}

/// Executable memory on Linux: mmap read/write, then mprotect read/execute (never both).
struct HostCode;
unsafe fn syscall6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
    let r: i64;
    std::arch::asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a, in("rsi") b, in("rdx") c,
        in("r10") d, in("r8") e, in("r9") f, lateout("rcx") _, lateout("r11") _);
    r
}
impl jit::CodeMemory for HostCode {
    fn alloc(&mut self, len: usize) -> Option<*mut u8> {
        // mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
        let r = unsafe { syscall6(9, 0, len as u64, 3, 0x22, u64::MAX, 0) };
        if r < 0 { None } else { Some(r as *mut u8) }
    }
    fn seal(&mut self, p: *mut u8, len: usize) -> bool {
        unsafe { syscall6(10, p as u64, len as u64, 5, 0, 0, 0) == 0 } // PROT_READ|PROT_EXEC
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("--selftest") {
        let mut bad = 0;
        for (name, ok, detail) in selftest::run() {
            println!("{} {:<40} {}", if ok { "PASS" } else { "FAIL" }, name, detail);
            if !ok {
                bad += 1;
            }
        }
        std::process::exit(if bad == 0 { 0 } else { 1 });
    }
    let path = args.get(1).expect("usage: wasmcheck <module.wasm> [arg]");
    let arg: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    let bytes = std::fs::read(path).expect("read module");
    let t0 = std::time::Instant::now();
    let m = match parse(&bytes, &DEFAULT_LIMITS) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("invalid module: {}", e);
            std::process::exit(2);
        }
    };
    let parse_us = t0.elapsed().as_micros();
    let name = std::env::var("WASM_ARGV0").unwrap_or_else(|_| "app".into());
    let mut rt = Runtime::new(HostSys { store: Default::default(), arg, start: std::time::Instant::now() }, &name, 50_000_000);
    rt.max_line = usize::MAX;
    for imp in &m.imports {
        let ty = m.types[imp.type_idx as usize].clone();
        if let Err(e) = rt.bind(&imp.module, &imp.name, &ty) {
            eprintln!("{}", e);
            std::process::exit(3);
        }
    }
    let start = m.start;
    let entry = m.export_func("_start");
    let mut inst = match Instance::new(m, DEFAULT_LIMITS, 1_000_000_000) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(4);
        }
    };
    if std::env::var("WASM_JIT").map(|v| v == "1").unwrap_or(false) {
        let t = std::time::Instant::now();
        if let Err(e) = jit::compile(&mut inst, &mut HostCode, &|| t.elapsed().as_micros() as u64) {
            eprintln!("compile failed: {}", e);
            std::process::exit(5);
        }
        let j = inst.jit.as_ref().unwrap();
        eprintln!("[wasmcheck] compiled {} bytes of x86-64 in {} us", j.code_bytes, j.compile_us);
    }
    let mut result: Result<(), Trap> = Ok(());
    for f in start.into_iter().chain(entry) {
        let host: &mut dyn Host = &mut rt;
        if let Err(t) = inst.invoke(host, f, &[]) {
            result = Err(t);
            break;
        }
    }
    rt.flush();
    std::io::stdout().flush().ok();
    eprintln!("[wasmcheck] parse {} us, ran {} instructions in {} ms", parse_us, inst.executed, t0.elapsed().as_millis());
    match result {
        Ok(()) => {}
        Err(Trap::Exit(c)) => std::process::exit(c),
        Err(t) => {
            eprintln!("wasm trap: {}", t.message());
            std::process::exit(70);
        }
    }
}
