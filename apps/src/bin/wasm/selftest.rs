//! Malformed and hostile modules that the runtime must refuse before running anything,
//! plus one valid module it must accept and run correctly. Run at `run wasm` on NOVA
//! and by `tools/wasmcheck --selftest` on the host.

use super::engine::{parse, FuncType, Host, Instance, Trap, DEFAULT_LIMITS};
use super::wasi::{Runtime, Sys};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

fn leb(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn module(sections: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    for (id, body) in sections {
        m.push(*id);
        leb(body.len() as u32, &mut m);
        m.extend_from_slice(body);
    }
    m
}

/// A module with one `() -> i32` function whose body is `body` (without locals).
fn one_func(body: &[u8], extra: &[(u8, Vec<u8>)]) -> Vec<u8> {
    func_with_locals(body, extra, 0)
}

/// The same, with `n` i32 locals.
fn func_with_locals(body: &[u8], extra: &[(u8, Vec<u8>)], n: u8) -> Vec<u8> {
    let mut fb = if n == 0 { vec![0u8] } else { vec![1u8, n, 0x7F] };
    fb.extend_from_slice(body);
    let mut code = vec![1u8];
    leb(fb.len() as u32, &mut code);
    code.extend_from_slice(&fb);
    let mut s = vec![(1u8, vec![1, 0x60, 0, 1, 0x7F]), (3, vec![1, 0])];
    for e in extra {
        if e.0 < 10 {
            s.push(e.clone());
        }
    }
    s.push((10, code));
    for e in extra {
        if e.0 >= 11 {
            s.push(e.clone());
        }
    }
    module(&s)
}

pub struct NullSys;
impl Sys for NullSys {
    fn write_line(&mut self, _: &str) -> Result<(), i64> {
        Ok(())
    }
    fn random(&mut self, _: &mut [u8]) -> Result<(), i64> {
        Err(-1)
    }
    fn uptime_us(&mut self) -> Result<u64, i64> {
        Err(-1)
    }
    fn notify(&mut self, _: &str) -> i64 {
        -1
    }
    fn ui(&mut self, _: &[u8]) -> i64 {
        -1
    }
    fn wait(&mut self) -> Option<[u8; 16]> {
        None
    }
    fn arg(&self) -> u64 {
        0
    }
    fn store_get(&mut self, _: &str, _: &mut [u8]) -> i64 {
        -1
    }
    fn store_put(&mut self, _: &str, _: &[u8]) -> i64 {
        -1
    }
}

/// Load, bind and instantiate; run export 0 if all of that succeeds.
fn load(bytes: &[u8]) -> Result<Vec<u64>, String> {
    let m = parse(bytes, &DEFAULT_LIMITS)?;
    let mut rt = Runtime::new(NullSys, "selftest", 1_000_000);
    for imp in &m.imports {
        let ty: FuncType = m.types[imp.type_idx as usize].clone();
        rt.bind(&imp.module, &imp.name, &ty)?;
    }
    let mut inst = Instance::new(m, DEFAULT_LIMITS, 1_000_000)?;
    let host: &mut dyn Host = &mut rt;
    let f = inst.module.imports.len() as u32;
    inst.invoke(host, f, &[]).map_err(|t: Trap| t.message())
}

/// (case, passed, detail)
pub fn run() -> Vec<(&'static str, bool, String)> {
    let mut r = Vec::new();
    let mut refuse = |name: &'static str, bytes: Vec<u8>, needle: &str| {
        let res = load(&bytes);
        let ok = matches!(&res, Err(e) if e.contains(needle));
        let detail = match res {
            Ok(v) => alloc::format!("ACCEPTED (returned {:?})", v),
            Err(e) => e,
        };
        r.push((name, ok, detail));
    };
    refuse("empty file", Vec::new(), "not a WebAssembly module");
    refuse("wrong version", b"\0asm\x02\0\0\0".to_vec(), "version");
    refuse("truncated section", b"\0asm\x01\0\0\0\x01\x0a\x00".to_vec(), "unexpected end");
    refuse("overlong integer", module(&[(1, vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x00])]), "too long");
    refuse("4 billion types", module(&[(1, vec![0xFF, 0xFF, 0xFF, 0xFF, 0x0F])]), "too many types");
    refuse("sections out of order", module(&[(3, vec![0]), (1, vec![0])]), "out of order");
    refuse("call to a missing function", one_func(&[0x10, 5, 0x0B], &[]), "unknown function");
    refuse("stack underflow", one_func(&[0x6A, 0x0B], &[]), "underflow");
    refuse("branch to a missing label", one_func(&[0x0C, 3, 0x0B], &[]), "unknown label");
    refuse("unknown opcode", one_func(&[0xFF, 0x0B], &[]), "unknown opcode");
    refuse("SIMD instruction", one_func(&[0xFD, 0x0C, 0x0B], &[]), "SIMD");
    refuse("missing end", one_func(&[0x41, 1], &[]), "unexpected end");
    refuse("local out of range", one_func(&[0x20, 9, 0x0B], &[]), "unknown local");
    refuse("4 GiB memory", one_func(&[0x41, 0, 0x0B], &[(5, vec![1, 0, 0x80, 0x80, 0x04])]), "exceeds the limit");
    refuse(
        "write to an immutable global",
        one_func(&[0x41, 1, 0x24, 0, 0x41, 0, 0x0B], &[(6, vec![1, 0x7F, 0, 0x41, 0, 0x0B])]),
        "immutable",
    );
    refuse(
        "data outside memory",
        one_func(&[0x41, 0, 0x0B], &[(5, vec![1, 0, 1]), (11, vec![1, 0, 0x41, 0xFF, 0xFF, 0x03, 0x0B, 4, 1, 2, 3, 4])]),
        "does not fit",
    );
    refuse(
        "unknown import",
        module(&[
            (1, vec![1, 0x60, 0, 0]),
            (2, vec![1, 4, b'e', b'v', b'i', b'l', 6, b'e', b's', b'c', b'a', b'p', b'e', 0, 0]),
        ]),
        "import not provided: evil.escape",
    );
    refuse(
        "WASI import with a forged signature",
        module(&[
            (1, vec![1, 0x60, 0, 0]),
            (2, vec![1, 22, b'w', b'a', b's', b'i', b'_', b's', b'n', b'a', b'p', b's', b'h', b'o', b't', b'_', b'p', b'r', b'e', b'v', b'i', b'e', b'w', b'1', 8, b'f', b'd', b'_', b'w', b'r', b'i', b't', b'e', 0, 0]),
        ]),
        "wrong signature",
    );
    // Runtime traps: these modules are valid but misbehave when run.
    refuse("divide by zero at run time", one_func(&[0x41, 1, 0x41, 0, 0x6D, 0x0B], &[]), "divide by zero");
    refuse(
        "out-of-bounds load at run time",
        one_func(&[0x41, 0xFC, 0xFF, 0x03, 0x28, 2, 2, 0x0B], &[(5, vec![1, 0, 1])]),
        "out-of-bounds",
    );
    refuse("endless loop runs out of fuel", one_func(&[0x03, 0x40, 0x0C, 0, 0x0B, 0x41, 0, 0x0B], &[]), "out of fuel");
    refuse(
        "unbounded recursion",
        one_func(&[0x10, 0, 0x0B], &[]),
        "call stack exhausted",
    );
    // And one valid program: sum 1..=100 in a loop, which must return 5050.
    let sum = func_with_locals(
        &[
            0x03, 0x40, // loop
            0x20, 0, 0x41, 1, 0x6A, 0x22, 0, // i += 1 (keep it on the stack)
            0x20, 1, 0x6A, 0x21, 1, // acc += i
            0x20, 0, 0x41, 0xE4, 0x00, 0x49, 0x0D, 0, // br_if i < 100
            0x0B, 0x20, 1, 0x0B,
        ],
        &[],
        2,
    );
    let res = load(&sum);
    r.push(("valid program runs (sum 1..100)", res == Ok(vec![5050]), alloc::format!("{:?}", res)));
    r
}

