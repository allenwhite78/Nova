//! Imports offered to WebAssembly programs: a WASI preview1 subset and NOVA's own API.
//!
//! Every function here is a capability check away from the kernel: `Sys` is backed by
//! NOVA syscalls, which enforce the cell's signed manifest. A Wasm program can never
//! hold more authority than its cell was granted, even if this runtime has a bug.
//!
//! Shared by the NOVA runtime and the host differential tester (`tools/wasmcheck`).

use super::engine::{mem_slice, mem_slice_mut, read_u32, write_u32, write_u64, FuncType, Host, Trap};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// What the runtime needs from the system. Errors are NOVA codes (-1 = no capability).
pub trait Sys {
    fn write_line(&mut self, line: &str) -> Result<(), i64>;
    fn random(&mut self, buf: &mut [u8]) -> Result<(), i64>;
    fn uptime_us(&mut self) -> Result<u64, i64>;
    fn notify(&mut self, text: &str) -> i64;
    fn ui(&mut self, desc: &[u8]) -> i64;
    /// Block for the next event (16 bytes). None: this program has no event source.
    fn wait(&mut self) -> Option<[u8; 16]>;
    fn arg(&self) -> u64;
    /// The app's own stored data (namespaced by NOVA). Returns the value's full length.
    fn store_get(&mut self, key: &str, buf: &mut [u8]) -> i64;
    fn store_put(&mut self, key: &str, val: &[u8]) -> i64;
}

// WASI errno values.
const ESUCCESS: u32 = 0;
const EBADF: u32 = 8;
const EFAULT: u32 = 21;
const EINVAL: u32 = 28;
const EIO: u32 = 29;
const ENOSYS: u32 = 52;
const ESPIPE: u32 = 70;
const ENOTCAPABLE: u32 = 76;

fn errno(nova: i64) -> u32 {
    match nova {
        -1 => ENOTCAPABLE,
        -14 => EFAULT,
        -22 => EINVAL,
        _ => EIO,
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum F {
    ArgsGet,
    ArgsSizesGet,
    EnvironGet,
    EnvironSizesGet,
    ClockResGet,
    ClockTimeGet,
    FdWrite,
    FdRead,
    FdClose,
    FdSeek,
    FdFdstatGet,
    FdPrestatGet,
    FdPrestatDirName,
    ProcExit,
    RandomGet,
    SchedYield,
    /// Any other WASI function: answers ENOSYS (or does nothing if it returns nothing).
    WasiStub,
    NovaLog,
    NovaNotify,
    NovaUi,
    NovaWait,
    NovaUptime,
    NovaRandom,
    NovaArg,
    NovaExit,
    NovaStoreGet,
    NovaStorePut,
}

const I: u8 = 0x7F;
const L: u8 = 0x7E;

fn signature(f: F) -> Option<(&'static [u8], &'static [u8])> {
    Some(match f {
        F::ArgsGet | F::ArgsSizesGet | F::EnvironGet | F::EnvironSizesGet | F::ClockResGet | F::FdFdstatGet
        | F::FdPrestatGet | F::RandomGet => (&[I, I], &[I]),
        F::ClockTimeGet => (&[I, L, I], &[I]),
        F::FdWrite | F::FdRead => (&[I, I, I, I], &[I]),
        F::FdClose => (&[I], &[I]),
        F::FdSeek => (&[I, L, I, I], &[I]),
        F::FdPrestatDirName => (&[I, I, I], &[I]),
        F::ProcExit | F::NovaExit => (&[I], &[]),
        F::SchedYield => (&[], &[I]),
        F::WasiStub => return None,
        F::NovaLog | F::NovaNotify | F::NovaUi | F::NovaRandom => (&[I, I], &[I]),
        F::NovaWait => (&[I], &[I]),
        F::NovaUptime | F::NovaArg => (&[], &[L]),
        F::NovaStoreGet | F::NovaStorePut => (&[I, I, I, I], &[I]),
    })
}

pub struct Runtime<S: Sys> {
    pub sys: S,
    binds: Vec<F>,
    stub_results: Vec<usize>,
    line: Vec<u8>,
    args: Vec<String>,
    pub fuel_per_event: u64,
    /// Longer output lines are split (NOVA's log lines are bounded).
    pub max_line: usize,
}

impl<S: Sys> Runtime<S> {
    pub fn new(sys: S, program: &str, fuel_per_event: u64) -> Self {
        let mut args = Vec::new();
        args.push(program.to_string());
        let a = sys.arg();
        if a != 0 {
            args.push(format!("{}", a));
        }
        Runtime { sys, binds: Vec::new(), stub_results: Vec::new(), line: Vec::new(), args, fuel_per_event, max_line: 400 }
    }

    /// Bind one import, in import order. Unknown modules and wrong signatures are refused.
    pub fn bind(&mut self, module: &str, name: &str, ty: &FuncType) -> Result<(), String> {
        let f = match (module, name) {
            ("wasi_snapshot_preview1", n) => match n {
                "args_get" => F::ArgsGet,
                "args_sizes_get" => F::ArgsSizesGet,
                "environ_get" => F::EnvironGet,
                "environ_sizes_get" => F::EnvironSizesGet,
                "clock_res_get" => F::ClockResGet,
                "clock_time_get" => F::ClockTimeGet,
                "fd_write" => F::FdWrite,
                "fd_read" => F::FdRead,
                "fd_close" => F::FdClose,
                "fd_seek" => F::FdSeek,
                "fd_fdstat_get" => F::FdFdstatGet,
                "fd_prestat_get" => F::FdPrestatGet,
                "fd_prestat_dir_name" => F::FdPrestatDirName,
                "proc_exit" => F::ProcExit,
                "random_get" => F::RandomGet,
                "sched_yield" => F::SchedYield,
                _ => F::WasiStub,
            },
            ("nova", n) => match n {
                "log" => F::NovaLog,
                "notify" => F::NovaNotify,
                "ui" => F::NovaUi,
                "wait" => F::NovaWait,
                "uptime_us" => F::NovaUptime,
                "random" => F::NovaRandom,
                "arg" => F::NovaArg,
                "exit" => F::NovaExit,
                "store_get" => F::NovaStoreGet,
                "store_put" => F::NovaStorePut,
                _ => return Err(format!("import not provided: nova.{}", name)),
            },
            _ => return Err(format!("import not provided: {}.{}", module, name)),
        };
        if let Some((p, r)) = signature(f) {
            if ty.params != p || ty.results != r {
                return Err(format!("import {}.{} has the wrong signature", module, name));
            }
        } else if !(ty.results.is_empty() || ty.results == [I]) {
            return Err(format!("import not provided: {}.{}", module, name));
        }
        self.binds.push(f);
        self.stub_results.push(ty.results.len());
        Ok(())
    }

    /// Emit any partial output line.
    pub fn flush(&mut self) {
        if !self.line.is_empty() {
            let l = core::mem::take(&mut self.line);
            let _ = self.sys.write_line(&String::from_utf8_lossy(&l));
        }
    }

    fn write_out(&mut self, bytes: &[u8]) -> Result<(), i64> {
        for &b in bytes {
            if b == b'\n' || (self.line.len() >= self.max_line && b & 0xC0 != 0x80) {
                let l = core::mem::take(&mut self.line);
                self.sys.write_line(&String::from_utf8_lossy(&l))?;
                if b == b'\n' {
                    continue;
                }
            }
            self.line.push(b);
        }
        Ok(())
    }

    fn strings(list: &[String]) -> (u32, u32) {
        (list.len() as u32, list.iter().map(|s| s.len() as u32 + 1).sum())
    }

    fn put_strings(list: &[String], mem: &mut [u8], ptrs: u32, buf: u32) -> u32 {
        let mut at = buf;
        for (i, s) in list.iter().enumerate() {
            if !write_u32(mem, ptrs.wrapping_add(4 * i as u32), at) {
                return EFAULT;
            }
            let Some(dst) = mem_slice_mut(mem, at, s.len() as u32 + 1) else { return EFAULT };
            dst[..s.len()].copy_from_slice(s.as_bytes());
            dst[s.len()] = 0;
            at += s.len() as u32 + 1;
        }
        ESUCCESS
    }
}

impl<S: Sys> Host for Runtime<S> {
    fn call(&mut self, idx: usize, a: &[u64], out: &mut Vec<u64>, mem: &mut Vec<u8>, fuel: &mut u64) -> Result<(), Trap> {
        let f = self.binds[idx];
        let i = |k: usize| a[k] as u32;
        let wasi = |v: u32, out: &mut Vec<u64>| out.push(v as u64);
        match f {
            F::ArgsSizesGet | F::EnvironSizesGet => {
                let empty: Vec<String> = Vec::new();
                let list = if f == F::ArgsSizesGet { &self.args } else { &empty };
                let (n, size) = Self::strings(list);
                let ok = write_u32(mem, i(0), n) && write_u32(mem, i(1), size);
                wasi(if ok { ESUCCESS } else { EFAULT }, out);
            }
            F::ArgsGet => {
                let r = Self::put_strings(&self.args, mem, i(0), i(1));
                wasi(r, out);
            }
            F::EnvironGet => wasi(ESUCCESS, out),
            F::ClockResGet => {
                let ok = write_u64(mem, i(1), 1000);
                wasi(if ok { ESUCCESS } else { EFAULT }, out);
            }
            F::ClockTimeGet => {
                let r = match self.sys.uptime_us() {
                    Ok(us) => {
                        if write_u64(mem, i(2), us.saturating_mul(1000)) {
                            ESUCCESS
                        } else {
                            EFAULT
                        }
                    }
                    Err(e) => errno(e),
                };
                wasi(r, out);
            }
            F::FdWrite => {
                let (fd, iovs, n, nwritten) = (i(0), i(1), i(2), i(3));
                if fd != 1 && fd != 2 {
                    wasi(EBADF, out);
                    return Ok(());
                }
                if n > 1024 {
                    wasi(EINVAL, out);
                    return Ok(());
                }
                let mut data = Vec::new();
                for k in 0..n {
                    let (Some(p), Some(l)) = (read_u32(mem, iovs.wrapping_add(8 * k)), read_u32(mem, iovs.wrapping_add(8 * k + 4)))
                    else {
                        wasi(EFAULT, out);
                        return Ok(());
                    };
                    let Some(s) = mem_slice(mem, p, l) else {
                        wasi(EFAULT, out);
                        return Ok(());
                    };
                    if data.len() + s.len() > 1 << 20 {
                        break;
                    }
                    data.extend_from_slice(s);
                }
                let r = match self.write_out(&data) {
                    Ok(()) => {
                        if write_u32(mem, nwritten, data.len() as u32) {
                            ESUCCESS
                        } else {
                            EFAULT
                        }
                    }
                    Err(e) => errno(e),
                };
                wasi(r, out);
            }
            F::FdRead => {
                let r = if i(0) == 0 {
                    if write_u32(mem, i(3), 0) {
                        ESUCCESS // stdin is empty: end of file
                    } else {
                        EFAULT
                    }
                } else {
                    EBADF
                };
                wasi(r, out);
            }
            F::FdClose => wasi(if i(0) <= 2 { ESUCCESS } else { EBADF }, out),
            F::FdSeek => wasi(if i(0) <= 2 { ESPIPE } else { EBADF }, out),
            F::FdFdstatGet => {
                let r = if i(0) <= 2 {
                    match mem_slice_mut(mem, i(1), 24) {
                        Some(s) => {
                            s.fill(0);
                            s[0] = 2; // character device
                            s[8..16].copy_from_slice(&(if i(0) == 0 { 2u64 } else { 64u64 }).to_le_bytes()); // fd_read / fd_write
                            ESUCCESS
                        }
                        None => EFAULT,
                    }
                } else {
                    EBADF
                };
                wasi(r, out);
            }
            F::FdPrestatGet | F::FdPrestatDirName => wasi(EBADF, out), // no preopened directories
            F::ProcExit | F::NovaExit => {
                self.flush();
                return Err(Trap::Exit(a[0] as u32 as i32));
            }
            F::RandomGet => {
                let r = match mem_slice_mut(mem, i(0), i(1)) {
                    Some(s) => match self.sys.random(s) {
                        Ok(()) => ESUCCESS,
                        Err(e) => errno(e),
                    },
                    None => EFAULT,
                };
                wasi(r, out);
            }
            F::SchedYield => wasi(ESUCCESS, out),
            F::WasiStub => {
                if self.stub_results[idx] == 1 {
                    wasi(ENOSYS, out);
                }
            }
            F::NovaLog | F::NovaNotify | F::NovaUi => {
                let Some(s) = mem_slice(mem, i(0), i(1)) else { return Err(Trap::MemoryOutOfBounds) };
                let r = match f {
                    F::NovaLog => {
                        let text = String::from_utf8_lossy(s).into_owned();
                        match self.sys.write_line(&text) {
                            Ok(()) => s.len() as i64,
                            Err(e) => e,
                        }
                    }
                    F::NovaNotify => {
                        let text = String::from_utf8_lossy(s).into_owned();
                        self.sys.notify(&text)
                    }
                    _ => {
                        let d = s.to_vec();
                        self.sys.ui(&d)
                    }
                };
                out.push(r as i32 as u32 as u64);
            }
            F::NovaWait => {
                self.flush();
                match self.sys.wait() {
                    Some(ev) => {
                        let Some(dst) = mem_slice_mut(mem, i(0), 16) else { return Err(Trap::MemoryOutOfBounds) };
                        dst.copy_from_slice(&ev);
                        *fuel = self.fuel_per_event; // a fresh budget for every event
                        out.push(u32::from_le_bytes([ev[0], ev[1], ev[2], ev[3]]) as u64);
                    }
                    None => out.push((-22i32) as u32 as u64),
                }
            }
            F::NovaUptime => out.push(match self.sys.uptime_us() {
                Ok(v) => v,
                Err(e) => e as u64,
            }),
            F::NovaRandom => {
                let Some(s) = mem_slice_mut(mem, i(0), i(1)) else { return Err(Trap::MemoryOutOfBounds) };
                let r = match self.sys.random(s) {
                    Ok(()) => i(1) as i64,
                    Err(e) => e,
                };
                out.push(r as i32 as u32 as u64);
            }
            F::NovaArg => out.push(self.sys.arg()),
            F::NovaStoreGet | F::NovaStorePut => {
                let Some(k) = mem_slice(mem, i(0), i(1)) else { return Err(Trap::MemoryOutOfBounds) };
                let key = String::from_utf8_lossy(k).into_owned();
                let r = if f == F::NovaStoreGet {
                    let Some(buf) = mem_slice_mut(mem, i(2), i(3)) else { return Err(Trap::MemoryOutOfBounds) };
                    self.sys.store_get(&key, buf)
                } else {
                    let Some(v) = mem_slice(mem, i(2), i(3)) else { return Err(Trap::MemoryOutOfBounds) };
                    let v = v.to_vec();
                    self.sys.store_put(&key, &v)
                };
                out.push(r as i32 as u32 as u64);
            }
        }
        Ok(())
    }
}
