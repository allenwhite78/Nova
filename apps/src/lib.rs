//! The NOVA application runtime (ring 3). Syscall ABI, matching kernel/src/task.rs:
//!   rax = number, args in rdi, rsi, rdx; result in rax (negative = error).

#![no_std]

pub mod heap;

use core::arch::asm;

pub const SYS_EXIT: u64 = 0;
pub const SYS_LOG: u64 = 1;
pub const SYS_UPTIME: u64 = 2;
pub const SYS_NOTIFY: u64 = 3;
pub const SYS_RANDOM: u64 = 4;
pub const SYS_WAIT: u64 = 5;
pub const SYS_UI: u64 = 6;
pub const SYS_MAP: u64 = 7;
pub const SYS_UNMAP: u64 = 8;
pub const SYS_SEAL: u64 = 9;

pub const EV_BUTTON: u32 = 2;
pub const EV_KEY: u32 = 3;
pub const KEY_ENTER: u32 = 0x1_0001;
pub const KEY_BACKSPACE: u32 = 0x1_0002;
pub const KEY_ESC: u32 = 0x1_0003;

pub const EPERM: i64 = -1;
pub const ENOMEM: i64 = -12;
pub const EFAULT: i64 = -14;
pub const EINVAL: i64 = -22;
pub const ENOSYS: i64 = -38;

#[inline(always)]
pub unsafe fn syscall3(nr: u64, a: u64, b: u64, c: u64) -> i64 {
    let r: i64;
    asm!("syscall", inlateout("rax") nr as i64 => r, in("rdi") a, in("rsi") b, in("rdx") c,
         lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}

pub fn exit(code: u64) -> ! {
    unsafe { syscall3(SYS_EXIT, code, 0, 0) };
    loop {}
}

pub fn log(msg: &str) -> i64 {
    unsafe { syscall3(SYS_LOG, msg.as_ptr() as u64, msg.len() as u64, 0) }
}

pub fn uptime_us() -> i64 {
    unsafe { syscall3(SYS_UPTIME, 0, 0, 0) }
}

/// Wall-clock time in microseconds since 1970 (needs the clock capability).
pub fn unix_us() -> i64 {
    unsafe { syscall3(SYS_UPTIME, 1, 0, 0) }
}

/// Exit with a reason that NOVA shows next to the exit code (at most 160 bytes).
pub fn exit_with(code: u64, reason: &str) -> ! {
    let n = reason.len().min(160);
    unsafe { syscall3(SYS_EXIT, code, reason.as_ptr() as u64, n as u64) };
    loop {}
}

/// Fresh zeroed memory (read/write, never executable). Returns the address, or a
/// negative error (ENOMEM beyond the per-app quota).
pub fn map(len: usize) -> i64 {
    unsafe { syscall3(SYS_MAP, len as u64, 0, 0) }
}

/// Map exactly at `addr`, which must lie in the grow region and be unmapped.
pub fn map_at(addr: usize, len: usize) -> i64 {
    unsafe { syscall3(SYS_MAP, len as u64, addr as u64, 0) }
}

/// Give memory obtained with `map`/`map_at` back to NOVA. Returns bytes freed.
pub fn unmap(addr: usize, len: usize) -> i64 {
    unsafe { syscall3(SYS_UNMAP, addr as u64, len as u64, 0) }
}

/// Make code pages in the code region executable and never writable again (only the
/// WebAssembly runtime may do this).
pub fn seal(addr: usize, len: usize) -> i64 {
    unsafe { syscall3(SYS_SEAL, addr as u64, len as u64, 0) }
}

/// Where the runtime stages compiled code (with `map_at`) before sealing it.
pub const CODE_REGION: (usize, usize) = (0x0000_6C00_0000_0000, 0x0000_6C40_0000_0000);

/// The region `map_at` accepts.
pub const GROW_REGION: (usize, usize) = (0x0000_6400_0000_0000, 0x0000_6800_0000_0000);

pub fn notify(msg: &str) -> i64 {
    unsafe { syscall3(SYS_NOTIFY, msg.as_ptr() as u64, msg.len() as u64, 0) }
}

pub fn random(buf: &mut [u8]) -> i64 {
    unsafe { syscall3(SYS_RANDOM, buf.as_mut_ptr() as u64, buf.len() as u64, 0) }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Event {
    pub kind: u32,
    pub id: u32,
    pub key: u32,
    pub _reserved: u32,
}

/// Block until the desktop has an event for this app.
pub fn wait() -> Event {
    let mut ev = Event::default();
    let r = unsafe { syscall3(SYS_WAIT, &mut ev as *mut Event as u64, 0, 0) };
    if r < 0 {
        exit(98);
    }
    ev
}

/// Replace this app's window content with a UI description (see kernel/src/ui_proto.rs).
pub fn ui(desc: &str) -> i64 {
    unsafe { syscall3(SYS_UI, desc.as_ptr() as u64, desc.len() as u64, 0) }
}

/// Tiny formatter so apps can log numbers without an allocator.
pub struct Buf<const N: usize> {
    pub b: [u8; N],
    pub n: usize,
}

impl<const N: usize> Buf<N> {
    pub const fn new() -> Self {
        Self { b: [0; N], n: 0 }
    }
    pub fn as_str(&self) -> &str {
        unsafe { core::str::from_utf8_unchecked(&self.b[..self.n]) }
    }
    pub fn clear(&mut self) {
        self.n = 0;
    }
    pub fn push(&mut self, s: &str) {
        let _ = core::fmt::Write::write_str(self, s);
    }
    /// Append text escaped for a UI description line ('\\' and '\n').
    pub fn push_escaped(&mut self, s: &str) {
        for ch in s.chars() {
            match ch {
                '\\' => self.push("\\\\"),
                '\n' => self.push("\\n"),
                c if (c as u32) < 0x20 => {}
                c => {
                    let mut t = [0u8; 4];
                    self.push(c.encode_utf8(&mut t));
                }
            }
        }
    }
    pub fn len(&self) -> usize {
        self.n
    }
    pub fn pop(&mut self) -> Option<u8> {
        if self.n == 0 {
            None
        } else {
            self.n -= 1;
            Some(self.b[self.n])
        }
    }
}

impl<const N: usize> core::fmt::Write for Buf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &c in s.as_bytes() {
            if self.n < N {
                self.b[self.n] = c;
                self.n += 1;
            }
        }
        Ok(())
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // Report where and why as the exit reason (needs no capability).
    let mut b: Buf<160> = Buf::new();
    let _ = core::fmt::Write::write_fmt(&mut b, format_args!("panic: {}", info.message()));
    if let Some(l) = info.location() {
        let _ = core::fmt::Write::write_fmt(&mut b, format_args!(" at {}:{}", l.file(), l.line()));
    }
    exit_with(101, b.as_str())
}
