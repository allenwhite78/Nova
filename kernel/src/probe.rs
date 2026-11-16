//! Fault probes: try a memory access and report whether the CPU blocked it.
//!
//! This lets NOVA *prove* its protections at boot instead of assuming them:
//! "writing to kernel code faults", "executing the heap faults", and so on.
//! Each probe is a tiny assembly routine whose faulting instruction is listed in
//! a fixup table; the trap handler redirects a fault there to `nova_probe_fixup`,
//! which returns 1. A successful access returns 0. (The same mechanism will back
//! safe copies to and from user memory.)

use core::arch::global_asm;
use core::sync::atomic::{AtomicU64, Ordering};

global_asm!(
    r#"
.section .text
.global nova_probe_read
nova_probe_read:
    xor eax, eax
.global nova_probe_read_insn
nova_probe_read_insn:
    mov rcx, [rdi]
    ret

.global nova_probe_write
nova_probe_write:
    xor eax, eax
.global nova_probe_write_r
nova_probe_write_r:
    mov cl, [rdi]
.global nova_probe_write_w
nova_probe_write_w:
    mov [rdi], cl
    ret

.global nova_probe_exec
nova_probe_exec:
    xor eax, eax
    call rdi
    ret

.global nova_probe_ret
nova_probe_ret:
    ret

.global nova_probe_fixup
nova_probe_fixup:
    mov eax, 1
    ret
"#
);

extern "C" {
    fn nova_probe_read(addr: u64) -> u64;
    fn nova_probe_write(addr: u64) -> u64;
    fn nova_probe_exec(addr: u64) -> u64;
    fn nova_probe_read_insn();
    fn nova_probe_write_r();
    fn nova_probe_write_w();
    fn nova_probe_ret();
    fn nova_probe_fixup();
}

/// Address an exec probe is currently aimed at (0 = none). Single-core, so a
/// plain atomic is enough to tell "the expected fault" from a real one.
static EXEC_TARGET: AtomicU64 = AtomicU64::new(0);
pub static PROBE_FAULTS: AtomicU64 = AtomicU64::new(0);

/// Called by the trap handler for page faults and general-protection faults.
/// Returns the fixup RIP if this fault was an expected probe fault.
pub fn fixup(rip: u64, vector: u64, error: u64) -> Option<u64> {
    if vector != 14 && vector != 13 {
        return None;
    }
    let read = nova_probe_read_insn as unsafe extern "C" fn() as usize as u64;
    let wr = nova_probe_write_r as unsafe extern "C" fn() as usize as u64;
    let ww = nova_probe_write_w as unsafe extern "C" fn() as usize as u64;
    let target = EXEC_TARGET.load(Ordering::Relaxed);
    let instruction_fetch = vector == 14 && error & (1 << 4) != 0;
    if rip == read || rip == wr || rip == ww || (target != 0 && rip == target && (instruction_fetch || vector == 13)) {
        PROBE_FAULTS.fetch_add(1, Ordering::Relaxed);
        return Some(nova_probe_fixup as unsafe extern "C" fn() as usize as u64);
    }
    None
}

/// Does reading `addr` fault?
pub fn read_faults(addr: u64) -> bool {
    unsafe { nova_probe_read(addr) != 0 }
}

/// Does writing `addr` fault? (On success the byte is rewritten with its own value.)
pub fn write_faults(addr: u64) -> bool {
    unsafe { nova_probe_write(addr) != 0 }
}

/// Does executing `addr` fault? The target must hold a `ret` (0xC3) so that a
/// protection failure returns harmlessly instead of running garbage.
pub fn exec_faults(addr: u64) -> bool {
    EXEC_TARGET.store(addr, Ordering::Relaxed);
    let r = unsafe { nova_probe_exec(addr) != 0 };
    EXEC_TARGET.store(0, Ordering::Relaxed);
    r
}

/// A known-executable `ret` in kernel text, for control probes.
pub fn ret_gadget() -> u64 {
    nova_probe_ret as unsafe extern "C" fn() as usize as u64
}
