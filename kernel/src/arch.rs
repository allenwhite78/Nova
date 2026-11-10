//! x86-64 primitives: port I/O, control registers, MSRs, CPUID and interrupt flag control.

use core::arch::asm;
use core::arch::x86_64::__cpuid_count;

#[inline]
pub unsafe fn outb(port: u16, v: u8) {
    asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags));
}

#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let v: u8;
    asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack, preserves_flags));
    v
}

#[inline]
pub unsafe fn outl(port: u16, v: u32) {
    asm!("out dx, eax", in("dx") port, in("eax") v, options(nomem, nostack, preserves_flags));
}

/// A short delay for slow legacy devices (writes to an unused POST port).
#[inline]
pub unsafe fn io_wait() {
    outb(0x80, 0);
}

#[inline]
pub fn interrupts_enabled() -> bool {
    let flags: u64;
    unsafe { asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags)) };
    flags & (1 << 9) != 0
}

#[inline]
pub fn cli() {
    unsafe { asm!("cli", options(nomem, nostack)) };
}

#[inline]
pub fn sti() {
    unsafe { asm!("sti", options(nomem, nostack)) };
}

/// Enable interrupts and halt atomically, so a wake-up interrupt cannot be missed.
#[inline]
pub fn sti_hlt() {
    unsafe { asm!("sti", "hlt", options(nomem, nostack)) };
}

pub fn halt_forever() -> ! {
    loop {
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

#[inline]
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
    ((hi as u64) << 32) | lo as u64
}

#[inline]
pub fn read_cr0() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

#[inline]
pub unsafe fn write_cr0(v: u64) {
    asm!("mov cr0, {}", in(reg) v, options(nostack, preserves_flags));
}

#[inline]
pub fn read_cr2() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

#[inline]
pub fn read_cr3() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

#[inline]
pub unsafe fn invlpg(addr: u64) {
    asm!("invlpg [{}]", in(reg) addr, options(nostack, preserves_flags));
}

#[inline]
pub fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
    ((hi as u64) << 32) | lo as u64
}

#[inline]
pub unsafe fn wrmsr(msr: u32, v: u64) {
    asm!("wrmsr", in("ecx") msr, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nostack, preserves_flags));
}

pub fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    #[allow(unused_unsafe)] // unsafe on older toolchains, safe on newer ones
    let r = unsafe { __cpuid_count(leaf, sub) };
    (r.eax, r.ebx, r.ecx, r.edx)
}

/// What NOVA learned about the processor during bring-up.
pub struct CpuInfo {
    pub vendor: [u8; 12],
    pub brand: [u8; 48],
    pub nx: bool,
    pub smep: bool,
    pub smap: bool,
    pub rdrand: bool,
    pub x2apic: bool,
    pub invariant_tsc: bool,
    pub hypervisor: bool,
}

impl CpuInfo {
    pub fn vendor_str(&self) -> &str {
        core::str::from_utf8(&self.vendor).unwrap_or("?")
    }
    pub fn brand_str(&self) -> &str {
        let end = self.brand.iter().position(|&b| b == 0).unwrap_or(48);
        core::str::from_utf8(&self.brand[..end]).unwrap_or("?").trim()
    }
}

const MSR_EFER: u32 = 0xC000_0080;

/// Identify the CPU and switch on the protections NOVA relies on (NX, write-protect).
pub fn init() -> CpuInfo {
    let (max_leaf, b, c, d) = cpuid(0, 0);
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&b.to_le_bytes());
    vendor[4..8].copy_from_slice(&d.to_le_bytes());
    vendor[8..12].copy_from_slice(&c.to_le_bytes());

    let (_, _, ecx1, _) = cpuid(1, 0);
    let (_, ebx7, _, _) = if max_leaf >= 7 { cpuid(7, 0) } else { (0, 0, 0, 0) };
    let (max_ext, _, _, _) = cpuid(0x8000_0000, 0);
    let (_, _, _, edx_ext1) = if max_ext >= 0x8000_0001 { cpuid(0x8000_0001, 0) } else { (0, 0, 0, 0) };
    let (_, _, _, edx_ext7) = if max_ext >= 0x8000_0007 { cpuid(0x8000_0007, 0) } else { (0, 0, 0, 0) };

    let mut brand = [0u8; 48];
    if max_ext >= 0x8000_0004 {
        for (i, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
            let (a, b, c, d) = cpuid(leaf, 0);
            for (j, reg) in [a, b, c, d].iter().enumerate() {
                let o = i * 16 + j * 4;
                brand[o..o + 4].copy_from_slice(&reg.to_le_bytes());
            }
        }
    }

    let nx = edx_ext1 & (1 << 20) != 0;
    unsafe {
        if nx {
            wrmsr(MSR_EFER, rdmsr(MSR_EFER) | (1 << 11));
        }
        // CR0.WP: the kernel must honour read-only pages too.
        write_cr0(read_cr0() | (1 << 16));
    }

    CpuInfo {
        vendor,
        brand,
        nx,
        smep: ebx7 & (1 << 7) != 0,
        smap: ebx7 & (1 << 20) != 0,
        rdrand: ecx1 & (1 << 30) != 0,
        x2apic: ecx1 & (1 << 21) != 0,
        invariant_tsc: edx_ext7 & (1 << 8) != 0,
        hypervisor: ecx1 & (1 << 31) != 0,
    }
}
