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
pub unsafe fn outw(port: u16, v: u16) {
    asm!("out dx, ax", in("dx") port, in("ax") v, options(nomem, nostack, preserves_flags));
}

#[inline]
pub unsafe fn outl(port: u16, v: u32) {
    asm!("out dx, eax", in("dx") port, in("eax") v, options(nomem, nostack, preserves_flags));
}

#[inline]
pub unsafe fn inl(port: u16) -> u32 {
    let v: u32;
    asm!("in eax, dx", out("eax") v, in("dx") port, options(nomem, nostack, preserves_flags));
    v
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
pub unsafe fn write_cr3(v: u64) {
    asm!("mov cr3, {}", in(reg) v, options(nostack, preserves_flags));
}

#[inline]
pub fn read_cr4() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

#[inline]
pub unsafe fn write_cr4(v: u64) {
    asm!("mov cr4, {}", in(reg) v, options(nostack, preserves_flags));
}

/// Hardware random number: RDRAND (DRBG output). Retries per Intel guidance.
pub fn rdrand() -> Option<u64> {
    for _ in 0..10 {
        let v: u64;
        let ok: u8;
        unsafe { asm!("rdrand {}", "setc {}", out(reg) v, out(reg_byte) ok, options(nomem, nostack)) };
        if ok != 0 {
            return Some(v);
        }
    }
    None
}

/// Hardware entropy: RDSEED (conditioned entropy source, slower, may underflow).
pub fn rdseed() -> Option<u64> {
    for _ in 0..100 {
        let v: u64;
        let ok: u8;
        unsafe { asm!("rdseed {}", "setc {}", out(reg) v, out(reg_byte) ok, options(nomem, nostack)) };
        if ok != 0 {
            return Some(v);
        }
        core::hint::spin_loop();
    }
    None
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
#[derive(Clone, Copy)]
pub struct CpuInfo {
    pub vendor: [u8; 12],
    pub brand: [u8; 48],
    pub nx: bool,
    pub smep: bool,
    pub smap: bool,
    pub rdrand: bool,
    pub rdseed: bool,
    pub umip: bool,
    pub pat: bool,
    pub x2apic: bool,
    pub invariant_tsc: bool,
    pub hypervisor: bool,
    /// Memory protection keys for user pages (PKU).
    pub pku: bool,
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
    let (_, _, _, edx1) = cpuid(1, 0);
    let (_, ebx7, ecx7, _) = if max_leaf >= 7 { cpuid(7, 0) } else { (0, 0, 0, 0) };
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
        // CR0.MP=1, EM=0 + CR4.OSFXSR/OSXMMEXCPT: SSE available to user programs.
        // (The kernel itself is built soft-float and never touches SIMD state; the
        // task loader scrubs it on every entry to ring 3 so nothing crosses apps.)
        write_cr0((read_cr0() | (1 << 16) | (1 << 1)) & !(1 << 2));
        write_cr4(read_cr4() | (1 << 9) | (1 << 10));
    }

    CpuInfo {
        vendor,
        brand,
        nx,
        smep: ebx7 & (1 << 7) != 0,
        smap: ebx7 & (1 << 20) != 0,
        rdrand: ecx1 & (1 << 30) != 0,
        rdseed: ebx7 & (1 << 18) != 0,
        umip: ecx7 & (1 << 2) != 0,
        pat: edx1 & (1 << 16) != 0,
        x2apic: ecx1 & (1 << 21) != 0,
        invariant_tsc: edx_ext7 & (1 << 8) != 0,
        hypervisor: ecx1 & (1 << 31) != 0,
        pku: ecx7 & (1 << 3) != 0,
    }
}

/// One processor feature, in plain words, and what NOVA does with it.
pub struct Feature {
    pub name: &'static str,
    pub what: &'static str,
    pub present: bool,
    pub used: &'static str,
}

/// What this processor can do (CPUID), described for people.
pub fn features() -> alloc::vec::Vec<Feature> {
    let (max_leaf, ..) = cpuid(0, 0);
    let (_, _, c1, d1) = cpuid(1, 0);
    let (_, b7, c7, _) = if max_leaf >= 7 { cpuid(7, 0) } else { (0, 0, 0, 0) };
    let (max_ext, ..) = cpuid(0x8000_0000, 0);
    let (_, _, ce1, de1) = if max_ext >= 0x8000_0001 { cpuid(0x8000_0001, 0) } else { (0, 0, 0, 0) };
    let f = |name, what, present, used| Feature { name, what, present, used };
    let pk = PKU_ON.load(core::sync::atomic::Ordering::Relaxed);
    alloc::vec![
        f("NX", "pages can be marked never-executable", de1 & (1 << 20) != 0, "every data page and stack (W^X)"),
        f("SMEP", "the kernel can't run user code", b7 & (1 << 7) != 0, "on"),
        f("SMAP", "the kernel can't touch user memory by accident", b7 & (1 << 20) != 0, "on; user copies are explicit"),
        f("UMIP", "apps can't read kernel table addresses", c7 & (1 << 2) != 0, "on"),
        f("PKU", "memory protection keys: 16 colours of memory, switched in ~20 cycles", c7 & (1 << 3) != 0, if pk { "the WebAssembly sandbox: compiled code can't touch the runtime" } else { "off" }),
        f("RDRAND/RDSEED", "hardware random numbers", c1 & (1 << 30) != 0 || b7 & (1 << 18) != 0, "mixed into the entropy pool"),
        f("PCID", "address-space tags (cheaper switches)", c1 & (1 << 17) != 0, "not yet"),
        f("Invariant TSC", "a steady cycle counter", true, "the clock"),
        f("SSE4.2 / POPCNT", "string and bit-count instructions", c1 & (1 << 20) != 0 && c1 & (1 << 23) != 0, "not yet"),
        f("LZCNT", "count leading zeros", ce1 & (1 << 5) != 0, "not yet"),
        f("BMI1/BMI2", "bit-manipulation instructions", b7 & (1 << 3) != 0 && b7 & (1 << 8) != 0, "not yet"),
        f("AVX2", "256-bit vector maths", b7 & (1 << 5) != 0, "not yet"),
        f("AVX-512", "512-bit vector maths", b7 & (1 << 16) != 0, "not yet"),
        f("AES-NI", "AES encryption in hardware", c1 & (1 << 25) != 0, "not yet"),
        f("SHA", "SHA-1/SHA-256 in hardware", b7 & (1 << 29) != 0, "not yet"),
        f("x2APIC", "fast interrupt controller access", c1 & (1 << 21) != 0, "not yet"),
        f("APIC", "local interrupt controller", d1 & (1 << 9) != 0, "tickless timer, device interrupts (MSI/MSI-X)"),
    ]
}

/// Protection keys are switched on (CR4.PKE).
pub static PKU_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Turn on memory protection keys for user pages, if the CPU has them.
pub fn enable_pku(cpu: &CpuInfo) -> bool {
    if !cpu.pku {
        return false;
    }
    unsafe { write_cr4(read_cr4() | (1 << 22)) };
    PKU_ON.store(true, core::sync::atomic::Ordering::Relaxed);
    true
}

/// The protection-key rights register (only when PKU is on).
pub fn rdpkru() -> u32 {
    if !PKU_ON.load(core::sync::atomic::Ordering::Relaxed) {
        return 0;
    }
    let v: u32;
    unsafe { core::arch::asm!("rdpkru", out("eax") v, in("ecx") 0u32, lateout("edx") _, options(nomem, nostack)) };
    v
}

pub fn wrpkru(v: u32) {
    if PKU_ON.load(core::sync::atomic::Ordering::Relaxed) {
        unsafe { core::arch::asm!("wrpkru", in("eax") v, in("ecx") 0u32, in("edx") 0u32, options(nostack)) };
    }
}

const MSR_PAT: u32 = 0x277;

/// Reprogram PAT entry 1 (selected by PWT=1) from write-through to write-combining,
/// so framebuffer pages mapped with PWT get fast streaming writes.
pub unsafe fn pat_enable_write_combining() {
    let pat = rdmsr(MSR_PAT);
    wrmsr(MSR_PAT, (pat & !(0xFF << 8)) | (0x01 << 8));
}

/// Turn on the supervisor protections. Returns (smep, smap, umip) as actually enabled.
///  * SMEP: the kernel faults if it ever executes code in a user page.
///  * SMAP: the kernel faults if it touches user memory outside an explicit stac/clac window.
///  * UMIP: user code cannot read descriptor-table addresses (SGDT/SIDT/SLDT/SMSW/STR).
pub fn enable_supervisor_protections(cpu: &CpuInfo) -> (bool, bool, bool) {
    let mut cr4 = read_cr4();
    if cpu.smep {
        cr4 |= 1 << 20;
    }
    if cpu.smap {
        cr4 |= 1 << 21;
    }
    if cpu.umip {
        cr4 |= 1 << 11;
    }
    unsafe { write_cr4(cr4) };
    let now = read_cr4();
    (now & (1 << 20) != 0, now & (1 << 21) != 0, now & (1 << 11) != 0)
}

/// Permit kernel access to user pages (SMAP window). Always pair with `clac`.
#[inline]
pub unsafe fn stac() {
    asm!("stac", options(nomem, nostack));
}

#[inline]
pub unsafe fn clac() {
    asm!("clac", options(nomem, nostack));
}
