//! Segmentation is vestigial on x86-64, but the CPU still needs a GDT for code/data
//! selectors and a TSS for the dedicated double-fault stack (IST1).

use core::arch::asm;
use core::mem::size_of;

use crate::sync::Fixed;

pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const TSS_SEL: u16 = 0x28;

const TSS_SIZE: usize = 104;

#[repr(C, align(16))]
struct Stack([u8; 16 * 1024]);

static GDT: Fixed<[u64; 7]> = Fixed::new([
    0,
    0x00af_9a00_0000_ffff, // 0x08 kernel code, 64-bit
    0x00cf_9200_0000_ffff, // 0x10 kernel data
    0x00cf_f200_0000_ffff, // 0x18 user data   (reserved for Milestone 3)
    0x00af_fa00_0000_ffff, // 0x20 user code   (reserved for Milestone 3)
    0,                     // 0x28 TSS (low)
    0,                     //      TSS (high)
]);
static TSS: Fixed<[u8; TSS_SIZE]> = Fixed::new([0; TSS_SIZE]);
static DOUBLE_FAULT_STACK: Fixed<Stack> = Fixed::new(Stack([0; 16 * 1024]));

#[repr(C, packed)]
struct Pointer {
    limit: u16,
    base: u64,
}

pub fn init() {
    unsafe {
        let tss = TSS.get() as *mut u8;
        let ist1 = DOUBLE_FAULT_STACK.get() as u64 + size_of::<Stack>() as u64;
        (tss.add(36) as *mut u64).write_unaligned(ist1); // IST1
        (tss.add(102) as *mut u16).write_unaligned(TSS_SIZE as u16); // no I/O bitmap

        let base = tss as u64;
        let limit = (TSS_SIZE - 1) as u64;
        let gdt = &mut *GDT.get();
        gdt[5] = (limit & 0xFFFF)
            | ((base & 0xFF_FFFF) << 16)
            | (0x89u64 << 40) // present, 64-bit TSS (available)
            | (((limit >> 16) & 0xF) << 48)
            | (((base >> 24) & 0xFF) << 56);
        gdt[6] = base >> 32;

        let ptr = Pointer { limit: (size_of::<[u64; 7]>() - 1) as u16, base: GDT.get() as u64 };
        asm!("lgdt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));

        // Reload CS with a far return, then the data segments.
        asm!(
            "push {cs}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            cs = in(reg) KERNEL_CS as u64,
            tmp = lateout(reg) _,
        );
        asm!(
            "mov ds, {0:x}",
            "mov es, {0:x}",
            "mov ss, {0:x}",
            "mov fs, {1:x}",
            "mov gs, {1:x}",
            in(reg) KERNEL_DS,
            in(reg) 0u16,
            options(nostack, preserves_flags)
        );
        asm!("ltr {0:x}", in(reg) TSS_SEL, options(nostack, preserves_flags));
    }
}

/// Point an interrupt-stack-table slot (1..=7) at a new stack top.
pub fn set_ist(index: usize, top: u64) {
    assert!((1..=7).contains(&index));
    unsafe { ((TSS.get() as *mut u8).add(36 + (index - 1) * 8) as *mut u64).write_unaligned(top) };
}

/// The stack the CPU switches to when an interrupt arrives from user mode (ring 3).
pub fn set_rsp0(top: u64) {
    unsafe { ((TSS.get() as *mut u8).add(4) as *mut u64).write_unaligned(top) };
}
