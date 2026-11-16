//! Interrupt descriptor table, trap entry stubs, the 8259 PIC and the PIT.
//!
//! Every vector funnels through one assembly stub that saves all registers into a
//! `TrapFrame` and calls `nova_trap`. Interrupt handlers never take locks or
//! allocate: they bump atomic counters and push into lock-free queues.

use core::arch::{asm, global_asm};
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};

use crate::arch::{inb, io_wait, outb};
use crate::gdt::KERNEL_CS;
use crate::sync::Fixed;

pub const VECTORS: usize = 64;
pub const IRQ_BASE: u8 = 32;
pub const TIMER_HZ: u64 = 1000;

global_asm!(
    r#"
.macro TRAP_NOERR vec
    .global nova_isr_\vec
nova_isr_\vec:
    push 0
    push \vec
    jmp nova_isr_common
.endm

.macro TRAP_ERR vec
    .global nova_isr_\vec
nova_isr_\vec:
    push \vec
    jmp nova_isr_common
.endm

.section .text
.irp v, 0,1,2,3,4,5,6,7,9,15,16,18,19,20,22,23,24,25,26,27,28,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63
    TRAP_NOERR \v
.endr
.irp v, 8,10,11,12,13,14,17,21,29,30
    TRAP_ERR \v
.endr

nova_isr_common:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rdi, rsp
    cld
    call nova_trap
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq

.section .rodata
.balign 8
.global nova_isr_table
nova_isr_table:
.irp v, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63
    .quad nova_isr_\v
.endr
.section .text
"#
);

extern "C" {
    static nova_isr_table: [u64; VECTORS];
}

#[repr(C)]
#[derive(Debug)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_lo: u16,
    selector: u16,
    ist: u8,
    attr: u8,
    offset_mid: u16,
    offset_hi: u32,
    zero: u32,
}

static IDT: Fixed<[IdtEntry; 256]> =
    Fixed::new([IdtEntry { offset_lo: 0, selector: 0, ist: 0, attr: 0, offset_mid: 0, offset_hi: 0, zero: 0 }; 256]);

#[repr(C, packed)]
struct Pointer {
    limit: u16,
    base: u64,
}

// ---- observable state (all lock-free) --------------------------------------

pub static EXCEPTIONS: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];
pub static IRQS: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
pub static SPURIOUS: AtomicU64 = AtomicU64::new(0);
pub static USER_FAULTS: AtomicU64 = AtomicU64::new(0);

pub fn ticks() -> u64 {
    IRQS[0].load(Ordering::Relaxed)
}

/// Single-producer (an IRQ) / single-consumer (the main loop) byte queue.
pub struct ByteQueue {
    buf: [AtomicU8; 256],
    head: AtomicUsize,
    tail: AtomicUsize,
}

impl ByteQueue {
    const fn new() -> Self {
        Self { buf: [const { AtomicU8::new(0) }; 256], head: AtomicUsize::new(0), tail: AtomicUsize::new(0) }
    }
    fn push(&self, b: u8) {
        let head = self.head.load(Ordering::Relaxed);
        if head.wrapping_sub(self.tail.load(Ordering::Acquire)) >= 256 {
            return; // full: drop rather than block in an interrupt
        }
        self.buf[head % 256].store(b, Ordering::Relaxed);
        self.head.store(head.wrapping_add(1), Ordering::Release);
    }
    pub fn has_data(&self) -> bool {
        self.tail.load(Ordering::Relaxed) != self.head.load(Ordering::Acquire)
    }
    pub fn pop(&self) -> Option<u8> {
        let tail = self.tail.load(Ordering::Relaxed);
        if tail == self.head.load(Ordering::Acquire) {
            return None;
        }
        let b = self.buf[tail % 256].load(Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(b)
    }
}

pub static KEYBOARD: ByteQueue = ByteQueue::new();
pub static MOUSE: ByteQueue = ByteQueue::new();

pub fn pop_scancode() -> Option<u8> {
    KEYBOARD.pop()
}

// ---- setup ----------------------------------------------------------------

pub fn init_idt() {
    unsafe {
        let idt = &mut *IDT.get();
        for v in 0..VECTORS {
            let addr = nova_isr_table[v];
            idt[v] = IdtEntry {
                offset_lo: addr as u16,
                selector: KERNEL_CS,
                ist: if v == 8 { 1 } else { 0 }, // double fault runs on its own stack
                attr: 0x8E,                      // present, ring 0, interrupt gate
                offset_mid: (addr >> 16) as u16,
                offset_hi: (addr >> 32) as u32,
                zero: 0,
            };
        }
        let ptr = Pointer { limit: (size_of::<[IdtEntry; 256]>() - 1) as u16, base: IDT.get() as u64 };
        asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
    }
}

/// Remap the 8259 PICs to vectors 32..47 and unmask the timer and keyboard.
pub fn init_pic() {
    unsafe {
        outb(0x20, 0x11);
        io_wait();
        outb(0xA0, 0x11);
        io_wait();
        outb(0x21, IRQ_BASE);
        io_wait();
        outb(0xA1, IRQ_BASE + 8);
        io_wait();
        outb(0x21, 0x04);
        io_wait();
        outb(0xA1, 0x02);
        io_wait();
        outb(0x21, 0x01);
        io_wait();
        outb(0xA1, 0x01);
        io_wait();
        outb(0x21, !0b0000_1111); // IRQ0 timer, IRQ1 keyboard, IRQ2 cascade, IRQ3 agent port (COM2)
        outb(0xA1, !0b0001_0000); // IRQ12 mouse
    }
}

/// PIT channel 0 as the 1 kHz system tick.
pub fn init_pit() {
    let divisor = (1_193_182 / TIMER_HZ) as u16;
    unsafe {
        outb(0x43, 0x34); // channel 0, lo/hi, rate generator
        outb(0x40, divisor as u8);
        outb(0x40, (divisor >> 8) as u8);
    }
}

fn eoi(irq: u8) {
    unsafe {
        if irq >= 8 {
            outb(0xA0, 0x20);
        }
        outb(0x20, 0x20);
    }
}

fn pic_in_service(slave: bool) -> u8 {
    unsafe {
        let port = if slave { 0xA0 } else { 0x20 };
        outb(port, 0x0B);
        inb(port)
    }
}

// ---- the one entry point ----------------------------------------------------

#[no_mangle]
extern "C" fn nova_trap(frame: &mut TrapFrame) {
    let vector = frame.vector as usize;
    let from_user = frame.cs & 3 == 3;
    if vector == 14 && from_user && crate::task::demand_page(crate::arch::read_cr2(), frame.error) {
        return; // memory it had reserved: now there, run on
    }
    if vector < 32 && from_user {
        // A user program faulted: end that program, never the kernel.
        USER_FAULTS.fetch_add(1, Ordering::Relaxed);
        crate::task::user_exception(frame);
    }
    if vector < 32 {
        // An expected fault from a protection probe: resume at the probe's fixup.
        if let Some(rip) = crate::probe::fixup(frame.rip, frame.vector, frame.error) {
            frame.rip = rip;
            return;
        }
        EXCEPTIONS[vector].fetch_add(1, Ordering::Relaxed);
        if vector == 3 {
            return; // breakpoint: recorded, execution resumes after `int3`
        }
        crate::fatal_exception(frame);
    }

    // Local APIC vectors (tickless timer and its spurious vector).
    if vector >= 48 {
        crate::devices::irq_fired(vector as u8); // driver cells' devices (MSI-X)
        crate::timer::interrupt(vector as u8);
        if vector == crate::timer::VECTOR as usize {
            crate::task::timer_fired(from_user, frame); // watchdog: may end the task and not return
        }
        return;
    }
    let irq = (vector - IRQ_BASE as usize) as u8;
    // Spurious IRQ7/IRQ15: the PIC raised and withdrew the line. No EOI for the phantom.
    if irq == 7 && pic_in_service(false) & 0x80 == 0 {
        SPURIOUS.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if irq == 15 && pic_in_service(true) & 0x80 == 0 {
        SPURIOUS.fetch_add(1, Ordering::Relaxed);
        unsafe { outb(0x20, 0x20) };
        return;
    }

    IRQS[irq as usize].fetch_add(1, Ordering::Relaxed);
    if irq == 1 {
        KEYBOARD.push(unsafe { inb(0x60) });
    }
    if irq == 12 {
        MOUSE.push(unsafe { inb(0x60) });
    }
    eoi(irq);
    if irq == 0 {
        crate::timer::pit_fired();
    }
    if irq == 0 && crate::timer::tickless() {
        crate::task::timer_fired(from_user, frame); // PIT one-shot fallback
    } else if irq == 0 && from_user {
        crate::task::user_tick(); // periodic tick (before tickless starts)
    }
}

/// Run `vector` on interrupt-stack-table slot `ist` (a known-good stack), for
/// events that can arrive at any instant, including mid-transition to ring 3.
pub fn set_ist(vector: usize, ist: u8) {
    unsafe { (*IDT.get())[vector].ist = ist };
}

pub fn exception_name(v: u64) -> &'static str {
    match v {
        0 => "divide error",
        1 => "debug",
        2 => "NMI",
        3 => "breakpoint",
        4 => "overflow",
        5 => "bound range",
        6 => "invalid opcode",
        7 => "device not available",
        8 => "double fault",
        10 => "invalid TSS",
        11 => "segment not present",
        12 => "stack fault",
        13 => "general protection fault",
        14 => "page fault",
        16 => "x87 floating point",
        17 => "alignment check",
        18 => "machine check",
        19 => "SIMD floating point",
        20 => "virtualisation",
        21 => "control protection",
        _ => "reserved",
    }
}

/// Mask (true) or unmask (false) a legacy PIC line.
pub fn pic_mask(irq: u8, masked: bool) {
    unsafe {
        let port = if irq < 8 { 0x21 } else { 0xA1 };
        let bit = 1u8 << (irq % 8);
        let v = inb(port);
        outb(port, if masked { v | bit } else { v & !bit });
    }
}
