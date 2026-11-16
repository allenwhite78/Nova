//! Tickless timekeeping.
//!
//! Conventional kernels wake the CPU on a fixed tick (often 100–1000 times a
//! second) whether or not there is anything to do. NOVA programs a one-shot
//! timer for the next moment something is actually due (a clock change, a
//! notification expiring, an app's update, a task's CPU budget) and otherwise
//! sleeps. Input and agent-port bytes wake it through their own interrupts.
//!
//! Preferred hardware: the local APIC in TSC-deadline mode (an absolute deadline,
//! no calibration). Fallback: the PIT in one-shot mode (at most ~55 ms per sleep).
//! Time itself always comes from the TSC, never from counting ticks.

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use crate::arch;
use crate::memory::vmm::{self, NO_EXECUTE, WRITABLE, WRITE_THROUGH};

pub const VECTOR: u8 = 48;
const SPURIOUS: u8 = 63;
const MSR_APIC_BASE: u32 = 0x1B;
const MSR_TSC_DEADLINE: u32 = 0x6E0;
const LAPIC_VA: u64 = vmm::DYNAMIC_BASE + 0x8000;
const PCD: u64 = 1 << 4;

const MODE_PERIODIC: u8 = 0;
const MODE_PIT_ONESHOT: u8 = 1;
const MODE_TSC_DEADLINE: u8 = 2;
const MODE_APIC_ONESHOT: u8 = 3;

/// APIC timer ticks per microsecond × 1024 (one-shot mode).
static APIC_RATE: AtomicU64 = AtomicU64::new(0);

static MODE: AtomicU8 = AtomicU8::new(MODE_PERIODIC);
pub static FIRES: AtomicU64 = AtomicU64::new(0);
pub static SPURIOUS_COUNT: AtomicU64 = AtomicU64::new(0);
pub static ARMS: AtomicU64 = AtomicU64::new(0);

fn lapic_write(reg: u32, v: u32) {
    unsafe { ((LAPIC_VA + reg as u64) as *mut u32).write_volatile(v) };
}

fn lapic_read(reg: u32) -> u32 {
    unsafe { ((LAPIC_VA + reg as u64) as *const u32).read_volatile() }
}

/// This CPU's local APIC id (where device interrupts are sent).
pub fn apic_id() -> u32 {
    lapic_read(0x20) >> 24
}

/// Calibrated APIC timer rate in kHz (0 if unused), for diagnostics.
pub fn apic_khz() -> u64 {
    APIC_RATE.load(Ordering::Relaxed) * 1000 / 1024
}

pub fn mode_name() -> &'static str {
    match MODE.load(Ordering::Relaxed) {
        MODE_TSC_DEADLINE => "tickless · APIC TSC-deadline",
        MODE_APIC_ONESHOT => "tickless · APIC one-shot",
        MODE_PIT_ONESHOT => "tickless · PIT one-shot (≤55 ms sleeps)",
        _ => "periodic 1 kHz",
    }
}

static LAPIC_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Map and software-enable this CPU's local APIC (idempotent). Device interrupts (MSI-X)
/// arrive through it, so the device stage turns it on before drivers start; the timer
/// switches to it later, in `go_tickless`.
pub fn lapic_on() -> bool {
    if LAPIC_ON.load(Ordering::Relaxed) {
        return true;
    }
    let (_, _, _, edx1) = arch::cpuid(1, 0);
    if edx1 & (1 << 9) == 0 {
        return false;
    }
    let base = arch::rdmsr(MSR_APIC_BASE);
    let phys = base & 0x000F_FFFF_FFFF_F000;
    // Uncached mapping of the APIC registers, never executable.
    if vmm::kernel_space().map(LAPIC_VA, phys, WRITABLE | NO_EXECUTE | PCD | WRITE_THROUGH).is_err() {
        return false;
    }
    unsafe { arch::wrmsr(MSR_APIC_BASE, base | (1 << 11)) };
    lapic_write(0xF0, 0x100 | SPURIOUS as u32); // software-enable, spurious vector
    lapic_write(0x350, 0x700); // LINT0: ExtINT, so the legacy PIC keeps delivering
    lapic_write(0x360, 0x400); // LINT1: NMI
    LAPIC_ON.store(true, Ordering::Relaxed);
    true
}

pub fn lapic_ready() -> bool {
    LAPIC_ON.load(Ordering::Relaxed)
}

/// Switch from the boot-time 1 kHz tick to on-demand wake-ups.
pub fn go_tickless() -> &'static str {
    let (_, _, ecx1, _) = arch::cpuid(1, 0);
    let deadline = ecx1 & (1 << 24) != 0;
    if lapic_on() {
        if deadline {
            lapic_write(0x320, (0b10 << 17) | VECTOR as u32); // TSC-deadline mode
            MODE.store(MODE_TSC_DEADLINE, Ordering::Relaxed);
        } else {
            // One-shot mode: measure the APIC timer against the TSC over 10 ms.
            lapic_write(0x3E0, 0b1010); // divide by 128
            lapic_write(0x320, 1 << 16 | VECTOR as u32); // masked while calibrating
            lapic_write(0x380, u32::MAX);
            let t0 = crate::time::now_us();
            while crate::time::now_us() < t0 + 10_000 {
                core::hint::spin_loop();
            }
            let elapsed = (u32::MAX - lapic_read(0x390)) as u64;
            let dt = crate::time::now_us() - t0;
            lapic_write(0x380, 0);
            if elapsed == 0 || dt == 0 {
                MODE.store(MODE_PIT_ONESHOT, Ordering::Relaxed);
                return mode_name();
            }
            APIC_RATE.store(elapsed * 1024 / dt, Ordering::Relaxed);
            lapic_write(0x320, VECTOR as u32); // one-shot, unmasked
            MODE.store(MODE_APIC_ONESHOT, Ordering::Relaxed);
        }
        crate::interrupts::pic_mask(0, true);
        stop_pit();
        return mode_name();
    }
    MODE.store(MODE_PIT_ONESHOT, Ordering::Relaxed);
    mode_name()
}

/// Ask for an interrupt at `us` microseconds since boot (or as close as possible).
pub fn arm_at_us(us: u64) {
    ARMS.fetch_add(1, Ordering::Relaxed);
    match MODE.load(Ordering::Relaxed) {
        MODE_TSC_DEADLINE => {
            let now_us = crate::time::now_us();
            let delta = us.saturating_sub(now_us).max(50);
            let tsc = arch::rdtsc() + delta * crate::time::tsc_mhz();
            unsafe { arch::wrmsr(MSR_TSC_DEADLINE, tsc) };
        }
        MODE_APIC_ONESHOT => {
            let delta = us.saturating_sub(crate::time::now_us()).max(50);
            let count = (delta * APIC_RATE.load(Ordering::Relaxed) / 1024).clamp(1, u32::MAX as u64);
            lapic_write(0x380, count as u32);
        }
        MODE_PIT_ONESHOT => {
            let delta = us.saturating_sub(crate::time::now_us()).clamp(100, 54_000);
            let count = (delta * 1_193_182 / 1_000_000).clamp(2, 65_535) as u16;
            unsafe {
                arch::outb(0x43, 0x30); // channel 0, lo/hi, mode 0 (interrupt on terminal count)
                arch::outb(0x40, count as u8);
                arch::outb(0x40, (count >> 8) as u8);
            }
        }
        _ => {}
    }
}

/// LAPIC interrupt (from interrupts.rs).
pub fn interrupt(vector: u8) {
    if vector == SPURIOUS {
        SPURIOUS_COUNT.fetch_add(1, Ordering::Relaxed);
        return;
    }
    FIRES.fetch_add(1, Ordering::Relaxed);
    lapic_write(0xB0, 0); // EOI
}

/// PIT IRQ0 (periodic at boot, one-shot in the fallback mode).
pub fn pit_fired() {
    if MODE.load(Ordering::Relaxed) == MODE_PIT_ONESHOT {
        FIRES.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn tickless() -> bool {
    MODE.load(Ordering::Relaxed) != MODE_PERIODIC
}

/// Stop the PIT's periodic tick for good: a one-shot that has already expired.
/// (Masking alone is not enough: the counter would keep running, and in a virtual
/// machine the hypervisor keeps simulating every tick.)
fn stop_pit() {
    unsafe {
        arch::outb(0x43, 0x30); // channel 0, lo/hi, mode 0 (one-shot)
        arch::outb(0x40, 1);
        arch::outb(0x40, 0);
    }
}
