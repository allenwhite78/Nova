//! Timebase. The TSC is calibrated once against PIT channel 2, giving every
//! log line and boot-trace stage microsecond timestamps from kernel entry.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::{inb, outb, rdtsc};

static BOOT_TSC: AtomicU64 = AtomicU64::new(0);
static TSC_PER_US: AtomicU64 = AtomicU64::new(0);

pub fn mark_kernel_entry() {
    BOOT_TSC.store(rdtsc(), Ordering::Relaxed);
}

/// Measure TSC frequency over a 10 ms PIT one-shot. Returns ticks per microsecond.
pub fn calibrate() -> u64 {
    const PIT_HZ: u64 = 1_193_182;
    const WINDOW_US: u64 = 10_000;
    let count = (PIT_HZ * WINDOW_US / 1_000_000) as u16;
    let per_us = unsafe {
        // Gate channel 2 off and the speaker off while we program it.
        let p61 = inb(0x61) & !0x03;
        outb(0x61, p61);
        outb(0x43, 0b1011_0000); // channel 2, lo/hi byte, mode 0, binary
        outb(0x42, count as u8);
        outb(0x42, (count >> 8) as u8);
        let t0 = rdtsc();
        outb(0x61, p61 | 0x01); // gate on: countdown starts
        let mut t1 = t0;
        while inb(0x61) & 0x20 == 0 {
            t1 = rdtsc();
            if t1 - t0 > 50_000_000_000 {
                break; // no PIT? fall through to a conservative guess
            }
        }
        outb(0x61, p61);
        let ticks = t1.saturating_sub(t0);
        if ticks == 0 { 1000 } else { (ticks / WINDOW_US).max(1) }
    };
    TSC_PER_US.store(per_us, Ordering::Relaxed);
    per_us
}

/// Microseconds since kernel entry (0 until calibrated).
pub fn now_us() -> u64 {
    let k = TSC_PER_US.load(Ordering::Relaxed);
    if k == 0 {
        return 0;
    }
    rdtsc().saturating_sub(BOOT_TSC.load(Ordering::Relaxed)) / k
}

pub fn tsc_mhz() -> u64 {
    TSC_PER_US.load(Ordering::Relaxed)
}

static IDLE_TSC: AtomicU64 = AtomicU64::new(0);

/// Record TSC ticks the CPU spent halted (idle loop), for CPU-load accounting.
pub fn add_idle(tsc: u64) {
    IDLE_TSC.fetch_add(tsc, Ordering::Relaxed);
}

/// (total TSC since boot, idle TSC since boot)
pub fn cpu_counters() -> (u64, u64) {
    (crate::arch::rdtsc().saturating_sub(BOOT_TSC.load(Ordering::Relaxed)), IDLE_TSC.load(Ordering::Relaxed))
}

/// Wall-clock seconds (Unix time) if the firmware supplied a boot date.
pub fn unix_now() -> Option<i64> {
    let boot = crate::facts().boot_unix_time;
    if boot <= 0 { None } else { Some(boot + (now_us() / 1_000_000) as i64) }
}
