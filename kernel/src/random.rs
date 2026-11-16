//! The kernel's cryptographically secure random number generator.
//!
//! Design: HMAC_DRBG with SHA-512 (NIST SP 800-90A), seeded from every entropy
//! source available and reseeded as NOVA runs:
//!   * RDSEED: hardware entropy source (best),
//!   * RDRAND: hardware DRBG output,
//!   * TSC jitter: timing noise from interrupt arrival and memory access,
//!   * boot facts: firmware clock, memory layout (not secret; only diversifies).
//! A hardware source returning a stuck value is rejected, not trusted.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch;
use crate::crypto::{hmac_sha512, Sha512};
use crate::sync::SpinLock;

struct Drbg {
    k: [u8; 64],
    v: [u8; 64],
    reseed_counter: u64,
}

impl Drbg {
    const fn empty() -> Self {
        Self { k: [0; 64], v: [1; 64], reseed_counter: 0 }
    }

    fn update(&mut self, provided: Option<&[u8]>) {
        let data = provided.unwrap_or(&[]);
        self.k = hmac_sha512(&self.k, &[&self.v, &[0x00], data]);
        self.v = hmac_sha512(&self.k, &[&self.v]);
        if provided.is_some() {
            self.k = hmac_sha512(&self.k, &[&self.v, &[0x01], data]);
            self.v = hmac_sha512(&self.k, &[&self.v]);
        }
    }

    fn generate(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(64) {
            self.v = hmac_sha512(&self.k, &[&self.v]);
            chunk.copy_from_slice(&self.v[..chunk.len()]);
        }
        self.update(None);
        self.reseed_counter += 1;
    }
}

static DRBG: SpinLock<Drbg> = SpinLock::new(Drbg::empty());
static SEEDED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Default)]
pub struct Sources {
    pub rdseed: bool,
    pub rdrand: bool,
    pub jitter_samples: u32,
    pub hardware: bool,
}

static SOURCES: SpinLock<Sources> = SpinLock::new(Sources { rdseed: false, rdrand: false, jitter_samples: 0, hardware: false });

/// Draw from a hardware source, rejecting it if it repeats (a stuck or broken RNG).
fn hardware_words(f: fn() -> Option<u64>, out: &mut Sha512, words: usize) -> bool {
    let mut prev = None;
    let mut repeats = 0;
    let mut got = 0;
    for _ in 0..words {
        if let Some(v) = f() {
            if Some(v) == prev || v == 0 || v == u64::MAX {
                repeats += 1;
            }
            prev = Some(v);
            out.update(v.to_le_bytes());
            got += 1;
        }
    }
    got == words && repeats == 0
}

/// Timing noise: the low bits of the TSC around memory and port accesses vary
/// with cache, bus and interrupt state. Weak per sample, so take many.
fn jitter(out: &mut Sha512, samples: u32) {
    let mut scratch = [0u64; 64];
    let mut last = arch::rdtsc();
    for i in 0..samples {
        let idx = (last as usize ^ i as usize) % scratch.len();
        scratch[idx] = scratch[idx].wrapping_add(last);
        unsafe { arch::inb(0x61) };
        let now = arch::rdtsc();
        out.update((now.wrapping_sub(last) as u32).to_le_bytes());
        last = now;
    }
    out.update(core::hint::black_box(scratch[(last % 64) as usize]).to_le_bytes());
}

pub fn init(cpu: &arch::CpuInfo, boot_facts: &[u8]) -> Sources {
    let mut pool = Sha512::new();
    pool.update(b"NOVA entropy pool v1");
    let mut s = Sources::default();
    if cpu.rdseed {
        s.rdseed = hardware_words(arch::rdseed, &mut pool, 8);
    }
    if cpu.rdrand {
        s.rdrand = hardware_words(arch::rdrand, &mut pool, 16);
    }
    s.jitter_samples = 4096;
    jitter(&mut pool, s.jitter_samples);
    pool.update(boot_facts);
    s.hardware = s.rdseed || s.rdrand;
    let seed = pool.finalize();

    let mut d = DRBG.lock();
    *d = Drbg::empty();
    d.k = [0; 64];
    d.v = [1; 64];
    d.update(Some(&seed));
    drop(d);
    SEEDED.store(true, Ordering::Release);
    *SOURCES.lock() = s;
    s
}

/// Mix fresh entropy into the generator (called on security-relevant events).
pub fn reseed() {
    let mut pool = Sha512::new();
    let src = *SOURCES.lock();
    if src.rdrand {
        hardware_words(arch::rdrand, &mut pool, 4);
    }
    jitter(&mut pool, 256);
    let fresh = pool.finalize();
    let mut d = DRBG.lock();
    d.update(Some(&fresh));
    d.reseed_counter = 0;
}

pub fn fill(out: &mut [u8]) {
    assert!(SEEDED.load(Ordering::Acquire), "random number generator used before seeding");
    DRBG.lock().generate(out);
}

pub fn u64() -> u64 {
    let mut b = [0u8; 8];
    fill(&mut b);
    u64::from_le_bytes(b)
}

pub fn sources() -> Sources {
    *SOURCES.lock()
}

/// Sanity checks: outputs differ, and are not trivially biased.
pub fn self_test() -> Result<(), &'static str> {
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    fill(&mut a);
    fill(&mut b);
    if a == b {
        return Err("consecutive outputs identical");
    }
    let mut ones = 0u32;
    let mut buf = [0u8; 1024];
    fill(&mut buf);
    for byte in buf {
        ones += byte.count_ones();
    }
    // 8192 bits: expect ~4096 ones; 5 sigma is about +/-226.
    if !(3870..=4322).contains(&ones) {
        return Err("bit balance out of range");
    }
    Ok(())
}
