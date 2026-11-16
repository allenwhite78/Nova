//! Security posture: what protections are on, and live proof that they work.
//!
//! Principle: a protection that has not been observed to block something is not
//! counted. At boot NOVA attacks itself with fault probes (`probe.rs`) and the
//! results are shown on screen, served over the agent port, and checked by tests.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::memory::vmm;
use crate::probe;
use crate::sync::{Fixed, SpinLock};

#[derive(Clone, Copy)]
pub struct ProbeResult {
    pub name: &'static str,
    pub expect_fault: bool,
    pub faulted: bool,
}

impl ProbeResult {
    pub fn pass(&self) -> bool {
        self.expect_fault == self.faulted
    }
}

#[derive(Clone, Default)]
pub struct Posture {
    pub nx: bool,
    pub write_protect: bool,
    pub smep: bool,
    pub smap: bool,
    pub umip: bool,
    pub wx_pages: u64,
    pub executable_kib: u64,
    pub entropy_hardware: bool,
    pub cells_verified: usize,
    pub cells_rejected: usize,
    pub tamper_cases_rejected: usize,
    pub probes: Vec<ProbeResult>,
}

impl Posture {
    pub fn probes_passed(&self) -> usize {
        self.probes.iter().filter(|p| p.pass()).count()
    }
    /// Short human summary for the screen.
    pub fn summary(&self) -> alloc::string::String {
        let mut parts: Vec<&str> = Vec::new();
        if self.wx_pages == 0 {
            parts.push("W^X");
        }
        if self.nx {
            parts.push("NX");
        }
        if self.smep {
            parts.push("SMEP");
        }
        if self.smap {
            parts.push("SMAP");
        }
        if self.umip {
            parts.push("UMIP");
        }
        if self.cells_verified > 0 && self.cells_rejected == 0 {
            parts.push("signed cells");
        }
        parts.push(if crate::devices::iommu_on() { "DMA fenced (IOMMU)" } else { "DMA UNFENCED" });
        if !self.entropy_hardware {
            parts.push("WEAK ENTROPY");
        }
        parts.join(" · ")
    }
}

static POSTURE: SpinLock<Option<Posture>> = SpinLock::new(None);

pub fn set(p: Posture) {
    *POSTURE.lock() = Some(p);
}

pub fn get() -> Posture {
    POSTURE.lock().clone().unwrap_or_default()
}

// Targets for the probes. Each holds `ret` (0xC3) so that, if a protection were
// missing, the "attack" would return harmlessly and be reported as a failure.
static RODATA_RET: [u8; 16] = [0xC3; 16];
static DATA_RET: Fixed<[u8; 16]> = Fixed::new([0xC3; 16]);

/// Attack the kernel's own memory protections and record what the CPU did.
pub fn run_probes() -> Vec<ProbeResult> {
    let mut out = Vec::new();
    let mut probe = |name, expect_fault, faulted| out.push(ProbeResult { name, expect_fault, faulted });

    let code = probe::ret_gadget();
    let rodata = RODATA_RET.as_ptr() as u64;
    let data = DATA_RET.get() as u64;
    let heap = Box::new([0xC3u8; 64]);
    let heap_addr = heap.as_ptr() as u64;
    let stack_bytes = core::hint::black_box([0xC3u8; 16]);
    let stack_addr = stack_bytes.as_ptr() as u64;

    // Must be blocked.
    probe("write kernel code", true, probe::write_faults(code));
    probe("write read-only data", true, probe::write_faults(rodata));
    probe("execute read-only data", true, probe::exec_faults(rodata));
    probe("execute kernel data", true, probe::exec_faults(data));
    probe("execute heap", true, probe::exec_faults(heap_addr));
    probe("execute stack", true, probe::exec_faults(stack_addr));
    probe("read null page", true, probe::read_faults(0));
    probe("read user address range", true, probe::read_faults(0x40_0000));
    if let Some((_, s)) = vmm::stacks().into_iter().find(|(n, _)| *n == "kernel") {
        probe("touch stack guard page", true, probe::read_faults(s.guard));
    }

    // Controls: legitimate accesses must still work, or the probes prove nothing.
    probe("execute kernel code (control)", false, probe::exec_faults(code));
    probe("read read-only data (control)", false, probe::read_faults(rodata));
    probe("write kernel data (control)", false, probe::write_faults(data));
    probe("write heap (control)", false, probe::write_faults(heap_addr));

    drop(heap);
    out
}

/// Deliberately overflow the current kernel stack (agent `overflow` command).
/// Expected outcome: the guard page stops it and the double-fault handler reports it.
#[inline(never)]
#[allow(unconditional_recursion)]
pub fn overflow_stack(depth: u64) -> u64 {
    let pad = core::hint::black_box([depth; 64]);
    core::hint::black_box(overflow_stack(depth + 1)) + pad[3]
}
