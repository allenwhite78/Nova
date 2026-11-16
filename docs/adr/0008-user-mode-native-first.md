# ADR-0008: First isolation boundary is ring 3 with native ELF apps

**Status:** accepted (iteration 3)
**Relates to:** ADR-0002 (capability microkernel), ADR-0003 (Wasm cells)

## Context
ADR-0003 makes WebAssembly NOVA's application format, which needs a runtime (Milestone 3). Security, though, needs a real isolation boundary now: hardware-enforced user mode, its system-call gate, and proof that a hostile program cannot hurt the kernel.

## Decision
Build the hardware boundary first, with small native static ELF apps signed inside cells:
- per-app address spaces; the loader enforces W^X and checks the ELF defensively;
- a SYSCALL/SYSRET gate with pointer validation and SMAP-windowed copies;
- capabilities granted from the app's **signed manifest** only;
- a CPU-time watchdog; full register and SIMD scrubbing on entry; full teardown on exit.

Tasks run synchronously, one at a time, until the scheduler arrives in Milestone 3.

## Why this does not contradict ADR-0003
The Wasm runtime will itself run as a ring-3 process behind this same gate, using the same capability model, so hardware isolation and software isolation stack instead of competing. Native ring-3 apps stay the mechanism for drivers (ADR-0002).

## Evidence
`make test` runs 15 hostile-app scenarios (kernel memory read, write and execute; privileged instructions; I/O ports; UMIP; W^X; NX; CPU hogging; confused-deputy syscalls; capability escalation; bogus syscalls; address wrap; cross-app SIMD leak) and requires the kernel to stay healthy with zero leaked frames.
