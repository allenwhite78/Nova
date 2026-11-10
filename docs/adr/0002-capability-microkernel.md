# ADR-0002: Capability-based microkernel with a software-isolated Wasm tier

**Status:** accepted (direction); implementation begins in Milestone 3

## Decision
The kernel provides only frames, paging, scheduling, interrupts, a capability table and message channels. Drivers and services run outside it. Applications and most services are WebAssembly cells, isolated in software within a shared address space. Native drivers run in hardware-isolated processes.

## Rationale
- Microkernel isolation without paying a context switch for every call between apps and services (the Singularity and Theseus result).
- One authority model, capabilities, covers native processes, Wasm cells and the AI layer.
- Components can be replaced live, which the brief asks for.

## Risks
Software isolation is only as sound as the Wasm compiler. Mitigation: use a hardened compiler (Cranelift), keep hardware isolation for anything native or untrusted, and fuzz the runtime.

## Revisit when
Benchmarks show the Wasm call path cannot meet the native-launch and IPC latency targets in `docs/BENCHMARKS.md`.
