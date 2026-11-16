# ADR-0012: The first WebAssembly runtime is an interpreter in a ring-3 process

**Status:** accepted (iteration 8). Refines ADR-0003; does not replace it.

## Context
ADR-0003 made WebAssembly NOVA's application format. ARCHITECTURE.md describes the long-term design: Wasm cells software-isolated in the kernel's address space, compiled ahead of time, where calls between cells cost about a function call. That design rests on a trustworthy compiler (Cranelift or similar) and a verified sandbox. A compiler bug at ring 0 is a kernel compromise. Neither exists in NOVA yet, and compatibility is needed now.

## Decision
1. **Interpreter first, compiler later.** NOVA ships an interpreter written for NOVA (`apps/src/bin/wasm/engine.rs`). It is safe Rust (the only `unsafe` is the SSE2 square root), with no dependencies. It pre-compiles each function into a compact instruction list with resolved branches and stack heights. Every count and size it reads is bounded; every memory access is bounds-checked; failures are values, never panics.
2. **It runs in ring 3, not in the kernel.** The runtime is an ordinary signed native program, the `wasm` cell. For a cell containing `app.wasm`, the kernel starts that program in a fresh address space with **the app cell's capabilities** (never the runtime's own). It maps the module read-only and non-executable at a random address. A Wasm program therefore meets two walls: the interpreter's checks, and then the hardware process boundary and the syscall capability gate. Those hold even if the interpreter is wrong.
3. **Compatibility through WASI preview1, plus a NOVA API.** The `wasi_snapshot_preview1` subset that ordinary programs need is implemented over NOVA syscalls:
   - stdout/stderr, args, environment, clocks and random;
   - no preopened directories, so no filesystem;
   - other WASI calls answer ENOSYS.

   A missing capability becomes WASI's ENOTCAPABLE. A `nova` import module gives windowed apps the described-UI protocol (`ui`, `wait`) and `notify`, `random`, `uptime_us`, `arg` and `exit`. Unknown modules and forged signatures are refused at load.
4. **Fuel.** Every instruction costs one unit of fuel. The signed manifest sets the budget (`fuel = N`), refilled at each event for windowed apps. The 2 s watchdog remains the backstop.
5. **Memory that grows in place.** A new `SYS_MAP`/`SYS_UNMAP` pair gives every process fresh, zeroed, never-executable memory under a 64 MiB quota. Memory can be mapped at a chosen address inside a reserved *grow region*, never over existing pages. The runtime's allocator gives each large block its own 64 MiB slot. So Wasm linear memory grows without copying, and freed memory returns to NOVA.
6. **Correctness is checked against a reference.** The same engine source builds for the host (`tools/wasmcheck`). `tools/wasmdiff.py` and `make test` compare program output with **wasmtime** byte for byte, including a probe of integer, floating-point and memory edge cases.

## Consequences
- Unmodified std Rust (`wasm32-wasip1`) and C (`zig cc --target=wasm32-wasi`) programs run on NOVA, with identical output to wasmtime.
- An interpreter is slow: about 13M Wasm instructions/s under QEMU TCG, and about 210M/s natively on the build host. That is fine for apps that spend their time waiting for events, but not for compute-heavy work. The next step for speed is a baseline compiler, still in ring 3 and producing W^X pages via a new syscall, before any in-kernel tier.
- One runtime process per Wasm app: no cross-cell function calls yet. The in-kernel SIP tier of ADR-0003 remains the target, gated on a verified compiler.
- New syscalls are capability-free but quota-bound. Memory is not authority; the quota bounds abuse, and attacks 18–21 in the acceptance test show the bounds holding.
