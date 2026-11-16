# ADR-0014: A baseline Wasm compiler in ring 3, with one-way sealed code pages

**Status:** accepted (iteration 10). Builds on ADR-0012.

## Context
The interpreter (ADR-0012) made existing Rust and C programs run, but at about 13M instructions/s under TCG. Every mainstream runtime compiles Wasm. Compiled code brings two dangers: a compiler bug can produce code that escapes the sandbox, and runtime code generation needs memory that is writable and then executable, which W^X otherwise forbids.

## Decision
1. **A baseline compiler, built for audit.**
   - **Input:** `apps/src/bin/wasm/jit.rs` (about 700 lines) compiles from the interpreter's *validated* instruction list, never from raw bytes. Branch targets and stack heights are the ones the loader checked.
   - **Values:** they keep the interpreter's layout, one 64-bit slot each at a fixed offset from a frame register, so each instruction becomes a few loads and stores at constant offsets.
   - **Inline:** integer arithmetic and comparisons, shifts, bounds-checked loads and stores, locals, globals, branches, calls, and float add/sub/mul/div/sqrt.
   - **Shared:** everything else calls the interpreter's own `num_eval`, so the two tiers cannot disagree on subtle semantics (NaN handling, trapping conversions).
   - **Assembler:** a 300-line x86-64 encoder (`asm.rs`) that emits only what the compiler needs.
2. **Sealed code (`SYS_SEAL`).**
   - **Staging:** the runtime writes code into pages in a dedicated *code region*. They are writable and not executable.
   - **Sealing:** `SYS_SEAL` turns them executable and **never writable again**. A page is never writable and executable at once, and no call reverses a seal: mapping over sealed code, unmapping it, or sealing pages outside the code region are all refused.
3. **Only the runtime may make code.** `SYS_SEAL`, and mapping in the code region, are allowed only in processes running the signed `wasm` runtime. Native apps can never create executable memory, so a compromised native app cannot load new code.
4. **The same containment as before.** Compiled code runs in the same ring-3 process with the same capabilities. A compiler bug can at worst misbehave inside that process. Every call checks the frame depth and value-stack room; every backward branch and call costs fuel.
5. **The same evidence as before.** The host checker builds the compiler too (`WASM_JIT=1`). Output must match wasmtime byte for byte under both engines. The probe's hostile modes must trap identically. The interpreter remains available (`engine = "interpreter"` in a manifest) and stays under test.

## Consequences
- 4–8× faster on NOVA under TCG, compile time included: the benchmark workload went from 754 ms to 93 ms, and the Rust demo from about 520 ms to about 122 ms. On the host, execution alone is about 8× faster.
- The runtime now contains `unsafe` code (generated machine code and its helpers). The process boundary and the capability gate are what make that acceptable; fuzzing the compiler against the interpreter is the next hardening step.
- Fuel is charged per call and per loop iteration (by loop size) rather than per instruction, so budgets are comparable but not identical between engines.
- It is a baseline compiler with no register allocation; an optimising tier can come later behind the same interface.
