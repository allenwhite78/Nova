# ADR-0015: Lumen, NOVA's own app language, with capabilities in the source

**Status:** accepted (iteration 11)

## Context
NOVA runs existing software through WebAssembly (ADR-0012, 0014). But writing a *new* NOVA app still meant an outside toolchain: Rust or C compilers, a WASI libc, a signing key. Other systems treat permissions as something granted at install time, separate from the code, so neither the author nor the user can see in the source what an app may do. And no mainstream OS lets you write and run an app with nothing installed.

## Decision
1. **A small language designed for NOVA: Lumen** (`docs/LUMEN.md`).
   - **Types:** int, bool and str, checked at compile time.
   - **Building blocks:** functions, state, `if`/`while`/`for`, string interpolation.
   - **Windows:** a declarative `view` in NOVA's described-UI protocol, with button handlers inline and key handlers.
2. **Capabilities in the source.** `needs …` is the manifest. The compiler rejects any use of an undeclared capability, and also any declared capability the program never uses. For built-in apps, the cell manifest is generated from the source.
3. **One compiler, two places.** `apps/src/bin/lumenc/lumen.rs` (`no_std`, no dependencies) compiles straight to WebAssembly.
   - **At build time:** `tools/lumen` compiles `lumen-apps/*.lm` into signed cells.
   - **On the device:** the same source runs as the `lumenc` cell. It is a ring-3 program with one new capability, `emit` (hand back a result through `SYS_EMIT`), and nothing else. The source arrives mapped read-only.
4. **Local apps.**
   - **What runs:** a module compiled on the machine runs in the Wasm runtime with **exactly the capabilities it declares**, intersected with those a local app may hold (log, clock, random, notify, window; never `emit`).
   - **How it looks:** its window carries a **LOCAL** badge drawn by NOVA, so it can't pass as a signed app.
   - **How long it lasts:** it lives in memory; the 8 newest are kept.
5. **Lumen Studio**, a desktop editor:
   - syntax highlighting and auto-indent;
   - Run on F5;
   - errors highlighted at their line and column;
   - examples loaded from the signed cells, which carry their source.

   Agents get the same through `lumen <source>` (*control*).

## Consequences
- An app can go from idea to running window inside NOVA in seconds. Its permissions are visible in its first line, and the compiler won't let them drift from the code.
- **Contained.** A compiler bug yields a bad module that still runs sandboxed with its declared capabilities. A hostile program can at worst make the compiler fail: deep nesting, huge input and bad bytes all return errors; the compiler runs on its own 1 MiB stack; and the process boundary contains anything else.
- **Local apps are not signed.** They are trusted only as far as the user who wrote them, and the LOCAL badge says so. A future step is signing them with a per-user key and keeping them in storage (Milestone 3).
- **The language is deliberately small.** It has no floats, lists or timers yet. Each addition must come with its capability rules and compiler tests.
