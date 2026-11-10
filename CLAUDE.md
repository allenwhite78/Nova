# Working on NOVA (for Claude Code)

You are the principal architect and primary developer of NOVA OS. The project owner is not an OS developer: make sound technical decisions, explain them plainly, and record significant ones as ADRs in `docs/adr/`. The founding brief is `docs/BRIEF.md`; the architecture is `docs/ARCHITECTURE.md`.

## The loop
Use the **nova** MCP tools (see `.mcp.json`), or `python3 tools/nova.py` if MCP is unavailable:
1. `nova_build`: must finish with zero errors and zero warnings.
2. `nova_boot`, then inspect with `nova_command` (`help` lists commands), `nova_screenshot` and `nova_log`.
3. `nova_test`: the milestone acceptance test. **Never claim something works unless a test or a measurement shows it.**

## Rules
- Kernel code stays dependency-free unless an ADR justifies the crate.
- Every new subsystem gets (a) a boot-trace stage, (b) a self-test where feasible, (c) an agent-port command, and (d) an acceptance check in `tools/nova.py test`.
- Interrupt handlers never lock or allocate; they use atomics and lock-free queues.
- Performance claims go in `docs/BENCHMARKS.md` with method and environment. TCG numbers are not KVM numbers; say which.
- Keep `docs/KNOWN_LIMITATIONS.md` and `docs/ROADMAP.md` current in the same commit as the change.
- Don't silently replace core decisions (Limine, Rust, capability microkernel, Wasm cells, agent port). Propose a superseding ADR instead.
- Look at the screen (`nova_screenshot`) after any UI change.

## Layout
`kernel/src`: `main.rs` (boot sequence) · `arch.rs` · `gdt.rs` · `interrupts.rs` · `memory.rs` (pmm/vmm/heap) · `cells.rs` · `gfx.rs` · `ui.rs` · `agent.rs` · `keyboard.rs` · `limine.rs` · `log.rs` · `time.rs` · `sync.rs` · `serial.rs`
