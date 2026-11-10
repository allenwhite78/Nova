# NOVA OS

**A new operating system, designed from first principles: RAM-native, AI-native, capability-secured.**

Not a Linux distribution, and not a desktop on top of someone else's kernel. NOVA boots from UEFI into its own Rust kernel, runs entirely from RAM, and paints its own screen.

![NOVA Milestone 1 boot surface](docs/images/nova-m1-dark.png)

## Status: Milestone 1 (Core) complete

| | |
|---|---|
| Boot | UEFI (and BIOS) → Limine → NOVA kernel + RAM cell, all in memory |
| CPU | GDT/TSS, IDT with 48 vectors, double fault on its own stack, NX + WP enforced |
| Interrupts | 8259 PIC remapped, 1 kHz PIT tick, PS/2 keyboard, spurious-IRQ handling |
| Time | TSC calibrated against the PIT; microsecond boot trace |
| Memory | bitmap frame allocator · 4-level page-table mapper · 32 MiB coalescing heap · all self-tested at boot |
| Software | checksummed **RAM cells** loaded by the bootloader beside the kernel |
| Display | anti-aliased text and shapes, two-layer compositor, dark/light themes, live widgets |
| Failure | CPU exceptions and panics produce a diagnostic stop screen and register dump |
| Control | **agent port**: a structured machine interface on COM2, exposed to Claude Code over MCP |

Kernel entry to graphical ready: **~131 ms under pure software emulation** (no KVM), of which ~95 ms is the first full-screen render. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

Acceptance: `make test` → **27/27 checks pass** (boot, every stage, agent port, timer, memory, self-tests, cells, screen, keyboard, notifications, clean exit, fault containment).

## Quick start
```sh
make            # build build/nova.iso
make test       # boot in QEMU and run the acceptance test
make run        # boot in a window (Tab switches theme)
```
Requirements and platform notes: [docs/BUILDING.md](docs/BUILDING.md).

## Driving NOVA from Claude Code
Open this repository in Claude Code. `.mcp.json` registers the **nova** MCP server, which provides:

`nova_build` · `nova_boot` · `nova_command` · `nova_screenshot` · `nova_keys` · `nova_log` · `nova_test` · `nova_status` · `nova_stop`

So Claude can build the OS, boot it, query its internals, look at its screen, type on its keyboard and run the milestone tests directly. The same operations are available from a shell:
```sh
python3 tools/nova.py boot
python3 tools/nova.py cmd mem
python3 tools/nova.py screenshot shot.png
python3 tools/nova.py keys tab
python3 tools/nova.py stop
```
Protocol: [docs/AGENT_API.md](docs/AGENT_API.md).

## Where it is going
Three ideas make NOVA different (detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)):
1. **Cells**: software as sealed, signed, content-addressed WebAssembly bundles that run from RAM with no installation, with whole-system rollback.
2. **Objects, not files**: a typed, queryable information model in place of folders.
3. **A machine-native control plane**: every service exposes a typed, permissioned, audited interface, so AI acts through capabilities, never by scraping the screen.

Next: [Milestone 2, Desktop](docs/ROADMAP.md). Honest gaps: [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

## Repository map
`kernel/` Rust kernel (no dependencies) · `cells/` RAM cell contents · `boot/` bootloader config · `vendor/limine/` pinned bootloader · `tools/` QEMU harness, MCP server, cell and font tools · `docs/` architecture, ADRs, API, roadmap, benchmarks.

## Credits and licences
Limine (BSD-2-Clause, `vendor/limine/LICENSE`). Glyph atlases are rendered from Inter (SIL OFL 1.1) and DejaVu Sans Mono (Bitstream Vera licence). The NOVA source licence has not been chosen yet; that is the project owner's decision.
