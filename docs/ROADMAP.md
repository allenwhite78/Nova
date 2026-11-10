# Roadmap

Each milestone ends with an executable acceptance test (`make test`). Nothing is "done" until that test is green.

## ✅ Milestone 1 — Core (complete)
UEFI boot via Limine · kernel and RAM cell in memory · GDT/TSS/IDT · exceptions with a stop screen · PIC + 1 kHz PIT · TSC timebase · bitmap frame allocator · page-table mapper · coalescing heap · checksummed RAM cells · anti-aliased framebuffer UI with dark/light themes · PS/2 keyboard · agent port + MCP tools · 27-check acceptance test.

## Milestone 2 — Desktop
- PS/2 + virtio mouse/tablet, pointer rendering
- Compositor service with damage tracking; render-path speed-ups (see BENCHMARKS)
- The "spaces" interaction model: command surface, tiled cells
- In-kernel terminal (agent-port commands, human-typed) and system monitor
- Linux comparison benchmarks (method in BENCHMARKS.md)
- Agent port: `screen` and `input` namespaces

## Milestone 3 — Services
- Local APIC / I/O APIC via ACPI, tickless timer, SMP
- Ring 3 processes, scheduler, capability table, message channels
- Wasm runtime (AOT via Cranelift); first code cells; Ed25519-signed cells
- Persistence overlay (virtio-blk) and the object store
- Settings cell

## Milestone 4 — Internet
virtio-net driver cell · smoltcp · DHCP, DNS (DoH), IPv4/6, TCP/UDP · rustls TLS 1.3 · HTTP(S) client · Network Manager · agent port over the network with authentication and audit.

## Milestone 5 — Applications and SDK
Files (object view) · editor · calculator · app manager · the NOVA cell SDK and interface definitions.

## Milestone 6 — Intelligence
The NOVA AI service as a capability-holding cell · local and remote inference backends · intent → plan → approved capability calls · full audit trail · works offline (degrades gracefully without AI).

## Milestone 7 — Evolution
Real hardware (reference machines) · GPU · audio · USB · Wi-Fi · a browser engine port (Servo candidate).
