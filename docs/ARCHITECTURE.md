# NOVA architecture

NOVA's central idea: **software is a set of sealed, capability-scoped cells that live in RAM, and every part of the system exposes a typed machine interface as well as a human one.** Everything below follows from that.

This document answers the ten questions in the founding brief (`docs/BRIEF.md`). Status markers: **[built]** exists and is tested, **[next]** is the next milestone's work, **[planned]** is a design commitment not yet started.

---

## 1. Proposed architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│  Surfaces          human UI (compositor)      agent port / NOVA AI   │
├──────────────────────────────────────────────────────────────────────┤
│  Cells (Wasm)      apps · services · UI components    ← zero-install │
│                    each: code + manifest + capabilities + signature  │
├──────────────────────────────────────────────────────────────────────┤
│  Cell runtime      Wasm compiler/JIT · capability tables · IPC rings │
├──────────────────────────────────────────────────────────────────────┤
│  Driver cells      native, hardware-isolated: net · storage · input  │
├──────────────────────────────────────────────────────────────────────┤
│  Kernel            frames · paging · scheduling · interrupts ·       │
│                    capabilities · message channels                   │
├──────────────────────────────────────────────────────────────────────┤
│  Boot              UEFI → Limine → kernel + cells loaded into RAM    │
└──────────────────────────────────────────────────────────────────────┘
```

- **Kernel [built, partial]**: small, capability-based, message-passing. Owns the CPU, memory, interrupts and the capability table. No filesystems, no network stack and no drivers beyond the bare minimum needed to boot.
- **Cells [built: data cells; next: code]**: the unit of deployment. A cell is a content-addressed bundle containing code (WebAssembly), data, a manifest declaring the capabilities it wants, and a signature. Cells run without installation: they are mapped into RAM and started.
- **Two isolation tiers [planned]**: application and service cells run as WebAssembly with *software* isolation inside a shared kernel address space. Calls between them cost roughly a function call, not a context switch. Untrusted native code (drivers that must touch hardware) runs in *hardware*-isolated user processes. This is the Singularity/Theseus insight applied with a mainstream, toolchain-rich bytecode.
- **Surfaces**: the screen is one consumer of system state. The agent port is another. Neither is privileged over the other.

## 2. Languages and toolchain

| Layer | Choice | Why |
|---|---|---|
| Kernel | **Rust** (`no_std`, stable toolchain) | Memory safety without a runtime, strong typing at the hardware boundary, `unsafe` confined and auditable. Zero external crates in the kernel. |
| Assembly | Inline Rust `asm!` / `global_asm!` only | Trap entry, segment reload and port I/O. No separate assembler. |
| Bootloader | **Limine 9.x** (vendored, BSD-2) | Mature UEFI + BIOS loader. Hands over a framebuffer, memory map and HHDM, and loads modules (our RAM cells). See ADR-0001. |
| Apps & services | **WebAssembly** components | Any language can target it; sandboxed by construction; portable SDK. See ADR-0003. |
| Host tooling | Python 3 (standard library only) | Build helpers, QEMU harness, MCP server. Nothing to install. |
| Emulation | QEMU (q35) + OVMF | UEFI reference platform. Uses KVM/HVF when available, otherwise TCG. |

## 3. Kernel design

**Decision: capability-based microkernel with asynchronous message channels, plus a software-isolated Wasm tier.** (ADR-0002)

| Model | Verdict for NOVA |
|---|---|
| Monolithic | Fast, but one driver bug takes down the system and nothing can be replaced live. Rejected. |
| Classic microkernel | Right isolation story, but every IPC is a context switch. The traditional cost. |
| Exokernel | Maximum performance freedom, but pushes complexity into every library OS. Too much surface for a young project. |
| **Capability microkernel + Wasm SIPs** | Hardware isolation where it is needed (drivers), software isolation where it is cheap (apps), and capabilities as the single authority model for both. |

Capabilities are unforgeable handles held in per-cell tables. There is no ambient authority: no global filesystem namespace, no "root". A cell can only reach what it was granted. This is the property that makes the AI layer safe (§10).

## 4. RAM-native boot

**[built]** UEFI firmware → Limine → kernel ELF plus every RAM cell loaded into memory → `kmain`. The boot medium is never read again. Nothing in NOVA's operation depends on a disk.

- Physical memory: bitmap frame allocator over Limine's memory map; all RAM reachable through the higher-half direct map.
- The kernel heap (32 MiB, first-fit, coalescing) is carved from RAM at boot.
- Cells are verified (FNV-1a in M1, Ed25519 signatures from M3) and registered before the UI starts.
- **Persistence [next]** is an *overlay*, not a dependency: when storage exists, user objects and newer cell versions are written to it and preferred at the next boot. When it does not, NOVA runs exactly the same, minus persistence.
- **Updates [planned]** are atomic: a system state is a list of cell hashes. Upgrading means writing a new list; rollback means booting the previous one.

## 5. GUI architecture

**[built]** A software renderer: anti-aliased text from pre-rasterised Inter/DejaVu atlases, AA shapes, alpha blending, and a two-layer compositor (a static base layer plus live widgets that repaint only their own dirty rectangles). Dark and light themes are supported.

**[next] Interaction model: "spaces", not windows.** The desktop metaphor of overlapping windows over a folder is replaced by:
- A **command surface** (keyboard-first, natural-language capable). You state what you want to do and the system brings the right cells.
- **Spaces**: full-screen task contexts made of tiled cells. Switching a space switches the whole context (which apps, which objects, which agent permissions).
- **Live objects** instead of files in folders (§8). The file browser becomes a query view.

Rendering moves to a compositor service that cells draw into through shared buffers, with GPU acceleration in Milestone 7.

## 6. Networking strategy

Networking is a set of cells, not kernel code. [Milestone 4]
1. **virtio-net driver cell** (QEMU first; real NICs later).
2. **TCP/IP stack**: port an existing, proven `no_std` stack (`smoltcp`, BSD-0) rather than writing one. This is where the brief's "don't reinvent the browser" principle applies one layer down.
3. DHCP, DNS (with DNS-over-HTTPS as default), IPv4 and IPv6.
4. **TLS 1.3** through `rustls` with a pinned root store, behind a capability. Only cells granted `net.tls` can open connections.
5. Network Manager cell, plus an `net` agent-port namespace.

Browser: not before Milestone 7, and only by porting an engine (Servo is the natural Rust candidate).

## 7. Repository structure

```
nova/
├── kernel/            Rust kernel crate (no dependencies)
│   ├── src/           arch, gdt, interrupts, memory, cells, gfx, ui, agent, …
│   └── assets/fonts/  generated glyph atlases (tools/mkfont.py)
├── cells/system/      contents of the system RAM cell
├── boot/limine.conf   boot configuration
├── vendor/limine/     pinned bootloader binaries (BSD-2)
├── tools/
│   ├── nova.py        QEMU harness: boot, agent commands, screenshots, keys, tests
│   ├── nova_mcp.py    MCP server exposing nova.py to Claude Code
│   ├── mkcell.py      RAM cell packer
│   └── mkfont.py      font rasteriser
├── docs/              architecture, ADRs, agent API, roadmap, limitations, benchmarks
├── .mcp.json          registers the NOVA tools with Claude Code
└── CLAUDE.md          working agreement for Claude Code sessions
```

## 8. First milestone

Milestone 1 (Core) is **complete**: see `README.md` for the acceptance results and `docs/ROADMAP.md` for Milestone 2.

## 9. Biggest technical risks

| Risk | Mitigation |
|---|---|
| **Hardware support.** This kills most new operating systems. | QEMU/virtio first; target a small set of reference machines; driver cells allow porting existing open-source drivers in isolation. |
| **App ecosystem.** | Wasm means existing languages and toolchains work on day one; WASI compatibility gives a path for existing CLI software. |
| **Wasm performance in kernel space.** | Ahead-of-time compile cells at install/cache time; benchmark against native for every hot path before committing (§9 of the brief). |
| **Software-isolation soundness.** A compiler bug becomes a security hole. | Use a verified/hardened compiler path (Cranelift), keep hardware isolation for anything untrusted and native, and fuzz the runtime. |
| **Scope.** | Milestones with executable acceptance tests; nothing advances until `make test` is green. |
| **AI safety.** | AI holds capabilities like any cell, every privileged action is audited, and sensitive ones require user approval (§10). |

## 10. Three concepts that make NOVA different

### A. Cells: zero-install, transactional software
- **Problem**: installation scatters files across a global namespace; uninstall is unreliable; updates are non-atomic and rollback is rare.
- **Alternative**: software is a sealed, content-addressed cell. Running it maps it into RAM; nothing is "installed". A system state is a list of cell hashes.
- **Implementation**: Limine modules today [built]; a cell store with hash addressing, Ed25519 signatures and AOT-compiled Wasm code [next]; system generations [planned].
- **Trade-offs**: cells cannot share mutable global state, and some legacy software assumes otherwise. Storage use is higher until deduplication exists.
- **Test**: measure time to first frame for a cold cell versus an installed native app on Linux in the same VM; measure rollback time; verify bit-identical rebuilds of cells.

### B. Objects, not files: a typed, queryable information model
- **Problem**: paths encode one arbitrary hierarchy; metadata is weak; search is an afterthought.
- **Alternative**: the store holds typed objects (document, image, contact, message) with provenance and relations. "Folders" are saved queries. Cells get capabilities to object *types* or *queries*, not to directory trees.
- **Implementation**: an object store cell over the persistence overlay, with an index and a query capability [planned, Milestone 3].
- **Trade-offs**: import and export to POSIX trees is needed for interoperability; schema evolution must be designed carefully.
- **Test**: task-based studies (time to find X), plus query latency at 1M objects.

### C. A machine-native control plane (the agent port)
- **Problem**: automation and AI usually drive software by scraping UIs or shelling out. That is fragile, over-privileged and hard to audit.
- **Alternative**: every system service exposes a typed, permissioned, logged interface alongside its UI. AI, scripts, tests and remote tools use it. AI never "clicks"; it calls capabilities, and the user sees and approves what it does.
- **Implementation**: **[built]** the COM2 agent port with 15 commands, used by the test harness and by Claude Code through MCP. **[next]** typed IDL, per-caller capabilities and an audit log, served over the network as well as serial.
- **Trade-offs**: every service needs an interface schema, which is extra work up front.
- **Test**: NOVA's own development. Claude Code builds and tests NOVA exclusively through this interface, so its coverage and ergonomics are exercised daily.
