# NOVA OS

**A new operating system, designed from first principles: RAM-native, AI-native, capability-secured.**

Not a Linux distribution, and not a desktop on top of someone else's kernel. NOVA boots from UEFI into its own Rust kernel, runs entirely from RAM, and gives you a desktop with apps running in isolated user space.

![The NOVA desktop: Calculator and Notes running in user space, System Monitor](docs/images/nova-desktop.png)

## What works today

| | |
|---|---|
| **Desktop** | Tiled windows across four *spaces* · an **intent bar** (Ctrl+Space) that answers as you type (`15% of 80`, `5 km in miles`, `memory`), finds anything by fuzzy match, and acts on plain phrases (`open notes`, `go to space 3`, `dark mode`) · mouse · notifications · dark/light themes and accents · live clock · Protected/AGENT status badges |
| **Apps** | **Terminal** (20 commands) · **System Monitor** · **Security Center** (live posture and audit log) · **Files** (signed cells and their contents) · **Settings** · **About** (boot trace) · **Calculator** and **Notes** running in ring 3 |
| **App model** | Apps are signed cells. They *describe* their UI and NOVA draws it, so they cannot fake the system, and agents can read them and press their buttons by id |
| **Kernel** | UEFI → Limine → Rust kernel, all in RAM · own page tables with W^X · SMEP/SMAP/UMIP · guard-paged stacks · event-driven processes with saved register and SIMD state · capability-checked syscalls · watchdog |
| **Security** | Ed25519-signed software · HMAC_DRBG from hardware entropy · authenticated, capability-scoped, audited control plane · every protection proven by attacking it |
| **Compatibility** | Runs WebAssembly: **unmodified std Rust and C programs** (WASI) produce output byte-identical to wasmtime, and Wasm apps can open windows (try **Fifteen**). Each runs in its own ring-3 process with only its cell's capabilities, fuel-metered, **compiled to native code** (7–8× faster than interpreting) in pages sealed so they are never writable and executable at once |
| **Its own language** | **Lumen**: write an app *inside NOVA* in Lumen Studio and run it in seconds. Permissions are in the first line (`app "Dice" needs window, random`), and the compiler rejects code that uses anything undeclared *or* asks for more than it uses. The UI is built into the language. The compiler itself runs sandboxed with a single capability. [docs/LUMEN.md](docs/LUMEN.md) |
| **Storage** | Shares disks with Windows, macOS and Linux without touching them: NOVA recognises their partitions, and only ever *adds* its own in unallocated space, after showing what will change and asking. The test proves every other partition stays byte-for-byte identical. Apps keep data through a `store` capability; Lumen's `keep` survives restarts. |
| **Other systems' files** | Opens Windows (NTFS, exFAT, FAT), Linux (ext2/3/4) and Mac (APFS, HFS+) disks and USB sticks, read-only. The parsers run in a sandboxed ring-3 cell that can read only the one partition the kernel grants it, never in the kernel. Every file is checked against The Sleuth Kit and libfsapfs. |
| **Sandboxed drivers, fenced DMA** | Drivers are ordinary sandboxed programs, and an IOMMU stops each device from reaching any memory except its own driver's buffers, so a malicious driver can't use the hardware to read kernel secrets. The test shows it blocked, and shows it succeeding with the fence off. Drivers never see physical addresses, and blocked DMA attempts show up as security events. |
| **No disk driver in the kernel** | Every disk (NVMe SSD, SATA, virtio, USB stick) is driven by its own sandboxed program that sleeps until its disk interrupts. Crash it in the middle of a file read and NOVA fences the disk, restarts the driver and replays the read; the program that asked never notices. Try it in the Devices app. |
| **USB that can't type for an attacker** | Plug in a USB keyboard, mouse or stick while NOVA runs and it works within a tenth of a second (the stick's files show up in Files), through a sandboxed USB driver. A *new* keyboard can't type anything until it types a code shown on screen, so a malicious "keyboard" stick that injects commands gets nothing. The test shows it blocked, and shows the same attack working with the gate off. |
| **Hardware walls inside the app sandbox** | Compiled WebAssembly runs in its own hardware memory domain (the CPU's protection keys), so even a bug in NOVA's own compiler can't let an app write into the runtime around it. The test injects exactly that bug: the CPU stops it, and with keys off the runtime is silently overwritten. NOVA also tells you, in plain words, what your processor can do. |
| **A display driver that can crash** | The desktop reaches the graphics card through a sandboxed driver that uploads only the pixels that changed (moving the mouse uploads nothing: it's the card's hardware cursor). Crash the driver and the desktop keeps working; NOVA restarts it and the screen comes back pixel-identical. |
| **Sound, checked by ear** | A sandboxed HD Audio driver (the same one serves NVIDIA and AMD cards' HDMI audio). The test records what NOVA plays and checks the pitch by FFT; apps need the `sound` capability. NVIDIA/AMD cards display through the firmware framebuffer today; the plan to run their real drivers in a sandbox is ADR-0020. |
| **Node.js** | The official Node.js 22 binary, unmodified, runs on NOVA in its bytecode interpreter (`--jitless`: NOVA lets no program make machine code). Its event loop, thread pool, timers, zlib, crypto and HTTPS all work, with output identical to Linux. Node.js is what Claude Code runs on (ADR-0022). |
| **A repository like git** | Apps (and soon Claude) push their work as commits to a NOVA repository that is a real git repository underneath: git's own objects in its SHA-256 format, checked by `git fsck`. History is append-only (no force-push exists), apps push only to the branches their manifest names, and a tampered object on disk is refused. |
| **Network** | A virtio network card, with the driver and a TCP/IP stack (smoltcp) together in one sandboxed cell: NOVA never parses a packet in its kernel. DHCP, DNS and TCP work; files fetched from a server arrive intact; a garbage-spewing server or a crashed network service doesn't take anything else down. The first step towards Claude working inside NOVA (ADR-0022). |
| **Linux programs, unmodified** | Ordinary statically linked Linux programs (musl or glibc), including the unmodified Lua 5.4 interpreter, dynamically linked programs with glibc's own loader, and Ubuntu's own coreutils, run as NOVA cells and print exactly what they print on Linux (the test runs both and compares). Programs can start other programs (fork, exec, pipes), and Ubuntu's BusyBox gives them a shell (`/bin/sh`) and 272 commands. Interactive programs run in a terminal window: an xterm-compatible screen (identical to pyte on vim, nano and less), Linux's line discipline, job control and ^C; the Shell app is BusyBox's ash, with vi. Multithreaded programs work (pthreads, preemptive time slices, deadlocks detected), and apps granted `store` get a private writable home folder that survives restarts. Each one sees only its own files and can't make code or start programs, and it can open network connections only to the hosts its signed manifest names. It is the first step towards Linux apps, Windows apps through Wine, and games through Proton (ADR-0021). |
| **Opening files** | Photos (JPEG, PNG, GIF, turned upright from EXIF), PDFs, Word, Excel (cells as displayed), PowerPoint, OpenDocument, RTF, CSV and text in any common encoding. Everything is decoded by a sandboxed cell that can do nothing but hand back what it found, so a zip bomb or a booby-trapped photo can't reach anything. JPEG pixels are identical to libjpeg-turbo's; PDF text contains every character poppler finds. |
| **Efficiency** | Tickless: an idle NOVA wakes 0.2 times a second (vs 994 with a 1 kHz tick) and uses 0.03 % of a host core · damage-tracked drawing repaints only what changed, so a keypress costs ~1 ms even under emulation |
| **Claude inside NOVA** | The real Claude Code runs unmodified in a sandboxed terminal window; its API key is typed into NOVA's own prompt and kept for that app only. Downloaded on the build machine (`make claude-code`), never published. |
| **Install and network** | NOVA installs itself on a disk (its own boot partition and store, in free space only) and starts from it; DHCP or a static address, router and name server set by the owner. |
| **Darwood, the web browser** | A light browser built into NOVA. The window is NOVA's own; pages are fetched by a sandboxed program that can reach only the site you asked for (and never your router or other machines unless you typed their address), and read by another sandboxed program that can do nothing but hand back the page. HTTPS with verified certificates, links, forms, pictures, bookmarks. No scripts, no cookies. |
| **Agents** | Claude Code drives NOVA over MCP: build, boot, see the screen, read every window semantically, press buttons, type, run the 326-check test |

**Security is proven, not claimed.** NOVA attacks itself at every boot, and `make test` attacks it from outside: a hostile program tries 26 escapes, a rogue USB keyboard tries to inject a command, hostile WebAssembly is fed to the runtime, a rogue windowed app tries 9 UI attacks, and a forged client tries to take the control plane. The test also drives the desktop the way a person would, with real keystrokes and mouse clicks. **326/326 checks pass** (318 where Claude Code has not been downloaded). Details: [docs/SECURITY.md](docs/SECURITY.md).

Everything above was measured under pure software emulation (QEMU TCG, no KVM): the desktop is ready ~380 ms after kernel entry, a keypress repaints in ~1 ms, and the idle system barely wakes. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Using NOVA
| | |
|---|---|
| Ctrl+Space, Super, or click ◆ NOVA | launcher: type an app name, or any shell command |
| Ctrl+1 … Ctrl+4 | switch space |
| Alt+Tab / Alt+Shift+Tab | cycle focus |
| Ctrl+W | close window · Ctrl+T new terminal · F1 About |
| Terminal: `help`, `apps`, `open <app>`, `run hello`, `security`, `audit` | |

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

So Claude can build the OS, boot it, query its internals, open apps, read every window's content as text, press buttons by id, type, look at the screen and run the tests directly. It gets no special treatment: every command is signed with that boot's key, claims only the capability it needs, is written to NOVA's audit log and shows up on NOVA's screen. The same operations are available from a shell:
```sh
python3 tools/nova.py boot
python3 tools/nova.py cmd launch calculator   # → {"window": 3}
python3 tools/nova.py cmd press 3 7           # press the "7" button
python3 tools/nova.py cmd windows             # every window, described as text
python3 tools/nova.py cmd run hostile 1       # watch NOVA stop an attack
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
`kernel/` Rust kernel (`ui/` desktop and system apps) · `apps/` ring-3 programs (Calculator, Notes, test attackers) · `cells/` cell contents and manifests · `boot/` bootloader config · `vendor/` pinned bootloader and vendored crates · `tools/` QEMU harness, MCP server, `novacell` signer, font tool · `docs/` architecture, security, ADRs, API, roadmap, benchmarks.

## Credits and licences
Limine (BSD-2-Clause, `vendor/limine/LICENSE`). `ed25519-compact` (MIT, `vendor/crates/`). `sha2` 0.10 and its dependencies (MIT/Apache-2.0, `vendor/crates/`), for the repository. smoltcp 0.12 (0BSD) and its dependencies (MIT/Apache-2.0, `vendor/crates/`), in the network cell only. Lua 5.4 (MIT, `linux-apps/lua54/`), a test program run through the Linux personality. The `linux-runtime` cell carries Ubuntu's glibc 2.39 (LGPL-2.1, notice in the cell); Ubuntu coreutils used in tests are copied from the build machine and not redistributed. Glyph atlases are rendered from Inter (SIL OFL 1.1) and DejaVu Sans Mono (Bitstream Vera licence). The NOVA source licence has not been chosen yet; that is the project owner's decision.
