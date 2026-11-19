# Roadmap

Each milestone ends with an executable acceptance test (`make test`). Nothing is "done" until that test is green.

## ✅ Milestone 1 — Core (complete)
UEFI boot via Limine · kernel and RAM cell in memory · GDT/TSS/IDT · exceptions with a stop screen · PIC + 1 kHz PIT · TSC timebase · bitmap frame allocator · page-table mapper · coalescing heap · checksummed RAM cells · anti-aliased framebuffer UI with dark/light themes · PS/2 keyboard · agent port + MCP tools · 27-check acceptance test.

## ✅ Security iterations 1–3 (complete)
1. **Hardened core:** NOVA-owned page tables with W^X · SMEP/SMAP/UMIP · guard-paged and IST stacks · fault-probe proofs at boot · HMAC_DRBG CSPRNG · Ed25519-signed cells with measurement · vendored, pinned crypto.
2. **Secured control plane:** per-boot key via fw_cfg · per-request HMAC with nonce and sequence · capabilities (observe/control/power/debug) · lockout · audit log · on-screen agent indicator · locked without a key.
3. **Isolated apps:** ring 3 with per-app address spaces · W^X ELF loader · SYSCALL gate with pointer validation · manifest capabilities · watchdog · register/SIMD scrubbing · 15 hostile-app scenarios in the acceptance test.

## Next security work (before physical hardware)
- KPTI-style split page tables and Spectre-class mitigations
- Authenticated responses on the agent port; then an encrypted transport
- Release-signing key held offline, key list with revocation, measured boot (TPM)
- Per-task resource quotas (log rate, memory)

## ✅ Desktop and apps, iterations 4–6 (complete; covers most of Milestone 2 and part of 5)
4. **Desktop:** PS/2 mouse and pointer · compositor · tiled spaces · launcher · top bar · Terminal, System Monitor, Security Center, Files, Settings, About · agent `windows/launch/close/type`.
5. **User-space apps:** event-driven processes with saved register/SIMD state · described-UI protocol (ADR-0010) · Calculator and Notes in ring 3 · rogue-app attack suite · agent `press` and `ps`.
6. **Verification:** the acceptance test drives the desktop with real keystrokes and mouse clicks (100 checks).

## ✅ Iteration 7 — Speed and efficiency (complete)
Tickless Local APIC timer with PIT stopped (994 → 0.2 wake-ups/s idle) · interrupt-driven agent port · scissor-clipped renderer · damage-tracked composition · described-UI tree diffing into multiple damage rectangles (keypress ~1 ms under TCG). ADR-0011.

## ✅ Iteration 8 — Compatibility (complete)
WebAssembly interpreter in a ring-3 process with the app cell's capabilities (ADR-0012) · WASI preview1 subset · `nova` import module for windowed apps · fuel metering · `SYS_MAP`/`SYS_UNMAP` with quota and in-place growth · unmodified std Rust and C programs, output identical to wasmtime · Fifteen, a windowed Wasm app · 23-case hostile-module self-test · 125-check acceptance test.

Next for compatibility: fuzz the engine and compiler; full type validation; register allocation; WASI filesystem over the object store (Milestone 3); cross-cell calls.

## ✅ Iteration 9 — Intent bar (complete)
One bar answers (arithmetic, percentages, units, bases, time, live system facts), finds (fuzzy search over windows, apps, programs, files, commands) and does (plain phrases: open, close, switch, spaces, theme, run). Agents get the same view (`intent`) and can act (`do`). ADR-0013. 141-check acceptance test.


## ✅ Iteration 10 — Wasm compiler (complete)
Baseline x86-64 compiler in the ring-3 runtime, working from validated instructions · `SYS_SEAL`: one-way W^X sealing, runtime-only · 7–8× faster under TCG · identical output to wasmtime under both engines · W^X attacks in the acceptance test (148 checks). ADR-0014.

## ✅ Iteration 11 — Lumen, NOVA's own language (complete)
A small language with capabilities in the source (undeclared use *and* over-asking are compile errors) and the UI built in · one compiler for build time (signed cells, manifests generated from source) and on the device (the `lumenc` cell, whose only capability is `emit`) · LOCAL apps with exactly their declared capabilities · Lumen Studio editor · `lumen` agent command · watchdog re-arming fix · 163-check acceptance test. ADR-0015, docs/LUMEN.md.

## ✅ Iteration 12 — Storage that shares disks safely (complete)
PCI + virtio-blk · GPT/MBR reading as hostile input, OS and file-system recognition · NOVA only *adds* one partition in unallocated space, with plan → confirm → two guards → verify · NOVA store (checksummed log, crash-safe compaction) · `store` capability with kernel-chosen namespaces · Lumen `keep` · Studio apps saved by source and rebuilt at boot · Disks app · 180-check acceptance test with multi-OS, blank, damaged and hostile disks and a restart. ADR-0016.

## ✅ Iteration 13 — Other systems' file systems (complete)
Read-only, sandboxed readers for FAT12/16/32, exFAT, NTFS, ext2/3/4, HFS+ and APFS in the `fsread` cell (new `volume` capability + per-run kernel grant, bounded `SYS_VOLUME_READ`) · volumes on GPT, MBR and partition-less USB sticks · Files app browses and previews them · Latin/Greek/Cyrillic glyphs · compared file by file with The Sleuth Kit and libfsapfs on images made by each OS's own tools, fuzzed on the host · 192-check acceptance test. ADR-0017.

## ✅ Iteration 14a — File formats, first part (complete)
The `fview` cell (only `emit`): inflate/zlib, PNG (all of PngSuite), text in UTF-8/UTF-16/Windows-1252, CSV/TSV, ZIP with bomb limits, a safe XML tokenizer, Word/Excel/PowerPoint/OpenDocument text and tables · Files previews pictures, tables and text · compared with pypng, python-docx, python-pptx, openpyxl, LibreOffice and Python · hostile files refused · 201-check acceptance test. ADR-0019. Hardware design proposed (docs/HARDWARE.md, ADR-0018).

## ✅ Iteration 14b — File formats, second part (complete)
JPEG (baseline and progressive, libjpeg-turbo-exact arithmetic, EXIF orientation), GIF, PDF text (xref streams, object streams, damaged-file rebuild, ToUnicode/encodings/TrueType cmaps, ActualText, forms, rotated and right-to-left text), RTF, Excel number formats · compared with Pillow, poppler, LibreOffice · fuzzing found 3 bugs (fixed, kept as regression files) · 203-check acceptance test.

## ✅ Hardware H1 — Driver cells and the DMA fence (complete)
Device graph in plain words · `device` capability with per-run grants (registers uncached, DMA buffers by IOVA) · Intel VT-d from ACPI DMAR, DMA default-deny before storage starts · release order on driver exit (stop DMA → revoke → free) · DMA blocks as security events · the Devices app · the edu driver cell · attack and after-death tests with negative controls.

## ✅ Hardware H1b — The disk driver leaves the kernel (complete)
`blkdrv` driver service per disk (virtio 1.0, ACCESS_PLATFORM through the IOMMU) · nested activation (drivers serve requests from inside other programs' system calls) · MSI-X interrupts to driver cells, interrupt table withheld · crash → fence → restart → replay, with negative control · Devices app "Crash the disk driver" demo · `drivers`, `disk-bench`, `blk-crash` agent commands · 220-check acceptance test.

## ✅ Hardware H2a — USB: plug in and it works (complete)
`xhcidrv` driver cell (xHCI, event-driven driver service woken by its interrupts) · hot-plug · USB keyboards and mice (HID boot protocol) · the keyboard gate against keystroke injection, with negative control · driver crash → restart → devices re-read, trust kept · USB devices in the Devices app · `usb`, `usb-crash` agent commands.

## ✅ Hardware H2b — USB sticks (complete)
USB mass storage (BOT + SCSI) in the sandboxed USB driver · sticks hot-plug into storage, Files and Devices · unplug mid-read fails cleanly · byte-for-byte checked against mtools · NOVA store never on a stick · 233-check acceptance test.

## ✅ Hardware H3 — NVMe and SATA drivers in cells (complete)
`nvmedrv` (NVMe, MSI-X) · `ahcidrv` (SATA/AHCI, MSI; the kernel now routes plain MSI) · same mailbox protocol as `blkdrv`, so restart and replay are shared · every disk controller sandboxed · byte-exact reads, crash-replay on NVMe, store on SATA through a crash · 237-check acceptance test.

## ✅ Hardware H4a — Processor features and memory keys (complete)
CPU feature inventory in plain words (agent `cpu`) · per-process protection keys and PKRU in the kernel (`SYS_PKEY`, PK faults reported) · compiled WebAssembly in its own key domain: an injected compiler bug can't touch the runtime (negative control: it can with keys off) · wasmtime differential tests identical · read-only GOT for every app · 242-check acceptance test.

## ✅ Hardware H5a — The desktop through a sandboxed GPU driver (complete)
`gpudrv` (virtio-gpu 2D, hardware cursor) · the kernel mirrors only changed pixel spans into the driver's surface; damage rectangles uploaded from the idle loop · pointer moves upload nothing · crash → desktop continues on the firmware framebuffer, driver restarts, full repaint · `display`, `gpu-crash` agent commands · 246-check acceptance test.

## ✅ Hardware H7a — Sound, and the NVIDIA/AMD plan (complete)
`hdadrv` (Intel HD Audio, class-matched: also NVIDIA/AMD HDMI audio) · `sound` capability (`SYS_SOUND`) · tones verified by recording and FFT · interrupt-stopped clips · crash → restart · NVIDIA/AMD cards recognised, firmware display, driver-host-cell plan (ADR-0020) · 251-check acceptance test.

## ✅ Linux programs, step 1 (ADR-0021, complete)
Linux personality: unmodified static Linux x86-64 binaries (musl and glibc) run as cells · Linux start-up (auxv, TLS) · files: own cell read-only, /dev/null, /dev/urandom · anonymous memory, never executable · unsupported calls counted and reported · output byte-identical to real Linux · the unmodified Lua 5.4 interpreter runs scripts identically to Linux · readv, mremap · dynamic linking with glibc's own loader and libc.so.6 from a signed runtime cell · Ubuntu's own coreutils (wc, seq, base64, head, echo, cat) give identical output · escape attempts refused · 255-check acceptance test.

## ✅ Linux programs, L2b: private home folder (complete)
Writable `/home` per Linux app on the NOVA store (`store` capability, namespace `linux:<cell>`) · open/creat/excl/trunc/append, stat, getdents64, rename, unlink, mkdir, fsync · writev to files · flushed at exit · `..` refused · separate per cell · survives restart · fixed: a driver running nested inside a Linux call no longer leaves its TLS base behind · 262-check acceptance test.

## ✅ Linux programs, L2c: threads (complete)
`clone` threads, futex wait/wake/requeue with timeouts, per-thread TLS and ids, `CLONE_CHILD_CLEARTID` joins · 10 ms preemptive time slices within a program · real `nanosleep`/`clock_nanosleep` (idle, budget moves on) · deadlocks detected and ended · `madvise` · pthreads programs (musl and glibc) identical to Linux · 266-check acceptance test.

## ✅ Network, N1 (ADR-0022, complete)
`netdrv` service cell: virtio-net driver + smoltcp TCP/IP (vendored), DHCP, DNS, TCP · no packet parsing in the kernel · IOMMU-fenced frame buffers · interrupts and stack timers wake the idle loop · crash → fence, restart, new address · `net`, `net-fetch`, `net-crash` · 270-check acceptance test.

## ✅ Sockets for Linux apps, N2 (ADR-0022, complete)
IPv4 TCP sockets for Linux programs, limited to the hosts and ports in their signed manifest · names only from a generated `/etc/hosts` · blocking and non-blocking connect, poll/ppoll, send/recv, SO_ERROR · musl and glibc clients identical to Linux · allow-list negative control · 274-check acceptance test.

## ✅ The Linux runtime for Claude Code, N3 + C1 runtime (ADR-0022, complete)
OpenSSL (libssl, libcrypto) and the public Mozilla CA roots in the signed runtime cell (verified Mozilla-only) · HTTPS with certificate and name checks in Linux apps · Ubuntu's sha256sum, md5sum, sort and openssl · pipes, eventfd, epoll, restartable blocking calls · demand-paged memory, PROT_NONE · signals to itself · statx and folder stats · Linux images up to 192 MiB · **Node.js 22 runs unmodified (`--jitless`)**: event loop, thread pool, zlib, crypto, HTTPS · `build/nova-big.iso` · 282-check acceptance test.

## ✅ Darwood, a light web browser (ADR-0028, complete)
NOVA's own browser window; pages fetched by the sandboxed `darwood-net` cell (OpenSSL, one host per fetch granted by the kernel, public addresses only unless the owner asked for a local one, checked by the network service after name resolution) and read by the sandboxed `darwood-engine` cell (only `emit`: HTTP, chunks, gzip, character sets, HTML, a CSS subset) · links, Back/Forward, redirects, forms (GET/POST), pictures through the file viewer, bookmarks and history on the store, start page, intent-bar addresses, agent `browse` · no scripts, no cookies · Linux sessions without a terminal (stdin in, raw stdout out, in turns) · host golden pages, an independent word-for-word reference (Python's html.parser) and fuzzing · attacks on the local network blocked, with negative controls.

## ✅ Claude Code in a cell (ADR-0025, complete)
The real Claude Code 2.1.326 (Bun, JavaScriptCore with its JIT off), unmodified, downloaded on the build machine and never published · its API key typed into NOVA's own prompt, kept for that cell only (`secret`), never in the log or audit trail · first-start settings (`home_seed`) · it starts, draws its screens, talks to the API and runs commands in bash (GNU bash 5.2 in the runtime) · found and fixed on the way: `madvise` zeroing pages of a program's own file, 32-bit descriptor arguments, real folders and times in the private folder, shared open files, socketpair, each process's own `/proc/self/exe`, a child's death by SIGPIPE ending its family, a kernel fault reading an `execve` path · acceptance checks against a fake API (`tools/fakeapi.py`).

## ✅ NOVA on its own disk (ADR-0027, complete)
`install-plan` / `install`: NOVA's own EFI System partition (the signed `install` cell's FAT32 image: Limine, kernel, cells) and its store, in unallocated space only, written and read back · starts from the disk with no CD · every other partition on a shared disk byte-for-byte unchanged.

## ✅ Network settings (ADR-0026, complete)
DHCP or a static address, router and name server, set by the owner in NOVA's Terminal (`network`) or by an agent (`net-set`), checked by the kernel and the network service, applied first and kept on the store, applied again at boot and after a service restart · eight refused settings and a negative control.

## ✅ A terminal for Linux programs (ADR-0024, complete)
A terminal emulator identical to pyte on vim, nano, less, BusyBox, top and Python, fuzzed · Linux's line discipline (line editing, raw mode, VMIN/VTIME, echo, ^C/^\\ to the foreground group, ONLCR, window size, SIGWINCH) · process groups, sessions and job control · real `poll` and `select` · terminal sessions in 20 ms turns, parked while they wait · TIOCSTI refused, escape-sequence bombs absorbed, a spinning program can't freeze the desktop (negative control) · an interactive shell (`sh`: BusyBox ash, history, vi) · `/`, `/bin`, `/cell`, `/dev` listable · the terminal font with braille and symbols · 307-check acceptance test.

## ✅ A shell, /tmp, working directories (ADR-0022, complete)
BusyBox in the runtime cell (`/bin/sh`, `ls`, `grep`, `awk`…) · fork copy-on-write on both sides with shared-frame counts, so pipelines run concurrently · private in-memory `/tmp` per cell · `chdir`/`getcwd`, every path normalised before the rules · sigsuspend, umask, sendfile, truncate, rmdir · a shell script identical to Linux · 295-check acceptance test.

## ✅ Processes (ADR-0022, complete)
`processes` capability · fork (copy-on-write, frames owned and borrowed tracked) · vfork / posix_spawn · execve of signed programs only (cell files, runtime tools; `#!` scripts) · wait4, SIGCHLD, getppid, kill within the family · dup/dup2/dup3, F_DUPFD, close-on-exec, close_range · 16 processes at most, all freed at the end · identical to Linux · 294-check acceptance test.

## ✅ Signals (ADR-0022 N3, complete)
Handlers on Linux's signal frame (registers, mask, SIMD state saved) · masks, pending, sigaltstack, SA_RESTART/EINTR for waiting threads, SIGPIPE, thread-directed signals, siglongjmp · default actions · rt_sigreturn validated (no IOPL: forged-frame attack) · musl and glibc identical to Linux · 292-check acceptance test.

## ✅ The NOVA repository (ADR-0023, complete)
Git objects in the sha256 format on the store · append-only branches · Linux apps push via `/repo/push`, granted per repository and branch prefix in the manifest · history, files and diffs for the owner (`repo-log`, `repo-files`, `repo-show`, `repo-diff`) · export rebuilt with real git, `git fsck --strict` clean · tampered objects refused (negative control) · `sha2` vendored (force-soft) · 289-check acceptance test.

## Next (agreed plan): Claude inside NOVA (ADR-0022)
In this order (ADR-0022):
1. ✅ Signals (handlers, masks, SIGPIPE, alternate stacks, thread-directed, sigreturn checked).
2. ✅ Processes within an app's family: `fork` (copy-on-write), `vfork`/`posix_spawn`, `exec` of its own signed programs, `wait4`, SIGCHLD, `dup2`. ✅ A shell and tools (BusyBox: `/bin/sh` and 272 commands), real copy-on-write fork, a private `/tmp`, working directories.
3. ✅ A terminal window for Linux programs (ADR-0024): keys, line and raw modes, window size and SIGWINCH, ^C to the foreground group, an xterm-compatible screen, sessions that share the CPU with the desktop; BusyBox's interactive shell and vi.
4. ✅ Claude Code itself in a cell; the API key entered at a NOVA prompt and kept only in Claude's cell (ADR-0025). ✅ Network settings: DHCP or static (ADR-0026).
5. NOVA's source as Claude's workspace; real git inside NOVA pushing to the NOVA repository under the same append-only rules.
6. ✅ NOVA installed on its own disk (its own boot partition), and started from it (ADR-0027).
7. **Versions and rollback at boot**: each installed build is a version, recorded in the NOVA repository; the boot menu lists previous versions to choose from; a new version boots on trial and falls back by itself if its self-tests fail.
8. Updates built by Claude, installed only after the owner types the confirmation code on NOVA's own keyboard.
9. Building NOVA inside NOVA (cargo/rustc).

## Earlier plan
- **Apps from other systems (ADR-0021):** L2 distro binaries (more runtime libraries such as libcrypto, signals, pipes and processes within an app's family) → L3 Linux desktop apps (Wayland bridge, sound shim, file portal) → L4 Windows apps (Wine) → L5 games (Proton, DXVK/VKD3D, Mesa over the GPU driver-host cell).
- **Next, hardware (docs/HARDWARE.md, ADR-0018):** H5b 3D/WebGPU · H2c USB hubs → H3 NVMe/AHCI → H4 CPU features (Wasm compiler targets the actual CPU) → H5 virtio-gpu, GPU compositor, WebGPU for apps → H6 real reference machines, ACPI, ported Intel/AMD graphics.
15. Getting NOVA onto devices: USB image, side-by-side installer (own folder on the EFI partition, own data partition, never replacing another boot loader).
16. Networking, then cloud storage (WebDAV/S3 first; OneDrive, Google Drive, iCloud).
- Also: AHCI/NVMe drivers, store encryption, Lumen lists/floats/timers, a CJK/emoji fallback font, NTFS attribute lists and compressed files.
## Still to do for Milestone 2
- SIMD fill/blend path for the renderer
- Linux comparison benchmarks (method in BENCHMARKS.md)
- USB tablet (absolute pointer) and keyboard layouts beyond US

## Milestone 3 — Services
- I/O APIC via ACPI, SMP (Local APIC timer and tickless are done)
- Preemptive scheduler (today: event-driven, run-to-completion with a watchdog), capability table, message channels; move the system apps out of the kernel into ring 3
- Wasm runtime (AOT via Cranelift) running behind the same syscall/capability gate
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
