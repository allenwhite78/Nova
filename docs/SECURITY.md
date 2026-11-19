# NOVA security

Security is a founding principle of NOVA, not a feature added later. This document states the principles, the threat model, every control that exists today and **the test that proves it**, and the gaps that remain.

## Principles

1. **Default deny.** Nothing (an app, an agent, an AI) gets authority it was not explicitly granted. There is no ambient authority and no "root".
2. **Least privilege, by capability.** Authority is a named capability, requested per use: an app's signed manifest, an agent's per-request claim.
3. **Prove it, don't assume it.** A protection counts only if NOVA has watched it block something. NOVA attacks itself at every boot, and the acceptance test attacks it from outside.
4. **Contain failure.** A misbehaving component ends; the system does not.
5. **Visible and auditable.** Privileged actions are logged, and the screen shows whenever an agent holds the control plane.
6. **Trust nothing unsigned.** Only code and data signed by a trusted key is loaded.
7. **Don't invent cryptography.** Use a small, vetted, vendored implementation; compose it only with standard constructions; check it against published test vectors.
8. **Pinned supply chain.** Every dependency is pinned by checksum and vendored in the repository; normal builds run offline.

## Threat model (current scope)

| Adversary | Can | NOVA's position |
|---|---|---|
| **A malicious or buggy app** | Run arbitrary ring-3 code; make any syscall with any arguments; send any UI description; ignore events or spin forever | Must not read, write or execute kernel memory; must not touch hardware; must not exceed its granted capabilities; must not take the CPU forever; must not see another app's data; must not crash or leak from the kernel. |
| **A tampered or substituted cell** | Modify bytes on the boot medium | Must be rejected before any byte of it is trusted. |
| **An unauthorised agent-port client** | Send arbitrary bytes on COM2 (e.g. another host process with socket access) | Must not run any privileged command; must not replay captured requests; must not brute-force the key; every attempt is audited. |
| **A kernel bug** (stack overflow, wild pointer) | — | Must stop the system with a diagnosis rather than corrupt state silently. |

**Out of scope for now:** physical attackers, malicious firmware or bootloader, a compromised host (the host holds the agent key and the signing key by design), side-channel and speculative-execution attacks (see Known gaps), network attackers (there is no network yet). Disk *contents* are in scope (hostile partition tables and file systems); hostile disk *hardware* is not.

## Controls and their evidence

Every row is checked by `make test` (check names in quotes) or at every boot (boot-trace stage).

### Kernel memory
| Control | How | Evidence |
|---|---|---|
| W^X | NOVA builds its own page tables at boot: text R+X, rodata R, data R+W+NX, direct map NX. The mapper refuses any W+X request. | Boot audit walks every kernel page: "W^X: no writable+executable kernel pages"; paging self-test tries a W+X map and expects refusal |
| NX, CR0.WP | Enabled at CPU bring-up | "NX and write-protect on" |
| SMEP / SMAP / UMIP | CR4 bits set when supported | "SMEP, SMAP, UMIP on" |
| Live protection probes | Fault-probe routines with fixup handling: write kernel code, write rodata, execute rodata/data/heap/stack, read null and user ranges, touch stack guard, plus SMEP/SMAP against a real user page and controls that must succeed | 16/16 at every boot; "live protection probes all held", "SMEP and SMAP proven against real user pages" |
| Guard-paged stacks | Kernel, double-fault, NMI/MCE and user-trap stacks each sit above an unmapped page | "kernel stack overflow stopped by guard page" (deliberate overflow → double fault on its own stack → diagnosis) |
| Emergency stacks | Double fault, NMI and machine-check run on dedicated IST stacks, so they work even with a corrupt or user-controlled RSP | Design; double-fault path exercised by the overflow test |
| Null and lower half unmapped in kernel | Nothing below the kernel half is mapped in the kernel's own space | "read null page" and "read user address range" probes |

### Software integrity
| Control | How | Evidence |
|---|---|---|
| Signed cells | Ed25519 over the whole cell (format v2). The kernel embeds exactly one trusted public key at build time. Unsigned, unknown-signer, altered, truncated or extended cells are rejected *before parsing*. | "system cell signature verified"; tamper self-test (7 cases at boot, 35 in `selftest`) |
| Defensive parsing after verification | Entry count/name/size limits, path-safe names, duplicate and trailing-data checks | `cells.rs::verify` |
| Measurement | SHA-512 of every accepted cell, reported by `cells` | `cells` command |
| Signing key never in the repo | Lives in `~/.config/nova/keys` (0600), created on first build; only the public half enters the build | Makefile, `.gitignore` |

### User programs (ring 3)
| Control | How | Evidence |
|---|---|---|
| Separate address space per app | Fresh page tables; kernel half present but supervisor-only | Attacks 1, 2, 11 ("read/write kernel memory", "jump into the kernel") |
| W^X for apps | Loader refuses W+X segments; maps each segment with exactly its declared rights; stack NX | Attacks 4, 5; ELF loader self-test with 7 malicious executables |
| Defensive ELF loading | Bounds, overflow, overlap, load-window and entry-point checks | `elf-loader` self-test |
| Privileged instructions and I/O blocked | Ring 3, IOPL 0, no I/O bitmap, UMIP | Attacks 3, 9, 10 |
| Capability-scoped syscalls | An app gets only the capabilities in its **signed** manifest (`log`, `clock`, `random`, `notify`); others return EPERM and are recorded | Attack 8 ("use a capability not in its manifest") |
| User-pointer validation | Every pointer and length is range-checked against the user half and the app's own mappings (with rights) before a SMAP-windowed copy | Attacks 7, 13 |
| CPU budget | Watchdog ends any app exceeding 2 s of CPU. While user code runs, every timer interrupt re-arms a check at the deadline or within 250 ms, so an early-firing one-shot timer can't lose it | Attack 6; "the watchdog stops every runaway, checking in every 250 ms" |
| No data crosses apps or kernel→app | General-purpose registers zeroed and SIMD/FPU state scrubbed on every entry to ring 3 | Attacks 15→14 ("read another app's leftover SIMD registers"); negative control confirmed the test detects a leak when scrubbing is disabled |
| SYSRET safety | Non-canonical return addresses refused; interrupts masked until the kernel stack is live; NMI/MCE on IST stacks | Design (see `task.rs`) |
| Full teardown | Every frame and page table freed after each run | "no memory leaked across all runs" |
| Stack randomisation | User stack top randomised over 1 GiB from the CSPRNG | "user stacks are randomised" |
| Memory requests bounded | `SYS_MAP` gives fresh, zeroed, read/write, never-executable pages under a 64 MiB per-app quota; mapping at a chosen address only inside the grow region and only over unmapped pages; `SYS_UNMAP` only inside the heap and grow regions, so code, stack and the Wasm module can never be unmapped | Attacks 18 ("exhaust memory"), 19 ("map over its own code, the kernel or existing memory"), 20 ("unmap its own code and stack"), 21 ("execute freshly mapped memory") |
| Exit reasons are text, not authority | An optional exit message (≤160 bytes) is copied with the usual pointer checks and stripped of control characters | Wasm trap messages in the acceptance test |

### WebAssembly programs (ADR-0012)
| Control | How | Evidence |
|---|---|---|
| Two walls | The interpreter runs in ring 3 with the **app cell's** capabilities; the kernel maps the module read-only and NX at a random address. An interpreter bug is contained by the process boundary and the syscall gate. | "a Wasm program holds only its own cell's capabilities" (random_get → ENOTCAPABLE, nova.ui → EPERM, both recorded as denied) |
| Hostile modules refused before running | Bounded counts and sizes, overlong/oversized LEB128 rejected, strict section order, index checks, stack-height and control-structure validation, memory/table limits, unsupported features (SIMD, threads, imported memories) refused | Runtime self-test, 23 malformed/hostile modules + a valid control, at `run wasm` inside NOVA and on the host |
| Imports are an allow-list | Only `wasi_snapshot_preview1` and `nova`; signatures checked against the spec; unknown WASI functions answer ENOSYS; no filesystem preopens | Self-test cases "unknown import", "WASI import with a forged signature" |
| Memory safety at run time | Every load/store/copy/fill bounds-checked against linear memory; code is never in linear memory; indirect calls type-checked | "contained: a read outside linear memory", "a call through a corrupted function pointer" |
| Bounded execution | Fuel per run (and per event) from the signed manifest; call depth ≤ 8,000 frames and value stack ≤ 512 Ki entries; watchdog behind both | "contained: a runaway loop (fuel)", "unbounded recursion" |
| Bounded memory | Linear memory ≤ 24 MiB on NOVA, inside the 64 MiB process quota | "contained: allocation without end (capped at 24 MiB)" |
| Correct semantics | Output compared byte for byte with wasmtime, including integer overflow, division, shifts, float rounding, NaN/±0 min/max, saturating conversions and overlapping memory copies | three "output identical to wasmtime" checks |

### Windowed apps and the desktop
| Control | How | Evidence |
|---|---|---|
| Apps cannot draw pixels | Apps send a declarative UI description; NOVA renders it (ADR-0010) | Design; Calculator and Notes |
| Hostile UI descriptions refused | Strict grammar, UTF-8 only, no control characters or escape codes, ≤16 KiB, ≤128 elements, bounded labels and texts; unknown elements refused | UI-protocol self-test (9 hostile cases) at boot; rogue modes 2, 3, 5, 8, 9 |
| No impersonation of the system | Window title from the **signed manifest**; desktop-drawn APP badge; apps confined to their own window | "an app cannot impersonate the system" |
| Window capability | Only apps whose signed manifest grants `window` can show UI | "no window without the 'window' capability" |
| Event gate | Event buffers validated as writable user memory at `wait` and again at delivery; one-shot programs cannot wait | rogue mode 7; "one-shot programs cannot wait for events" |
| Per-app CPU and SIMD state | Full register file and FXSAVE image saved per process at `wait`; restored only into that process; new processes start from a clean image | "apps keep their state while other programs run and die"; SIMD leak test |
| Responsiveness under attack | Each activation has a 2 s watchdog; a frozen app is stopped and its window says so | "an app that freezes on input is stopped by the watchdog", "other apps keep running" |
| Clean teardown | Closing a window ends its process and frees its memory | "closing a window ends its process", "no processes left behind" |
| Transparency | Top bar shows a Protected/Check badge driven by the live posture, and the AGENT badge whenever the control plane is in use | Screenshots |

### Generated code (ADR-0014)
| Control | How | Evidence |
|---|---|---|
| Never writable and executable at once | Compiled code is staged in writable, non-executable pages in the code region; `SYS_SEAL` makes them executable and removes write permission | "code can't run before it is sealed" (page fault: execute), "sealed code can't be written" (page fault: write) |
| Sealing is one-way | Mapping over sealed pages, unmapping the code region, and sealing anything outside it are refused | "sealed code can't be remapped or unmapped, and data can't be sealed" |
| Only the signed runtime makes code | `SYS_SEAL` and code-region mappings require a process running the signed `wasm` runtime; native apps get EPERM | Attack 22 ("generate executable code") |
| Compiler works from validated input | It compiles the loader's checked instruction list, not raw bytes; tricky semantics are shared with the interpreter (`num_eval`) | Output identical to wasmtime under both engines; same traps for hostile modes |

### Storage and shared disks (ADR-0016)
| Control | How | Evidence |
|---|---|---|
| Never break another OS | The only writes to a shared table add NOVA's own partitions in unallocated space (its store; its boot partition when installing, ADR-0027); nothing is resized, moved, deleted or re-typed; boot loaders are never touched | "every other partition is byte-for-byte unchanged (SHA-256, checked from the host)", re-checked after a restart |
| Installing writes only signed bytes, only into NOVA's space (ADR-0027) | The boot partition image is the signed `install` cell (checked: whole sectors, FAT32 boot sector); `install` needs *control* and the fingerprint of an `install-plan`; the table writer's two guards (unallocated, no overlap); the image is written only inside the new partition and read back before the store is made; firmware boot entries untouched | "on a disk shared with Windows and Linux … every other partition is byte-for-byte unchanged (SHA-256)"; "the boot partition holds exactly the signed image"; a stale fingerprint refused (`_install`) |
| Two independent guards | The range must be in computed free space *and* overlap no existing partition, checked before any write; the table is re-read after writing | Negative control: with the planner deliberately broken, the disk stayed byte-identical ("overlaps an existing partition; nothing was written") |
| Plan before acting | `disk-plan` writes nothing; `disk-create` needs the plan's table fingerprint; the Disks app always asks | "planning writes nothing", "a plan made against a different table is refused", "the Disks app asks first" |
| Hostile tables | CRCs, both copies agreeing, bounded counts and sizes, usable-area and overlap checks; any problem makes the disk read-only to NOVA | "a damaged GPT … is reported", "a hostile GPT … is refused safely", "NOVA refuses to change a disk whose table has problems" |
| App data is scoped | `store` capability; the kernel picks the namespace (cell name or `local:<title>`); keys can't escape it | "Lumen 'keep' needs the store capability", store-test "namespaces are separate" |
| Crash-safe store | Checksummed records; two superblock copies with generations; compaction writes the other half before flipping | store-test (compaction) |

### Other systems' file systems (ADR-0017)
| Control | How | Evidence |
|---|---|---|
| Read-only by construction | No write syscall and no write code exist for other systems' volumes | "read-only: every disk is byte-for-byte unchanged (SHA-256 of the whole disk, from the host)" |
| Parsers out of the kernel | NTFS/exFAT/FAT/ext/HFS+/APFS parsing runs in the `fsread` cell in ring 3 (`emit` + `volume`), one fresh process per request | Design; "corrupted file systems get an answer or a plain error, and NOVA stays healthy" |
| Capability *and* grant | `volume` only makes a program eligible; the kernel grants one partition per run. No capability → EPERM; no grant → EPERM | Attack 24 ("read a disk without the 'volume' capability"); "the reader started without a grant reads nothing" (negative control: with the grant check removed, the read succeeded) |
| Reads bounded to the grant | Offset + length overflow-checked and confined to the partition; ≤1 MiB per call; the buffer must be the program's own writable memory | `vol-probe`: reads at/across the end, wrapping offsets, kernel, unmapped and wrapping buffers all refused (negative control: without the bound, reads past the partition succeeded) |
| Hostile metadata | Checked arithmetic, bounded loops, NTFS fixups, exFAT/FAT-LFN/APFS checksums, directory-loop detection, listing budget, CPU watchdog | Host fuzzing aimed at metadata bytes (5×600 cases per test run, 50,000 during development: 0 crashes); "a disk whose folder contains itself is walked safely" (negative control: without loop detection the walk failed) |
| Correctness | Compared file by file with The Sleuth Kit and libfsapfs on images made by each OS's own tools | "every file and size NOVA lists matches the independent readers", "file contents match byte for byte" |

### Drivers and DMA (ADR-0018)
| Control | How | Evidence |
|---|---|---|
| DMA default-deny | VT-d on at boot, before storage: devices nobody drives have no context entry; no device is passed through (the kernel drives none) | "the IOMMU is on and DMA is default-deny…"; Devices app; posture summary "DMA fenced (IOMMU)" (the top-bar badge warns if it isn't) |
| A driver's device reaches only its own buffers | Per-grant IOMMU domain containing only the run's DMA pages; drivers get IOVAs, never physical addresses | "a hostile driver can't use its device's DMA engine to read a kernel secret" (negative control: IOMMU off → the secret leaks); "drivers are told I/O virtual addresses" |
| No DMA into freed memory | On driver exit: bus mastering off → domain removed → IOTLB flushed → buffers freed | "a driver that dies mid-DMA can't have its device write into freed memory" (negative control: release order off → it does) |
| Capability and grant | `device` makes a program eligible; the kernel lends one device per run; one driver per device | Attack 25 (map a device without `device`); "a driver started without a grant can't touch any device" |
| Registers are not memory | BARs mapped uncached and non-executable; unmapped before teardown, so device memory is never returned to the RAM allocator | Design; teardown order in `task::finish` |
| No disk driver in the kernel | Each disk is driven by its own driver cell (`blkdrv` virtio, `nvmedrv` NVMe, `ahcidrv` SATA, `xhcidrv` USB sticks), in its own IOMMU domain, negotiating `VIRTIO_F_ACCESS_PLATFORM` so the disk's DMA is fenced; a driver bug crashes a cell, not the kernel | "the kernel has no disk driver…"; agent `drivers`; IOMMU pass-through list empty |
| A crashed driver doesn't lose a request | Device fenced on death (release order), driver restarted, request replayed | "the disk driver crashes mid-read inside another program's file read…"; "the store keeps working through a disk-driver crash mid-write" (negative control: replay off → the read fails) |
| Drivers can't re-aim interrupts | The kernel programs MSI-X; the table and pending-bit pages are never mapped into the driver; `SYS_DEV_IRQ` needs `device` and a routed grant | Design (pages skipped in `SYS_DEV_MAP`); attack 26 (wait on interrupts without `device`) |
| USB devices are parsed in a sandbox | `xhcidrv` (ring 3, own IOMMU domain) reads every descriptor a device sends, with bounds checks; the kernel sees only fixed-size records | "the USB controller is driven by its own sandboxed cell…"; the USB driver crash test |
| Compiled WebAssembly can't touch its runtime | PKU: linear memory, value slots, native stack and context take key 1; compiled code runs with key 0 (the runtime's heap, stack, statics, host state) denied; helpers switch rights only for their duration and read their state from key-0 memory | "a compiler bug lets WebAssembly store outside its memory…: the CPU's memory keys stop it" (negative control: keys off → the runtime is overwritten); attack 27 (colour kernel memory or its own code) |
| No writable call tables in apps | The GOT is linked into the read-only segment (static link: every slot final at link time) | Linker script; `readelf` shows `.got` in the R segment |
| History can't be rewritten (ADR-0023) | The NOVA repository is append-only: commits build on the branch head and nothing deletes or moves a branch back; apps push only to the repository and branch prefix their signed manifest names, only from their own home folder; every object read is re-hashed (SHA-256, git's format) and a mismatch is refused | "it can push only to its own branches…"; "a tampered object on disk is detected and refused, never served" (negative control: checks off → served); "it is a real git repository… git fsck --strict" |
| Terminal programs (ADR-0024) | What a program prints is parsed as hostile by a bounded emulator (numbers clamped, title ≤ 96 printable characters shown only after the cell's signed title, other strings dropped, replies ≤ 1 KiB per turn and never the title); TIOCSTI and every other unlisted terminal ioctl refused; the foreground group can only be a group of the same family; input and output queues bounded (64 KiB; a writer waits for the screen); terminal sessions run in 20 ms turns, so a program that never makes a system call can't hold the desktop | "a terminal program can't type into its terminal (TIOCSTI), hand it to a stranger, get its title read back, spoof the window's name or flood it with requests…"; "a terminal program spinning for 3 s without a system call doesn't freeze the desktop" (negative control: `opt/nova/termturn=off` → the desktop freezes until the watchdog); the emulator against pyte and fuzzed |
| Network settings belong to the owner (ADR-0026) | DHCP or a static address, kept under `nova:net` on the store (no app reaches it); changed only in NOVA's Terminal or by an agent with *control* (`net-set`, audited); parsed as hostile text by the kernel (shape) and the network service (a usable host address, router on its network, no loopback/multicast/reserved); applied first and saved only if accepted | "malformed or impossible settings are refused and change nothing" (8 cases); negative control: a static address on the wrong network is applied and nothing is reachable (`_netconfig`) |
| Owner secrets for apps (ADR-0025) | A Linux cell's signed manifest may declare one secret (`secret = "NAME"`, an uppercase variable the system never sets). NOVA asks for it in its own prompt inside the window, drawn by the kernel before the program starts, masked; it is kept on the store under `nova:secret` (no cell name can contain `:`, so no app's store or files reach it) and given only to that cell, only as that variable, at each start. Never in `windows`, the log or the audit trail: typed text (`term-send`, `type`) is audited as its length. `forget-secret <app>` takes it back. | "NOVA asks for the key in its own prompt before Claude Code starts…", "the key never reaches the log or the audit trail", "another cell does not get claude-test's key", "`forget-secret` … the app asks again" (`_claude`, when Claude Code is downloaded) |
| File pages keep their contents | `madvise(MADV_DONTNEED)` zeroes only anonymous memory; pages that came from a signed file (program, loader, libraries, file mappings) keep their contents, as Linux reloads them | Claude Code (Bun) runs: it drops pages of its own embedded JavaScript this way (ADR-0025) |
| Processes run only signed code (ADR-0022) | `fork`/`execve` need the `processes` capability; `execve` resolves only to the cell's own signed files or the runtime cell's tools (BusyBox), never to files the app wrote (in `/home` or `/tmp`), other cells or relative paths, and paths are normalised before the check; forked processes share frames read-only with a per-frame user count; a family holds at most 16 processes and ends with its cell's program; forked children map parent pages read-only (copy on write) and never free frames they don't own | "a program may run only signed programs…" (6 refusals, fork bomb stopped, 0 frames leaked); `lxhostile` without the capability: "start a process" refused |
| The network is sandboxed (ADR-0022) | The virtio-net driver and the TCP/IP stack (smoltcp) run together in one ring-3 cell (`netdrv`); the card writes only into that cell's frame buffers (IOMMU, `ACCESS_PLATFORM`); the kernel parses no packet and sees only open/send/recv/close through the mailbox; no app can use the network yet | "the network card has a sandboxed service cell…"; "a hostile server sending garbage is just bytes to the network cell"; "if the network service crashes, NOVA fences the card, restarts the service…" |
| The display driver is sandboxed | `gpudrv` reaches only its own surface and queue pages (IOMMU); the kernel writes pixels into pages it verified are the driver's; on the driver's death the surface is forgotten before the pages are reused | "the desktop is shown through a sandboxed GPU driver…"; "the GPU driver crashes: the desktop keeps working…" (negative control: restart off → the GPU screen freezes) |
| Linux programs are cells too | Linux system calls are answered inside NOVA's rules: files only from the program's own signed cell and the signed Linux runtime (read-only); code only from signed files, and a page once writable can never execute again; exec/fork only with `processes` (see below); sockets only for apps whose signed manifest names hosts (`net = "host:port ..."`): IPv4 TCP clients only, `connect` checked against the list, names answered only from a generated `/etc/hosts` holding the allowed names at stand-in addresses (no UDP, so no name server of their own); NOVA's native calls unreachable; TLS base checked and per process (and restored after a driver runs nested inside its call); a writable `/home` only with `store`, in a kernel-chosen namespace per cell, no `.`/`..`; threads only within the program (clone without `CLONE_VM|CLONE_THREAD` refused), at most 64, TLS bases and futex addresses checked as user addresses; a deadlocked program is ended, not left hanging; anonymous memory is demand-paged within a 768 MiB quota and never executable, and `PROT_NONE` memory is kernel-only until it is allowed again; signals reach only the program's own threads, and a returning signal frame is checked (user addresses only, no IOPL or other system flags, reserved MXCSR bits cleared, SIGKILL/SIGSTOP never blocked); a run's CPU budget is 2 s unless the signed manifest asks for more (`cpu_ms`, capped at 60 s); the CA roots shipped for TLS are only the public Mozilla list (checked) | "a Linux program can't make code, leave its own files, write without the store permission, start programs, open sockets or aim TLS at the kernel" (17 attempts, including fork-by-clone, a kernel TLS base, a kernel futex and a thread bomb); "two threads that deadlock are recognised and the program is ended"; "a Linux program can reserve 8 GiB of address space and pays only for what it touches…; touching memory it gave up stops it"; "NOVA's CA list holds only the public Mozilla roots"; "Node.js runs with --jitless: it makes no machine code"; "a forged signal frame can't grant I/O privilege"; "a Linux app reaches only the hosts and ports its signed manifest names…" (negative control: allow-lists off → the same app reaches a port it was never granted); "it can't climb out of its folder"; "each app's folder is its own" |
| Sound is a capability | Apps play only with `sound` (`SYS_SOUND`); recording will need a separate `microphone` capability. `hdadrv` reaches only its own sound ring (IOMMU) | Attack 28 (play without `sound`); "the sound card has its own sandboxed driver…" |
| Unknown GPUs can't DMA | NVIDIA/AMD cards without a driver stay in the default-deny IOMMU state; only the firmware framebuffer is used | Design (device graph shows them as blocked); untestable under QEMU: VFIO/real hardware (H6) |
| A USB stick is hostile input | Its descriptors and SCSI replies are parsed in `xhcidrv`; its partition table by the kernel's hostile GPT/MBR reader; its file systems only in `fsread`; NOVA never writes to it or mounts its store from it | "files read from the stick … match"; "unplug the stick in the middle of a read: the read fails cleanly" |
| Keystroke injection (BadUSB) | A new keyboard's keystrokes are held until it types a random code shown on screen; trust lasts only while it stays plugged in | "keystroke injection blocked…" (negative control: gate off → the injected command runs); "plugged back in, it must be confirmed again" |
| Blocked DMA is visible | Fault-recording registers read and reported in plain words (agent `iommu`, Devices app) | The attack test checks the recorded event |

### File formats (ADR-0019)
| Control | How | Evidence |
|---|---|---|
| Decoders hold nothing | PNG, JPEG, GIF, PDF, RTF, ZIP, XML, Office, text and CSV decoding runs in the `fview` cell with only `emit`; the file is mapped read-only; one bounded answer comes back | "the viewer holds one capability: hand back its result" |
| Bombs and loops are bounded in the format code | Output limits in inflate, pixel limits checked from the header before decoding (PNG, JPEG, GIF), ZIP member size and ratio caps, no DTD or custom-entity expansion, token and operator limits, PDF object-load recursion and reference-chain limits | "hostile files (1 GiB zip bomb, 256 MiB PNG bomb, 14 GB 'pictures', entity bomb, self-referencing PDF) are refused or shown safely" |
| Checksums verified | PNG chunk CRCs, zlib Adler-32, ZIP member CRC-32 | PngSuite corrupt files refused |
| Robustness | Host fuzzing, including corruption repackaged with valid checksums so it reaches the XML and pixel code; crashing inputs kept in `tests/formats/regress/` | "corrupted files never crash or hang a decoder"; about 100,000 cases during development; the 3 bugs found are fixed and their files are re-tested |
| Correctness | Compared with pypng, Pillow (libjpeg-turbo), poppler's pdftotext, python-docx, python-pptx, LibreOffice and Python's codecs/csv; NOVA's output equals the host build's byte for byte (347 files) | the "pictures / photos / Office / PDF / text" checks and "inside NOVA, every file is shown exactly as …" |

### The web (Darwood, ADR-0028)
| Control | How | Evidence |
|---|---|---|
| The kernel never reads web content | HTTP, gzip, character sets, HTML and CSS are read only in `darwood-engine` (ring 3, only `emit`); the kernel reads the engine's bounded line format, itself parsed as hostile (counts bounded, link ids checked, every address re-parsed) | Boot self-test (`web` stage: known page, 15 hostile lines, 17 address tricks); "Darwood's engine on the host…"; "fuzzing the engine: 0 panics" |
| The fetcher can reach one site | `darwood-net` has no capabilities and no fixed hosts (`net = "web"`); the kernel grants each run exactly the URL's host and port; only a cell whose signed manifest says `net = "web"` can be given a grant | "the per-run grant holds: a fetcher granted one port can't reach another" (negative control: allow-lists off → it reaches it); "a cell without `net = \"web\"` can't be given a per-run grant" |
| Web pages can't reach the local network | Public-only connections, checked by the network service on the address a name resolves to (private, loopback, link-local, 100.64/10, multicast, reserved refused); pictures, links, forms and redirects from a public page are public-only; a blocked page has an owner-only "Open anyway" | ATTACK checks: a public page's private picture (the server never sees the request), link and redirect are blocked (negative control: check off → the picture is fetched) |
| Certificates are checked | TLS 1.2+ with OpenSSL; host name verified; only the public roots shipped in the runtime cell; the test CA is trusted only by `darwood-net-test`, chosen only by the machine's configuration | "the release fetcher trusts public roots only: the test CA's certificate is refused" |
| No scripts, no tracking | No JavaScript engine; `javascript:`/`data:`/other schemes are never followed; no cookies or site storage are kept or sent | "no scripts run…"; "requests carry Darwood's name and no cookies" |
| Bounded | 6 MB per response, 8 MB session output, 45 s per fetch, 8 redirects, 24 pictures per page, 20,000 links, 60,000 text runs | "a page over the fetcher's 6 MB limit is refused"; "a redirect loop stops after 8" |

### Lumen and local apps (ADR-0015)
| Control | How | Evidence |
|---|---|---|
| Least privilege checked at compile time | Using an undeclared capability, or declaring one never used, is a compile error; built-in manifests are generated from the source | "capabilities are checked by the compiler" |
| The compiler is sandboxed | `lumenc` runs in ring 3 with only `emit`; source is mapped read-only; it has its own 1 MiB stack and a nesting limit | "the compiler holds only 'emit'", "hostile source is refused with an error, never a crash" |
| Only the compiler can hand back results | `SYS_EMIT` needs the `emit` capability; output is bounded (1 MiB, once) and parsed defensively | Attack 23 ("hand back forged compiler output") |
| Local apps hold exactly what they declare | Capabilities = declared ∩ {log, clock, random, notify, window}; never `emit` | "an app written here is marked LOCAL and gets exactly the capabilities it declares" |
| Provenance is visible | NOVA draws LOCAL (unsigned, made here) or APP (signed) in the title bar; the app can't change it | Same check (`badge`) |

### Intent bar (ADR-0013)
| Control | How | Evidence |
|---|---|---|
| Resolving is side-effect free | `intent::resolve` only reads state and returns results; `intent` on the agent port needs only *observe* | Design; `intent` in `COMMAND_TABLE` |
| Acting needs *control* and never guesses | `do <phrase>` (*control*, audited) runs only an explicit action; answers and the "run in Terminal" fallback are excluded | "a bare calculation is never acted on" |
| Bounded parsing | 80 characters, 64 tokens, nesting depth 24; control characters dropped; malformed expressions refused, not evaluated | Boot self-test (37 cases incl. hostile input); "hostile input is answered safely" |
| Honest answers | Division by zero is "undefined", overflow is "too large to show", the network answer says there is none | Self-test and acceptance checks |

### Control plane (agent port)
| Control | How | Evidence |
|---|---|---|
| Per-boot secret | 256-bit key generated by the host for each boot, delivered via QEMU fw_cfg; never on the ISO or disk image | Boot stage `agent` |
| Default deny | Only `help`, `ping`, `hello` without authentication; no key provisioned ⇒ everything else locked | "unauthenticated command refused", "without a provisioned key the control plane stays locked" |
| Authenticated requests | HMAC-SHA-512 over context, fresh 256-bit nonce, sequence number, claimed capabilities and exact command (length-prefixed); constant-time comparison | "forged MAC refused" |
| Replay protection | Strictly increasing sequence per nonce; new `hello` invalidates old requests | "replayed request refused", "request bound to a stale nonce refused" |
| Least privilege | Each command needs one capability (observe, control, power, debug); requests claim only what they need (the harness does this automatically) | "command outside granted capability refused" |
| Brute-force resistance | A bad MAC burns the nonce; 3 consecutive failures ⇒ lockout doubling from 1 s (max 256 s) | "lockout after 3 failures", "access restored after lockout expires" |
| Audit | Every privileged request, granted or denied, recorded before it runs (so even a halting command is logged) | "audit log recorded every attack" |
| Visibility | Amber AGENT indicator showing the active capabilities; a notification when an agent connects | "agent activity visible on screen" |
| Input limits | 4 KiB request cap, UTF-8 required, on-screen text stripped of control characters | "overlong request rejected" |

### Randomness and cryptography
| Control | How | Evidence |
|---|---|---|
| CSPRNG | HMAC_DRBG (SHA-512, SP 800-90A) seeded from RDSEED, RDRAND and TSC jitter; stuck hardware sources rejected; reseeded on every agent `hello` | "RNG seeded from hardware entropy"; random self-test |
| Known-answer tests | SHA-512 (FIPS 180-4) and HMAC-SHA-512 (RFC 4231 #1, #2) at every boot | `crypto` stage |

## Known gaps (honest list)

- **Darwood shows what a page says, in NOVA's own layout**: no scripts and almost no CSS, so a page can't hide content from the owner with tricks Darwood doesn't run, but it can still mislead with words and pictures (phishing). The address bar is always NOVA's, and "https" appears only for verified connections. Names that resolve to private addresses are refused only after resolution, in `netdrv`; IPv6 is not supported yet, so there is no IPv6 path around the check.

- **App secrets are stored unencrypted** on the NOVA store (as is everything on it until store encryption): someone with the disk can read an app's API key. The prompt is drawn by NOVA before the program runs, but once a program runs it can draw a look-alike prompt in its own terminal; the real one never appears after the program has started.

- **Speculative execution.** The kernel half is mapped (supervisor-only) in every app's address space, with no KPTI. On CPUs vulnerable to Meltdown, an app could read kernel memory speculatively. Spectre-class mitigations (retpolines, IBRS/IBPB, return-stack stuffing) are not implemented. *Planned: KPTI-style split tables and mitigations before running on physical hardware.*
- **Agent responses are not authenticated.** Requests are; replies are not. Anyone who can intercept the socket could forge replies to the host. *Planned with the network transport (Milestone 4): an authenticated encrypted channel.*
- **Development signing key.** Stored unencrypted (0600) on the developer's machine. Release builds need an offline key and a key-rotation scheme (kernel-embedded key list with revocation).
- **No secure or measured boot chain.** The firmware and Limine are trusted implicitly; there is no TPM measurement of the kernel.
- **No preemptive scheduling.** Apps are event-driven and run to completion per event; a busy app blocks the desktop for up to its 2 s watchdog budget (interrupts still flow). A preemptive scheduler is Milestone 3.
- **Apps can still lie inside their own window.** NOVA guarantees the chrome (title, badge, system bar) cannot be faked, not that an app's own text is truthful. The system rule is that NOVA never asks for passwords or secrets inside an app window.
- **System apps run in the kernel.** Terminal, Monitor, Security Center, Files, Settings and About are trusted kernel code; only third-party-style apps (Calculator, Notes) run in ring 3. Moving system apps out of the kernel follows the scheduler.
- **Log flooding.** An app with `log` can fill the kernel log ring within its budget. *Planned: per-task rate limits.*
- **No KASLR.** The kernel is static at −2 GiB. User stacks are randomised; user code is not (static ELF).
- **SMEP/SMAP depend on the CPU.** On CPUs without them NOVA still runs, reports them off and does not claim them.
- **The NOVA store is not encrypted or authenticated.** Its checksums catch corruption, not tampering by someone with the disk (another OS on the same machine, for example). *Planned: encryption at rest with a key from a passphrase or a TPM.*
- **The disk driver runs in the kernel and devices can DMA without an IOMMU.** *Planned: driver cells with IOMMU isolation (ARCHITECTURE §1).*
- **Firmware and the boot loader read every disk before NOVA does.** UEFI firmware may repair a GPT on its own, and a hostile GPT with a huge entry count can stall the boot loader's disk scan.
- **A driver is trusted for its own device's data.** A compromised disk driver can lie about that disk's contents (as any driver can); it can't touch memory, other devices or the kernel.
- **Without an IOMMU, DMA isn't fenced.** NOVA says so (posture, Devices app, badge) and drivers are then told physical addresses.
- **The keyboard gate is not a defence against a device that can see the screen** (a person typing for an attacker, or a camera-equipped implant), nor against a *mouse* that clicks things; pointer devices are accepted at once.
- **Memory keys are data protection, not code protection.** Compiled code could switch rights itself with WRPKRU; that is acceptable only because the code is NOVA's compiler's own output, sealed W^X. On CPUs without PKU, compiled WebAssembly relies on the compiler's bounds checks alone (NOVA says so: agent `cpu`).
- **No interrupt remapping yet.** Drivers can't reach the MSI-X table, but a *device* (or a driver that programs its device to DMA to the interrupt address range) could still send arbitrary interrupt messages. VT-d interrupt remapping is next.
- **Encrypted PDFs are refused**, not decrypted (it would need RC4/AES/MD5 implementations of our own; ADR-0006).
- **Journals are not replayed.** A volume another OS didn't unmount cleanly is read as it is on disk; the newest changes may be missing (never corrupted by NOVA, which doesn't write).
- **The Wasm compiler adds `unsafe` code to the runtime.** It is contained by the process boundary and capabilities, and checked by differential tests, but not fuzzed. *Planned: fuzz compiled vs interpreted execution on the host.*
- **The Wasm interpreter is not fuzzed yet.** It is checked by a malformed-module suite, attack programs and differential tests against wasmtime, but not by coverage-guided fuzzing. The ring-3 process boundary limits the damage of any bug it has. *Planned: fuzz `engine.rs` on the host (it builds there unchanged).*
- **Wasm value types are not fully validated.** The loader checks structure, indices and stack heights but not every operand's type, so an ill-typed module is not rejected at load. Execution stays memory-safe (all values are 64-bit slots, every access is checked), but such a module may compute garbage instead of being refused. *Planned: full type validation.*
