# Known limitations

An honest list of what NOVA does **not** do yet. Security gaps are detailed in [SECURITY.md](SECURITY.md#known-gaps-honest-list).

## Darwood, the web browser (ADR-0028)
- No JavaScript, no cookies or site storage (so no sign-ins), no downloads, no video or audio; frames are shown as links.
- Almost no CSS: pages are shown in NOVA's reading layout (headings, paragraphs, lists, tables as rows, pictures, forms). No colours, columns or positioning from the page; pictures always sit on lines of their own; no SVG.
- One fetch at a time, HTTP/1.1 without keep-alive or a cache; IPv4 only; 6 MB per page, 24 pictures per page (up to 1 MB each).
- Characters the fonts lack (CJK, emoji) show as boxes. No find-in-page, no text selection, no mouse-wheel scrolling (keys and the scroll bar).

## Installing (ADR-0027)
- One installed build, no versions or rollback yet (step 7). No UEFI boot entry is written (a disk of its own boots through the fallback path); UEFI only.
- A NOVA started from its disk can't install again (it carries no installer image); the image holds the standard cells, not Claude Code.

## Claude Code (ADR-0025)
- Claude Code is downloaded on the build machine (`make claude-code`) and included only in that machine's `nova-claude.iso`; it is never committed or published.
- Slow under emulation (TCG) with its JIT off: minutes to start and seconds per screen; usable on KVM.
- Its sandbox is NOVA's cell; Claude Code's own sandboxing (bubblewrap) isn't there. No git yet (step 5), no inotify (it polls).
- In an app's private folder, modification times last until NOVA restarts, and `link` makes a copy.
- To change the API key: `forget-secret claude` in NOVA's Terminal, then open Claude Code again.

## The NOVA repository (ADR-0023)
- Commits record a folder of an app's home folder; files up to 4 MiB each, 2,000 per commit, no file modes other than ordinary files (no executables, symlinks or submodules), no merges (each branch is a single line of history).
- Nothing prunes history; nothing deletes a branch (by design: that would need the owner, and there is no owner command for it yet).
- Real git doesn't run inside NOVA yet (it needs processes); the repository can be exported to git, not yet imported from it.

## Network (ADR-0022)
- Only virtio network cards (QEMU, cloud VMs); no Intel/Realtek/Wi-Fi drivers yet. IPv4 only; one card.
- Network settings (ADR-0026): DHCP or one static address, router and name server, typed in NOVA's Terminal (`network static …`); no settings panel with fields yet, one name server.
- Only Linux apps use the network, and only to the hosts and ports their manifest names (`net = "host:port ..."`). Native and WebAssembly apps have no network API yet.
- TLS runs inside the Linux apps that need it (OpenSSL in the runtime cell; Darwood's fetcher, Claude Code); the kernel's `net-fetch` is plain HTTP/1.0 for tests.
- Connections don't survive a restart of the network service (they report "lost").

## Platform
- Single CPU core; no SMP.
- Device interrupts still go through the legacy 8259 PIC (no I/O APIC yet). The timer is the Local APIC (or PIT one-shot as a fallback), tickless (ADR-0011).
- Keyboards and mice: PS/2 and USB HID boot protocol (US layout). No report-descriptor HID (gaming devices, tablets, touchscreens), no USB hubs. USB sticks: bulk-only transport with 512-byte sectors, one request at a time, read and browsed (NOVA's store stays on internal disks); no UAS.
- Only 32-bpp linear framebuffers are supported. Fonts are fixed-size atlases designed for ~800 px tall displays.
- Tested only in QEMU (q35 + OVMF, TCG). Untested on physical hardware and under KVM.

## Kernel
- Apps are event-driven and run to completion per event, with a 2 s watchdog per activation. There is no preemptive scheduler, no threads and no IPC yet (Milestone 3). Up to 16 processes.
- The system apps (Terminal, Monitor, Security Center, Files, Settings, About) are kernel code, not ring-3 processes.
- Storage: only virtio-blk 1.0 disks (QEMU `disable-legacy=on`, driven by the `blkdrv` cell); NVMe SSDs (`nvmedrv`, namespace 1), SATA disks (`ahcidrv`, the first disk on an Intel ICH9-compatible AHCI controller) and USB sticks (`xhcidrv`); one outstanding request per disk (NOVA reports such controllers). MBR disks are read but not changed. One NOVA store is in use at a time. Compaction holds the live data in RAM. The store is not encrypted. A hostile GPT with a huge entry count can stall the boot loader (Limine), which scans every disk before NOVA starts.
- Native apps get memory only through `SYS_MAP` (64 MiB quota per app); there is no demand paging, so mapped memory is committed immediately.
- The intent bar understands phrases by rules (verbs and keywords), in English only. It has no general language understanding yet (Milestone 6), no clipboard (answers chain inside the bar but can't be pasted elsewhere), and time answers use the clock's fixed offset (no time-zone database).
- Lumen (docs/LUMEN.md) is version 1: no floats, lists, records or timers; text kept in `state` is never reclaimed (448 KiB per app); local apps live only in memory (8 kept) and are unsigned.
- The described-UI widget set is small (title, text, display, field, area, buttons, status). No custom drawing, lists, images or scrolling regions for apps yet.
- Nothing persists: notes, settings and windows are lost at power-off.
- Damage tracking covers window content, the bar, toasts and the palette. Layout changes, such as opening, closing or resizing a window, still recompose the screen (~10–38 ms under TCG). There is no SIMD fill or blend path yet.
- WebAssembly is compiled by a baseline compiler (ADR-0014): no register allocation, no inlining; division, float comparisons and conversions go through shared helper code. The interpreter remains available (`engine = "interpreter"`). One-shot programs must still finish within the 2 s watchdog. No SIMD, threads, exception handling, imported memories/tables/globals, or full value-type validation. WASI is a preview1 subset with no filesystem (no preopens), no sockets and empty stdin.
- One runtime process per Wasm app; Wasm cells cannot call each other yet.
- The Wasm toolchain (Rust std for WASI) needs manual setup where rustup cannot download targets; prebuilt modules are kept in `wasm-apps/prebuilt/`.
- Bootloader-reclaimable memory is not reclaimed. The heap is a fixed 32 MiB region; allocation failure panics.
- Theme switching re-renders the wallpaper (~95 ms under TCG); interrupts stay on.
- TSC-deadline timer mode is untested (QEMU TCG lacks it); APIC one-shot is what has been measured.
- No per-task FPU/SIMD context switching: only one task exists at a time, and SIMD state is scrubbed on every entry to user mode.

## Security
See [SECURITY.md](SECURITY.md). In short: no Meltdown/Spectre mitigations (KPTI etc.), agent responses are not authenticated, the development signing key is unencrypted on the developer's machine, there is no secure or measured boot chain, no KASLR, and no per-app log rate limit.

## Persistence and disks
- NOVA's own data lives in the NOVA store (ADR-0016); without a NOVA partition, state is lost at power-off.
- Only virtio disks are driven; NVMe and SATA controllers are detected and reported but not driven yet.

## Linux programs (ADR-0021)
- x86-64 binaries, static or dynamically linked against glibc (the runtime cell carries ld.so, libc, libm, libdl, libpthread, libgcc_s, OpenSSL's libssl and libcrypto, and the Mozilla CA roots; programs needing other libraries, e.g. libgmp or libstdc++, can't start yet). Node.js only with `--jitless` (no machine code is ever made at run time), and only on the big image (`build/nova-big.iso`). Processes need the `processes` capability and run only the cell's own programs and the runtime's tools (BusyBox's commands); `vfork`/`posix_spawn` make the parent wait until the child execs (as on Linux); `/tmp` is in memory (64 MiB) and private to each cell's run; no file permissions, owners, links or timestamps anywhere; sockets, eventfds, epoll sets and writable home files aren't inherited by children or duplicable; process groups and sessions exist but stopped jobs don't (^Z is swallowed, SIGTSTP/SIGTTIN/SIGTTOU are ignored); pipes are inside one cell's family; signals reach only the program's own threads, and a fault (SIGSEGV, SIGFPE) still ends the program rather than running a handler; no real-time signal queueing (one pending instance per signal); the kernel's system-call stack is small, so deep kernel paths beneath a nested driver call must stay lean (an overflow resets the machine rather than ending one program); `poll`/`select` with a socket among other descriptors waits on the sockets only; `epoll` is level-triggered (edge-triggered is reported as level). Threads share one CPU (10 ms time slices; 64 per program; no real parallelism until SMP); sockets are IPv4 TCP clients only, to the hosts the manifest names (no listening, UDP, IPv6, `epoll`, `select` or `MSG_PEEK` yet; a blocking socket call gives up after 60 s with EAGAIN; while one thread waits on the network, the program's other threads wait too); files are the program's own cell (read-only), `/dev/null`, `/dev/urandom` and, with `store`, a private writable `/home` (files up to 4 MiB, kept in memory while open and written on close/fsync/exit, so a crash loses unsaved writes; no file locks, permissions, links or timestamps; `rename` copies); stdin is empty unless the program runs in a terminal window (`terminal = "yes"`, ADR-0024). Terminals: no pseudo-terminals for programs (`openpty`, `tmux`, `script`), no mouse reporting, wide (CJK, emoji) characters take one cell, no italic font, no clipboard or paste from the desktop, a terminal on a space that isn't shown gets no turns until it is, no locale files (BusyBox's line editor shows non-ASCII input as `?`). Futex operations other than wait/wake/requeue (e.g. priority-inheritance locks, `WAKE_OP`) return ENOSYS. Unsupported calls return ENOSYS and are listed in `run`'s message. No Windows programs yet (Wine needs step L2).

## Sound and vendor GPUs (ADR-0020)
- Sound: output only (no recording yet), one stream, 48 kHz/16-bit/stereo, clips up to ~5 s (no streaming or mixing between apps yet), the first codec and its first converter. Tested with QEMU's HD Audio codec only.
- NVIDIA and AMD cards: firmware framebuffer only (no acceleration, mode changes or second monitors); their HDMI audio is bound by class but untested on real cards.

## Display (ADR-0018 H5)
- The GPU output is a virtio GPU in 2D (one scanout, the boot resolution); the firmware framebuffer is still drawn as the fallback. No 3D, no mode setting, no real-GPU drivers (H6).

## Processor features (ADR-0018 H4)
- Memory protection keys are used only around compiled WebAssembly. Under QEMU TCG each key switch flushes the emulated TLB; with pure helpers the measured cost is ~5% on `bench.wasm`, but programs that call the host very often pay more. Hardware numbers come with H6.
- The compiler doesn't yet use BMI/LZCNT/POPCNT/AVX2; no hardware SHA or AES in use; no CET shadow stacks.

## Drivers and devices (ADR-0018)
- Driver cells: `edudrv` (QEMU's teaching device), `blkdrv` (virtio disks), `nvmedrv` (NVMe), `ahcidrv` (SATA), `xhcidrv` (USB). Network drivers come in iteration 16. Only QEMU's devices are tested so far; real machines are H6.
- Disk drivers handle one request at a time per disk (no queue depth); requests are copied once through the driver's pages.
- Interrupts: MSI-X only (edu, which has plain MSI, still polls); one CPU; no interrupt remapping.
- A crashed driver is restarted at most 3 times per request; a driver that keeps crashing leaves its disk unavailable.
- Only the first VT-d unit is used; there's no interrupt remapping, no AMD-Vi (AMD IOMMU), and no ATS.

## Other systems' file systems (ADR-0017)
- Read-only, deliberately. NOVA never writes to NTFS, exFAT, FAT, ext, HFS+ or APFS.
- Not yet read: NTFS attribute lists (very fragmented files or folders with thousands of entries can fail with a plain message), NTFS compression and EFS, macOS transparent compression (HFS+/APFS), encrypted APFS, BitLocker, LUKS, MBR extended/logical partitions, APFS volumes other than the first in a container, HFS+ hard links (shown as the link file).
- Journals are not replayed: a volume that wasn't cleanly unmounted is read as-is.
- Each request runs a fresh reader process (about 10–20 ms under TCG); metadata isn't cached between requests.
- The UI fonts cover Latin, Greek and Cyrillic. Chinese, Japanese, Korean and emoji are read correctly but drawn as boxes (□) until a fallback font ships.
- Files over 8 MB can't be previewed yet (the viewer receives the file in one piece).

## File formats (ADR-0019)
- Shown:
  - text (UTF-8, UTF-16, Windows-1252), CSV/TSV and RTF;
  - PNG, JPEG (baseline and progressive, EXIF orientation applied) and GIF (first frame);
  - PDF text;
  - the text and tables of Word, Excel (with number formats), PowerPoint and OpenDocument files.
- Not yet:
  - pictures: WebP, HEIC, TIFF, BMP, SVG;
  - layout, fonts and pictures inside documents (text and tables only);
  - spreadsheets: OpenDocument spreadsheets as tables (shown as text); formulas show their last saved value;
  - PDF: encrypted PDFs (refused); text in Type 3 glyph-name fonts without ToUnicode; CFF glyph-id fonts without ToUnicode;
  - RTF: code pages other than Windows-1252 for `\'hh` bytes (`\uN` Unicode is fine);
  - Excel's locale-dependent built-in date formats are shown as ISO dates (2026-11-10).
- PDF text comes out in the order it was drawn. Multi-column layouts aren't reflowed into columns as poppler does.
- Limits:
  - pictures: 8 megapixels for PNG and GIF; JPEG 32 MP baseline and 12 MP progressive;
  - previews: about 400–512 pixels across;
  - speed: under TCG a 3 MP photo takes about 0.7 s; one much larger than 8 MP can exceed the viewer's 2 s CPU budget and is stopped (KVM is roughly 20× faster).
- HFS+ names are shown as stored (decomposed Unicode); lookups don't normalise, so a typed path must match exactly or ASCII-case-insensitively.
