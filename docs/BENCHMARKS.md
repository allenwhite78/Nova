# Benchmarks

Rule: **no performance claim without a measurement in this file.**

## Milestone 1 baseline — 9 Nov 2026

Environment: QEMU 8.2.2, q35, 512 MiB, OVMF, **TCG (software emulation, no KVM)** on a 2-vCPU cloud host. Under TCG everything runs many times slower than on hardware or KVM, so treat these numbers as a baseline for trend tracking, not as absolutes.

| Metric | Result | How measured |
|---|---|---|
| Kernel entry → ready (graphical) | **130–132 ms** (3 runs) | TSC timestamps in kernel; `nova.py boot` |
| Kernel entry → all subsystems up (before first frame) | **~27 ms** | boot trace (`trace` command) |
| …of which TSC calibration window | 10 ms | fixed PIT one-shot |
| Full-screen software render (1280×800) | **93–98 ms** | `theme toggle` → `render_us` |
| Power-on → ready, wall clock | **4.0–4.3 s** | host clock, QEMU spawn → ready line (dominated by OVMF firmware) |
| Stripped kernel image | **141 KiB** (including ~39 KiB of fonts) | `strip` + `ls` |
| Bootable ISO | 5.4 MiB (almost all bootloader for 2 firmware types) | `du` |
| Kernel heap in use at idle | **7.8 MiB**, of which 7.8 MiB are the two 1280×800 frame buffers | `mem` |
| Physical memory free at idle | 434 of 466 MiB usable | `mem` |
| Host CPU while NOVA idles | ~8 % of one host core under TCG | `/proc/<qemu>/stat` over 10 s |

### What this tells us
1. Kernel bring-up is cheap: **under 20 ms excluding calibration**. The first frame dominates the time to ready.
2. The software renderer is the bottleneck: a full repaint costs ~95 ms under TCG. Fixes, in order: render the sky once at reduced resolution and upscale, use SSE2 or AVX in a dedicated render path (the kernel is built without SIMD), and later use GPU compositing.
3. Idle cost comes from the 1 kHz periodic tick. A tickless timer (APIC one-shot / TSC deadline) is planned for Milestone 3.

## Security iterations 1–3 — 10 Nov 2026

Same environment (QEMU 8.2.2, q35, 512 MiB, OVMF, **TCG**, shared 2-vCPU cloud host, so expect noise).

| Metric | Milestone 1 | Now | Note |
|---|---|---|---|
| Kernel entry → ready | 130–132 ms | **180–285 ms** (3 runs; host noise) | first full render still dominates |
| Kernel entry → all subsystems up | ~27 ms | **~84 ms** | see stage costs below |
| Full-screen render (1280×800) | 93–98 ms | 98 ms | unchanged; WC framebuffer has no effect under TCG |
| `hello` app: load, run in ring 3, 6 syscalls, teardown | — | **3.3–5.2 ms** | includes ELF load, page-table build and 32 frame frees |
| Stripped kernel | 141 KiB | **390 KiB** | Ed25519/SHA-512 (~200 KiB of tables and code), task and agent code |
| Signed cells (system, hello, hostile) | 0.8 KiB unsigned | 0.8 + 15.5 + 9.8 KiB | 76-byte signature trailer each |
| Heap in use at idle | 7.8 MiB | 7.8 MiB | still the two frame buffers |

### What security costs at boot (one representative boot)
| Stage | Cost | Why |
|---|---|---|
| paging | 5.1 ms | building NOVA's own page tables (272 table frames) and the W^X audit walk |
| crypto | 4.5 ms | known-answer tests and DRBG seeding (4096 jitter samples) |
| **cells** | **39 ms** | 3 signature verifications + 7-case tamper test ≈ 10 Ed25519 verifies at ~4–6 ms each **under TCG** (sub-millisecond on hardware) |
| hardening | 2.9 ms | 16 live protection probes |
| user | 9.8 ms | loader self-test + running `hello` end to end |

Total security overhead at boot: ~60 ms under TCG, almost all of it signature verification in emulation. Options if it matters later: verify cells in parallel once SMP lands, or keep only one tamper case at boot.

## Desktop and apps (iterations 4–6) — 10 Nov 2026

Same environment (QEMU 8.2.2, q35, 512 MiB, OVMF, **TCG**, shared cloud host).

| Metric | Result | How measured |
|---|---|---|
| Kernel entry → desktop ready | **~380 ms** (one run; earlier runs 220–280 ms with fewer cells) | boot log |
| Full frame compose + present (1280×800, 2–3 windows) | **~10–16 ms** typical, 76 ms worst (first boot frame, with the About sky) | `windows` → `compose_us`, `compose_us_max` |
| Calculator button press, host → app → re-render → reply | **~28 ms** median of 10 | `press` round trip from the host (includes 3 serial exchanges) |
| Idle CPU with System Monitor open | ~3–4 % | System Monitor (halted vs. total TSC time) |
| Kernel heap in use with 3 windows | 11 MiB of 32 MiB | `mem` |
| Stripped kernel | 626 KiB | `strip` (+ desktop, fonts at 4 more sizes, system apps) |
| Signed app cells | calculator 25 KiB · notes 21 KiB · rogue 15 KiB · hello 16 KiB · hostile 10 KiB | `ls` |

Boot time grew mainly from verifying 6 signed cells (~5 ms each under TCG) and drawing the first desktop frame, including the About window's rendered sky.

## Efficiency and speed (iteration 7) — 10 Nov 2026

Same environment (QEMU 8.2.2, q35, 512 MiB, OVMF, **TCG**, shared cloud host). The before and after figures come from the same build, using the periodic timer mode versus tickless.

| Metric | Before | After | How measured |
|---|---|---|---|
| Timer interrupts at idle | 994 /s (1 kHz PIT) | **0.2 /s** (APIC one-shot, PIT stopped) | agent `power` → `wakeups`, over 10 s |
| Host CPU used by the idle VM | 10.03 % of a core | **0.03 %** | host `/proc/<qemu>/stat` utime+stime over 10 s |
| Terminal keystroke (draw + present) | 7–12 ms (full frame) | **~1 ms** (input line only) | `power` → `frames.last_window_update.us` |
| Calculator digit press | 5.6 ms, full screen | **~0.7–1.3 ms**, 91,504 px (display only, ~10 % of the window) | same |
| Calculator `=` (display + status change) | full screen | **~1.9 ms**, 2 rectangles, 130,032 px (645,344 px as a single bounding box) | same |
| Full frame (1280×800) | 10–38 ms | unchanged; now rare (layout changes and theme switches only) | `frames.full_max_us` |

Notes: TSC-deadline mode is not offered by QEMU TCG, so NOVA used APIC one-shot (calibrated at 7.8 MHz). Under KVM or on hardware we expect TSC-deadline mode; that remains unmeasured.

## WebAssembly (iteration 8) — 10 Nov 2026

The NOVA numbers come from the same QEMU TCG environment as above. The "host" numbers are NOVA's engine built natively (`tools/wasmcheck`) on the same cloud host, as a reference for interpreter speed without emulation.

| Program | Wasm instructions | Host (native) | NOVA under TCG, `run` round trip | Memory on NOVA |
|---|---|---|---|---|
| `rustdemo` (std Rust: collections, floats, unicode) | 5.9 M | 20 ms | ~310–520 ms | 3.8 MiB |
| `cdemo` (C: Mandelbrot, qsort, printf, libm) | 3.1 M | 35 ms | ~240–390 ms | 17.9 MiB (module declares 16 MiB) |
| `wasmtest` conformance probe | 11.0 M | 52 ms | ~660–850 ms | 4.7 MiB |
| runtime self-test (24 cases) | — | — | 47 ms | 1 MiB at exit |

- Interpreter throughput: about **210M instructions/s** on the host and about **13–16M/s** under TCG, including parsing and instantiation.
- Module load (parse, validate, pre-compile) for the 100 KiB Rust module: about 1 ms on the host.
- Fifteen (Wasm, windowed) handles a move in about 11 ms round trip from the host, and repaints 3 rectangles (~139k px) in 2–4 ms under TCG.
- Memory: large blocks grow in place, so linear memory is never copied. An earlier version that copied into power-of-two blocks used 42 MiB for `cdemo` and 15 MiB for the probe; it now uses 17.9 MiB and 4.7 MiB.

## Wasm compiler (iteration 10) — 10 Nov 2026

The same module (`wasmtest`) runs with the same workload (`run bench 10` / `run benchinterp 10`): a sieve, a Mandelbrot loop, a sort and a hash, about 11M Wasm instructions. QEMU TCG. Times are whole `run` round trips, so they include loading, compiling and exiting.

| | Interpreter | Compiled | Speedup |
|---|---|---|---|
| Benchmark workload (NOVA, TCG) | 754–805 ms | 93–119 ms | **~7–8×** |
| `rustdemo` (NOVA, TCG) | ~520 ms | ~122–171 ms | ~3–4× |
| `wasmtest` conformance (NOVA, TCG) | ~850 ms | ~115–122 ms | ~7× |
| Benchmark workload, host (native) | 39 ms | 16 ms incl. 3 ms compile | ~8× execution |

- Compile speed: about 500 KiB of x86-64 for a 100 KiB module in about 3 ms on the host.
- Memory overhead of compiled mode: 2 MiB value slots + 512 KiB native stack + the code.

## Lumen (iteration 11) — 10 Nov 2026

| Metric | Result | How measured |
|---|---|---|
| Compile a ~20-line Lumen app on NOVA (sandboxed `lumenc`, TCG) | **~20–28 ms** end to end, including process start | agent `lumen` → `compile_us` |
| Same compile on the host (native) | ~0.1 ms | `tools/lumen` |
| Output size | 1.4–2.3 KB of WebAssembly per example app | `wasm_bytes` |
| Edit → running window in Studio (F5) | well under a second under TCG | acceptance test |

## Other systems' file systems (iteration 13) — 10 Nov 2026

QEMU TCG (no KVM), virtio-blk (legacy, polled), images on the host's disk. Each request starts a fresh sandboxed `fsread` process, which includes opening the file system.

| Metric | Result | How measured |
|---|---|---|
| List a folder (NTFS, APFS, exFAT, ext2) | **12–20 ms** end to end | agent `vol-ls` → `us` |
| Walk a whole volume (~300 files, 25 folders) | **≤150 ms** (slowest of 9 volumes) | `vol-walk` → `us`, acceptance test |
| Read and hash a 3 MiB file (NTFS) | **~140 ms** (≈21 MB/s, including SHA-512 in the kernel) | `vol-get` → `us` |
| Open a file with the sandboxed viewer (Word, Excel, PowerPoint, PNG, CSV, RTF, small PDFs) | **10–40 ms** (plus 14–30 ms to read it from the disk) | `vol-view` → `view_us`, `read_us`; 347 files in the acceptance test |
| Run a driver cell (edu self-test: registers, factorial, two DMA transfers through the IOMMU) | **~210 ms** under TCG, most of it the edu device's own DMA timer (100 ms of virtual time per transfer) | agent `driver edudrv selftest` → `us` |
| Sequential disk read through the `blkdrv` driver cell (virtio 1.0, 64 KiB requests, interrupt-driven, IOMMU on) | **~68 MB/s** under TCG (32 MiB; every byte checked against the image) | agent `disk-bench disk0 32` |
| Disk driver crash → fenced, restarted, request replayed | **20–40 ms** under TCG | log line "restarted in N ms"; Devices app demo (1 MiB read, crash included: ~40 ms) |
| Sequential read through `nvmedrv` (QEMU NVMe, 64 KiB commands with PRP lists, MSI-X) | **~78–80 MB/s** under TCG (32 MiB, byte-exact) | `_controllers` in `tools/nova.py` / agent `disk-bench` |
| Sequential read through `ahcidrv` (ICH9 AHCI, READ DMA EXT, MSI) | **~82 MB/s** under TCG (32 MiB, byte-exact) | same |
| Sequential read from a USB stick through `xhcidrv` (SuperSpeed port, bulk-only transport, 64 KiB requests, IOMMU on) | **~67 MB/s** under TCG (32 MiB, SHA-512 equal to the image) | agent `disk-bench disk0 32` with a hot-plugged `usb-storage` |
| Hot-plug a USB stick → its volume listed | **~110 ms** wall clock under TCG | `_usb` in `tools/nova.py` |
| `bench.wasm` compiled, with memory keys (PKU) around compiled code vs without | **263 ms vs 250 ms under TCG (~5%)** after pure helpers stopped switching keys (first version: 368 vs 186 ms; QEMU's WRPKRU flushes its software TLB). Hardware numbers in H6 | `_cpu` in `tools/nova.py` (`run bench`, `boot(pku=False)`) |
| GPU uploads for 10 pointer moves / typing "hello" in the Terminal (virtio-gpu 2D through `gpudrv`) | **0 bytes / 17–63 KiB** of a 4,000 KiB screen (varies with what else animates) | `_display` in `tools/nova.py` (agent `display` → `uploaded_bytes`) |
| GPU driver crash → restarted and screen repainted | **~25 ms** to restart under TCG (log "restarted in N ms") | agent `gpu-crash` |
| Hot-plug a USB keyboard → recognised, configured and named | **~60–80 ms** wall clock under TCG (QMP `device_add` to the device appearing in agent `usb`, polled every 20 ms) | `_usb` in `tools/nova.py` |
| USB driver crash → controller fenced, driver restarted, devices re-enumerated | **~11 ms** to restart under TCG (log "restarted in N ms") | agent `usb-crash` |
| Decode a 3-megapixel phone photo (2048×1536, 4:2:0, EXIF) into a preview | **0.65–0.77 s** under TCG | `vol-view` on `jpeg420exif.jpg` |
| Extract the text of a 19-page PDF (360 KB) | **0.63 s** under TCG | `vol-view` on `GeoBase_NHNC1_Data_Model_UML_EN.pdf` |
| Host build of the readers vs The Sleuth Kit | 11 images, 1,580 files identical | `make fscheck` + `tools/fsref.py` |

## Intent bar (iteration 9) — 10 Nov 2026

QEMU TCG. The kernel is built soft-float, so every floating-point operation runs in software.

| Metric | Result | How measured |
|---|---|---|
| Resolve a query (answers, fuzzy search over windows, apps, cells and commands) | **~0.5 ms median**, 0.2–3.5 ms range | agent `intent` → `us`, 18 queries in `make test` |
| A keystroke in the bar | repaints the bar only: 640 × 212 px | `power` → `last_region` |
| Boot self-test (37 known answers and hostile inputs) | 8.7–12.6 ms | boot trace stage `intent` |

## Claude Code in a cell (ADR-0025) — 19 Nov 2026

QEMU TCG (no KVM), 4 GiB, Claude Code 2.1.326 with its JIT off (`BUN_JSC_useJIT=0`), against the fake API on the host. Rough timings from the acceptance run, not a benchmark.

| Metric | Result | How measured |
|---|---|---|
| Launch → first screen (trust question) | ~1–2 min | `_claude`: `launch claude-test` until the screen shows it |
| A message → streamed reply shown | ~5–10 s | `_claude`: `term-send` until "Hello from the fake API" |
| A Bash tool call (`echo`) → result shown | ~1–3 min (bash snapshot, ripgrep start-up: each a fresh copy of a 371 MB program) | `_claude` |
| Same program on the build machine (Linux, JIT off) | under 1 s to the first screen | `tools`-free pty run |

There is no vDSO: every `clock_gettime` (JavaScriptCore calls it constantly) is a system call. KVM numbers come later.

## Comparison with Linux — not yet measured
The brief requires comparing against Linux on equivalent QEMU hardware. Planned method for Milestone 2: same QEMU command line and firmware, booting (a) a minimal Linux kernel with an initramfs that prints a marker to serial and (b) the same with a framebuffer console. Record power-on → marker and kernel-entry → marker (Linux `printk` time) over 10 runs each, under both KVM and TCG. **No comparative claims until those runs are in this file.**
