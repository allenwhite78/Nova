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

## Comparison with Linux — not yet measured
The brief requires comparing against Linux on equivalent QEMU hardware. Planned method for Milestone 2: same QEMU command line and firmware, booting (a) a minimal Linux kernel with an initramfs that prints a marker to serial and (b) the same with a framebuffer console. Record power-on → marker and kernel-entry → marker (Linux `printk` time) over 10 runs each, under both KVM and TCG. **No comparative claims until those runs are in this file.**
