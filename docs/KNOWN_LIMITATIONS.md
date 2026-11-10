# Known limitations (Milestone 1)

Honest list of what NOVA does **not** do yet.

## Platform
- Single CPU core; no SMP.
- Legacy 8259 PIC and PIT only (ADR-0004). Machines without legacy PIC emulation will not get interrupts.
- PS/2 keyboard only (scancode set 1, US layout). No mouse yet.
- Only 32-bpp linear framebuffers are supported. Fonts are fixed-size atlases designed for ~800 px tall displays and do not scale with resolution.
- Tested only in QEMU (q35 + OVMF). Untested on physical hardware.

## Kernel
- Everything runs in ring 0. There are no user processes, scheduler or capability table yet (Milestone 3).
- Page tables are still Limine's; NOVA maps into them rather than owning its own address space. Bootloader-reclaimable memory is not reclaimed.
- The heap is a single 32 MiB region with no growth. Allocation failure panics.
- Theme switching repaints the full screen with interrupts masked (~95 ms under TCG). Timer ticks during that window coalesce. Uptime is TSC-derived, so it stays correct.
- A 1 kHz periodic tick costs idle CPU (tickless timer planned).

## Security
- **The agent port is unauthenticated and has no access control.** This is acceptable only because COM2 is reachable solely by whoever controls the VM. It must be closed before any network transport (Milestone 4).
- Cells are integrity-checked (FNV-1a) but **not signed**. FNV-1a detects corruption, not tampering.
- SMEP and SMAP are detected but not enabled, since there is no user mode to protect against yet.
- No Secure Boot chain.

## Persistence
- None. All state is lost at power-off by design in Milestone 1.
