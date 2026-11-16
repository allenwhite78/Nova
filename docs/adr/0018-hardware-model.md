# ADR-0018: How NOVA supports hardware

**Status:** accepted. H1, H1b, H2a, H2b, H3, H4a and H5a are built: driver cells, the `device` capability, VT-d default-deny DMA and the device graph. The rest of the plan is in docs/HARDWARE.md.

## Context
Hardware support is where new operating systems usually fail. NOVA can't match Linux or Windows on driver count. Both run drivers inside the kernel, where one bug takes the machine down or hands it to an attacker. And both ship software compiled for a baseline CPU.

## Decision (proposed)
1. **Drivers are signed cells in ring 3.**
   - **One device each:** each gets a `device` capability for exactly one device: its registers, its interrupt, and DMA buffers confined by the IOMMU.
   - **Crash and update:** a crashed driver is restarted and its requests replayed, and drivers can be replaced live.
2. **Matching:** devices are matched to drivers by class first, then vendor/product, from signed manifests.
3. **"Plug and prove":** a device is shown as ready only after its driver's self-test passes. Unknown devices are described plainly, never as "Unknown device".
4. **Class drivers before vendor drivers:** xHCI, USB HID, mass storage, CDC, UVC, USB Audio, NVMe, AHCI, HD Audio, virtio.
5. **The long tail:**
   - **Ported drivers:** large open-source drivers (permissively licensed first: Intel/AMD graphics, Mesa) run in a driver-host cell behind a compatibility layer.
   - **Written drivers:** small drivers may be written natively, including by AI from datasheets, because a driver cell's blast radius is one device. Unsigned drivers are LOCAL and need approval.
   - **Never:** Windows drivers.
6. **The CPU:** feature inventory and self-test at boot. The on-device Wasm compiler targets the CPU it runs on. Security features (CET, PKU) are used where present. Hybrid cores are scheduled by what the user is looking at.
7. **GPUs:**
   - **App API:** WebGPU is the only GPU API for apps.
   - **Scheduling:** the OS schedules GPU work with the compositor first and a per-app GPU budget.
   - **Shared resource:** the GPU/NPU is a shared resource for system work (AI, media).
   - **Path:** virtio-gpu (2D, then 3D via venus), then real Intel/AMD through ported drivers.
8. **Firmware:** an ACPI interpreter in its own cell.

## Consequences
- **Order:** this needs an IOMMU-aware memory manager, device capabilities and interrupt routing to user space before any USB or GPU work. Hence the order H1 (driver cells + IOMMU) → H2 (USB) → H3 (NVMe/AHCI) → H4 (CPU) → H5 (GPU) → H6 (real machines).
- **Cost:** message passing between driver cells and their clients costs performance against in-kernel drivers. Shared-memory rings (virtio-style) keep that low; it will be measured.
- **Machines without an IOMMU** get weaker DMA isolation, and NOVA will say so on screen.
- **Supersedes nothing.** It makes ARCHITECTURE §1's "driver cells" concrete.

## H1 as built (iteration H1)
- **Device graph** (`kernel/src/devices/`): PCI functions named in plain words, with who drives each and what memory it may reach. Agent `devices`; the **Devices** app.
- **The DMA fence:** Intel VT-d from the ACPI DMAR table (`acpi.rs`, `iommu.rs`), turned on at boot *before* storage.
  - **Default deny:** a device nobody drives has no context entry, so its DMA is blocked.
  - **Kernel drivers:** devices the kernel still drives itself (virtio-blk) are passed through.
  - **Driver cells:** a device lent to a driver cell gets a private domain containing only that run's DMA buffers.
  - **Security events:** blocked attempts are read from the fault-recording registers and kept, in plain words (agent `iommu`).
- **Driver cells:** the `device` capability (capabilities widened to 16 bits). It only makes a program eligible; the kernel lends one device per run (`run_with_device`). A driver may:
  - **map registers:** map that device's memory BARs, uncached and never executable (`SYS_DEV_MAP`);
  - **get DMA buffers:** allocate DMA buffers (`SYS_DEV_DMA`). It is told each buffer's **I/O virtual address**, never a physical address.
- **Release order:** when a driver ends, however it ends, the kernel turns off the device's bus mastering, removes its domain, flushes the IOTLB, and only then frees the buffers.
- **Proof, in `make test`:**
  - **The attack:** a hostile driver (the `edudrv` cell, on QEMU's `edu` device, which has a DMA engine) points the engine at a page of kernel secrets. The IOMMU blocks and records it.
  - **Mid-transfer death:** a driver that dies mid-transfer can't have its device write into the freed buffer.
  - **Negative controls:** with the IOMMU off, the same driver steals the secret; with the release order off, the dead driver's device writes into freed memory.
- **Not yet:**
  - virtio-blk still runs in the kernel (pass-through);
  - drivers poll (no interrupt delivery to driver cells);
  - no interrupt remapping;
  - one remapping unit;
  - no driver restart-and-replay beyond "the next run gets a clean device".

  These are H1b.

## H1b as built
- **No disk driver in the kernel.** Each virtio 1.0 disk is driven by its own `blkdrv` cell (capabilities `clock`, `device`), started at boot as a *driver service*: a persistent driver cell that serves the kernel's requests.
  - **Protocol:** the kernel writes a request into a mailbox page the driver registered (`SYS_DEV_DMA` op 2, checked to be the driver's own DMA memory), copies data into the driver's 16 data pages, and wakes it with an event. The driver performs the request and waits again.
  - **Identity:** the driver learns its device from a read-only copy of its PCI configuration space.
  - **Fenced DMA:** the driver negotiates `VIRTIO_F_ACCESS_PLATFORM`, so the disk's DMA goes through the IOMMU.
  - **No pass-through:** nothing is passed through any more; every DMA-capable device is either blocked or in its own driver's domain.
- **Nested activation.** Storage requests come from inside other programs' system calls (`store`, `volume`), so a driver can run while another task is suspended in the kernel.
  - **Outer task suspended:** the outer task's SIMD state is saved, and the driver gets a fresh trap stack carved below the current one.
  - **Outer task resumed:** afterwards the outer task's address space is reactivated and its CPU budget extended by the driver's time.
  - **Lock order:** storage and device waits finish after the process table is unlocked (`Later`).
  - **One level only:** a driver can't call a driver.
- **Interrupts for driver cells.** At grant time the kernel programs the device's MSI-X entry 0 to a per-grant vector (52–59) on this CPU and masks the rest.
  - **Interrupt table withheld:** the pages holding the MSI-X table and pending bits are never mapped into the driver, so it can't re-aim interrupts.
  - **Sleep, don't spin:** `SYS_DEV_IRQ` sleeps (the CPU halts) until the device interrupts or a timeout passes. The handler only increments an atomic.
  - **Early APIC:** the local APIC is now enabled in the device stage, before storage.
- **Restart and replay.** If the driver dies mid-request, `finish` has already stopped and fenced the device.
  - **Recovery:** the service starts a fresh driver (which resets the device) and replays the request; block requests are idempotent. Up to 3 attempts.
  - **Visibility:** crashes are recorded (agent `drivers`, Devices app).
  - **Negative control:** `opt/nova/replay=off` turns this off.
- **Still not done:**
  - no interrupt remapping, so a device itself could still forge MSI writes;
  - one CPU;
  - one outstanding request per disk;
  - a driver that *lies* about data is not detected; it is trusted for the one disk it drives, and nothing else.

## H2a as built: USB, and the keyboard gate
- **The USB driver is a cell.** `xhcidrv` drives an xHCI controller (USB 1.1/2/3) as a driver service, sandboxed and interrupt-driven like the disk driver.
  - **Event-driven:** unlike the disk driver it isn't asked for things; it is woken from the idle loop whenever its controller interrupts (`service::pump`, never in interrupt context).
  - **What it does:** it resets the controller and enumerates devices, at start and on every port change (hot-plug). Each device gets an address, its descriptors are read (hostile input, bounds-checked in the cell), it is configured, and HID boot keyboards and mice have their interrupt transfers kept queued.
  - **What it reports:** 64-byte records (attach, detach, keyboard report, mouse report).
- **The kernel interprets; the driver doesn't decide.** `devices/usb.rs` keeps the device list and turns HID reports into the same scancodes a PC keyboard sends, so one keyboard decoder serves both.
- **The keyboard gate (BadUSB / keystroke injection).** A new keyboard's keystrokes are held until it types three random digits shown on screen (a notification and the Devices app).
  - **Why it works:** a device that types blindly can't see the screen.
  - **What is gated:** mice are accepted at once, since they can't type.
  - **How long trust lasts:** it is kept per socket (port, vendor, product) across a USB driver restart, and lost when the device is unplugged.
  - **Negative control:** `opt/nova/usbgate=off`.
- **Restart:** if the USB driver crashes, the controller is fenced, a fresh driver re-reads every device, and confirmed keyboards keep working.
- **Not yet:**
  - hubs (H2c);
  - non-boot HID (report descriptors);
  - isochronous devices (audio, cameras);
  - one controller's interrupter;
  - devices behind hubs.

## H2b as built: USB sticks
- **Storage in the driver.** `xhcidrv` speaks USB mass storage (bulk-only transport, SCSI READ/WRITE(10), READ CAPACITY), configuring a stick's two bulk endpoints.
  - **Requests:** they arrive like disk requests (mailbox ops 3/4, data in the driver's own DMA pages), nested inside the asking program's system call.
  - **No replay:** a stick can be pulled out at any moment, so a failed request fails cleanly instead.
- **Hot-plug reaches storage safely.** Arrivals and departures are applied from the idle loop, never while storage is busy.
  - **On arrival:** the stick's partition table is read as hostile, its volumes appear in `volumes()` and the Files app.
  - **On departure:** the disk stays in the list as *unplugged* (names and grants never shift), and every read fails cleanly.
  - **Driver restart:** the driver's sticks are dropped and re-found.
- **The NOVA store is never placed on or mounted from a stick** (plan/create refuse removable disks).

## H3 as built: NVMe and SATA
- **Every disk controller is a cell.**
  - **NVMe:** `nvmedrv` sets up the admin queue and one I/O queue pair, uses PRP lists for 64 KiB transfers, identifies the namespace (512-byte sectors required), and takes MSI-X interrupts.
  - **SATA:** `ahcidrv` serves the first SATA disk on an AHCI controller with LBA48 READ/WRITE DMA EXT and IDENTIFY, and takes **plain MSI**: the kernel now routes MSI as well as MSI-X. MSI lives in configuration space, which drivers never see.
- **One protocol.** Both speak the `blkdrv` mailbox protocol, so the kernel side (`storage/blk.rs`, restart and replay) is shared unchanged; `service::disk_driver` picks the cell per controller.
- **Empty controllers retire.** An AHCI controller with no disk retires its driver at once; its device goes back to DMA-blocked.
- **Not yet:**
  - one SATA disk per controller;
  - one NVMe namespace;
  - one outstanding request (no queue depth yet: NVMe's real strength);
  - AHCI from other vendors needs its id in `DRIVERS`.

## H4a as built: memory keys around compiled WebAssembly
- **CPU inventory.** `arch::features()` describes each processor feature in plain words, with what NOVA uses it for (agent `cpu`).
- **Protection keys in the kernel.** With PKU (`CR4.PKE`), every process has its own PKRU, saved and restored around every run, nested ones included.
  - **`SYS_PKEY`:** `SYS_PKEY(addr, len, key)` colours the caller's own heap, grow or code pages, and pages it maps there later, with key 1..15.
  - **No capability needed:** it only restricts the caller itself.
  - **Readable faults:** protection-key page faults are reported as such.
  - **Negative control:** `opt/nova/pku=off`.
- **The Wasm compiler's sandbox.** Linear memory, the value slots, the native stack and a page-exclusive context block take key 1. While compiled code runs, PKRU denies key 0, which is all of the runtime's own memory: heap, stack, statics and host state.
  - **Helper calls:** every call out to a Rust helper switches rights on and off again (WRPKRU).
  - **Where the helpers' state lives:** helpers find the instance, the host and the saved stack pointer in `SIDE` (key 0), never through memory compiled code can write.
  - **Globals:** compiled code works on a copy of the globals inside the domain.
  - **Proof:** an injected compiler bug (no bounds check) stores into the runtime and is stopped by the CPU. With keys off, it silently overwrites the runtime.
- **Cost.** Under QEMU TCG, WRPKRU flushes the emulated TLB, so every switch is expensive there.
  - **First attempt:** switching around every helper made `bench.wasm` about 2x slower (368 vs 186 ms) and failed the "compiled ≥ 3× faster than interpreted" check.
  - **Pure helpers:** arithmetic helpers (`h_num`) touch only operands in the domain and report traps by code alone. The program's read-only image (code, constants and the GOT) also gets key 1 (`SYS_PKEY(0, 0, 1)`), since read-only pages can't be written whatever their key. So pure helpers run without switching.
  - **Result:** 263 vs 250 ms (about 5%, TCG).
  - **The GOT:** it now lives in the read-only segment for every app (`apps/linker.ld`). A static link fixes every slot at link time, so nothing can redirect calls through it any more.
- **Limits.**
  - **Not code-injection defence:** keys stop wild *data* accesses from compiled code. Compiled code could execute WRPKRU itself, which is why the code is generated only by NOVA's compiler and sealed W^X.
  - **Nested invocations:** a nested invocation shares the native stack, as before.

## H5a as built: the display through a sandboxed GPU driver
- **The driver.** `gpudrv` drives a virtio GPU (2D): a surface resource the size of the screen, backed by its own DMA pages and attached with merged I/O-virtual extents, plus a 64×64 hardware cursor on the cursor queue.
  - **Bigger DMA budget:** the per-driver DMA limit is now 8 MiB, enough for a full-screen surface.
  - **Surface registration:** the surface is registered with the kernel as a page list (`SYS_DEV_DMA` op 3; each page checked to be the driver's own DMA memory).
- **The kernel side** (`devices/display.rs`).
  - **Mirroring:** `Display::present` also copies the rectangle into the surface pages, comparing as it goes, so only the changed span of each row becomes damage. At most 8 separate rectangles are kept.
  - **Showing:** the idle loop asks the driver to upload and flush them.
  - **The pointer:** moves are cursor commands only.
  - **Never from a system call:** the driver is never called from inside a system call (presents can happen there); only the idle loop calls it.
- **Crash.** When the driver ends, the kernel forgets its surface pages immediately, before anything can write to them, because they are already freed. The firmware framebuffer is always drawn, so the desktop carries on. A fresh driver gets a full repaint. `opt/nova/replay=off` is the negative control.
- **Not yet:**
  - the firmware framebuffer is still drawn (on real hardware they are usually the same GPU, which needs the ported driver of H6);
  - one scanout;
  - no 3D;
  - no mode changes.
