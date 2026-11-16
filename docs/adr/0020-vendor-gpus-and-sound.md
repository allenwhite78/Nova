# ADR-0020: NVIDIA and AMD graphics cards, and sound

**Status:** accepted. Sound (HD Audio) is built and tested. The NVIDIA/AMD path is decided, and step 1 is built; steps 2 and later need real hardware (H6).

## Context
The owner wants NVIDIA and AMD cards and sound supported. Three facts shape the answer:

1. **Firmware display already works.** Every NVIDIA and AMD card made in the last decade can show a picture through UEFI GOP, the firmware framebuffer NOVA already draws on. So NOVA *displays* on them today, with no acceleration, no mode changes and no second monitor.
2. **Acceleration means very large drivers.** Linux's `amdgpu` is millions of lines. NVIDIA's modern driver offloads most of the work to firmware running on the card's own processor (GSP), which makes its host side much smaller. Writing either from scratch is not realistic; *borrowing* them safely is (docs/HARDWARE.md §4).
3. **Card audio is ordinary HD Audio.** The HDMI/DisplayPort audio on NVIDIA and AMD cards is a standard Intel HD Audio controller (PCI class 04:03), the same interface as on-board sound in nearly every PC.

## Decision
**Sound: one sandboxed HD Audio driver for everything.** `hdadrv` is a driver cell like the disk and USB drivers: one device, DMA only into its own sound ring (IOMMU), MSI interrupts routed by the kernel, restarted if it crashes.
- **What it does:** it resets the controller, walks the codec (function group, converter, output pins), programs the path and amplifiers, and plays 48 kHz/16-bit/stereo from a 1 MiB ring the kernel fills. The controller's end-of-buffer interrupt stops the stream.
- **What it binds to:** it matches by *class*, so the HDMI audio of NVIDIA and AMD cards is bound by the same code as on-board sound.
- **Who may play:** apps play only with the new `sound` capability (`SYS_SOUND`). Recording will be a separate `microphone` capability, with an always-visible indicator, never implied by `sound`.

**NVIDIA/AMD graphics: firmware display now, borrowed drivers in a sandbox next.**
1. **Built now:** the cards are recognised and named in plain words ("NVIDIA graphics card (shown through the firmware framebuffer)"). Their audio functions get `hdadrv`. The card itself stays DMA-blocked: nothing drives it, so it can't touch memory.
2. **Next, a driver-host cell:** a ring-3 cell with a Linux-DRM compatibility layer, the approach FreeBSD's drm-kmod takes. It hosts:
   - **AMD:** `amdgpu`'s display and modesetting code first, then the graphics rings. The firmware comes from linux-firmware (redistributable); the kernel loads it and checks it against pinned hashes.
   - **NVIDIA (Turing and newer):** the open kernel modules (`open-gpu-kernel-modules`), which talk to the card's GSP firmware. Linux's Rust driver for the same hardware, `nova-core` (a coincidence of names), is the parallel effort to learn from. Older NVIDIA cards stay on the firmware framebuffer.
   - **Containment:** each card is in its own IOMMU domain, gets a function-level reset on restart, and has a VRAM budget per app. A driver crash takes down the cell, not the desktop; that already works with `gpudrv` (H5a).
3. **3D for apps:** Mesa's Vulkan drivers (RADV for AMD, NVK for NVIDIA) run in a GPU-userspace cell, and apps get WebGPU through it (wgpu). The desktop compositor moves onto the GPU (H5b).

## How it's tested
- **Sound:** QEMU's `ich9-intel-hda` with an `hda-output` codec. The test records NOVA's output (QEMU `wavcapture`) and checks the pitch by FFT: 440 Hz and 1 kHz to within 3 Hz. A 1-second clip is checked to produce about 1 second of sound, so it doesn't loop forever. The driver is crashed, and the next tone plays after its restart. Attack 28 tries to play without `sound`.
- **NVIDIA/AMD:** QEMU can't emulate these cards. The path is VFIO passthrough of a real card on a Linux host running QEMU/KVM, then bare-metal reference machines (H6). Until then nothing here is claimed beyond recognition and firmware display.

## Consequences
- **Licensing needs the owner's decision.** Borrowed drivers bring their licences. `amdgpu` is largely MIT-licensed; NVIDIA's open modules are dual MIT/GPL; Mesa is MIT. Some Linux code is GPL-only. NOVA's own licence isn't chosen yet, and that decision governs what can be ported (flagged for the owner).
- **Firmware blobs are unavoidable for modern GPUs.** They run *on the card*, behind the IOMMU, so they can't read system memory beyond the card's own buffers. That is the property NOVA relies on.
