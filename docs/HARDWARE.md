# NOVA and hardware

**Status:** ADR-0018, accepted. **H1, H1b, H2a, H2b, H3, H4a, H5a and H7a (sound) are built** (driver cells, `device` capability, VT-d default-deny DMA, device graph, Devices app); the rest is the plan.

## The honest starting point
Hardware support is what kills most new operating systems. Linux and Windows have decades of drivers written by thousands of people and by the hardware makers themselves. NOVA cannot out-write them. So NOVA should not compete on *how many* drivers it has. It should be clearly better at the things the others do badly:

| Others' weakness | NOVA's answer |
|---|---|
| A bad driver crashes or compromises the whole machine. Drivers run inside the kernel with total access. | **Drivers are sandboxed cells.** A driver can touch only its own device, and the hardware enforces that. If it crashes, it restarts in milliseconds and apps don't notice. |
| "Unknown device", hunting for driver downloads, vendor installers. | **Class drivers first, and plain answers.** Most devices follow a published standard (USB keyboards, sticks, webcams, audio; NVMe disks). One NOVA driver per standard covers thousands of products. For anything else, NOVA says exactly what the device is and what it needs. |
| Software is compiled for a 15-year-old baseline CPU and ignores what your CPU can actually do. | **Code is compiled for *your* CPU.** Apps ship as WebAssembly, and NOVA's compiler turns them into machine code on the device, so every app uses the newer instructions on that exact CPU without the developer doing anything. |
| The GPU is a black box: one app can hang it, games and the desktop fight over it, and it sits idle for everything except games. | **The GPU is a scheduled, shared, safe resource.** One safe API for apps (WebGPU), the desktop's frame always comes first, every app has a GPU time budget, and the GPU does useful work for the whole system (AI, images, video). |

## 1. Drivers are cells
A driver is a signed cell like any app, running in ring 3. Its manifest says which devices it drives, for example:
```toml
name = "xhci"
kind = "driver"
matches = ["pci-class:0c0330"]          # any USB 3 (xHCI) controller
capabilities = ["device", "irq", "dma"]
```
When the kernel finds a matching device, it starts the cell with a **device capability** for that device only:
- **MMIO:** its registers (memory-mapped I/O windows) are mapped into the driver, and nothing else;
- **interrupts:** its interrupt arrives as a message;
- **DMA:** it gets buffers it may hand to the device. The **IOMMU** (hardware that stands between devices and memory) confines the device to those buffers. A buggy or malicious driver can't point the device at the kernel's memory. That is the attack that makes in-kernel drivers so dangerous.

**What this buys:**
- **Crash recovery:** if a driver crashes, the kernel resets the device, restarts the cell and replays requests that were in flight. Apps see a pause, not a blue screen. (MINIX 3 showed this works; mainstream OSes can't do it because their drivers share the kernel.)
- **Live replacement:** a fixed driver can be swapped in with no reboot.
- **Least privilege, proven by test:** in QEMU, with its emulated IOMMU, the test will make a driver aim DMA at kernel memory and show the IOMMU block it. That is the same pattern as the attacks already in `make test`.

This is the "driver cells" line in ARCHITECTURE §1, made concrete.

## 2. Plug it in and it works ("plug and prove")
When a device appears (at boot, or hot-plugged), NOVA:
1. **Adds it to the device graph:** a tree from the CPU down through PCI and USB to each device, each node with plain-language facts ("SanDisk USB stick, 32 GB, USB 3, mass storage").
2. **Matches** it against signed driver manifests: class first, then vendor/product.
3. **Starts** the driver cell with exactly that device's capability.
4. **Proves** it: the driver runs a short self-test (read the stick's first sector, light the keyboard LEDs, read the camera's formats). Only then does the device show as ready.
5. **Connects** it: a stick's volumes appear in Files (the readers from iteration 13 just work), a keyboard starts typing, a camera appears to apps that hold the `camera` capability.

If there is no driver, NOVA doesn't say "Unknown device". It says what the device is (vendor, product, class) and what is missing. Through the agent port, Claude can answer "why isn't my webcam working?" from those facts.

### The class drivers that cover most devices
| Standard | Covers |
|---|---|
| xHCI | every USB 3 controller (and USB 2 devices through it) |
| USB HID | keyboards, mice, touchpads, game controllers, many buttons and dials |
| USB mass storage (BOT and UAS) | USB sticks, card readers, external drives, phones in storage mode |
| USB CDC-ECM / NCM | USB Ethernet adapters, phone tethering, docks |
| USB Video Class (UVC) | almost every webcam |
| USB Audio Class | USB headsets, microphones, DACs |
| NVMe | almost every modern internal SSD |
| AHCI | SATA drives |
| Intel HD Audio | most built-in laptop and desktop audio |
| virtio (block, net, GPU, input) | every virtual machine and cloud server |

Around 10 drivers cover most of what people plug in. The long tail (Wi-Fi chips, GPUs, unusual peripherals) is section 4.

## 3. Using the CPU properly
**At boot:**
- **Inventory:** NOVA records every CPU feature: vector units (AVX2, AVX-512), crypto instructions (AES-NI, SHA), bit tricks (BMI2), security features (CET shadow stacks, protection keys), and core types on hybrid chips.
- **Self-test:** each feature NOVA relies on is checked, so a wrong claim from a buggy hypervisor is caught.

**Every app gets the CPU's best instructions.**
- Apps are WebAssembly, and NOVA's compiler (iteration 10) runs on the device. Teaching it to use BMI2, AVX2 and AVX-512 (including for Wasm's own vector instructions) speeds up *every* app at once.
- Code shipped for Windows or Linux, by contrast, is usually built for a baseline CPU, because the developer doesn't know which CPU it will meet.

**The kernel:**
- uses the hardware SHA and AES instructions through vetted implementations, with known-answer tests (ADR-0006 still applies: no home-made crypto);
- vectorises the renderer's fills and blends (already on the roadmap).

**Hybrid chips (performance and efficiency cores):** when the scheduler is preemptive (Milestone 3), it gives apps classes:
- the focused window and the compositor get performance cores;
- background work, indexing and sync get efficiency cores.

The OS knows which window you are looking at; the CPU's hints alone don't.

**Security features:**
- **CET shadow stacks:** turn whole classes of exploit into a crash, in the kernel and in apps.
- **Protection keys (PKU):** let a process lock its own memory in regions. That is useful for the WebAssembly runtime: the compiled code can be kept away from the runtime's secrets inside the same process at almost no cost.

## 4. The long tail: borrowing drivers safely
Some hardware has no class standard: GPUs, most Wi-Fi chips, some network cards. NOVA will write native drivers where they are small, and borrow where they are huge:

- **Ported open-source drivers in a "driver host" cell.**
  - **The idea:** FreeBSD runs Linux's graphics drivers through a compatibility layer (LinuxKPI / drm-kmod). NOVA can do the same *inside a sandboxed cell*, so a ported driver gets the same isolation and restart as a native one.
  - **Licensing:** the big open graphics drivers are MIT-licensed (Intel i915/xe, AMD amdgpu, nouveau), as is Mesa, the user-space half. Many Wi-Fi drivers are dual BSD/GPL. GPL-only drivers need a legal review before any port; we'd keep them out until then.
- **Not Windows drivers.** They are closed, tied to Windows' kernel internals, and running them would import exactly the risk this design removes.
- **Drivers written by Claude, from datasheets.**
  - **Why it's safe:** a driver cell can only touch its own device, so a driver written quickly (even by AI) can at worst make that one device misbehave. That changes the economics of the long tail.
  - **How it's checked:** NOVA can record a device's register and DMA traffic (a "device recorder"), so a driver can be tested and repaired against real recordings and QEMU's device models without the hardware on the desk.
  - **Who can install them:** like local Lumen apps, an unsigned driver is marked LOCAL and needs the owner's approval.

## 5. GPUs: where NOVA can genuinely do better
Raw frame rates in games come from the same silicon on any OS. NOVA won't beat Windows by magic there, and the design shouldn't pretend to. The wins are elsewhere:

1. **One safe API for every app: WebGPU.** It was designed to be safe to hand to untrusted code (browsers do exactly that). It is portable across vendors and maps onto Vulkan, which is how NOVA would drive real GPUs. Apps never get raw GPU access, so a hostile app can't read another app's textures.
2. **The OS schedules the GPU like the CPU.**
   - **The desktop goes first:** the compositor's work is always submitted first, so the desktop stays smooth even under a heavy game or AI model.
   - **GPU budgets:** every app has a GPU time budget like the CPU watchdog. A shader that hangs is stopped and the app is told; the screen doesn't freeze.
3. **Fewer copies:**
   - **Direct scanout:** a full-screen app renders into a buffer the display shows directly.
   - **Cheap windowed apps:** windowed apps share buffers with the compositor instead of copying pixels (as they do today).
4. **The GPU (and NPU) work for the whole system.** This is the brief's "AI-native" and "distributes workloads intelligently":
   - **Who uses it:** image decoding, video, search indexing and on-device AI models all run through one scheduler.
   - **How it chooses:** the scheduler picks CPU, GPU, NPU or cloud by cost, battery and privacy.
   - **What else that buys:** a laptop's GPU stops sitting idle outside games.

**The path:**
1. **QEMU's virtio-gpu, 2D:** a real GPU-style display path and buffers.
2. **virtio-gpu with 3D:** Vulkan commands passed to the host's GPU ("venus"). WebGPU apps run in tests and on cloud machines.
3. **Real hardware:** Intel and AMD through the ported MIT drivers and Mesa in a driver-host cell.
4. **NVIDIA:** its open kernel modules plus Mesa's open NVK Vulkan driver, a later step.

## 5b. NVIDIA, AMD and sound (ADR-0020)
- **Sound:** one sandboxed HD Audio driver (`hdadrv`) for on-board sound *and* the HDMI/DisplayPort audio of NVIDIA and AMD cards (they are HD Audio controllers). Built and tested: tones recorded and checked by FFT, interrupt-stopped clips, crash and restart.
- **NVIDIA/AMD display today:** the firmware framebuffer (UEFI GOP), so every recent card shows the desktop; the cards are recognised and named, and stay DMA-blocked.
- **Acceleration next:** a driver-host cell running borrowed drivers behind a Linux-DRM compatibility layer: `amdgpu` for AMD, NVIDIA's open kernel modules with GSP firmware for Turing and newer. Then Mesa (RADV/NVK) in a GPU-userspace cell for Vulkan/WebGPU. Tested through VFIO passthrough and real machines (H6). Licences need the owner's decision.

## 6. Firmware: ACPI
Real PCs describe themselves through ACPI tables and a bytecode (AML) that must be interpreted. It is needed for interrupt routing, sleep, battery, buttons and fans. It is large and quirky. The plan is to run an AML interpreter in its own cell. One candidate is ACPICA, the reference implementation, which is dual BSD/GPL; another is an existing Rust implementation. Only the few results the kernel needs (interrupt routing, power) cross back. Device-tree support comes with ARM.

## 7. The plan
Each step is proven in QEMU with tests, including attacks and negative controls, before it is claimed.

| Step | What | Proof |
|---|---|---|
| **H1 ✅** | Device graph; driver cells with the `device` capability (registers and DMA buffers by IOVA); VT-d, DMA default-deny; the Devices app | A hostile driver's DMA read of a kernel secret is blocked and recorded (and succeeds with the IOMMU off); a driver dying mid-DMA can't have its device write into freed memory (and can with the release order off) |
| **H1b ✅** | The disk driver (virtio-blk 1.0) moved out of the kernel into the `blkdrv` cell, one per disk, as a *driver service*; MSI-X interrupts delivered to driver cells (the kernel keeps the interrupt table); crashed drivers restarted and the request replayed; nested activation (a driver serves a request from inside another program's system call) | Storage tests unchanged; the disk driver crashes mid-read inside a file read and the read completes with identical data (and fails with replay off); the store survives a crash mid-write; 32 MiB read matches the image byte for byte |
| **H2a ✅** | xHCI driver cell (`xhcidrv`) as an event-driven driver service; hot-plug; HID boot keyboards and mice; **the keyboard gate** (a new keyboard's keystrokes are held until it types a code shown on screen); driver restart keeps confirmed devices | Hot-plugged keyboard recognised in ~80 ms; an injecting "keyboard" gets nothing into the terminal (and does with the gate off); after its code it types; USB mouse moves the pointer; the driver crashes and both devices come back, the keyboard still trusted; unplug → re-confirm |
| **H2b ✅** | USB mass storage (bulk-only transport + SCSI) in `xhcidrv`, as a block device behind the same storage API; sticks come and go while NOVA runs (Files and Devices update); the NOVA store stays on internal disks | A hot-plugged FAT32 stick appears in ~110 ms; files read through it match mtools byte for byte; 32 MiB at ~67 MB/s (TCG); unplugged mid-read: a clean error, NOVA carries on, the volume disappears |
| **H2c** | USB hubs; report-descriptor HID; a composite device that is both a stick and a keyboard is flagged | — |
| **H3 ✅** | NVMe (`nvmedrv`: admin + one I/O queue, PRP lists, MSI-X) and SATA (`ahcidrv`: AHCI, LBA48 DMA, plain MSI routed by the kernel), both speaking the disk-driver mailbox protocol, so restart and replay are shared | Two NVMe SSDs and a SATA disk at once: 32 MiB from each matches its image byte for byte (~78–82 MB/s, TCG); NVMe driver crash mid-read on NTFS → identical data; NOVA store on SATA through a crash mid-write |
| **H4a ✅** | CPU feature inventory in plain words (agent `cpu`); **memory protection keys (PKU)**: per-process keys and PKRU in the kernel (`SYS_PKEY`), and compiled WebAssembly runs in its own key domain, unable to touch the runtime | A compiler bug (injected) that stores outside linear memory into the runtime is stopped by the CPU (and silently corrupts the runtime with keys off); Wasm apps and the wasmtime differential tests unchanged |
| **H4b** | Wasm compiler uses BMI2/LZCNT/POPCNT and SIMD (AVX2); hardware SHA via a vetted crate; CET shadow stacks; fewer key switches (pure helpers) | Differential tests identical; benchmarks on real hardware |
| **H5a ✅** | virtio-gpu 2D through the `gpudrv` driver cell: the kernel copies presented pixels into the driver's surface pages (only changed spans), the driver uploads damaged rectangles; the pointer is the GPU's hardware cursor; crash → firmware framebuffer carries on, driver restarts, full repaint | GPU screen = firmware framebuffer pixel for pixel (pointer aside); 10 pointer moves upload 0 bytes; typing "hello" uploads 17–63 KiB of a 4,000 KiB screen; GPU driver crash → desktop keeps working, GPU screen identical again (frozen with restart off) |
| **H5b** | virtio-gpu 3D (virgl/Venus) behind the same cell; GPU compositor; WebGPU for Wasm apps; GPU budgets | A hostile shader is stopped, the desktop keeps its frame rate |
| **H7a ✅** | Sound: `hdadrv` (Intel HD Audio, class-matched so NVIDIA/AMD HDMI audio binds too), `sound` capability, end-of-clip interrupt | Tones recorded by QEMU and checked by FFT (440 Hz, 1 kHz); 1 s clip → ~1 s of sound; driver crash → restart → next tone plays |
| **H6** | Reference real machines; ACPI cell; driver-host cell with a ported Intel/AMD graphics driver | Boots and runs the acceptance test on real hardware |

**Order:** I propose H1 → H2 right after iteration 14 (file formats), *before* the installer and networking:
- **USB:** the installer story needs USB sticks to work inside NOVA.
- **Networking:** network cards should be driver cells from day one rather than being moved out of the kernel later. *(Done for virtio-net: `netdrv` holds the driver and the TCP/IP stack together, ADR-0022.)*

## Known risks
- **Hardware is endless.** The class-driver strategy plus borrowed drivers covers common machines, not every machine. NOVA will publish a list of reference machines, not claim universality.
- **Some protections need an IOMMU.** Without one (some cheap or old machines), driver isolation is weaker: memory protection still holds, DMA confinement does not. NOVA will say so on screen, as it does for SMEP/SMAP today.
- **Porting large driver stacks is a big job.** A Linux GPU driver plus its compatibility layer is far larger than NOVA's whole kernel. It stays in a cell for exactly that reason.
- **Performance claims about real GPUs and CPUs can only be made on real hardware** (with KVM or bare metal), never from TCG numbers.
