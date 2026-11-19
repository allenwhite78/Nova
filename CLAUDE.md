# Working on NOVA (for Claude Code)

You are the principal architect and primary developer of NOVA OS. The project owner is not an OS developer: make sound technical decisions, explain them plainly, and record significant ones as ADRs in `docs/adr/`. The founding brief is `docs/BRIEF.md`; the architecture is `docs/ARCHITECTURE.md`.

## The loop
Use the **nova** MCP tools (see `.mcp.json`), or `python3 tools/nova.py` if MCP is unavailable:
1. `nova_build`: must finish with zero errors and zero warnings.
2. `nova_boot`, then inspect with `nova_command` (`help` lists commands), `nova_screenshot` and `nova_log`.
3. `nova_test`: the milestone acceptance test. **Never claim something works unless a test or a measurement shows it.**

## Security rules (founding principle — see docs/SECURITY.md)
- Default deny, least privilege, capabilities. Never add a command, syscall or path that grants authority implicitly.
- A protection only counts if a test shows it blocking something. New protections need a probe or an attack in `tools/nova.py test`, plus a negative control where practical (disable it, watch the test fail, restore).
- No new crypto primitives in our code; compose vetted ones with standard constructions and known-answer tests (ADR-0006).
- New dependencies need an ADR, a vendored copy and `--locked`.
- Never commit secrets. The cell-signing key lives in `~/.config/nova/keys`; `build/run/agent.key` is per boot.
- Every agent-port command declares its capability in `COMMAND_TABLE` and is audited.
- Parse every input (cells, ELF, syscalls, agent lines) as hostile: bounds, overflow, limits.
- Update the SECURITY.md controls table and known gaps in the same change.

## Rules
- Kernel dependencies: only what an ADR justifies (today: `ed25519-compact`, and `sha2` with `force-soft` for the repository, ADR-0023).
- Every new subsystem gets (a) a boot-trace stage, (b) a self-test where feasible, (c) an agent-port command, and (d) an acceptance check in `tools/nova.py test`.
- Interrupt handlers never lock or allocate; they use atomics and lock-free queues.
- Performance claims go in `docs/BENCHMARKS.md` with method and environment. TCG numbers are not KVM numbers; say which.
- Keep `docs/KNOWN_LIMITATIONS.md` and `docs/ROADMAP.md` current in the same commit as the change.
- Don't silently replace core decisions (Limine, Rust, capability microkernel, Wasm cells, agent port). Propose a superseding ADR instead.
- Look at the screen (`nova_screenshot`) after any UI change.

## Layout
`kernel/src`: `main.rs` (boot sequence) · `arch.rs` · `gdt.rs` · `interrupts.rs` · `memory.rs` (pmm, vmm with W^X kernel space, heap) · `probe.rs` (fault probes) · `security.rs` (posture) · `crypto.rs` · `random.rs` · `cells.rs` (signed cells) · `task.rs` (ring 3, syscalls, ELF loader) · `agent.rs` (authenticated control plane) · `fwcfg.rs` · `gfx.rs` · `ui.rs` · `keyboard.rs` · `limine.rs` · `log.rs` · `time.rs` · `sync.rs` · `serial.rs`
`kernel/src/storage/`: `pci.rs` · `blk.rs` (the kernel side of disks: requests to the `blkdrv` driver cell) · `gpt.rs` (partition tables: read as hostile, only ever *add* in free space) · `store.rs` (NOVA store) · `mod.rs` (disks, plan/create, namespaced store API). `kernel/src/ui/disks.rs` is the Disks app. `tools/mkdisk.py` builds multi-OS test disks and checks them independently.
`apps/src/bin/fsread/`: read-only readers for other systems' file systems (`vfs.rs`, `fat.rs`, `exfat.rs`, `ntfs.rs`, `ext.rs`, `hfsplus.rs`, `apfs.rs`), run as the sandboxed `fsread` cell; `tools/fscheck` builds the same files for the host; `tools/fsref.py` is the independent reference (The Sleuth Kit, libfsapfs); `tools/mkfsimg.py` makes test images with each OS's own tools. `kernel/src/ui/files.rs` is the Files app.
`apps/src/bin/fview/`: the sandboxed file viewer (`inflate.rs`, `png.rs`, `jpeg.rs`, `gif.rs`, `pdf.rs`, `rtf.rs`, `text.rs`, `zip.rs`, `xml.rs`, `office.rs`, `numfmt.rs`, `fmath.rs`, `view.rs`; only `emit`; no_std, so float helpers live in `fmath.rs`); `kernel/src/view.rs` runs it; `tools/fmtcheck` builds it for the host; `tools/fmtref.py` holds the reference decoders; `tools/mkdocs.py` makes test documents with LibreOffice; test files in `tests/formats/`. Hardware design: `docs/HARDWARE.md`.
`kernel/src/devices/`: `acpi.rs` (RSDP/XSDT/DMAR) · `iommu.rs` (Intel VT-d: default-deny DMA, per-driver domains, fault records) · `mod.rs` (device graph, driver grants, MSI-X routing, release order, DMA attack tests) · `service.rs` (driver services: mailbox requests, restart and replay). Driver cells: `apps/src/bin/edudrv.rs` (QEMU `edu` device), `apps/src/bin/blkdrv.rs` (virtio-blk 1.0; the only disk driver: `kernel/src/storage/blk.rs` is just the kernel's client), `apps/src/bin/nvmedrv.rs` (NVMe) and `apps/src/bin/ahcidrv.rs` (SATA), both on the `blkdrv` mailbox protocol (`service::disk_driver` picks the cell), `apps/src/bin/xhcidrv.rs` (USB xHCI; `kernel/src/devices/usb.rs` interprets its records and runs the keyboard gate). `kernel/src/devices/display.rs` + `apps/src/bin/gpudrv.rs`: the GPU output (virtio-gpu 2D, hardware cursor); never call the driver from a present, only from `display::flush` in the idle loop. `tools/nova.py` `screen_pixels("gpu")` / `screenshot(device="gpu")` read the GPU's screen. `kernel/src/devices/net.rs` + `apps/src/bin/netdrv.rs`: the network service (virtio-net driver + smoltcp TCP/IP in one cell; the kernel never parses packets; tests fetch from a host HTTP server at 10.0.2.2). Claude-inside-NOVA plan: ADR-0022. `kernel/src/devices/sound.rs` + `apps/src/bin/hdadrv.rs`: sound (HD Audio, class-matched); tests record output with `record_sound` (QEMU wavcapture on `snd0`) and check pitch by FFT. NVIDIA/AMD plan: ADR-0020. `kernel/src/ui/devices.rs` is the Devices app. Design: `docs/HARDWARE.md`, ADR-0018.
`kernel/src/ui/term.rs`: the terminal window around a Linux program (cells with `terminal = "yes"`, ADR-0024) · `kernel/src/ui/vt.rs`: the terminal emulator (no_std, also built by `tools/vtcheck`; `tools/vtref.py` compares it with pyte on `tests/vt/`) · `kernel/src/tty.rs`: the line discipline. Terminal sessions run in 20 ms turns and park while they wait (`linux::begin_turn`/`park`); drive them with `term-send` and read them with `windows`.
`kernel/src/devices/net.rs` also keeps the owner's network settings (DHCP or static, ADR-0026; `net-set`, the Terminal's `network`). `storage::install_plan`/`install` put NOVA on a disk of its own (ADR-0027; the `install` cell is built by `make iso`). Linux cells may declare one owner secret (`secret = "NAME"`, typed into NOVA's prompt, ADR-0025) and first-start files (`home_seed`).
`kernel/src/repo.rs`: the NOVA repository (git objects in the sha256 format on the store, append-only branches; Linux apps push via `/repo/push`, granted by `repo = "<repo> <branch prefix>"`; ADR-0023; tests rebuild it with real git and `git fsck`).
`kernel/src/ui/darwood.rs` + `kernel/src/web.rs` + `kernel/src/weburl.rs`: Darwood, the web browser (ADR-0028). `linux-apps/darwoodnet.c` is the fetcher cell (`darwood-net`, `net = "web"`: the kernel grants one host per fetch, public-only unless the owner asked; `darwood-net-test` trusts the test CA, chosen with `boot(darwood="test")`); `apps/src/bin/darwood/` is the engine cell (`darwood-engine`, only `emit`; HTTP, gzip, HTML, CSS subset); `tools/webcheck` builds it for the host, `tools/webref.py` is the independent reference, test pages in `tests/web/`. Linux sessions without a terminal: `task::spawn_session` (stdin in, raw stdout as the result, in turns).
`kernel/src/intent.rs`: the intent bar's resolver (answers, fuzzy search, phrases → actions; never acts itself)
`kernel/src/ui/`: `mod.rs` (compositor, spaces, intent bar, input routing) · `apps.rs` (system apps + `ProcApp`, the window around a ring-3 app) · `art.rs` · `kernel/src/ui_proto.rs` (described-UI grammar) · `shell.rs` (Terminal/launcher commands) · `mouse.rs`
`apps/`: ring-3 programs (`hello`, `calculator`, `notes`; attackers `hostile`, `rogue`; `wasm`, the WebAssembly runtime: `engine.rs` interpreter, `jit.rs` + `asm.rs` compiler, `wasi.rs` imports, `selftest.rs`); a binary named like a cell becomes that cell's `app.elf`. A cell whose manifest grants `window` opens as a desktop app.
`lumen-apps/*.lm`: Lumen apps compiled into signed cells at build time (manifest generated from the source). The compiler is `apps/src/bin/lumenc/lumen.rs` (also built for the host as `tools/lumen`); `kernel/src/ui/studio.rs` is Lumen Studio. Language guide: `docs/LUMEN.md`.
`wasm-apps/`: WebAssembly programs (`rustdemo` std Rust, `cdemo` C, `wasmtest` probe, `fifteen` windowed); built modules in `wasm-apps/prebuilt/` become cells' `app.wasm`. `tools/wasmcheck` builds the same engine for the host; `tools/wasmdiff.py` compares it with wasmtime.

## WebAssembly rules
- With memory keys on, compiled code may touch only key-1 memory (linear memory, slots, native stack, the context block). Helpers are entered through `Gen::helper` (rights switched, RCX/RDX preserved) and keep their state in `SIDE`. Anything new the generated code reads must live in that domain. Keep `run wasm 78` (blocked) and its `pku=False` negative control passing.
- `engine.rs` and `wasi.rs` must stay `no_std` + `alloc` and free of NOVA syscalls, so they build unchanged for the host checker.
- Every runtime change: `make wasmcheck`, `wasmcheck --selftest`, and `tools/wasmdiff.py` (and `--jit`) on each prebuilt module must stay IDENTICAL.
- The compiler only consumes validated `Op` lists; anything subtle goes through `num_eval` so both tiers share one definition.
- New imports are allow-listed in `wasi.rs` with exact signatures; hostile cases go in `selftest.rs` or `wasmtest`.

## Storage rules
- NOVA never writes to space it doesn't own: the only change to a shared partition table is adding NOVA's own partitions (its store; its boot partition when installing, ADR-0027) in unallocated space, after a plan, with both guards. The installer writes only the signed `install` cell's image, and reads it back. Any new write path needs a byte-for-byte "other partitions unchanged" test and a negative control.
- Disk contents are hostile input everywhere (tables, file systems, store records).
- Other systems' file systems are read-only and parsed only in the `fsread` cell, never in the kernel. Reader changes: `make fscheck`, then every image in `build/fsimg/` and `tests/fs/` must stay IDENTICAL to `tools/fsref.py`, and `fscheck --fuzz` must report 0 panics.
- Web content (HTTP, HTML, CSS) is read only in the `darwood-engine` cell, never in the kernel; the kernel reads only its page format (`web::parse`, hostile-tested at boot). Engine changes: `make webcheck`, then every `tests/web/*.html` must give its stored `.page` exactly, `tools/webref.py` must say IDENTICAL, and `webcheck --fuzz` must report 0 panics. Darwood's fetches go only through `web::start` (one host per run, public-only unless the owner asked).
- File formats are decoded only in the `fview` cell (only `emit`), never in the kernel. Decoder changes: `make fmtcheck`, then everything in `tests/formats/` and `build/fmtimg/` must still match `tools/fmtref.py`, and `fmtcheck --fuzz` must report 0 panics. A crashing input found by fuzzing goes into `tests/formats/regress/`.

## Driver rules
- Drivers are cells with the `device` capability; the kernel lends one device per run. Drivers get IOVAs, never physical addresses.
- Teardown order is fixed: unmap registers → bus mastering off → remove IOMMU domain → flush → free buffers. Any change needs the after-death test and its negative control to keep passing.
- A device nobody drives stays DMA-blocked. The kernel drives no DMA-capable device; adding one needs an explicit pass-through, an ADR and a note in SECURITY.md.
- Driver services can run nested inside another task's system call: syscalls that may reach storage or wait on a device must finish via `Later`, after the process table is unlocked. Never hold a `SpinLock` across `task::call_driver`.
- USB: device descriptors and reports are parsed only in `xhcidrv`; the kernel accepts fixed 64-byte records. A new keyboard is never believed without the gate (tests: injection blocked + negative control). Tests type on USB devices with `usb_type` (QMP `input-send-event device=vga`; USB keyboards are added with `display=vga`).
- The kernel owns interrupt routing (MSI-X table pages are never mapped into drivers). Driver-side virtio must negotiate `VIRTIO_F_ACCESS_PLATFORM`.

## Linux personality rules (ADR-0021)
- `kernel/src/linux.rs` answers Linux system calls inside NOVA's rules; never add a call that reaches outside the cell (files, exec, sockets) without a capability and an attack test. Implement calls on demand from `run`'s "not supported yet" list.
- Linux test programs live in `linux-apps/` (`make linux-apps` → `linux-apps/prebuilt/`); host comparison runs use a scratch copy of the cell's files, never the source tree. Never run `lxhostile` on the host (it really tries exec and fork).

## Desktop rules
- Apps (kernel or ring 3) never call into the desktop; they return `Action`s. Anything that can re-enter the desktop is deferred until its lock is released.
- Ring-3 apps describe UI via `ui_proto`; every new element needs grammar limits and hostile cases in `ui_proto::self_test`.
- Every window must `describe()` itself in text, so agents and tests can read it.
