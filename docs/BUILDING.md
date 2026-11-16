# Building and running NOVA

## Requirements
- Rust (stable, via rustup)
- QEMU (`qemu-system-x86_64`) and OVMF UEFI firmware
- `xorriso`, `make`, a C compiler (to build Limine's small host tool), Python 3

Ubuntu/Debian:
```sh
sudo apt install qemu-system-x86 ovmf xorriso make gcc python3
rustup target add x86_64-unknown-none
```
macOS (Homebrew): `brew install qemu xorriso`; `nova.py` finds QEMU's bundled edk2 firmware automatically. Otherwise set `NOVA_OVMF_CODE` and `NOVA_OVMF_VARS`.

### No `x86_64-unknown-none` target available?
The Makefile detects this and builds `core`/`alloc` from source with `-Zbuild-std` (using `RUSTC_BOOTSTRAP=1` on the stable compiler). That needs the standard library sources in the sysroot: `rustup component add rust-src`, or clone `rust-lang/rust` at your compiler's version tag and place its `library/` directory at `$(rustc --print sysroot)/lib/rustlib/src/rust/library`.

### WebAssembly programs (optional)
The OS build uses the modules in `wasm-apps/prebuilt/`, so you don't need anything extra to build NOVA. To rebuild them (`make wasm`) you need:
- **Rust std for WASI** (`rustdemo`, `wasmtest`): built from source with `-Zbuild-std=std,panic_abort` for `wasm32-wasip1`. It links against a WASI libc. We use Zig's bundled wasi-libc. `pip install ziglang`, then copy `crt1-command.o`, `libc.a`, `libzigc.a` and `libcompiler_rt.a` from a `zig build-lib`/`zig cc --target=wasm32-wasi` build cache into `$(rustc --print sysroot)/lib/rustlib/wasm32-wasip1/lib/self-contained/`. The Makefile passes `-lzigc -lcompiler_rt` to the linker. (`rustup target add wasm32-wasip1` replaces all of this where rustup can download targets.)
- **C** (`cdemo`): `python3 -m ziglang cc --target=wasm32-wasi`.
- **Rust no_std** (`fifteen`): `wasm32-unknown-unknown` with `-Zbuild-std=core,panic_abort`.
- **Differential tests**: `pip install wasmtime` provides the reference runtime used by `make test` and `tools/wasmdiff.py`. Without it the test compares against NOVA's own engine built for the host (`make wasmcheck`) and says so.

### Disks
`make test` builds its own test disks in `build/run/` (`tools/mkdisk.py`: a multi-OS disk with EFI, Windows and Linux partitions, a blank disk, a damaged one and a hostile one). To boot with disks by hand: `python3 tools/mkdisk.py multi build/run/multi.img`, then `NOVA_DISKS=build/run/multi.img python3 tools/nova.py boot`. `python3 tools/mkdisk.py show <img>` checks a disk with an independent GPT parser. Prefix an image with `nvme:` or `sata:` to attach it as an NVMe SSD or a SATA disk instead of a virtio disk (`NOVA_DISKS=nvme:a.img:sata:b.img`).

### Other systems' file systems (iteration 13)
The test builds Windows, Linux and USB-stick file systems **with those systems' own tools** and compares NOVA's readers with independent ones. It needs:
- **Tools to make the file systems:** `apt install dosfstools mtools ntfs-3g exfatprogs exfat-fuse e2fsprogs fuse2fs`, plus FUSE (`/dev/fuse`). `tools/mkfsimg.py <dir>` builds them (about 30 s); `make test` caches them in `build/fsimg/`.
- **Reference readers:** `pip install pytsk3 libfsapfs-python` (The Sleuth Kit and libfsapfs) for `tools/fsref.py`.
- **Test images from macOS and Windows:** in `tests/fs/`, from the dfvfs project (Apache-2.0, `tests/fs/LICENSE.dfvfs`).

**File formats (iteration 14):** `apt install libreoffice-core libreoffice-writer libreoffice-calc libreoffice-impress` (to make test documents and read OpenDocument as a reference) and `pip install pypng python-docx python-pptx openpyxl pillow`, plus `apt install poppler-utils libjpeg-turbo-progs` (pdftotext as the PDF reference; cjpeg to make JPEGs in unusual chroma layouts). `tools/mkdocs.py <dir>` builds the documents; `make fmtcheck` builds the viewer for the host (`fmtcheck <file>`, `fmtcheck --fuzz <file> [n]`); `python3 tools/fmtref.py <file>` prints the reference.

`make fscheck` builds NOVA's readers for the host: `tools/fscheck/target/release/fscheck <image>` prints every file as JSON (compare with `python3 tools/fsref.py <image>`), and `fscheck --fuzz <image> [n]` runs corrupted copies. `python3 tools/mkdisk.py osdisk|mbrstick|loopfs|corrupt <out> [images dir]` builds the disks the test boots with.

## Signing keys
NOVA only loads cells signed by the key compiled into the kernel. On first build, `make` creates a development key pair in `~/.config/nova/keys/` (override with `KEY_DIR=…`). The secret half never enters the repository or the build tree; only `build/keys/cell-signing.pub` is embedded in the kernel. Keep the secret key private. Anyone holding it can sign software your NOVA builds will run. Each developer gets their own key; cells signed by one developer's key will not load on another's build.

`tools/novacell/target/release/novacell inspect build/cells/hello.cell` shows a cell's contents, signer and SHA-512 measurement.

## Dependencies
One crate, `ed25519-compact` (zero transitive dependencies), vendored in `vendor/crates/` and pinned in `Cargo.lock` (ADR-0006). Normal builds are `--locked --offline`.

## Commands
| | |
|---|---|
| `make` | build `build/nova.iso`, and `build/nova-big.iso` (the same plus Node.js, for the Node checks) |
| `make vtcheck` | The terminal emulator and line discipline built for the host; `tools/vtref.py compare` checks it against pyte (`pip install pyte`), `vtcheck --fuzz <seed> <n>` fuzzes it; `tools/vtref.py record` re-records `tests/vt/` from real programs |
| `make test` | Acceptance test: 307 checks: boot, hardening, hostile programs and apps, forged clients, WebAssembly compatibility against wasmtime, shared disks, other systems' file systems against The Sleuth Kit, and the desktop driven by real keys and mouse clicks (10–14 minutes under TCG) |
| `make fscheck` | NOVA's file-system readers built for the host, for comparison and fuzzing |
| `make fmtcheck` | NOVA's file viewer built for the host, for comparison and fuzzing |
| `make wasm` | rebuild the WebAssembly programs in `wasm-apps/` into `wasm-apps/prebuilt/` (see above) |
| `make wasmcheck` | build NOVA's Wasm engine for the host; `python3 tools/wasmdiff.py <module.wasm>` compares it with wasmtime |
| `make run` | boot in a QEMU window (interactive; click inside to capture the mouse, Ctrl+Alt+G to release) |
| `make run-headless` | boot in the background for `nova.py` / MCP tools |
| `make fonts` | regenerate glyph atlases (needs Pillow and the Inter and DejaVu fonts) |
| `make clean` | remove build outputs |

`nova.py` uses KVM (Linux) or HVF (macOS) automatically when available, which is much faster than TCG.

## Real hardware
`build/nova.iso` is a hybrid image and can be written to a USB stick (`dd`). This is untested in Milestone 1. Expected gaps: machines without a legacy PIC/PIT or PS/2 keyboard emulation, and framebuffers that are not 32 bpp.
