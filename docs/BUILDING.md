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

## Commands
| | |
|---|---|
| `make` | build `build/nova.iso` |
| `make test` | Milestone acceptance test (boots, verifies 27 checks, takes screenshots) |
| `make run` | boot in a QEMU window (interactive) |
| `make run-headless` | boot in the background for `nova.py` / MCP tools |
| `make fonts` | regenerate glyph atlases (needs Pillow and the Inter and DejaVu fonts) |
| `make clean` | remove build outputs |

`nova.py` uses KVM (Linux) or HVF (macOS) automatically when available, which is much faster than TCG.

## Real hardware
`build/nova.iso` is a hybrid image and can be written to a USB stick (`dd`). This is untested in Milestone 1. Expected gaps: machines without a legacy PIC/PIT or PS/2 keyboard emulation, and framebuffers that are not 32 bpp.
