# ADR-0001: Rust kernel, booted by Limine under UEFI

**Status:** accepted (Milestone 1)

## Context
The brief asks for a native x86-64 UEFI-bootable OS, developed in QEMU, with the kernel loaded into RAM. It suggests Rust.

## Decision
- The kernel is written in Rust (`no_std`, `x86_64-unknown-none`, stable toolchain). It has no external crates.
- Boot uses **Limine 9.x**, vendored as pinned binaries. A hand-written implementation of the Limine protocol (`kernel/src/limine.rs`, about 200 lines) replaces the `limine` crate.
- The ISO is hybrid: UEFI (primary target) and legacy BIOS both work.

## Why not write our own UEFI loader?
A loader is necessary but not differentiating. Limine already does the hard parts correctly: memory map normalisation, GOP framebuffer setup, higher-half mapping, module loading and HHDM. Writing our own would consume a milestone and add risk while giving NOVA nothing distinctive. If NOVA later needs measured boot or Secure Boot chains that Limine cannot provide, a NOVA loader can replace it behind the same protocol.

## Consequences
- The kernel starts in long mode, with paging on and a framebuffer ready, about 10 ms into kernel time.
- Building without the prebuilt `x86_64-unknown-none` standard library is supported through `-Zbuild-std` (see `docs/BUILDING.md`).
