# ADR-0027: Installing NOVA on a disk, and starting from it

**Status:** accepted and built. This is step 6 of ADR-0022's plan.

## Context
Until now NOVA ran from its ISO (a CD or USB image): everything in RAM, with the store on a disk (ADR-0016). The owner wants NOVA to see local storage, boot from it and install to it. That means writing a boot partition, which is a new write path. NOVA's rule stays the same: it never writes to space it doesn't own.

## Decision

### What is installed
- **NOVA's own EFI System partition.** FAT32, holding:
  - Limine's `EFI/BOOT/BOOTX64.EFI`;
  - `boot/limine/limine.conf`;
  - the kernel and the signed cells of the running build.
- **NOVA's store** (as before), after it.

Both go in unallocated space on a GPT disk, or on a blank disk that first gets a table. Nothing else on the disk changes:
- no other partition is resized, moved or retyped;
- another system's boot loader, or its EFI partition, is never touched;
- the firmware's boot entries are not changed (on a disk of its own, NOVA starts through the standard fallback path).

### The image is built, signed, then copied
`make iso` builds the boot partition image (`build/esp.img`, 64 MiB) with mtools from the same files as the ISO. It packs that image as the **`install` cell**, signed like every cell, and the ISO loads it. So:
- The installer writes only bytes that passed the cell signature check. NOVA never builds a file system itself; a FAT writer would be new code that parses and writes.
- The image is checked before use: whole sectors, a FAT32 boot sector, at least 32 MiB.
- A NOVA started from its own disk carries no installer image, so it can't install again. Install from the ISO or USB stick.

### Planned, confirmed, guarded
Like the store (ADR-0016):
1. `install-plan <disk> [store MiB]` says exactly what would happen and gives the table's fingerprint (*observe*).
2. `install <disk> <fingerprint>` (*control*, audited) does it:
   - It is refused if the table changed since the plan.
   - The table writer's two guards still apply: the space must be unallocated, and must not overlap any partition.
   - The image is written only inside the new partition, then **read back and compared** before the store is made.

## Tested (`_install` in `tools/nova.py`)
- On an empty disk: a table, the boot partition and the store. A stale fingerprint is refused.
- The boot partition holds exactly the signed image, byte for byte, read from the host.
- On a disk shared with Windows and Linux (EFI system partition, Microsoft reserved, NTFS, ext4), NOVA adds its two partitions in free space. Every other partition is byte-for-byte unchanged (SHA-256 from the host).
- **Starting from the disk with no CD in the machine:** NOVA boots, verifies its cells and uses the store on that disk. Asked to install again, it says it has no installer image.

## Not yet
- **Versions and rollback** (step 7). There is one installed build. Updating means installing a new image next to it, and choosing it at boot.
- No UEFI boot entry is written; a disk shared with another system boots that system's loader. Choosing NOVA there needs the firmware's boot menu, or a later step that adds an entry with the owner's consent.
- BIOS (legacy) boot from the disk is not set up; UEFI only.
- The image always holds the standard set of cells, so installing from `nova-claude.iso` does not carry Claude Code onto the disk.
