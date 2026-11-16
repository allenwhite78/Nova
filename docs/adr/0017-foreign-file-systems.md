# ADR-0017: Reading other systems' file systems, read-only and sandboxed

**Status:** accepted (iteration 13)

## Context
People keep their files on disks formatted by Windows (NTFS, exFAT, FAT), Linux (ext2/3/4) and macOS (APFS, HFS+). USB sticks and SD cards are usually FAT or exFAT, often with **no partition table at all**, or with an old MBR table. NOVA should open all of them.

File-system parsers are a classic attack surface: a disk image is attacker-controlled input (a stick found in a car park), and a parser bug in a kernel is a kernel compromise. Writing to another OS's file system is also the second most common way an installer breaks a machine.

## Decision
1. **Read-only by construction.** There is no write path: no write syscall, no write code in the readers. NOVA never changes another system's files.
2. **The parsers run in ring 3, not the kernel.** They live in the `fsread` cell: native Rust, `no_std`, signed. It holds two capabilities:
   - `emit`: hand back one result;
   - `volume`: new. Holding it only makes a program eligible. For each run, the **kernel** grants read access to exactly one partition (`run_with_volume`). `SYS_VOLUME_READ(offset, buffer, length)` is bounded to that partition (≤1 MiB per call, overflow-checked), and the buffer must be the program's own writable memory.

   A program without the capability is refused. So is a program with it but no grant. A parser bug can at worst make `fsread` fail.
3. **Hostile-input rules in every reader.**
   - **Checks:** offsets and multiplications are checked; every loop is bounded.
   - **Checksums verified:** NTFS update-sequence fixups, exFAT entry-set checksums, FAT long-name checksums, APFS Fletcher-64 on every object.
   - **Loops in the tree:** folder walks skip folders that are their own ancestors (directory loops) and have a listing budget.
   - **Limits:** a 1 MiB stack, a 2 s CPU watchdog, and the 64 MiB memory quota back all of this up.
4. **Formats, version 1.** The readers are `apps/src/bin/fsread/*.rs`, about 2,000 lines with no dependencies:

   | File system | What is supported |
   |---|---|
   | FAT12/16/32 | long names |
   | exFAT | contiguous and chained files, valid-data length |
   | NTFS | MFT runlists, `$I30` index root and allocation (with `$BITMAP`), resident data, sparse runs, initialized size |
   | ext2/3/4 | block maps (to triple-indirect), extent trees, inline data, 64-bit descriptors |
   | HFS+/HFSX | catalog B-tree, extents-overflow file |
   | APFS | newest valid checkpoint, object maps, file-system tree, plain and hashed directory records, data streams, sparse extents |

   Refused with a plain message:
   - NTFS compression and EFS;
   - HFS+/APFS transparent compression;
   - encrypted APFS (FileVault);
   - BitLocker and LUKS (recognised).
5. **Where volumes come from.** Partitions on GPT and MBR disks, and disks with **no partition table**. A boot sector at LBA 0 is recognised *before* an MBR is assumed, because a FAT boot sector also ends in `55AA`. Its boot code would otherwise be read as partitions. Such disks are read-only to NOVA in every sense: they can't be given a NOVA partition.
6. **Proof against independent implementations.** NOVA's readers are compared file by file (path, size, SHA-256 or SHA-512) with The Sleuth Kit (`pytsk3`) and libfsapfs. The tests run on:
   - **Images built by each OS's own tools:** `mkfs.ntfs` and ntfs-3g, `mkfs.exfat` and exfat-fuse, mkfs.vfat and mtools, mkfs.ext4 / mkfs.ext2 and fuse2fs (`tools/mkfsimg.py`).
   - **Published test images (dfvfs, Apache-2.0):** made on Windows and macOS (`tests/fs/`).

   The same source files build for the host (`tools/fscheck`) and are fuzzed there with corruption aimed at the exact bytes a clean walk reads.

## Consequences
- **What is proven:**
  - Windows, Linux and Mac files are visible in NOVA's Files app, and through the agent port (`volumes`, `vol-ls`, `vol-walk`, `vol-get`).
  - The test images include the awkward cases: Unicode names, 300-entry folders (NTFS index allocation), a depth-1 ext4 extent tree, ext2 double-indirect blocks, fragmented and sparse files, and a 3 MiB file.
  - Every disk stays byte-for-byte identical after NOVA has read it.
- **The fuzzing found real bugs.** Two integer overflows (ext superblock arithmetic, NTFS runlist offsets) would have been panics. In the sandbox they would only have stopped `fsread`; they are fixed.
- **Each request spawns a fresh `fsread` process** (about 10–20 ms under TCG). That is simple and leaves no state behind, but repeated reads re-parse metadata. A cached, long-lived reader is a later optimisation.
- **Not yet:**
  - writing (deliberately);
  - NTFS attribute lists (very fragmented or huge folders);
  - compressed files;
  - CJK and emoji glyphs in the UI fonts (names are read correctly, and drawn as boxes);
  - MBR extended/logical partitions;
  - file-system journals: a disk that wasn't cleanly unmounted is read as-is. NOVA doesn't replay the journal, so the very latest changes may be missing.
