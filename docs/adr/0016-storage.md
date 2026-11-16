# ADR-0016: Storage that shares disks safely with other operating systems

**Status:** accepted (iteration 12)

## Context
NOVA runs from RAM; storage is an overlay (ARCHITECTURE §4). People install new operating systems onto machines that already run Windows, macOS or Linux. The most common way an OS installer does lasting harm is by touching a disk it doesn't own: resizing, reformatting, or replacing a boot loader. NOVA needed persistence without ever being that installer.

## Decision
1. **Disk access.** A small PCI scanner and a virtio-blk driver (legacy interface, polled, one DMA bounce area, every request bounds-checked). NOVA reports NVMe/SATA controllers it can see but cannot drive yet, rather than silently showing nothing.
2. **Partition tables are read as hostile input.**
   - **Validation:** GPT headers and entry arrays are CRC-checked, both copies must agree, counts and sizes are bounded, and partitions must lie inside the usable area and must not overlap.
   - **Problems block writes:** any problem makes the disk read-only to NOVA.
   - **Identification:** each partition is recognised by type GUID (Windows, Linux, macOS, EFI, NOVA) and by file-system signature (NTFS, FAT, exFAT, ext2/3/4, APFS, HFS+, BitLocker, LUKS).
3. **NOVA only ever adds.** The single write NOVA makes to a shared table is *adding one NOVA partition in unallocated space*. It never resizes, moves, deletes or re-types another partition, and never touches another OS's boot loader. Making room is left to the owning OS's own tool. A blank disk can be given a GPT only if its first and last MiB are all zero.
4. **Plan, then act.**
   - **Plan:** `disk-plan` (and the Disks app's first step) writes nothing and states exactly what would change.
   - **Act:** `disk-create` requires the plan's fingerprint of the table, so a stale or unseen plan is refused.
   - **Two guards before writing:** the range must be in the computed free space, *and* must not overlap any existing partition.
   - **Write order:** backup entries, backup header, primary entries, primary header; then the table is re-read and checked.
5. **The NOVA store.**
   - **Format:** a key→value log on NOVA's partition. Records are SHA-512-checksummed; a torn write ends the log cleanly.
   - **Compaction:** copies live records into the other half and flips a two-copy, generation-numbered superblock, so it is crash-safe.
   - **App access:** apps reach it only through the `store` capability, in a namespace the kernel chooses (the cell name, or `local:<title>` for apps written here).
6. **Persistence for people.**
   - **`keep`:** Lumen's `keep` state survives restarts.
   - **Saved apps:** apps written in Studio are saved *by source* and rebuilt at boot by the sandboxed compiler, so their capabilities always come from the source.

## Consequences
- **Proven by the acceptance test.** A disk shaped like a real dual-boot machine (EFI, Windows reserved, NTFS, ext4, free space) gets a NOVA partition, and every other partition stays byte-for-byte identical (SHA-256 from the host). An independent GPT parser agrees with the result. A negative control (a deliberately broken planner) leaves the whole disk byte-identical, because the second guard refuses before writing.
- **The firmware writes too.** UEFI firmware (EDK2) quietly repairs a GPT whose other copy is intact, before any OS runs. NOVA can't prevent that and doesn't rely on it.
- **Known gaps:**
  - The store is checksummed but not encrypted or authenticated against someone with the disk.
  - The driver runs in the kernel, with DMA but no IOMMU.
  - Only virtio disks are supported.

  These are listed in SECURITY.md and KNOWN_LIMITATIONS.md.
