//! Partition tables shared with other operating systems.
//!
//! Rules, because a disk may hold Windows, macOS or Linux:
//! - Reading is always safe; writing is rare, explicit and narrow.
//! - NOVA only ever *adds* a partition in **unallocated** space. It never moves, resizes,
//!   deletes or re-types another partition, and never touches the protective MBR's boot
//!   code or any other OS's boot loader.
//! - Before writing, both GPT copies must be valid (CRC32 of header and entries) and agree;
//!   after writing, the table is re-read and checked. A disk with no partition table is
//!   initialised only if its first and last MiB are entirely blank.
//! - Everything read from disk is hostile: sizes, counts and LBAs are bounded and checked.

use super::blk::{IoError, BlockDev, SECTOR};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

pub type Guid = [u8; 16];

/// NOVA's partition type: "NOVASTOR" in the GUID.
pub const NOVA_TYPE: Guid = guid(0x4e4f5641, 0x5354, 0x4f52, [0x80, 0x00, 0x4e, 0x4f, 0x56, 0x41, 0x00, 0x01]);
pub const ESP: Guid = guid(0xC12A7328, 0xF81F, 0x11D2, [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]);
const MS_BASIC: Guid = guid(0xEBD0A0A2, 0xB9E5, 0x4433, [0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7]);
const MS_RESERVED: Guid = guid(0xE3C9E316, 0x0B5C, 0x4DB8, [0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE]);
const MS_RECOVERY: Guid = guid(0xDE94BBA4, 0x06D1, 0x4D40, [0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC]);
const LINUX_FS: Guid = guid(0x0FC63DAF, 0x8483, 0x4772, [0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4]);
const LINUX_SWAP: Guid = guid(0x0657FD6D, 0xA4AB, 0x43C4, [0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F]);
const LINUX_LVM: Guid = guid(0xE6D6D379, 0xF507, 0x44C2, [0xA2, 0x3C, 0x23, 0x8F, 0x2A, 0x3D, 0xF9, 0x28]);
const APPLE_APFS: Guid = guid(0x7C3457EF, 0x0000, 0x11AA, [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC]);
const APPLE_HFS: Guid = guid(0x48465300, 0x0000, 0x11AA, [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC]);

const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> Guid {
    let a = a.to_le_bytes();
    let b = b.to_le_bytes();
    let c = c.to_le_bytes();
    [a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

#[derive(Clone, Debug)]
pub struct Partition {
    pub index: usize,
    pub type_guid: Guid,
    pub first: u64,
    pub last: u64,
    pub name: String,
    /// Who it belongs to and what is in it, from the type GUID and the first sectors.
    pub owner: &'static str,
    pub fs: &'static str,
}

impl Partition {
    pub fn sectors(&self) -> u64 {
        self.last - self.first + 1
    }
}

#[derive(Clone, Debug)]
pub struct Table {
    pub scheme: &'static str, // "gpt", "mbr", "none"
    pub sectors: u64,
    pub disk_guid: Guid,
    pub first_usable: u64,
    pub last_usable: u64,
    pub entries_lba: u64,
    pub num_entries: u32,
    pub entry_size: u32,
    pub parts: Vec<Partition>,
    /// Problems found (a damaged backup, overlaps…). Any problem makes the table read-only.
    pub problems: Vec<String>,
    pub raw_entries: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub struct Extent {
    pub first: u64,
    pub last: u64,
}

fn rd(b: &[u8], at: usize, n: usize) -> u64 {
    let mut v = 0u64;
    for i in 0..n {
        v |= (b[at + i] as u64) << (8 * i);
    }
    v
}

fn owner_of(t: &Guid) -> &'static str {
    match *t {
        x if x == ESP => "EFI System (boot loaders)",
        x if x == MS_BASIC => "Windows data",
        x if x == MS_RESERVED => "Windows reserved",
        x if x == MS_RECOVERY => "Windows recovery",
        x if x == LINUX_FS => "Linux",
        x if x == LINUX_SWAP => "Linux swap",
        x if x == LINUX_LVM => "Linux LVM",
        x if x == APPLE_APFS => "macOS (APFS)",
        x if x == APPLE_HFS => "macOS (HFS+)",
        x if x == NOVA_TYPE => "NOVA",
        _ => "other",
    }
}

/// Recognise a file system by its signature (reads the first 4 KiB of the partition).
pub fn sniff(dev: &mut BlockDev, first: u64) -> &'static str {
    let mut b = vec![0u8; 4096];
    if dev.read(first, &mut b).is_err() {
        return "unreadable";
    }
    if &b[3..11] == b"NTFS    " {
        "NTFS"
    } else if &b[3..11] == b"EXFAT   " {
        "exFAT"
    } else if &b[3..11] == b"-FVE-FS-" {
        "BitLocker (encrypted)"
    } else if &b[82..87] == b"FAT32" {
        "FAT32"
    } else if &b[54..59] == b"FAT16" || &b[54..59] == b"FAT12" {
        "FAT"
    } else if rd(&b, 1080, 2) == 0xEF53 {
        let incompat = rd(&b, 1024 + 0x60, 4);
        if incompat & 0x40 != 0 {
            "ext4"
        } else if rd(&b, 1024 + 0x5C, 4) & 0x4 != 0 {
            "ext3"
        } else {
            "ext2"
        }
    } else if &b[32..36] == b"NXSB" {
        "APFS"
    } else if &b[1024..1026] == b"H+" || &b[1024..1026] == b"HX" {
        "HFS+"
    } else if &b[0..6] == b"LUKS\xba\xbe" {
        "LUKS (encrypted)"
    } else if &b[0..8] == b"NOVASTOR" {
        "NOVA store"
    } else if b.iter().all(|&x| x == 0) {
        "empty"
    } else {
        "unknown"
    }
}

/// A file system that starts at sector 0 (no partition table), if any.
fn whole_disk_fs(dev: &mut BlockDev) -> Option<&'static str> {
    match sniff(dev, 0) {
        f @ ("NTFS" | "exFAT" | "FAT32" | "FAT" | "ext2" | "ext3" | "ext4" | "APFS" | "HFS+" | "BitLocker (encrypted)" | "LUKS (encrypted)") => Some(f),
        _ => None,
    }
}

/// Read and check the partition table. Never fails: problems are reported in the table.
pub fn read(dev: &mut BlockDev) -> Result<Table, IoError> {
    let mut t = Table {
        scheme: "none",
        sectors: dev.sectors,
        disk_guid: [0; 16],
        first_usable: 0,
        last_usable: 0,
        entries_lba: 0,
        num_entries: 0,
        entry_size: 0,
        parts: Vec::new(),
        problems: Vec::new(),
        raw_entries: Vec::new(),
    };
    if dev.sectors < 64 {
        t.problems.push("disk too small".into());
        return Ok(t);
    }
    let mut mbr = vec![0u8; SECTOR];
    dev.read(0, &mut mbr)?;
    let mbr_ok = mbr[510] == 0x55 && mbr[511] == 0xAA;
    let protective = mbr_ok && (0..4).any(|i| mbr[446 + 16 * i + 4] == 0xEE);
    let mut hdr = vec![0u8; SECTOR];
    dev.read(1, &mut hdr)?;
    if &hdr[0..8] == b"EFI PART" {
        t.scheme = "gpt";
        match parse_header(dev, &hdr, 1) {
            Ok(h) => {
                t.disk_guid = h.disk_guid;
                t.first_usable = h.first_usable;
                t.last_usable = h.last_usable;
                t.entries_lba = h.entries_lba;
                t.num_entries = h.num;
                t.entry_size = h.size;
                t.raw_entries = h.entries.clone();
                // The backup copy must exist and agree.
                let mut bh = vec![0u8; SECTOR];
                match dev.read(h.alternate, &mut bh) {
                    Ok(()) => match parse_header(dev, &bh, h.alternate) {
                        Ok(b) => {
                            if b.entries != h.entries || b.first_usable != h.first_usable || b.last_usable != h.last_usable {
                                t.problems.push("the backup partition table differs from the primary".into());
                            }
                        }
                        Err(e) => t.problems.push(format!("backup partition table: {}", e)),
                    },
                    Err(_) => t.problems.push("backup partition table unreadable".into()),
                }
                if !protective {
                    t.problems.push("no protective MBR (hybrid or damaged)".into());
                }
                for i in 0..h.num as usize {
                    let e = &h.entries[i * h.size as usize..(i + 1) * h.size as usize];
                    let type_guid: Guid = e[0..16].try_into().unwrap();
                    if type_guid == [0; 16] {
                        continue;
                    }
                    let first = rd(e, 32, 8);
                    let last = rd(e, 40, 8);
                    if first > last || first < h.first_usable || last > h.last_usable {
                        t.problems.push(format!("partition {} lies outside the usable area", i + 1));
                        continue;
                    }
                    let name: String = char::decode_utf16((0..36).map(|k| rd(e, 56 + 2 * k, 2) as u16).take_while(|&c| c != 0))
                        .map(|c| c.unwrap_or('?'))
                        .filter(|c| !c.is_control())
                        .collect();
                    t.parts.push(Partition {
                        index: i,
                        type_guid,
                        first,
                        last,
                        name,
                        owner: owner_of(&type_guid),
                        fs: "",
                    });
                }
            }
            Err(e) => t.problems.push(format!("primary partition table: {}", e)),
        }
    } else if let Some(fs) = whole_disk_fs(dev) {
        // No partition table: one file system covers the whole disk ("superfloppy"), as on
        // many USB sticks and SD cards. A FAT boot sector also ends in 55AA, so this must be
        // checked before treating sector 0 as an MBR, or its boot code would be read as
        // partitions.
        t.scheme = "none";
        t.parts.push(Partition {
            index: 0,
            type_guid: [0; 16],
            first: 0,
            last: dev.sectors - 1,
            name: String::new(),
            owner: "whole disk",
            fs,
        });
        t.problems.push("no partition table (one file system on the whole disk): NOVA only reads it".into());
    } else if mbr_ok && !protective {
        t.scheme = "mbr";
        for i in 0..4 {
            let e = &mbr[446 + 16 * i..446 + 16 * (i + 1)];
            let kind = e[4];
            let first = rd(e, 8, 4);
            let count = rd(e, 12, 4);
            if kind == 0 || count == 0 {
                continue;
            }
            if first + count > dev.sectors {
                t.problems.push(format!("MBR partition {} lies past the end of the disk", i + 1));
                continue;
            }
            let owner = match kind {
                0x07 => "Windows data",
                0x0B | 0x0C | 0x0E => "FAT",
                0x83 => "Linux",
                0x82 => "Linux swap",
                0xAF => "macOS",
                0xEF => "EFI System (boot loaders)",
                _ => "other",
            };
            t.parts.push(Partition { index: i, type_guid: [0; 16], first, last: first + count - 1, name: String::new(), owner, fs: "" });
        }
        t.problems.push("MBR disk: NOVA reads it but only adds partitions to GPT disks".into());
    }
    // Overlaps make every write unsafe.
    let mut sorted: Vec<(u64, u64)> = t.parts.iter().map(|p| (p.first, p.last)).collect();
    sorted.sort();
    for w in sorted.windows(2) {
        if w[1].0 <= w[0].1 {
            t.problems.push("partitions overlap".into());
        }
    }
    for i in 0..t.parts.len() {
        let first = t.parts[i].first;
        t.parts[i].fs = sniff(dev, first);
    }
    Ok(t)
}

struct Header {
    disk_guid: Guid,
    alternate: u64,
    first_usable: u64,
    last_usable: u64,
    entries_lba: u64,
    num: u32,
    size: u32,
    entries: Vec<u8>,
}

fn parse_header(dev: &mut BlockDev, h: &[u8], at: u64) -> Result<Header, String> {
    if &h[0..8] != b"EFI PART" {
        return Err("no GPT signature".into());
    }
    let hsize = rd(h, 12, 4) as usize;
    if !(92..=SECTOR).contains(&hsize) {
        return Err("bad header size".into());
    }
    let mut copy = h[..hsize].to_vec();
    copy[16..20].fill(0);
    if crc32(&copy) != rd(h, 16, 4) as u32 {
        return Err("header checksum mismatch".into());
    }
    if rd(h, 24, 8) != at {
        return Err("header is not where it says it is".into());
    }
    let alternate = rd(h, 32, 8);
    let first_usable = rd(h, 40, 8);
    let last_usable = rd(h, 48, 8);
    let entries_lba = rd(h, 72, 8);
    let num = rd(h, 80, 4) as u32;
    let size = rd(h, 84, 4) as u32;
    if num == 0 || num > 1024 || size < 128 || size > 1024 || size % 8 != 0 {
        return Err("implausible partition entry array".into());
    }
    if alternate >= dev.sectors || last_usable >= dev.sectors || first_usable > last_usable || entries_lba >= dev.sectors {
        return Err("addresses beyond the disk".into());
    }
    let bytes = (num as usize * size as usize + SECTOR - 1) / SECTOR * SECTOR;
    let mut entries = vec![0u8; bytes];
    dev.read(entries_lba, &mut entries).map_err(|_| "entries unreadable".to_string())?;
    entries.truncate(num as usize * size as usize);
    if crc32(&entries) != rd(h, 88, 4) as u32 {
        return Err("partition entries checksum mismatch".into());
    }
    Ok(Header { disk_guid: h[56..72].try_into().unwrap(), alternate, first_usable, last_usable, entries_lba, num, size, entries })
}

const ALIGN: u64 = 2048; // 1 MiB

/// Unallocated space, aligned to 1 MiB, largest first.
pub fn free_extents(t: &Table) -> Vec<Extent> {
    if t.scheme != "gpt" {
        return Vec::new();
    }
    let mut used: Vec<(u64, u64)> = t.parts.iter().map(|p| (p.first, p.last)).collect();
    used.sort();
    let mut out = Vec::new();
    let mut cur = t.first_usable;
    let mut push = |a: u64, b: u64| {
        let a = (a + ALIGN - 1) / ALIGN * ALIGN;
        let b = (b + 1) / ALIGN * ALIGN;
        if b > a && b - a >= ALIGN * 8 {
            out.push(Extent { first: a, last: b - 1 });
        }
    };
    for (f, l) in used {
        if f > cur {
            push(cur, f - 1);
        }
        cur = cur.max(l + 1);
    }
    if cur <= t.last_usable {
        push(cur, t.last_usable);
    }
    out.sort_by(|a, b| (b.last - b.first).cmp(&(a.last - a.first)));
    out
}

/// A fingerprint of the table as read: a plan is only carried out if nothing changed since.
pub fn fingerprint(t: &Table) -> u32 {
    let mut v = t.raw_entries.clone();
    v.extend_from_slice(&t.sectors.to_le_bytes());
    v.extend_from_slice(&t.disk_guid);
    crc32(&v)
}

fn put(b: &mut [u8], at: usize, v: u64, n: usize) {
    for i in 0..n {
        b[at + i] = (v >> (8 * i)) as u8;
    }
}

fn header_bytes(t: &Table, my: u64, alt: u64, entries_lba: u64, entries_crc: u32) -> Vec<u8> {
    let mut h = vec![0u8; SECTOR];
    h[0..8].copy_from_slice(b"EFI PART");
    put(&mut h, 8, 0x0001_0000, 4);
    put(&mut h, 12, 92, 4);
    put(&mut h, 24, my, 8);
    put(&mut h, 32, alt, 8);
    put(&mut h, 40, t.first_usable, 8);
    put(&mut h, 48, t.last_usable, 8);
    h[56..72].copy_from_slice(&t.disk_guid);
    put(&mut h, 72, entries_lba, 8);
    put(&mut h, 80, t.num_entries as u64, 4);
    put(&mut h, 84, t.entry_size as u64, 4);
    put(&mut h, 88, entries_crc as u64, 4);
    let c = crc32(&h[..92]);
    put(&mut h, 16, c as u64, 4);
    h
}

/// Add a NOVA partition covering `ext` (which must be unallocated). Writes, in order: the
/// backup entries and header, then the primary entries and header, then re-reads to check.
pub fn add_nova_partition(dev: &mut BlockDev, expect_fp: u32, ext: Extent, unique: Guid) -> Result<Partition, String> {
    add_partition(dev, expect_fp, ext, unique, NOVA_TYPE, "NOVA")
}

/// The same for any partition type NOVA adds: its own store, or its own boot partition
/// (an EFI System partition, ADR-0027). Same two guards, same order of writes.
pub fn add_partition(dev: &mut BlockDev, expect_fp: u32, ext: Extent, unique: Guid, kind: Guid, name: &str) -> Result<Partition, String> {
    let t = read(dev).map_err(|e| format!("{:?}", e))?;
    if fingerprint(&t) != expect_fp {
        return Err("the partition table changed since the plan was made; plan again".into());
    }
    if !t.problems.is_empty() {
        return Err(format!("the partition table has problems, so NOVA will not write to it: {}", t.problems.join("; ")));
    }
    if t.scheme != "gpt" {
        return Err("not a GPT disk".into());
    }
    if !free_extents(&t).iter().any(|f| ext.first >= f.first && ext.last <= f.last) || ext.first > ext.last {
        return Err("that range is not unallocated space".into());
    }
    // A second, independent guard before anything is written: the new range must not touch
    // any existing partition, and must sit inside the usable area.
    if ext.first < t.first_usable || ext.last > t.last_usable || t.parts.iter().any(|p| ext.first <= p.last && p.first <= ext.last) {
        return Err("that range overlaps an existing partition; nothing was written".into());
    }
    let slot = (0..t.num_entries as usize)
        .find(|&i| t.raw_entries[i * t.entry_size as usize..i * t.entry_size as usize + 16].iter().all(|&b| b == 0))
        .ok_or("no free partition entry")?;
    let mut entries = t.raw_entries.clone();
    let e = &mut entries[slot * t.entry_size as usize..(slot + 1) * t.entry_size as usize];
    e[0..16].copy_from_slice(&kind);
    e[16..32].copy_from_slice(&unique);
    put(e, 32, ext.first, 8);
    put(e, 40, ext.last, 8);
    put(e, 48, 0, 8);
    for (k, ch) in name.encode_utf16().take(36).enumerate() {
        put(e, 56 + 2 * k, ch as u64, 2);
    }
    let crc = crc32(&entries);
    let mut padded = entries.clone();
    padded.resize((entries.len() + SECTOR - 1) / SECTOR * SECTOR, 0);
    let backup_hdr_lba = dev.sectors - 1;
    let backup_entries_lba = backup_hdr_lba - (padded.len() / SECTOR) as u64;
    if backup_entries_lba <= t.last_usable {
        return Err("no room for the backup table where GPT puts it".into());
    }
    let w = |dev: &mut BlockDev, lba: u64, b: &[u8]| dev.write(lba, b).map_err(|e| format!("write failed: {:?}", e));
    w(dev, backup_entries_lba, &padded)?;
    w(dev, backup_hdr_lba, &header_bytes(&t, backup_hdr_lba, 1, backup_entries_lba, crc))?;
    w(dev, t.entries_lba, &padded)?;
    w(dev, 1, &header_bytes(&t, 1, backup_hdr_lba, t.entries_lba, crc))?;
    let after = read(dev).map_err(|e| format!("{:?}", e))?;
    if !after.problems.is_empty() {
        return Err(format!("check after writing failed: {}", after.problems.join("; ")));
    }
    after.parts.into_iter().find(|p| p.index == slot).ok_or_else(|| "the new partition is missing after writing".to_string())
}

/// Give a blank disk a GPT (a protective MBR, 128 entries, both copies). Refused unless the
/// first and last MiB are entirely zero: NOVA never overwrites anything that might be data.
pub fn create_table(dev: &mut BlockDev, disk_guid: Guid) -> Result<(), String> {
    let mib = 2048u64;
    if dev.sectors < 8 * mib {
        return Err("disk too small".into());
    }
    let mut buf = vec![0u8; mib as usize * SECTOR];
    for lba in [0, dev.sectors - mib] {
        dev.read(lba, &mut buf).map_err(|e| format!("{:?}", e))?;
        if buf.iter().any(|&b| b != 0) {
            return Err("the disk is not blank; NOVA will only add a partition table to an empty disk".into());
        }
    }
    let mut mbr = vec![0u8; SECTOR];
    let e = &mut mbr[446..462];
    e[1] = 0;
    e[2] = 2;
    e[4] = 0xEE;
    e[5] = 0xFF;
    e[6] = 0xFF;
    e[7] = 0xFF;
    put(e, 8, 1, 4);
    put(e, 12, (dev.sectors - 1).min(0xFFFF_FFFF), 4);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    let t = Table {
        scheme: "gpt",
        sectors: dev.sectors,
        disk_guid,
        first_usable: 34,
        last_usable: dev.sectors - 34,
        entries_lba: 2,
        num_entries: 128,
        entry_size: 128,
        parts: Vec::new(),
        problems: Vec::new(),
        raw_entries: vec![0u8; 128 * 128],
    };
    let crc = crc32(&t.raw_entries);
    let w = |dev: &mut BlockDev, lba: u64, b: &[u8]| dev.write(lba, b).map_err(|e| format!("write failed: {:?}", e));
    w(dev, dev.sectors - 33, &t.raw_entries)?;
    w(dev, dev.sectors - 1, &header_bytes(&t, dev.sectors - 1, 1, dev.sectors - 33, crc))?;
    w(dev, 2, &t.raw_entries)?;
    w(dev, 1, &header_bytes(&t, 1, dev.sectors - 1, 2, crc))?;
    w(dev, 0, &mbr)?;
    let after = read(dev).map_err(|e| format!("{:?}", e))?;
    if after.scheme != "gpt" || !after.problems.is_empty() {
        return Err("the new partition table did not check out".into());
    }
    Ok(())
}
