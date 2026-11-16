//! Read-only access to other operating systems' file systems.
//!
//! Every reader treats the disk as hostile: offsets and sizes are checked, loops are
//! bounded, nothing is trusted to terminate on its own, and errors are values. There is no
//! write path at all: these readers cannot change a disk even if they wanted to.
//!
//! Shared by the NOVA program (`main.rs`, sandboxed in ring 3 with read access to one
//! partition) and the host checker (`tools/fscheck`), which compares every file against
//! The Sleuth Kit and libfsapfs.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub type R<T> = Result<T, &'static str>;

pub trait Volume {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> R<()>;
    fn len(&self) -> u64;
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    File,
    Dir,
    Link,
    Other,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub kind: Kind,
    pub size: u64,
    pub id: u64,
    /// Reader-specific locations (extents, first cluster…).
    pub aux: Vec<u64>,
}

pub trait Fs {
    fn kind(&self) -> &'static str;
    fn label(&self) -> String;
    fn root(&self) -> Entry;
    fn list(&mut self, v: &mut dyn Volume, dir: &Entry) -> R<Vec<Entry>>;
    /// Read up to buf.len() bytes from `off`; returns the count.
    fn read(&mut self, v: &mut dyn Volume, file: &Entry, off: u64, buf: &mut [u8]) -> R<usize>;
}

pub const MAX_ENTRIES: usize = 20_000;
pub const MAX_DEPTH: usize = 64;

pub fn le(b: &[u8], at: usize, n: usize) -> u64 {
    let mut v = 0u64;
    for i in 0..n {
        v |= (*b.get(at + i).unwrap_or(&0) as u64) << (8 * i);
    }
    v
}

pub fn be(b: &[u8], at: usize, n: usize) -> u64 {
    let mut v = 0u64;
    for i in 0..n {
        v = (v << 8) | *b.get(at + i).unwrap_or(&0) as u64;
    }
    v
}

pub fn read_vec(v: &mut dyn Volume, off: u64, len: usize) -> R<Vec<u8>> {
    if len > 64 << 20 {
        return Err("read too large");
    }
    let end = off.checked_add(len as u64).ok_or("offset overflow")?;
    if end > v.len() {
        return Err("read past the end of the volume");
    }
    let mut b = vec![0u8; len];
    v.read_at(off, &mut b)?;
    Ok(b)
}

pub fn utf16le(b: &[u8]) -> String {
    char::decode_utf16(b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])))
        .map(|c| c.unwrap_or('\u{FFFD}'))
        .filter(|c| !c.is_control())
        .collect()
}

pub fn utf16be(b: &[u8]) -> String {
    char::decode_utf16(b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])))
        .map(|c| c.unwrap_or('\u{FFFD}'))
        .filter(|c| !c.is_control())
        .collect()
}

/// Recognise the file system and open it.
pub fn open(v: &mut dyn Volume) -> R<Box<dyn Fs>> {
    if v.len() < 4096 {
        return Err("volume too small");
    }
    let b = read_vec(v, 0, 4096)?;
    if &b[3..11] == b"NTFS    " {
        return Ok(Box::new(super::ntfs::Ntfs::open(v)?));
    }
    if &b[32..36] == b"NXSB" {
        return Ok(Box::new(super::apfs::Apfs::open(v)?));
    }
    if le(&b, 1080, 2) == 0xEF53 {
        return Ok(Box::new(super::ext::Ext::open(v)?));
    }
    if &b[1024..1026] == b"H+" || &b[1024..1026] == b"HX" {
        return Ok(Box::new(super::hfsplus::HfsPlus::open(v)?));
    }
    if &b[3..11] == b"EXFAT   " {
        return Ok(Box::new(super::exfat::ExFat::open(v)?));
    }
    if &b[3..11] == b"-FVE-FS-" {
        return Err("this volume is encrypted with BitLocker");
    }
    if b[510] == 0x55 && b[511] == 0xAA && (b[0] == 0xEB || b[0] == 0xE9) && le(&b, 11, 2) >= 512 {
        return Ok(Box::new(super::fat::Fat::open(v)?));
    }
    Err("unrecognised or unsupported file system")
}

/// Resolve "/a/b/c" from the root.
pub fn lookup(fs: &mut dyn Fs, v: &mut dyn Volume, path: &str) -> R<Entry> {
    let mut cur = fs.root();
    for (depth, part) in path.split('/').filter(|p| !p.is_empty()).enumerate() {
        if depth > MAX_DEPTH {
            return Err("path too deep");
        }
        if cur.kind != Kind::Dir {
            return Err("not a folder");
        }
        let list = fs.list(v, &cur)?;
        cur = list
            .iter()
            .find(|e| e.name == part)
            .or_else(|| list.iter().find(|e| e.name.eq_ignore_ascii_case(part)))
            .cloned()
            .ok_or("no such file or folder")?;
    }
    Ok(cur)
}
