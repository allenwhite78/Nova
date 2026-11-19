//! Storage: disks, partition tables shared with other operating systems, and the NOVA
//! store on NOVA's own partition. See ADR-0016.
//!
//! NOVA runs entirely from RAM; storage is an overlay. Without a NOVA partition everything
//! still works, minus persistence.

pub mod blk;
pub mod gpt;
pub mod pci;
pub mod store;

use crate::sync::Mutex;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use blk::BlockDev;
use gpt::{Extent, Table};
use store::Store;

pub struct Disk {
    pub name: String,
    dev: BlockDev,
    pub table: Table,
}

struct State {
    disks: Vec<Disk>,
    store: Option<(usize, Store)>,
    store_error: Option<String>,
}

static STATE: Mutex<State> = Mutex::new("storage", State { disks: Vec::new(), store: None, store_error: None });

/// Find disks, read their tables, and open the NOVA store if there is one. Returns a summary.
pub fn init() -> String {
    let devices = pci::scan();
    let mut st = STATE.lock();
    let mut legacy_missing = 0;
    for d in &devices {
        if crate::devices::service::disk_driver(d).is_some() {
            if let Some(mut dev) = BlockDev::init(d) {
                let table = gpt::read(&mut dev).unwrap_or(Table {
                    scheme: "none",
                    sectors: dev.sectors,
                    disk_guid: [0; 16],
                    first_usable: 0,
                    last_usable: 0,
                    entries_lba: 0,
                    num_entries: 0,
                    entry_size: 0,
                    parts: Vec::new(),
                    problems: alloc::vec![String::from("unreadable")],
                    raw_entries: Vec::new(),
                });
                let name = format!("disk{}", st.disks.len());
                st.disks.push(Disk { name, dev, table });
            }
        } else if d.vendor == 0x1AF4 && d.device == 0x1001 {
            legacy_missing += 1;
        }
    }
    // Be honest about hardware we can see but can't drive yet.
    let undriven = |d: &&pci::Device| crate::devices::service::disk_driver(d).is_none();
    let nvme = devices.iter().filter(undriven).filter(|d| d.class == 0x01 && d.subclass == 0x08).count();
    let ahci = devices.iter().filter(undriven).filter(|d| d.class == 0x01 && d.subclass == 0x06).count();
    mount_store(&mut st);
    let parts: usize = st.disks.iter().map(|d| d.table.parts.len()).sum();
    let mut s = format!("{} PCI functions · {} disk(s), {} partition(s)", devices.len(), st.disks.len(), parts);
    if nvme + ahci > 0 {
        s.push_str(&format!(" · {} NVMe/SATA controller(s) await drivers", nvme + ahci));
    }
    if legacy_missing > 0 {
        s.push_str(" · legacy-only virtio disk ignored (NOVA's disk driver speaks virtio 1.0)");
    }
    let readable = st.disks.iter().flat_map(|d| d.table.parts.iter()).filter(|p| READABLE.contains(&p.fs)).count();
    if readable > 0 {
        s.push_str(&format!(" · {} other-OS volume(s) readable", readable));
    }
    match &st.store {
        Some((_, store)) => s.push_str(&format!(" · NOVA store mounted ({} objects)", store.count())),
        None if st.disks.is_empty() => s.push_str(" · running from RAM only"),
        None => s.push_str(" · no NOVA partition yet (RAM only)"),
    }
    s
}

/// A USB stick arrived (from the idle loop): read its partition table; its volumes appear
/// in `volumes()` and the Files app. The NOVA store is never mounted from a stick.
pub fn usb_attach(svc: usize, port: u8, sectors: u64, label: &str) {
    let mut dev = BlockDev::usb(svc, port, sectors);
    let table = gpt::read(&mut dev).unwrap_or_else(|_| empty_table(sectors));
    let mut st = STATE.lock();
    let name = format!("disk{}", st.disks.len());
    crate::klog!("storage: USB stick '{}' on port {} is {} ({}, {} partition(s))", label, port, name, size(sectors), table.parts.len());
    st.disks.push(Disk { name, dev, table });
    GENERATION.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

/// A USB stick left (or every stick of a restarted USB driver: `port` None). Its disk
/// stays in the list as unplugged, so names and grants never shift; reads fail cleanly.
pub fn usb_detach(svc: usize, port: Option<u8>) {
    let mut st = STATE.lock();
    for d in st.disks.iter_mut() {
        if let Some((s, p)) = d.dev.usb_port() {
            if s == svc && port.is_none_or(|x| x == p) && !d.dev.gone {
                d.dev.gone = true;
                d.table.parts.clear();
                crate::klog!("storage: {} unplugged", d.name);
            }
        }
    }
    GENERATION.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

/// Bumped when disks come or go (for windows that list them).
static GENERATION: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

pub fn generation() -> u64 {
    GENERATION.load(core::sync::atomic::Ordering::Relaxed)
}

fn empty_table(sectors: u64) -> Table {
    Table {
        scheme: "none",
        sectors,
        disk_guid: [0; 16],
        first_usable: 0,
        last_usable: 0,
        entries_lba: 0,
        num_entries: 0,
        entry_size: 0,
        parts: Vec::new(),
        problems: alloc::vec![String::from("unreadable")],
        raw_entries: Vec::new(),
    }
}

fn mount_store(st: &mut State) {
    for i in 0..st.disks.len() {
        let parts = st.disks[i].table.parts.clone();
        for p in parts {
            if p.type_guid != gpt::NOVA_TYPE {
                continue;
            }
            let dev = &mut st.disks[i].dev;
            let r = match Store::mount(dev, p.first, p.sectors()) {
                Ok(s) => Ok(s),
                // Our own partition, never formatted (e.g. created and then interrupted): format it.
                Err("no NOVA store here") if p.fs == "empty" => Store::format(dev, p.first, p.sectors()),
                Err(e) => Err(e),
            };
            match r {
                Ok(s) => {
                    crate::klog!("storage: NOVA store on {} ({} MiB, {} objects)", st.disks[i].name, p.sectors() / 2048, s.count());
                    st.store = Some((i, s));
                    st.store_error = None;
                    return;
                }
                Err(e) => st.store_error = Some(String::from(e)),
            }
        }
    }
}

// ---- descriptions -----------------------------------------------------------------------

pub struct PartInfo {
    pub number: usize,
    pub first: u64,
    pub sectors: u64,
    pub owner: &'static str,
    pub fs: &'static str,
    pub name: String,
}

pub struct DiskInfo {
    pub name: String,
    pub sectors: u64,
    pub scheme: &'static str,
    pub problems: Vec<String>,
    pub parts: Vec<PartInfo>,
    pub free: Vec<Extent>,
    pub read_only: bool,
    pub reads: u64,
    pub writes: u64,
}

pub fn disks() -> Vec<DiskInfo> {
    let st = STATE.lock();
    st.disks
        .iter()
        .filter(|d| !d.dev.gone)
        .map(|d| DiskInfo {
            name: d.name.clone(),
            sectors: d.table.sectors,
            scheme: d.table.scheme,
            problems: d.table.problems.clone(),
            parts: d
                .table
                .parts
                .iter()
                .map(|p| PartInfo { number: p.index + 1, first: p.first, sectors: p.sectors(), owner: p.owner, fs: p.fs, name: p.name.clone() })
                .collect(),
            free: gpt::free_extents(&d.table),
            read_only: d.dev.read_only,
            reads: d.dev.reads,
            writes: d.dev.writes,
        })
        .collect()
}

/// Human-sized bytes.
pub fn size(sectors: u64) -> String {
    let b = sectors * 512;
    if b >= 1 << 30 {
        format!("{}.{} GiB", b >> 30, (b % (1 << 30)) * 10 >> 30)
    } else {
        format!("{} MiB", b >> 20)
    }
}

pub struct Plan {
    pub disk: usize,
    pub fingerprint: u32,
    pub extent: Extent,
    pub blank: bool,
}

/// What NOVA would do to make room for itself on `disk`: use (part of) the largest free
/// space. Nothing is written.
pub fn plan(disk: usize, max_mib: Option<u64>) -> Result<Plan, String> {
    let st = STATE.lock();
    let d = st.disks.get(disk).ok_or("no such disk")?;
    if d.dev.usb_port().is_some() {
        return Err(String::from("NOVA keeps its store on internal disks; USB sticks are read and browsed only"));
    }
    if d.dev.read_only {
        return Err("this disk is read-only".into());
    }
    if d.table.parts.iter().any(|p| p.type_guid == gpt::NOVA_TYPE) {
        return Err("this disk already has a NOVA partition".into());
    }
    if d.table.scheme == "none" && d.table.problems.is_empty() {
        let first = 2048;
        let last = (d.table.sectors - 34) / 2048 * 2048 - 1;
        let last = max_mib.map(|m| (first + m * 2048 - 1).min(last)).unwrap_or(last);
        return Ok(Plan { disk, fingerprint: 0, extent: Extent { first, last }, blank: true });
    }
    if d.table.scheme != "gpt" {
        return Err(format!("NOVA only adds partitions to GPT disks (this one is {})", d.table.scheme));
    }
    if !d.table.problems.is_empty() {
        return Err(format!("the partition table has problems, so NOVA won't change it: {}", d.table.problems.join("; ")));
    }
    let f = *gpt::free_extents(&d.table).first().ok_or("there is no unallocated space on this disk; make room with your other OS's disk tool first")?;
    let last = match max_mib {
        Some(m) => (f.first + m * 2048 - 1).min(f.last),
        None => f.last,
    };
    if last - f.first + 1 < 2048 * 16 {
        return Err("less than 16 MiB of unallocated space".into());
    }
    Ok(Plan { disk, fingerprint: gpt::fingerprint(&d.table), extent: Extent { first: f.first, last }, blank: false })
}

/// Carry out a plan: add NOVA's partition in free space (or give a blank disk a table
/// first), format the store and mount it.
pub fn create(p: &Plan) -> Result<String, String> {
    let mut st = STATE.lock();
    let st = &mut *st;
    let d = st.disks.get_mut(p.disk).ok_or("no such disk")?;
    if d.dev.usb_port().is_some() || d.dev.gone {
        return Err(String::from("NOVA keeps its store on internal disks"));
    }
    let mut fp = p.fingerprint;
    if p.blank {
        let mut g = [0u8; 16];
        crate::random::fill(&mut g);
        gpt::create_table(&mut d.dev, g)?;
        fp = gpt::fingerprint(&gpt::read(&mut d.dev).map_err(|e| format!("{:?}", e))?);
    }
    let mut u = [0u8; 16];
    crate::random::fill(&mut u);
    u[6] = (u[6] & 0x0F) | 0x40; // version 4 GUID
    u[8] = (u[8] & 0x3F) | 0x80;
    let part = gpt::add_nova_partition(&mut d.dev, fp, p.extent, u)?;
    d.table = gpt::read(&mut d.dev).map_err(|e| format!("{:?}", e))?;
    let store = Store::format(&mut d.dev, part.first, part.sectors()).map_err(String::from)?;
    d.table = gpt::read(&mut d.dev).map_err(|e| format!("{:?}", e))?; // now shows "NOVA store"
    crate::klog!("storage: created NOVA partition {} on {} ({})", part.index + 1, d.name, size(part.sectors()));
    let mut msg = format!("NOVA partition {} on {}: {}", part.index + 1, d.name, size(part.sectors()));
    if st.store.is_none() {
        st.store = Some((p.disk, store));
    } else {
        // One store is in use at a time; the new one is ready for when this disk is used alone.
        msg.push_str(" (formatted; the store already in use stays in use)");
    }
    Ok(msg)
}

// ---- installing NOVA on a disk (ADR-0027) -------------------------------------------------

/// The boot partition image the installer writes: a FAT file system holding Limine, the
/// kernel and the signed cells, built with the ISO and carried as the signed `install` cell.
pub fn install_image() -> Option<&'static [u8]> {
    let img = crate::cells::read("install/esp.img")?;
    // A FAT boot sector, whole sectors, at least 32 MiB (FAT32's minimum).
    (img.len() % 512 == 0 && img.len() >= 32 << 20 && img.get(510..512) == Some(&[0x55, 0xAA][..]) && img.get(82..87) == Some(&b"FAT32"[..])).then_some(img)
}

pub struct InstallPlan {
    pub disk: usize,
    pub fingerprint: u32,
    pub boot: Extent,
    pub store: Extent,
    pub blank: bool,
}

/// What installing on `disk` would do: a boot partition sized for the image, then NOVA's
/// store, both in unallocated space (or on a blank disk). Nothing is written.
pub fn install_plan(disk: usize, store_mib: Option<u64>) -> Result<InstallPlan, String> {
    let img = install_image().ok_or("this NOVA has no installer image (it was started from its own disk; start it from the USB stick or ISO to install)")?;
    let boot_sectors = (img.len() as u64 / 512).div_ceil(2048) * 2048;
    let st = STATE.lock();
    let d = st.disks.get(disk).ok_or("no such disk")?;
    if d.dev.usb_port().is_some() {
        return Err(String::from("NOVA installs on internal disks"));
    }
    if d.dev.read_only {
        return Err("this disk is read-only".into());
    }
    if d.table.parts.iter().any(|p| p.type_guid == gpt::NOVA_TYPE) {
        return Err("this disk already has a NOVA partition".into());
    }
    let (fp, free, blank) = if d.table.scheme == "none" && d.table.problems.is_empty() {
        let last = (d.table.sectors - 34) / 2048 * 2048 - 1;
        (0, Extent { first: 2048, last }, true)
    } else if d.table.scheme == "gpt" && d.table.problems.is_empty() {
        let f = gpt::free_extents(&d.table).into_iter().max_by_key(|f| f.last - f.first).ok_or("there is no unallocated space on this disk")?;
        (gpt::fingerprint(&d.table), f, false)
    } else if d.table.scheme != "gpt" {
        return Err(format!("NOVA only adds partitions to GPT disks (this one is {})", d.table.scheme));
    } else {
        return Err(format!("the partition table has problems, so NOVA won't change it: {}", d.table.problems.join("; ")));
    };
    let first = free.first.div_ceil(2048) * 2048;
    let boot = Extent { first, last: first + boot_sectors - 1 };
    let store_first = boot.last + 1;
    let store_last = match store_mib {
        Some(m) => (store_first + m * 2048 - 1).min(free.last),
        None => free.last,
    };
    if boot.last >= free.last || store_last < store_first || store_last - store_first + 1 < 16 * 2048 {
        return Err(format!("not enough unallocated space: NOVA needs {} for booting plus 16 MiB for its store", size(boot_sectors)));
    }
    Ok(InstallPlan { disk, fingerprint: fp, boot, store: Extent { first: store_first, last: store_last }, blank })
}

/// Carry out an install plan: (a table on a blank disk,) NOVA's boot partition with the image
/// written and read back, then NOVA's store. Only unallocated space is ever written.
pub fn install(p: &InstallPlan) -> Result<String, String> {
    let img = install_image().ok_or("no installer image")?;
    let mut u = [0u8; 16];
    crate::random::fill(&mut u);
    u[6] = (u[6] & 0x0F) | 0x40;
    u[8] = (u[8] & 0x3F) | 0x80;
    let fp_after = {
        let mut st = STATE.lock();
        let d = st.disks.get_mut(p.disk).ok_or("no such disk")?;
        if d.dev.usb_port().is_some() || d.dev.gone || d.dev.read_only {
            return Err(String::from("NOVA installs on internal disks"));
        }
        let mut fp = p.fingerprint;
        if p.blank {
            let mut g = [0u8; 16];
            crate::random::fill(&mut g);
            gpt::create_table(&mut d.dev, g)?;
            fp = gpt::fingerprint(&gpt::read(&mut d.dev).map_err(|e| format!("{:?}", e))?);
        }
        let part = gpt::add_partition(&mut d.dev, fp, p.boot, u, gpt::ESP, "NOVA boot")?;
        if part.first != p.boot.first || part.sectors() * 512 < img.len() as u64 {
            return Err("the boot partition came out different from the plan".into());
        }
        // The image, then the rest of the partition zeroed (no stale data in NOVA's space).
        const CHUNK: usize = 256 * 512;
        let mut off = 0usize;
        while off < img.len() {
            let n = CHUNK.min(img.len() - off);
            d.dev.write(part.first + (off / 512) as u64, &img[off..off + n]).map_err(|e| format!("write failed: {:?}", e))?;
            off += n;
        }
        // Read back and compare: a boot partition that doesn't match is worse than none.
        let mut buf = alloc::vec![0u8; CHUNK];
        let mut off = 0usize;
        while off < img.len() {
            let n = CHUNK.min(img.len() - off);
            d.dev.read(part.first + (off / 512) as u64, &mut buf[..n]).map_err(|e| format!("read back failed: {:?}", e))?;
            if buf[..n] != img[off..off + n] {
                return Err(format!("the boot partition does not read back as written (at byte {})", off));
            }
            off += n;
        }
        d.table = gpt::read(&mut d.dev).map_err(|e| format!("{:?}", e))?;
        crate::klog!("storage: installed NOVA's boot partition {} on {} ({})", part.index + 1, d.name, size(part.sectors()));
        gpt::fingerprint(&d.table)
    };
    let store = create(&Plan { disk: p.disk, fingerprint: fp_after, extent: p.store, blank: false })?;
    Ok(format!("NOVA boot partition ({}) and {}", size(p.boot.last - p.boot.first + 1), store))
}

// ---- the store, for the rest of NOVA ------------------------------------------------------

pub struct StoreInfo {
    pub disk: String,
    pub bytes: u64,
    pub objects: usize,
    pub live_bytes: u64,
    pub used_percent: u64,
    pub compactions: u64,
}

pub fn store_info() -> Result<StoreInfo, String> {
    let st = STATE.lock();
    match &st.store {
        Some((d, s)) => Ok(StoreInfo {
            disk: st.disks[*d].name.clone(),
            bytes: s.sectors * 512,
            objects: s.count(),
            live_bytes: s.live_bytes,
            used_percent: s.used_sectors() * 100 / s.half_sectors().max(1),
            compactions: s.compactions,
        }),
        None => Err(st.store_error.clone().unwrap_or_else(|| "no NOVA storage yet".into())),
    }
}

pub fn available() -> bool {
    STATE.lock().store.is_some()
}

/// Keys are namespaced: every caller passes its own namespace, and keys can't escape it.
fn full_key(ns: &str, key: &str) -> Result<String, &'static str> {
    if ns.is_empty() || key.is_empty() || key.len() > 160 || key.chars().any(|c| c.is_control()) {
        return Err("bad key");
    }
    Ok(format!("{}/{}", ns, key))
}

pub fn put(ns: &str, key: &str, val: &[u8]) -> Result<(), &'static str> {
    let k = full_key(ns, key)?;
    let mut st = STATE.lock();
    let st = &mut *st;
    let (d, s) = st.store.as_mut().ok_or("no NOVA storage")?;
    s.put(&mut st.disks[*d].dev, &k, val)
}

pub fn get(ns: &str, key: &str) -> Option<Vec<u8>> {
    let k = full_key(ns, key).ok()?;
    let mut st = STATE.lock();
    let st = &mut *st;
    let (d, s) = st.store.as_mut()?;
    s.get(&mut st.disks[*d].dev, &k)
}

pub fn delete(ns: &str, key: &str) -> Result<bool, &'static str> {
    let k = full_key(ns, key)?;
    let mut st = STATE.lock();
    let st = &mut *st;
    let (d, s) = st.store.as_mut().ok_or("no NOVA storage")?;
    s.delete(&mut st.disks[*d].dev, &k)
}

/// (key without the namespace, size) for every key in `ns`.
pub fn list(ns: &str) -> Vec<(String, u32)> {
    let st = STATE.lock();
    let Some((_, s)) = &st.store else { return Vec::new() };
    let prefix = format!("{}/", ns);
    s.keys(&prefix).into_iter().map(|(k, n)| (k[prefix.len()..].to_string(), n)).collect()
}

/// Force a compaction (tests; normally automatic).
pub fn compact() -> Result<(), &'static str> {
    let mut st = STATE.lock();
    let st = &mut *st;
    let (d, s) = st.store.as_mut().ok_or("no NOVA storage")?;
    s.compact(&mut st.disks[*d].dev)
}

/// Raw sector bytes (debugging and tests; the agent command needs the debug capability).
pub fn read_raw(disk: usize, lba: u64) -> Result<Vec<u8>, String> {
    let mut st = STATE.lock();
    let d = st.disks.get_mut(disk).ok_or("no such disk")?;
    let mut b = alloc::vec![0u8; 512];
    d.dev.read(lba, &mut b).map_err(|e| format!("{:?}", e))?;
    Ok(b)
}

/// Read `bytes` from the start of a disk in 64 KiB requests, for the disk benchmark.
/// Returns (bytes read, SHA-512 of them, microseconds).
pub fn read_span(disk: usize, bytes: u64) -> Result<(u64, [u8; 64], u64), String> {
    let mut st = STATE.lock();
    let d = st.disks.get_mut(disk).ok_or("no such disk")?;
    let total = bytes.min(d.dev.sectors * 512) & !511;
    let mut buf = alloc::vec![0u8; 64 * 1024];
    let mut h = crate::crypto::Sha512::new();
    let t0 = crate::time::now_us();
    let mut done = 0;
    while done < total {
        let n = (total - done).min(buf.len() as u64) as usize;
        d.dev.read(done / 512, &mut buf[..n]).map_err(|e| format!("{:?}", e))?;
        h.update(&buf[..n]);
        done += n as u64;
    }
    Ok((total, h.finalize(), crate::time::now_us() - t0))
}

// ---- other systems' volumes (read-only, through the sandboxed reader) -------------------

/// File systems the `fsread` cell understands.
const READABLE: [&str; 9] = ["FAT", "FAT32", "exFAT", "NTFS", "ext2", "ext3", "ext4", "HFS+", "APFS"];

/// A read-only window onto one partition, created by the kernel for one run of `fsread`.
/// Fields are private: only this module can make one, and only for a readable volume.
#[derive(Clone, Copy, Debug)]
pub struct Grant {
    disk: usize,
    first: u64,
    sectors: u64,
}

impl Grant {
    pub fn bytes(&self) -> u64 {
        self.sectors * 512
    }
}

pub struct VolumeInfo {
    /// "disk1p2" (partition 2 of disk1), or "disk1" for a disk without a partition table.
    pub id: String,
    pub fs: &'static str,
    pub owner: &'static str,
    pub sectors: u64,
    pub name: String,
}

/// Volumes NOVA can browse (other systems' file systems; never the NOVA store).
pub fn volumes() -> Vec<VolumeInfo> {
    let st = STATE.lock();
    let mut out = Vec::new();
    for d in &st.disks {
        for p in &d.table.parts {
            if !READABLE.contains(&p.fs) {
                continue;
            }
            let id = if d.table.scheme == "none" { d.name.clone() } else { format!("{}p{}", d.name, p.index + 1) };
            out.push(VolumeInfo { id, fs: p.fs, owner: p.owner, sectors: p.sectors(), name: p.name.clone() });
        }
    }
    out
}

/// Kernel-only: a grant for volume `id`, if it is one of `volumes()`.
pub fn grant(id: &str) -> Result<Grant, String> {
    let st = STATE.lock();
    for (i, d) in st.disks.iter().enumerate() {
        for p in &d.table.parts {
            let pid = if d.table.scheme == "none" { d.name.clone() } else { format!("{}p{}", d.name, p.index + 1) };
            if pid == id {
                if !READABLE.contains(&p.fs) {
                    return Err(format!("{} holds {}, which NOVA can't read", id, p.fs));
                }
                return Ok(Grant { disk: i, first: p.first, sectors: p.sectors() });
            }
        }
    }
    Err(format!("no volume '{}' (see `volumes`)", id))
}

pub const MAX_VOLUME_READ: usize = 1 << 20;

/// Read `len` bytes at byte `off` of a granted volume. Bounded to the grant; read-only.
pub fn read_volume(g: &Grant, off: u64, buf: &mut [u8]) -> Result<(), &'static str> {
    let end = off.checked_add(buf.len() as u64).ok_or("out of range")?;
    if buf.len() > MAX_VOLUME_READ || end > g.bytes() {
        return Err("out of range");
    }
    if buf.is_empty() {
        return Ok(());
    }
    let first = off / 512;
    let last = (end - 1) / 512;
    let mut tmp = alloc::vec![0u8; ((last - first + 1) * 512) as usize];
    let mut st = STATE.lock();
    let d = st.disks.get_mut(g.disk).ok_or("no such disk")?;
    d.dev.read(g.first + first, &mut tmp).map_err(|_| "io")?;
    let s = (off % 512) as usize;
    buf.copy_from_slice(&tmp[s..s + buf.len()]);
    Ok(())
}

/// Ask the sandboxed reader something about volume `id` (see apps/src/bin/fsread).
/// Returns the reader's answer without the "OK" status line's prefix handling: callers
/// get the raw bytes, or the reader's error message.
pub fn browse(id: &str, request: &str) -> Result<Vec<u8>, String> {
    let g = grant(id)?;
    let o = crate::task::run_with_volume("fsread", request.as_bytes(), g);
    match &o.ending {
        crate::task::Ending::Exited(0) => {}
        crate::task::Ending::Exited(c) => return Err(format!("the reader stopped (exit {})", c)),
        crate::task::Ending::Killed { reason, .. } => return Err(format!("the reader was stopped: {}", reason)),
        crate::task::Ending::Refused(r) => return Err(format!("the reader could not start: {}", r)),
    }
    let out = o.emitted;
    if let Some(msg) = out.strip_prefix(b"ERR\t") {
        return Err(String::from_utf8_lossy(msg).into_owned());
    }
    if !out.starts_with(b"OK") {
        return Err("the reader returned nothing usable".into());
    }
    Ok(out)
}

pub struct Listing {
    pub fs: String,
    pub label: String,
    /// (kind 'd' 'f' 'l' 'o', size, name)
    pub entries: Vec<(char, u64, String)>,
}

/// List a folder on another system's volume.
pub fn vol_list(id: &str, path: &str) -> Result<Listing, String> {
    let out = browse(id, &format!("ls {}", if path.is_empty() { "/" } else { path }))?;
    let text = String::from_utf8_lossy(&out);
    let mut lines = text.lines();
    let head: Vec<&str> = lines.next().unwrap_or("").split('\t').collect();
    let mut l = Listing { fs: head.get(1).unwrap_or(&"").to_string(), label: head.get(2).unwrap_or(&"").to_string(), entries: Vec::new() };
    for line in lines {
        let f: Vec<&str> = line.splitn(3, '\t').collect();
        if f.len() == 3 {
            l.entries.push((f[0].chars().next().unwrap_or('o'), f[1].parse().unwrap_or(0), f[2].to_string()));
        }
    }
    Ok(l)
}

/// Read part of a file: (file size, bytes from `off`, at most `max`, capped at ~1 MiB).
pub fn vol_read(id: &str, path: &str, off: u64, max: usize) -> Result<(u64, Vec<u8>), String> {
    let out = browse(id, &format!("cat {} {} {}", path, off, max))?;
    let nl = out.iter().position(|&b| b == b'\n').ok_or("bad reply")?;
    let head = String::from_utf8_lossy(&out[..nl]).into_owned();
    let size = head.split('\t').nth(1).and_then(|s| s.parse().ok()).ok_or("bad reply")?;
    Ok((size, out[nl + 1..].to_vec()))
}
