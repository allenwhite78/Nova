//! The Limine boot protocol, hand-written (about 150 lines instead of a dependency).
//! The bootloader scans our `.limine_requests` section, fills in each `response`
//! pointer, loads the kernel and RAM cells into memory, then jumps to `kmain`.

use core::cell::UnsafeCell;
use core::ptr;

const COMMON: [u64; 2] = [0xc7b1dd30df4c8b88, 0x0a82e883a194f07b];

#[repr(C)]
pub struct Request<R> {
    id: [u64; 4],
    revision: u64,
    response: UnsafeCell<*const R>,
}

unsafe impl<R> Sync for Request<R> {}

impl<R> Request<R> {
    pub const fn new(a: u64, b: u64) -> Self {
        Self { id: [COMMON[0], COMMON[1], a, b], revision: 0, response: UnsafeCell::new(ptr::null()) }
    }
    pub fn response(&self) -> Option<&'static R> {
        let p = unsafe { ptr::read_volatile(self.response.get()) };
        if p.is_null() { None } else { Some(unsafe { &*p }) }
    }
}

#[repr(C)]
pub struct BaseRevision(UnsafeCell<[u64; 3]>);
unsafe impl Sync for BaseRevision {}

impl BaseRevision {
    pub const fn new(rev: u64) -> Self {
        Self(UnsafeCell::new([0xf9562b2d5c95a6c8, 0x6a7b384944536bdc, rev]))
    }
    /// Limine zeroes the third word when it supports the requested revision.
    pub fn supported(&self) -> bool {
        unsafe { ptr::read_volatile(&(*self.0.get())[2]) == 0 }
    }
}

#[repr(C)]
pub struct Marker<const N: usize>(pub [u64; N]);

// ---- responses -------------------------------------------------------------

#[repr(C)]
pub struct BootloaderInfo {
    pub revision: u64,
    name: *const u8,
    version: *const u8,
}

impl BootloaderInfo {
    pub fn name(&self) -> &'static str {
        unsafe { cstr(self.name) }
    }
    pub fn version(&self) -> &'static str {
        unsafe { cstr(self.version) }
    }
}

#[repr(C)]
pub struct Rsdp {
    pub revision: u64,
    /// Physical address of the ACPI RSDP (base revision 3).
    pub address: u64,
}

#[repr(C)]
pub struct Hhdm {
    pub revision: u64,
    pub offset: u64,
}

#[repr(C)]
pub struct Framebuffer {
    pub address: *mut u8,
    pub width: u64,
    pub height: u64,
    pub pitch: u64,
    pub bpp: u16,
    pub memory_model: u8,
    pub red_mask_size: u8,
    pub red_mask_shift: u8,
    pub green_mask_size: u8,
    pub green_mask_shift: u8,
    pub blue_mask_size: u8,
    pub blue_mask_shift: u8,
}

#[repr(C)]
pub struct FramebufferResponse {
    pub revision: u64,
    count: u64,
    framebuffers: *const *const Framebuffer,
}

impl FramebufferResponse {
    pub fn first(&self) -> Option<&'static Framebuffer> {
        if self.count == 0 { None } else { Some(unsafe { &**self.framebuffers }) }
    }
}

pub const MEM_USABLE: u64 = 0;
pub const MEM_RESERVED: u64 = 1;
pub const MEM_ACPI_RECLAIMABLE: u64 = 2;
pub const MEM_ACPI_NVS: u64 = 3;
pub const MEM_BAD: u64 = 4;
pub const MEM_BOOTLOADER_RECLAIMABLE: u64 = 5;
pub const MEM_KERNEL_AND_MODULES: u64 = 6;
pub const MEM_FRAMEBUFFER: u64 = 7;

#[repr(C)]
pub struct MemmapEntry {
    pub base: u64,
    pub length: u64,
    pub kind: u64,
}

#[repr(C)]
pub struct MemmapResponse {
    pub revision: u64,
    count: u64,
    entries: *const *const MemmapEntry,
}

impl MemmapResponse {
    pub fn entries(&self) -> impl Iterator<Item = &'static MemmapEntry> + '_ {
        (0..self.count as usize).map(move |i| unsafe { &**self.entries.add(i) })
    }
}

#[repr(C)]
pub struct File {
    pub revision: u64,
    pub address: *const u8,
    pub size: u64,
    path: *const u8,
    string: *const u8,
}

impl File {
    pub fn bytes(&self) -> &'static [u8] {
        unsafe { core::slice::from_raw_parts(self.address, self.size as usize) }
    }
    pub fn path(&self) -> &'static str {
        unsafe { cstr(self.path) }
    }
    pub fn string(&self) -> &'static str {
        unsafe { cstr(self.string) }
    }
}

#[repr(C)]
pub struct ModuleResponse {
    pub revision: u64,
    count: u64,
    modules: *const *const File,
}

impl ModuleResponse {
    pub fn modules(&self) -> impl Iterator<Item = &'static File> + '_ {
        (0..self.count as usize).map(move |i| unsafe { &**self.modules.add(i) })
    }
}

#[repr(C)]
pub struct ExecutableAddress {
    pub revision: u64,
    pub physical_base: u64,
    pub virtual_base: u64,
}

#[repr(C)]
pub struct DateAtBoot {
    pub revision: u64,
    pub timestamp: i64,
}

unsafe fn cstr(p: *const u8) -> &'static str {
    if p.is_null() {
        return "";
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    core::str::from_utf8(core::slice::from_raw_parts(p, n)).unwrap_or("?")
}

// ---- the requests NOVA makes ----------------------------------------------

#[used]
#[link_section = ".limine_requests_start"]
static START: Marker<4> = Marker([0xf6b8f4b39de7d1ae, 0xfab91a6940fcb9cf, 0x785c6ed015d3e316, 0x181e920a7852b9d9]);

#[used]
#[link_section = ".limine_requests"]
pub static BASE_REVISION: BaseRevision = BaseRevision::new(3);

#[used]
#[link_section = ".limine_requests"]
pub static BOOTLOADER_INFO: Request<BootloaderInfo> = Request::new(0xf55038d8e2a1202f, 0x279426fcf5f59740);

#[used]
#[link_section = ".limine_requests"]
pub static HHDM: Request<Hhdm> = Request::new(0x48dcf1cb8ad2b852, 0x63984e959a98244b);

#[used]
#[link_section = ".limine_requests"]
pub static FRAMEBUFFER: Request<FramebufferResponse> = Request::new(0x9d5827dcd881dd75, 0xa3148604f6fab11b);

#[used]
#[link_section = ".limine_requests"]
pub static MEMMAP: Request<MemmapResponse> = Request::new(0x67cf3d9d378a806f, 0xe304acdfc50c3c62);

#[used]
#[link_section = ".limine_requests"]
pub static MODULES: Request<ModuleResponse> = Request::new(0x3e7e279702be32af, 0xca1c4f3bd1280cee);

#[used]
#[link_section = ".limine_requests"]
pub static EXECUTABLE_ADDRESS: Request<ExecutableAddress> = Request::new(0x71ba76863cc55f63, 0xb2644a48c516a487);

#[used]
#[link_section = ".limine_requests"]
pub static RSDP: Request<Rsdp> = Request::new(0xc5e77b6b397e7b43, 0x27637845accdcf3c);

#[used]
#[link_section = ".limine_requests"]
pub static DATE_AT_BOOT: Request<DateAtBoot> = Request::new(0x502746e184c088aa, 0xfbc5ec83e6327893);

#[used]
#[link_section = ".limine_requests_end"]
static END: Marker<2> = Marker([0xadc0e0531bb10d03, 0x9572709f31764c62]);
