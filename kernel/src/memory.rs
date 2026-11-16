//! Physical frames, page tables and the kernel heap.
//!
//! * `pmm`  — bitmap allocator over the usable RAM Limine reports.
//! * `vmm`  — 4-level page-table walker/mapper operating on the live CR3.
//! * `heap` — first-fit, address-ordered, coalescing free-list `GlobalAlloc`.
//!
//! All physical memory is reached through Limine's higher-half direct map (HHDM).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::limine;
use crate::sync::SpinLock;

pub const PAGE: u64 = 4096;

static HHDM: AtomicU64 = AtomicU64::new(0);

pub fn set_hhdm(offset: u64) {
    HHDM.store(offset, Ordering::Relaxed);
}

#[inline]
pub fn phys_to_virt(phys: u64) -> u64 {
    phys + HHDM.load(Ordering::Relaxed)
}

pub fn hhdm_offset() -> u64 {
    HHDM.load(Ordering::Relaxed)
}

fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) & !(a - 1)
}

fn align_down(v: u64, a: u64) -> u64 {
    v & !(a - 1)
}

// ===========================================================================
// Physical memory manager
// ===========================================================================

pub mod pmm {
    use super::*;

    struct Pmm {
        bitmap: *mut u8, // 1 = used
        frames: u64,
        free: u64,
        usable: u64,
        hint: u64,
    }

    unsafe impl Send for Pmm {}

    static PMM: SpinLock<Option<Pmm>> = SpinLock::new(None);

    #[derive(Clone, Copy, Default)]
    pub struct Stats {
        pub usable_bytes: u64,
        pub free_bytes: u64,
        pub reported_bytes: u64,
        pub regions: u64,
    }

    static REPORTED: AtomicU64 = AtomicU64::new(0);
    static REGIONS: AtomicU64 = AtomicU64::new(0);

    pub fn init(map: &limine::MemmapResponse) -> Result<(), &'static str> {
        let mut top = 0;
        let mut reported = 0;
        let mut regions = 0;
        for e in map.entries() {
            reported += e.length;
            regions += 1;
            if e.kind == limine::MEM_USABLE {
                top = top.max(e.base + e.length);
            }
        }
        REPORTED.store(reported, Ordering::Relaxed);
        REGIONS.store(regions, Ordering::Relaxed);

        let frames = top / PAGE;
        let bitmap_bytes = align_up((frames + 7) / 8, PAGE);
        let home = map
            .entries()
            .find(|e| e.kind == limine::MEM_USABLE && e.length >= bitmap_bytes)
            .ok_or("no region large enough for the frame bitmap")?;
        let bitmap = phys_to_virt(home.base) as *mut u8;
        unsafe { core::ptr::write_bytes(bitmap, 0xFF, bitmap_bytes as usize) };

        let mut p = Pmm { bitmap, frames, free: 0, usable: 0, hint: 0 };
        for e in map.entries().filter(|e| e.kind == limine::MEM_USABLE) {
            let start = align_up(e.base, PAGE) / PAGE;
            let end = align_down(e.base + e.length, PAGE) / PAGE;
            for f in start..end {
                p.set_free(f);
            }
            p.usable += (end - start) * PAGE;
        }
        let first = home.base / PAGE;
        for f in first..first + bitmap_bytes / PAGE {
            p.set_used(f);
        }
        *PMM.lock() = Some(p);
        Ok(())
    }

    impl Pmm {
        fn is_used(&self, f: u64) -> bool {
            unsafe { *self.bitmap.add((f / 8) as usize) & (1 << (f % 8)) != 0 }
        }
        fn set_used(&mut self, f: u64) {
            if !self.is_used(f) {
                unsafe { *self.bitmap.add((f / 8) as usize) |= 1 << (f % 8) };
                self.free -= 1;
            }
        }
        fn set_free(&mut self, f: u64) {
            if self.is_used(f) {
                unsafe { *self.bitmap.add((f / 8) as usize) &= !(1 << (f % 8)) };
                self.free += 1;
            }
        }
        fn find_run(&self, count: u64, from: u64) -> Option<u64> {
            let mut run = 0;
            let mut start = from;
            let mut f = from;
            while f < self.frames {
                // Skip whole used bytes quickly.
                if f % 8 == 0 && run == 0 && unsafe { *self.bitmap.add((f / 8) as usize) } == 0xFF {
                    f += 8;
                    start = f;
                    continue;
                }
                if self.is_used(f) {
                    run = 0;
                    start = f + 1;
                } else {
                    run += 1;
                    if run == count {
                        return Some(start);
                    }
                }
                f += 1;
            }
            None
        }
    }

    /// Allocate `count` physically contiguous frames. Returns the physical address.
    pub fn alloc(count: u64) -> Option<u64> {
        let mut guard = PMM.lock();
        let p = guard.as_mut()?;
        let start = p.find_run(count, p.hint).or_else(|| p.find_run(count, 0))?;
        for f in start..start + count {
            p.set_used(f);
        }
        if count == 1 {
            p.hint = start + 1;
        }
        Some(start * PAGE)
    }

    pub fn free(phys: u64, count: u64) {
        let mut guard = PMM.lock();
        if let Some(p) = guard.as_mut() {
            let f0 = phys / PAGE;
            for f in f0..f0 + count {
                p.set_free(f);
            }
            p.hint = p.hint.min(f0);
        }
    }

    pub fn stats() -> Stats {
        let guard = PMM.lock();
        let (usable, free) = guard.as_ref().map(|p| (p.usable, p.free * PAGE)).unwrap_or((0, 0));
        Stats {
            usable_bytes: usable,
            free_bytes: free,
            reported_bytes: REPORTED.load(Ordering::Relaxed),
            regions: REGIONS.load(Ordering::Relaxed),
        }
    }
}

// ===========================================================================
// Virtual memory manager
// ===========================================================================

pub mod vmm {
    //! Page tables. NOVA builds and owns its kernel address space (Limine's tables
    //! are discarded at boot) so every page carries exactly the rights it needs:
    //!
    //! | region                 | rights          |
    //! |------------------------|-----------------|
    //! | kernel .text           | read + execute  |
    //! | kernel .rodata, requests | read          |
    //! | kernel .data/.bss      | read + write    |
    //! | direct map (all RAM)   | read + write    |
    //! | framebuffer            | read + write, write-combining |
    //! | kernel stacks          | read + write, unmapped guard page below |
    //!
    //! Nothing is ever both writable and executable (W^X), and the whole lower
    //! half is left unmapped so null and user pointers fault in the kernel.

    use super::*;
    use crate::arch;

    pub const PRESENT: u64 = 1;
    pub const WRITABLE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const WRITE_THROUGH: u64 = 1 << 3; // with NOVA's PAT: write-combining
    /// PCD|PWT: PAT entry 3, uncacheable. For device registers (MMIO).
    pub const UNCACHED: u64 = (1 << 4) | (1 << 3);
    pub const HUGE: u64 = 1 << 7;
    pub const NO_EXECUTE: u64 = 1 << 63;
    pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    const HUGE_2M: u64 = 1 << 21;

    /// Kernel-dynamic window (stacks, scratch mappings). Nothing else lives here.
    pub const DYNAMIC_BASE: u64 = 0xFFFF_E000_0000_0000;
    const DYNAMIC_SCRATCH: u64 = DYNAMIC_BASE + 0x1000;
    const STACKS_BASE: u64 = DYNAMIC_BASE + 0x10_0000;

    fn table(phys: u64) -> &'static mut [u64; 512] {
        unsafe { &mut *(phys_to_virt(phys) as *mut [u64; 512]) }
    }

    fn indices(virt: u64) -> [usize; 4] {
        [
            ((virt >> 39) & 511) as usize,
            ((virt >> 30) & 511) as usize,
            ((virt >> 21) & 511) as usize,
            ((virt >> 12) & 511) as usize,
        ]
    }

    fn zeroed_frame() -> Result<u64, &'static str> {
        let f = pmm::alloc(1).ok_or("out of frames for page tables")?;
        unsafe { core::ptr::write_bytes(phys_to_virt(f) as *mut u8, 0, PAGE as usize) };
        Ok(f)
    }

    /// One address space, identified by its top-level table.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Space {
        pub root: u64,
    }

    /// A resolved mapping: physical address and the effective rights along the walk.
    #[derive(Clone, Copy, Debug)]
    pub struct Mapping {
        pub phys: u64,
        pub writable: bool,
        pub user: bool,
        pub executable: bool,
    }

    impl Space {
        pub fn current() -> Self {
            Self { root: arch::read_cr3() & ADDR_MASK }
        }

        pub fn new() -> Result<Self, &'static str> {
            Ok(Self { root: zeroed_frame()? })
        }

        pub unsafe fn activate(&self) {
            arch::write_cr3(self.root);
        }

        /// Walk the tables. Rights are the intersection across all levels, as the CPU computes them.
        pub fn translate(&self, virt: u64) -> Option<Mapping> {
            let idx = indices(virt);
            let mut t = table(self.root);
            let (mut w, mut u, mut x) = (true, true, true);
            for (level, &i) in idx.iter().enumerate() {
                let e = t[i];
                if e & PRESENT == 0 {
                    return None;
                }
                w &= e & WRITABLE != 0;
                u &= e & USER != 0;
                x &= e & NO_EXECUTE == 0;
                let size = match level {
                    1 if e & HUGE != 0 => Some(1u64 << 30),
                    2 if e & HUGE != 0 => Some(HUGE_2M),
                    3 => Some(PAGE),
                    _ => None,
                };
                if let Some(size) = size {
                    let base = e & ADDR_MASK & !(size - 1);
                    return Some(Mapping { phys: base + (virt & (size - 1)), writable: w, user: u, executable: x });
                }
                t = table(e & ADDR_MASK);
            }
            None
        }

        /// Find or create the table at `depth` (1 = PDPT, 2 = PD, 3 = PT) for `virt`.
        fn table_for(&self, virt: u64, depth: usize, user: bool) -> Result<&'static mut [u64; 512], &'static str> {
            let idx = indices(virt);
            let mut t = table(self.root);
            for &i in &idx[..depth] {
                let e = t[i];
                if e & PRESENT == 0 {
                    // Intermediate entries are permissive; leaves carry the real rights.
                    t[i] = zeroed_frame()? | PRESENT | WRITABLE | if user { USER } else { 0 };
                } else if e & HUGE != 0 {
                    return Err("address is inside a huge page");
                } else if user && e & USER == 0 {
                    return Err("user mapping below a supervisor-only table");
                }
                t = table(t[i] & ADDR_MASK);
            }
            Ok(t)
        }

        pub fn map(&self, virt: u64, phys: u64, flags: u64) -> Result<(), &'static str> {
            check_wx(flags)?;
            let t = self.table_for(virt, 3, flags & USER != 0)?;
            let i = indices(virt)[3];
            if t[i] & PRESENT != 0 {
                return Err("already mapped");
            }
            t[i] = (phys & ADDR_MASK) | flags | PRESENT;
            unsafe { arch::invlpg(virt) };
            Ok(())
        }

        fn map_2m(&self, virt: u64, phys: u64, flags: u64) -> Result<(), &'static str> {
            check_wx(flags)?;
            let t = self.table_for(virt, 2, flags & USER != 0)?;
            let i = indices(virt)[2];
            if t[i] & PRESENT != 0 {
                return Err("already mapped (2M)");
            }
            t[i] = (phys & ADDR_MASK & !(HUGE_2M - 1)) | flags | HUGE | PRESENT;
            Ok(())
        }

        /// Map a physical range, using 2 MiB pages wherever alignment allows.
        pub fn map_range(&self, virt: u64, phys: u64, len: u64, flags: u64) -> Result<u64, &'static str> {
            let mut off = 0;
            let mut pages = 0;
            while off < len {
                let (v, p) = (virt + off, phys + off);
                if v % HUGE_2M == 0 && p % HUGE_2M == 0 && len - off >= HUGE_2M {
                    self.map_2m(v, p, flags)?;
                    off += HUGE_2M;
                } else {
                    self.map(v, p, flags)?;
                    off += PAGE;
                }
                pages += 1;
            }
            Ok(pages)
        }

        /// Give a mapped user page protection key `key` (bits 59..62 of its entry).
        pub fn set_pkey(&self, virt: u64, key: u8) -> bool {
            let idx = indices(virt);
            let mut t = table(self.root);
            for &i in &idx[..3] {
                let e = t[i];
                if e & PRESENT == 0 || e & HUGE != 0 {
                    return false;
                }
                t = table(e & ADDR_MASK);
            }
            let e = &mut t[idx[3]];
            if *e & PRESENT == 0 || *e & USER == 0 {
                return false;
            }
            *e = (*e & !(0xF << 59)) | ((key as u64 & 0xF) << 59);
            unsafe { arch::invlpg(virt) };
            true
        }

        pub fn unmap(&self, virt: u64) -> Option<u64> {
            let idx = indices(virt);
            let mut t = table(self.root);
            for &i in &idx[..3] {
                let e = t[i];
                if e & PRESENT == 0 || e & HUGE != 0 {
                    return None;
                }
                t = table(e & ADDR_MASK);
            }
            let e = t[idx[3]];
            if e & PRESENT == 0 {
                return None;
            }
            t[idx[3]] = 0;
            unsafe { arch::invlpg(virt) };
            Some(e & ADDR_MASK)
        }

        /// Visit every present leaf in the upper (kernel) half: (virt, entry, page size).
        pub fn for_each_kernel_leaf(&self, mut f: impl FnMut(u64, u64, u64)) {
            let l4 = table(self.root);
            for i4 in 256..512 {
                let e4 = l4[i4];
                if e4 & PRESENT == 0 {
                    continue;
                }
                let l3 = table(e4 & ADDR_MASK);
                for i3 in 0..512 {
                    let e3 = l3[i3];
                    if e3 & PRESENT == 0 {
                        continue;
                    }
                    let v3 = 0xFFFF_0000_0000_0000 | ((i4 as u64) << 39) | ((i3 as u64) << 30);
                    if e3 & HUGE != 0 {
                        f(v3, e3 | (e4 & NO_EXECUTE), 1 << 30);
                        continue;
                    }
                    let l2 = table(e3 & ADDR_MASK);
                    for i2 in 0..512 {
                        let e2 = l2[i2];
                        if e2 & PRESENT == 0 {
                            continue;
                        }
                        let v2 = v3 | ((i2 as u64) << 21);
                        let inherited = (e4 | e3) & NO_EXECUTE;
                        if e2 & HUGE != 0 {
                            f(v2, e2 | inherited, HUGE_2M);
                            continue;
                        }
                        let l1 = table(e2 & ADDR_MASK);
                        for (i1, &e1) in l1.iter().enumerate() {
                            if e1 & PRESENT != 0 {
                                f(v2 | ((i1 as u64) << 12), e1 | inherited | (e2 & NO_EXECUTE), PAGE);
                            }
                        }
                    }
                }
            }
        }
    }

    fn check_wx(flags: u64) -> Result<(), &'static str> {
        if flags & WRITABLE != 0 && flags & NO_EXECUTE == 0 {
            Err("refusing writable+executable mapping (W^X)")
        } else {
            Ok(())
        }
    }

    // ---- the kernel address space -----------------------------------------------

    extern "C" {
        static __requests_start: u8;
        static __requests_end: u8;
        static __text_start: u8;
        static __text_end: u8;
        static __rodata_start: u8;
        static __rodata_end: u8;
        static __data_start: u8;
        static __data_end: u8;
    }

    #[derive(Clone, Copy, Default)]
    pub struct KernelSpaceReport {
        pub text_pages: u64,
        pub rodata_pages: u64,
        pub data_pages: u64,
        pub direct_map_bytes: u64,
        pub framebuffer_bytes: u64,
        pub table_frames: u64,
    }

    /// Root of the kernel address space. Atomic, not locked: fault and watchdog paths
    /// read it from interrupt context.
    static KERNEL_ROOT: AtomicU64 = AtomicU64::new(0);

    pub fn kernel_space() -> Space {
        let root = KERNEL_ROOT.load(Ordering::Acquire);
        assert!(root != 0, "kernel space not built");
        Space { root }
    }

    /// Build NOVA's own kernel address space from Limine's memory map, then switch to it.
    pub fn build_kernel_space(map: &limine::MemmapResponse, pat: bool) -> Result<KernelSpaceReport, &'static str> {
        let old = Space::current();
        let new = Space::new()?;
        let free_before = pmm::stats().free_bytes;
        let mut r = KernelSpaceReport::default();

        // Pre-create every upper-half top-level slot so that user address spaces can
        // share the kernel half by copying 256 entries, and later kernel mappings
        // remain visible to them.
        for i in 256..512 {
            table(new.root)[i] = zeroed_frame()? | PRESENT | WRITABLE;
        }

        // Kernel image, section by section, at the exact physical pages Limine used.
        // 0 = rodata, 1 = text, 2 = data (for the report).
        let sections: [(u64, u64, u64, usize); 4] = unsafe {
            [
                (&__requests_start as *const u8 as u64, &__requests_end as *const u8 as u64, NO_EXECUTE, 0),
                (&__text_start as *const u8 as u64, &__text_end as *const u8 as u64, 0, 1),
                (&__rodata_start as *const u8 as u64, &__rodata_end as *const u8 as u64, NO_EXECUTE, 0),
                (&__data_start as *const u8 as u64, &__data_end as *const u8 as u64, WRITABLE | NO_EXECUTE, 2),
            ]
        };
        for (start, end, flags, kind) in sections {
            let mut v = start;
            while v < end {
                let m = old.translate(v).ok_or("kernel page not mapped by bootloader")?;
                new.map(v, m.phys, flags)?;
                match kind {
                    0 => r.rodata_pages += 1,
                    1 => r.text_pages += 1,
                    _ => r.data_pages += 1,
                }
                v += PAGE;
            }
        }

        // Direct map of RAM the kernel may touch. Reserved and bad ranges stay unmapped.
        for e in map.entries() {
            let flags = match e.kind {
                limine::MEM_USABLE
                | limine::MEM_BOOTLOADER_RECLAIMABLE
                | limine::MEM_KERNEL_AND_MODULES
                | limine::MEM_ACPI_RECLAIMABLE
                | limine::MEM_ACPI_NVS => WRITABLE | NO_EXECUTE,
                // With PAT reprogrammed, PWT selects write-combining for the framebuffer.
                limine::MEM_FRAMEBUFFER if pat => WRITABLE | NO_EXECUTE | WRITE_THROUGH,
                limine::MEM_FRAMEBUFFER => WRITABLE | NO_EXECUTE,
                _ => continue,
            };
            let base = align_down(e.base, PAGE);
            let len = align_up(e.base + e.length, PAGE) - base;
            new.map_range(phys_to_virt(base), base, len, flags)?;
            if e.kind == limine::MEM_FRAMEBUFFER {
                r.framebuffer_bytes += len;
            } else {
                r.direct_map_bytes += len;
            }
        }

        unsafe {
            if pat {
                arch::pat_enable_write_combining();
            }
            new.activate();
        }
        KERNEL_ROOT.store(new.root, Ordering::Release);
        r.table_frames = (free_before - pmm::stats().free_bytes) / PAGE;
        Ok(r)
    }

    // ---- guard-paged kernel stacks --------------------------------------------------

    static NEXT_STACK: AtomicU64 = AtomicU64::new(STACKS_BASE);

    /// Device registers mapped for the kernel (IOMMU units), uncached, never executable.
    const MMIO_BASE: u64 = DYNAMIC_BASE + 0x40_0000_0000;
    static NEXT_MMIO: AtomicU64 = AtomicU64::new(MMIO_BASE);

    /// Map `len` bytes of device registers at physical `phys` into the kernel, uncached.
    pub fn map_mmio(phys: u64, len: u64) -> Result<u64, &'static str> {
        let base = align_down(phys, PAGE);
        let span = align_up(phys + len, PAGE) - base;
        if span > 64 << 20 {
            return Err("MMIO range too large");
        }
        let virt = NEXT_MMIO.fetch_add(span + PAGE, Ordering::Relaxed);
        let space = kernel_space();
        let mut off = 0;
        while off < span {
            space.map(virt + off, base + off, WRITABLE | NO_EXECUTE | UNCACHED)?;
            off += PAGE;
        }
        Ok(virt + (phys - base))
    }

    #[derive(Clone, Copy)]
    pub struct Stack {
        pub guard: u64,
        pub bottom: u64,
        pub top: u64,
    }

    static STACKS: SpinLock<[Option<(&'static str, Stack)>; 8]> = SpinLock::new([None; 8]);

    /// Allocate a kernel stack with an unmapped guard page beneath it: an overflow
    /// faults immediately instead of silently corrupting whatever lies below.
    pub fn alloc_stack(name: &'static str, pages: u64) -> Result<Stack, &'static str> {
        let span = (pages + 1) * PAGE;
        let guard = NEXT_STACK.fetch_add(span + PAGE, Ordering::Relaxed);
        let bottom = guard + PAGE;
        let space = kernel_space();
        for i in 0..pages {
            let f = pmm::alloc(1).ok_or("out of frames for stack")?;
            space.map(bottom + i * PAGE, f, WRITABLE | NO_EXECUTE)?;
        }
        let s = Stack { guard, bottom, top: bottom + pages * PAGE };
        if let Some(slot) = STACKS.lock().iter_mut().find(|s| s.is_none()) {
            *slot = Some((name, s));
        }
        Ok(s)
    }

    /// Which stack's guard page contains `addr`, if any. Used by the double-fault path.
    pub fn guard_hit(addr: u64) -> Option<&'static str> {
        let stacks = STACKS.try_lock()?;
        stacks.iter().flatten().find(|(_, s)| addr >= s.guard && addr < s.bottom).map(|(n, _)| *n)
    }

    pub fn stacks() -> alloc::vec::Vec<(&'static str, Stack)> {
        STACKS.lock().iter().flatten().copied().collect()
    }

    // ---- audit and self-tests ----------------------------------------------------------

    #[derive(Clone, Copy, Default)]
    pub struct WxAudit {
        pub leaves: u64,
        pub executable_bytes: u64,
        pub writable_executable: u64,
    }

    /// Walk every kernel-half mapping and count pages that are writable AND executable.
    pub fn wx_audit() -> WxAudit {
        let mut a = WxAudit::default();
        kernel_space().for_each_kernel_leaf(|_, e, size| {
            a.leaves += 1;
            let exec = e & NO_EXECUTE == 0;
            if exec {
                a.executable_bytes += size;
                if e & WRITABLE != 0 {
                    a.writable_executable += 1;
                }
            }
        });
        a
    }

    /// Map a fresh frame at a new virtual address, write through it, read back via the
    /// direct map, refuse a W+X request, then undo.
    pub fn self_test() -> Result<(), &'static str> {
        let space = Space::current();
        let frame = pmm::alloc(1).ok_or("no frame")?;
        let va = DYNAMIC_SCRATCH;
        space.map(va, frame, WRITABLE | NO_EXECUTE)?;
        match space.translate(va) {
            Some(m) if m.phys == frame && m.writable && !m.executable => {}
            _ => return Err("translate mismatch"),
        }
        unsafe {
            let p = va as *mut u64;
            for i in 0..512u64 {
                p.add(i as usize).write_volatile(0x4E4F5641_0000_0000 | i);
            }
            let q = phys_to_virt(frame) as *const u64;
            for i in 0..512u64 {
                if q.add(i as usize).read_volatile() != 0x4E4F5641_0000_0000 | i {
                    return Err("aliasing check failed");
                }
            }
        }
        if space.unmap(va) != Some(frame) || space.translate(va).is_some() {
            return Err("unmap failed");
        }
        if space.map(va, frame, WRITABLE).is_ok() {
            return Err("mapper accepted a writable+executable page");
        }
        pmm::free(frame, 1);
        Ok(())
    }
}

// ===========================================================================
// Kernel heap
// ===========================================================================

pub mod heap {
    use super::*;
    use core::alloc::{GlobalAlloc, Layout};
    use core::ptr::null_mut;

    const GRAIN: usize = 16;

    #[repr(C)]
    struct Block {
        size: usize,
        next: *mut Block,
    }

    struct Heap {
        head: *mut Block,
        start: usize,
        size: usize,
        used: usize,
        peak: usize,
        allocs: u64,
        frees: u64,
    }

    unsafe impl Send for Heap {}

    static HEAP: SpinLock<Heap> =
        SpinLock::new(Heap { head: null_mut(), start: 0, size: 0, used: 0, peak: 0, allocs: 0, frees: 0 });

    #[derive(Clone, Copy, Default)]
    pub struct Stats {
        pub size: usize,
        pub used: usize,
        pub peak: usize,
        pub allocs: u64,
        pub frees: u64,
        pub free_blocks: usize,
        pub largest_free: usize,
    }

    pub fn init(start: usize, size: usize) {
        let start_aligned = (start + GRAIN - 1) & !(GRAIN - 1);
        let size = (size - (start_aligned - start)) & !(GRAIN - 1);
        let mut h = HEAP.lock();
        unsafe {
            let b = start_aligned as *mut Block;
            (*b).size = size;
            (*b).next = null_mut();
            h.head = b;
        }
        h.start = start_aligned;
        h.size = size;
    }

    fn round(layout: &Layout) -> (usize, usize) {
        let size = (layout.size().max(1) + GRAIN - 1) & !(GRAIN - 1);
        (size.max(GRAIN), layout.align().max(GRAIN))
    }

    impl Heap {
        /// Invariant: every block's address and size is a multiple of GRAIN, so any
        /// split remainder is either empty or big enough to hold a `Block` header.
        unsafe fn alloc(&mut self, size: usize, align: usize) -> *mut u8 {
            let mut link: *mut *mut Block = &mut self.head;
            while !(*link).is_null() {
                let cur = *link;
                let b = cur as usize;
                let bsize = (*cur).size;
                let a = (b + align - 1) & !(align - 1);
                let end = a + size;
                if end <= b + bsize {
                    let mut rest = (*cur).next;
                    let back = b + bsize - end;
                    if back > 0 {
                        let n = end as *mut Block;
                        (*n).size = back;
                        (*n).next = rest;
                        rest = n;
                    }
                    let front = a - b;
                    if front > 0 {
                        (*cur).size = front;
                        (*cur).next = rest;
                    } else {
                        *link = rest;
                    }
                    self.used += size;
                    self.peak = self.peak.max(self.used);
                    self.allocs += 1;
                    return a as *mut u8;
                }
                link = &mut (*cur).next;
            }
            null_mut()
        }

        unsafe fn free(&mut self, ptr: *mut u8, size: usize) {
            let addr = ptr as usize;
            let mut prev: *mut Block = null_mut();
            let mut cur = self.head;
            while !cur.is_null() && (cur as usize) < addr {
                prev = cur;
                cur = (*cur).next;
            }
            let n = addr as *mut Block;
            (*n).size = size;
            (*n).next = cur;
            if prev.is_null() {
                self.head = n;
            } else {
                (*prev).next = n;
            }
            if !cur.is_null() && addr + size == cur as usize {
                (*n).size += (*cur).size;
                (*n).next = (*cur).next;
            }
            if !prev.is_null() && prev as usize + (*prev).size == addr {
                (*prev).size += (*n).size;
                (*prev).next = (*n).next;
            }
            self.used -= size;
            self.frees += 1;
        }
    }

    pub struct KernelHeap;

    unsafe impl GlobalAlloc for KernelHeap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let (size, align) = round(&layout);
            HEAP.lock().alloc(size, align)
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let (size, _) = round(&layout);
            HEAP.lock().free(ptr, size);
        }
    }

    pub fn stats() -> Stats {
        let h = HEAP.lock();
        let mut s = Stats { size: h.size, used: h.used, peak: h.peak, allocs: h.allocs, frees: h.frees, ..Default::default() };
        let mut cur = h.head;
        unsafe {
            while !cur.is_null() {
                s.free_blocks += 1;
                s.largest_free = s.largest_free.max((*cur).size);
                cur = (*cur).next;
            }
        }
        s
    }

    /// Allocate, fragment, free and confirm the heap coalesces back to one block.
    pub fn self_test() -> Result<(), &'static str> {
        use alloc::boxed::Box;
        use alloc::vec::Vec;
        let before = stats();
        {
            let mut boxes: Vec<Box<[u8]>> = Vec::new();
            for i in 0..64usize {
                boxes.push(alloc::vec![i as u8; 24 + i * 37].into_boxed_slice());
            }
            for (i, b) in boxes.iter().enumerate() {
                if b.iter().any(|&x| x != i as u8) {
                    return Err("heap corruption");
                }
            }
            // Free every other block first to force fragmentation, then the rest.
            let mut i = 0;
            boxes.retain(|_| {
                i += 1;
                i % 2 == 0
            });
            let aligned = Box::new(Aligned([7u8; 64]));
            if (&*aligned as *const Aligned as usize) % 4096 != 0 || aligned.0[63] != 7 {
                return Err("alignment not honoured");
            }
        }
        let after = stats();
        if after.used != before.used || after.free_blocks != before.free_blocks {
            return Err("free list did not coalesce");
        }
        Ok(())
    }

    #[repr(align(4096))]
    struct Aligned([u8; 64]);
}
