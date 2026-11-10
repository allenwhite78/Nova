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
    use super::*;
    use crate::arch;

    pub const PRESENT: u64 = 1;
    pub const WRITABLE: u64 = 1 << 1;
    pub const HUGE: u64 = 1 << 7;
    pub const NO_EXECUTE: u64 = 1 << 63;
    const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    /// Kernel-dynamic window: nothing else lives here, so NOVA can map freely.
    pub const DYNAMIC_BASE: u64 = 0xFFFF_E000_0000_0000;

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

    /// Walk the live page tables. Understands 1 GiB and 2 MiB pages.
    pub fn translate(virt: u64) -> Option<u64> {
        let idx = indices(virt);
        let mut t = table(arch::read_cr3() & ADDR_MASK);
        for (level, &i) in idx.iter().enumerate() {
            let e = t[i];
            if e & PRESENT == 0 {
                return None;
            }
            if level == 3 {
                return Some((e & ADDR_MASK) + (virt & 0xFFF));
            }
            if e & HUGE != 0 && level > 0 {
                let size = if level == 1 { 1u64 << 30 } else { 1u64 << 21 };
                return Some((e & ADDR_MASK & !(size - 1)) + (virt & (size - 1)));
            }
            t = table(e & ADDR_MASK);
        }
        None
    }

    pub fn map(virt: u64, phys: u64, flags: u64) -> Result<(), &'static str> {
        let idx = indices(virt);
        let mut t = table(arch::read_cr3() & ADDR_MASK);
        for &i in &idx[..3] {
            let e = t[i];
            if e & PRESENT == 0 {
                let frame = pmm::alloc(1).ok_or("out of frames for page tables")?;
                unsafe { core::ptr::write_bytes(phys_to_virt(frame) as *mut u8, 0, PAGE as usize) };
                t[i] = frame | PRESENT | WRITABLE;
            } else if e & HUGE != 0 {
                return Err("address is inside a huge page");
            }
            t = table(t[i] & ADDR_MASK);
        }
        if t[idx[3]] & PRESENT != 0 {
            return Err("already mapped");
        }
        t[idx[3]] = (phys & ADDR_MASK) | flags | PRESENT;
        unsafe { arch::invlpg(virt) };
        Ok(())
    }

    pub fn unmap(virt: u64) -> Option<u64> {
        let idx = indices(virt);
        let mut t = table(arch::read_cr3() & ADDR_MASK);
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

    /// Prove the mapper end to end: map a fresh frame at a new virtual address,
    /// write through the new mapping, read back through the direct map, then undo.
    pub fn self_test() -> Result<(), &'static str> {
        let frame = pmm::alloc(1).ok_or("no frame")?;
        let va = DYNAMIC_BASE + 0x1000;
        map(va, frame, WRITABLE | NO_EXECUTE)?;
        if translate(va) != Some(frame) {
            return Err("translate mismatch");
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
        if unmap(va) != Some(frame) || translate(va).is_some() {
            return Err("unmap failed");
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
