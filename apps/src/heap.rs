//! A memory allocator for ring-3 programs, over SYS_MAP / SYS_UNMAP.
//! Use: `#[global_allocator] static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();`

use crate::{map, map_at, unmap, GROW_REGION};
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

// ---- memory over SYS_MAP ------------------------------------------------------------------
// Small blocks: power-of-two size classes carved from 1 MiB chunks, with free lists.
// Large blocks (256 KiB and up) each get their own 64 MiB slot of address space in the grow
// region. Only the pages in use are mapped, so a block (Wasm linear memory above all) grows
// in place without copying, and freeing it gives the pages back to NOVA.

pub struct Heap(UnsafeCell<HeapState>);
struct HeapState {
    free: [usize; 18],
    cur: usize,
    end: usize,
    next_slot: usize,
    free_slots: [usize; 64],
}
unsafe impl Sync for Heap {} // one thread per process

impl Heap {
    pub const fn new() -> Self {
        Heap(UnsafeCell::new(HeapState { free: [0; 18], cur: 0, end: 0, next_slot: GROW_REGION.0, free_slots: [0; 64] }))
    }
}

const CHUNK: usize = 1 << 20;
const LARGE: usize = 256 << 10;
const SLOT: usize = 64 << 20; // = the process memory quota, so a block can always grow

enum Kind {
    Small(usize, usize), // (size, class)
    Large(usize),        // page-rounded bytes
}

fn kind_of(size: usize, align: usize) -> Option<Kind> {
    if align > 4096 {
        return None;
    }
    let want = size.max(align).max(16);
    let class_size = want.checked_next_power_of_two()?;
    if class_size >= LARGE {
        return Some(Kind::Large(want.checked_add(4095)? & !4095));
    }
    // class_size < 256 KiB, so the class index is at most 17.
    Some(Kind::Small(class_size, class_size.trailing_zeros() as usize))
}

impl HeapState {
    fn take_slot(&mut self) -> Option<usize> {
        if let Some(s) = self.free_slots.iter_mut().find(|s| **s != 0) {
            return Some(core::mem::take(s));
        }
        if self.next_slot + SLOT > GROW_REGION.1 {
            return None;
        }
        let s = self.next_slot;
        self.next_slot += SLOT;
        Some(s)
    }
    fn give_slot(&mut self, s: usize) {
        if let Some(f) = self.free_slots.iter_mut().find(|f| **f == 0) {
            *f = s;
        }
    }
}

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let h = &mut *self.0.get();
        match kind_of(l.size(), l.align()) {
            None => core::ptr::null_mut(),
            Some(Kind::Large(bytes)) => {
                let Some(slot) = h.take_slot() else { return core::ptr::null_mut() };
                if bytes > SLOT || map_at(slot, bytes) < 0 {
                    h.give_slot(slot);
                    return core::ptr::null_mut();
                }
                slot as *mut u8
            }
            Some(Kind::Small(size, class)) => {
                let head = h.free[class];
                if head != 0 {
                    h.free[class] = *(head as *const usize);
                    return head as *mut u8;
                }
                let align = size.min(4096);
                let mut p = (h.cur + align - 1) & !(align - 1);
                if h.cur == 0 || p + size > h.end {
                    let a = map(CHUNK);
                    if a < 0 {
                        return core::ptr::null_mut();
                    }
                    h.cur = a as usize;
                    h.end = h.cur + CHUNK;
                    p = h.cur;
                }
                h.cur = p + size;
                p as *mut u8
            }
        }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let h = &mut *self.0.get();
        match kind_of(l.size(), l.align()) {
            Some(Kind::Small(_, class)) => {
                *(p as *mut usize) = h.free[class];
                h.free[class] = p as usize;
            }
            Some(Kind::Large(bytes)) => {
                unmap(p as usize, bytes);
                h.give_slot(p as usize);
            }
            None => {}
        }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        match (kind_of(l.size(), l.align()), kind_of(new_size, l.align())) {
            (Some(Kind::Small(_, a)), Some(Kind::Small(_, b))) if a == b => return p,
            (Some(Kind::Large(old)), Some(Kind::Large(new))) => {
                // In place: map more pages right after the block, or return the tail.
                if new > SLOT {
                    return core::ptr::null_mut();
                }
                if new > old && map_at(p as usize + old, new - old) < 0 {
                    return core::ptr::null_mut();
                }
                if new < old {
                    unmap(p as usize + new, old - new);
                }
                return p;
            }
            _ => {}
        }
        let q = self.alloc(Layout::from_size_align_unchecked(new_size, l.align()));
        if !q.is_null() {
            core::ptr::copy_nonoverlapping(p, q, l.size().min(new_size));
            self.dealloc(p, l);
        }
        q
    }
}

