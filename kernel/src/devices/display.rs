//! The display output through a sandboxed GPU driver (H5, ADR-0018).
//!
//! The kernel composes the desktop as before. When a virtio GPU is present, its driver
//! cell (`gpudrv`) owns the device; the kernel copies every presented rectangle into the
//! driver's surface pages (skipping pixels that didn't change) and, from the idle loop,
//! asks the driver to show the damaged area. The pointer is the GPU's hardware cursor:
//! moving it uploads no pixels at all.
//!
//! If the driver crashes, the firmware framebuffer keeps showing the desktop (it is always
//! drawn too), the device is fenced by the release order, and a fresh driver is started
//! and given the whole screen again.

use super::pci::Device;
use crate::gfx::{Canvas, Rect, Rgb, POINTER};
use crate::memory::phys_to_virt;
use crate::sync::SpinLock;
use crate::task::{self, Event, State};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const MB_OP: u64 = 0;
const MB_STATUS: u64 = 20;
const MB_IRQ: u64 = 36;
const MB_X: u64 = 64;
const MB_Y: u64 = 68;
const MB_W: u64 = 72;
const MB_H: u64 = 76;
const MB_HOTX: u64 = 80;
const MB_HOTY: u64 = 84;
const MB_UPLOADED: u64 = 88;

struct Gpu {
    dev: Device,
    pid: u32,
    mb: u64,
    data: Vec<u64>,
    surface: Vec<u64>,
    w: i32,
    h: i32,
    irq: bool,
    damage: Vec<Rect>,
    cursor: (i32, i32),
    cursor_moved: bool,
    cursor_colours: Option<(Rgb, Rgb)>,
    cursor_sent: Option<(Rgb, Rgb)>,
    needs_full: bool,
    shows: u64,
    skipped_px: u64,
    restarts: u32,
    crashes: Vec<String>,
    dead: Option<String>,
}

static GPU: SpinLock<Option<Gpu>> = SpinLock::new(None);
static CRASH_NEXT: AtomicBool = AtomicBool::new(false);
static SEQ: AtomicU32 = AtomicU32::new(1);

fn replay_on() -> bool {
    let mut b = [0u8; 8];
    let n = crate::fwcfg::read_file("opt/nova/replay", &mut b).unwrap_or(0);
    &b[..n] != b"off"
}

fn size() -> (i32, i32) {
    crate::limine::FRAMEBUFFER.response().and_then(|r| r.first()).map_or((1280, 800), |f| (f.width as i32, f.height as i32))
}

fn launch(dev: &Device, w: i32, h: i32) -> Result<(u32, u64, Vec<u64>, Vec<u64>, bool), String> {
    let mut extra = Vec::new();
    extra.extend_from_slice(&(w as u32).to_le_bytes());
    extra.extend_from_slice(&(h as u32).to_le_bytes());
    let (pid, mb, data) = super::service::launch_with("gpudrv", dev, &extra)?;
    let surface = task::driver_surface(pid);
    if surface.len() as u64 * 4096 < (w as u64 * h as u64 * 4) {
        task::stop_driver(pid);
        return Err(String::from("the driver's surface is too small"));
    }
    let irq = unsafe { core::ptr::read_volatile((phys_to_virt(mb) + MB_IRQ) as *const u32) } != 0;
    Ok((pid, mb, data, surface, irq))
}

/// Start the display driver for the first virtio GPU. Returns a boot-trace summary.
pub fn start() -> String {
    let dev = super::list_devices().into_iter().find(|d| (d.vendor, d.device) == (0x1af4, 0x1050));
    let Some(dev) = dev else { return String::from("no GPU with a driver (firmware framebuffer only)") };
    let (w, h) = size();
    match launch(&dev, w, h) {
        Ok((pid, mb, data, surface, irq)) => {
            *GPU.lock() = Some(Gpu {
                dev,
                pid,
                mb,
                data,
                surface,
                w,
                h,
                irq,
                damage: Vec::new(),
                cursor: (0, 0),
                cursor_moved: false,
                cursor_colours: None,
                cursor_sent: None,
                needs_full: true,
                shows: 0,
                skipped_px: 0,
                restarts: 0,
                crashes: Vec::new(),
                dead: None,
            });
            format!("{}: driver cell 'gpudrv' running, {}×{} surface, hardware cursor", super::describe(&dev), w, h)
        }
        Err(e) => format!("{}: driver did not start: {}", super::describe(&dev), e),
    }
}

fn union(a: Option<Rect>, b: Rect) -> Rect {
    match a {
        None => b,
        Some(a) => {
            let (x0, y0) = (a.x.min(b.x), a.y.min(b.y));
            let (x1, y1) = ((a.x + a.w).max(b.x + b.w), (a.y + a.h).max(b.y + b.h));
            Rect::new(x0, y0, x1 - x0, y1 - y0)
        }
    }
}

fn overlaps(a: Rect, b: Rect) -> bool {
    a.x <= b.x + b.w && b.x <= a.x + a.w && a.y <= b.y + b.h && b.y <= a.y + a.h
}

/// Keep up to 8 separate damaged rectangles (merging those that touch), so a clock tick in
/// one corner and a keystroke in another don't upload everything in between.
fn add_damage(list: &mut Vec<Rect>, mut r: Rect) {
    while let Some(i) = list.iter().position(|d| overlaps(*d, r)) {
        r = union(Some(list.swap_remove(i)), r);
    }
    list.push(r);
    if list.len() > 8 {
        let all = list.drain(..).fold(None, |acc, x| Some(union(acc, x)));
        list.extend(all);
    }
}

/// Copy a presented rectangle of the full-screen canvas into the GPU's surface. Pixels
/// that are already there aren't marked as damage (so redrawing the same thing, or
/// erasing the pointer, costs the GPU nothing).
pub fn mirror(src: &Canvas, r: Rect) {
    let Some(mut g) = GPU.try_lock() else { return };
    let Some(g) = g.as_mut() else { return };
    if g.dead.is_some() || src.w != g.w || src.h != g.h || r.w <= 0 || r.h <= 0 {
        return;
    }
    let mut changed: Option<Rect> = None;
    for y in r.y..r.y + r.h {
        let row = &src.px[(y * src.w + r.x) as usize..(y * src.w + r.x + r.w) as usize];
        let mut off = ((y * g.w + r.x) as usize) * 4;
        let mut k = 0usize;
        let (mut first, mut last) = (usize::MAX, 0usize);
        while k < row.len() {
            let (page, po) = (off / 4096, off % 4096);
            let n = ((4096 - po) / 4).min(row.len() - k);
            let Some(&pg) = g.surface.get(page) else { return };
            let dst = (phys_to_virt(pg) + po as u64) as *mut u32;
            let s = &row[k..k + n];
            let cur = unsafe { core::slice::from_raw_parts(dst, n) };
            if let Some(i) = cur.iter().zip(s).position(|(a, b)| a != b) {
                let j = n - 1 - cur.iter().rev().zip(s.iter().rev()).position(|(a, b)| a != b).unwrap_or(0);
                first = first.min(k + i);
                last = last.max(k + j);
                unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), dst, n) };
            }
            k += n;
            off += n * 4;
        }
        if first != usize::MAX {
            changed = Some(union(changed, Rect::new(r.x + first as i32, y, (last - first + 1) as i32, 1)));
            g.skipped_px += (r.w as usize - (last - first + 1)) as u64;
        } else {
            g.skipped_px += r.w as u64;
        }
    }
    if let Some(c) = changed {
        add_damage(&mut g.damage, c);
    }
}

/// The pointer moved (or changed colour): the GPU's hardware cursor follows.
pub fn cursor_at(x: i32, y: i32, outline: Rgb, fill: Rgb) {
    let Some(mut g) = GPU.try_lock() else { return };
    let Some(g) = g.as_mut() else { return };
    if g.cursor != (x, y) {
        g.cursor = (x, y);
        g.cursor_moved = true;
    }
    g.cursor_colours = Some((outline, fill));
}

/// Anything for the GPU to do? (The idle loop doesn't sleep while there is.)
pub fn pending() -> bool {
    GPU.try_lock().is_some_and(|g| {
        g.as_ref().is_some_and(|g| g.dead.is_none() && (!g.damage.is_empty() || g.cursor_moved || g.needs_full || g.cursor_sent != g.cursor_colours))
    }) || CRASH_NEXT.load(Ordering::Relaxed)
}

fn wr(mb: u64, off: u64, v: u32) {
    unsafe { core::ptr::write_volatile((phys_to_virt(mb) + off) as *mut u32, v) }
}

/// One request to the driver; returns false if it died (then it has been restarted).
fn request(op: u32, x: i32, y: i32, w: i32, h: i32) -> bool {
    let (pid, mb) = match GPU.lock().as_ref() {
        Some(g) if g.dead.is_none() => (g.pid, g.mb),
        _ => return true,
    };
    let op = if CRASH_NEXT.swap(false, Ordering::Relaxed) { 9 } else { op };
    wr(mb, MB_OP, op);
    wr(mb, MB_X, x.max(0) as u32);
    wr(mb, MB_Y, y.max(0) as u32);
    wr(mb, MB_W, w.max(0) as u32);
    wr(mb, MB_H, h.max(0) as u32);
    wr(mb, MB_STATUS, u32::MAX);
    let ev = Event { kind: super::service::EV_REQUEST, id: SEQ.fetch_add(1, Ordering::Relaxed), key: 0 };
    match task::call_driver(pid, ev) {
        State::Waiting => {
            if let Some(g) = GPU.lock().as_mut() {
                g.shows += 1;
            }
            true
        }
        State::Ended(o) => {
            // Its pages are already freed: forget them before anything else writes there.
            let why = match (&o.ending, &o.message) {
                (_, Some(m)) => m.clone(),
                (task::Ending::Killed { reason, .. }, _) => reason.clone(),
                (task::Ending::Refused(r), _) => String::from(*r),
                (task::Ending::Exited(c), _) => format!("exited with {}", c),
            };
            let dev = {
                let mut g = GPU.lock();
                let Some(g) = g.as_mut() else { return false };
                g.surface.clear();
                g.crashes.push(why.clone());
                g.dead = Some(String::from("restarting"));
                g.dev
            };
            crate::klog!("display: GPU driver STOPPED ({}); the desktop continues on the firmware framebuffer", why);
            if !replay_on() {
                if let Some(g) = GPU.lock().as_mut() {
                    g.dead = Some(String::from("crashed; restart is off (negative-control boot)"));
                }
                return false;
            }
            let t0 = crate::time::now_us();
            let (w, h) = size();
            let fresh = launch(&dev, w, h);
            let mut g = GPU.lock();
            let Some(g) = g.as_mut() else { return false };
            match fresh {
                Ok((pid, mb, data, surface, irq)) => {
                    g.pid = pid;
                    g.mb = mb;
                    g.data = data;
                    g.surface = surface;
                    g.irq = irq;
                    g.dead = None;
                    g.damage.clear();
                    g.needs_full = true;
                    g.cursor_sent = None;
                    g.restarts += 1;
                    crate::klog!("display: GPU driver restarted in {} ms; repainting", (crate::time::now_us() - t0) / 1000);
                }
                Err(e) => g.dead = Some(format!("restart failed: {}", e)),
            }
            false
        }
    }
}

/// From the idle loop: show what changed, update the cursor.
pub fn flush() {
    let full = GPU.lock().as_mut().is_some_and(|g| g.dead.is_none() && core::mem::replace(&mut g.needs_full, false));
    if full {
        crate::ui::repaint_all();
    }
    if CRASH_NEXT.load(Ordering::Relaxed) {
        request(9, 0, 0, 0, 0);
        return;
    }
    let (damage, cursor, image) = {
        let mut g = GPU.lock();
        let Some(g) = g.as_mut() else { return };
        if g.dead.is_some() {
            return;
        }
        let image = if g.cursor_sent != g.cursor_colours { g.cursor_colours } else { None };
        let moved = core::mem::replace(&mut g.cursor_moved, false);
        (core::mem::take(&mut g.damage), if moved || image.is_some() { Some(g.cursor) } else { None }, image)
    };
    for d in damage {
        if !request(1, d.x, d.y, d.w, d.h) {
            return;
        }
    }
    if let (Some((o, f)), Some((x, y))) = (image, cursor) {
        // 64×64 BGRA in the data pages: the same arrow as the firmware pointer.
        let data = GPU.lock().as_ref().map(|g| g.data.clone()).unwrap_or_default();
        if data.len() >= 4 {
            for (row, line) in POINTER.iter().enumerate() {
                for col in 0..64usize {
                    let px: u32 = match line.as_bytes().get(col) {
                        Some(b'X') => 0xFF00_0000 | o,
                        Some(b'.') => 0xFF00_0000 | f,
                        _ => 0,
                    };
                    let off = (row * 64 + col) * 4;
                    unsafe { core::ptr::write_volatile((phys_to_virt(data[off / 4096]) + (off % 4096) as u64) as *mut u32, px) };
                }
            }
            for row in POINTER.len()..64 {
                for col in 0..64usize {
                    let off = (row * 64 + col) * 4;
                    unsafe { core::ptr::write_volatile((phys_to_virt(data[off / 4096]) + (off % 4096) as u64) as *mut u32, 0) };
                }
            }
            let mb = GPU.lock().as_ref().map_or(0, |g| g.mb);
            wr(mb, MB_HOTX, 0);
            wr(mb, MB_HOTY, 0);
            if request(2, x, y, 0, 0) {
                if let Some(g) = GPU.lock().as_mut() {
                    g.cursor_sent = Some((o, f));
                }
            }
        }
    } else if let Some((x, y)) = cursor {
        request(3, x, y, 0, 0);
    }
}

/// Make the GPU driver crash the next time it is asked to do anything (agent `gpu-crash`).
pub fn crash_next() {
    CRASH_NEXT.store(true, Ordering::Relaxed);
}

pub struct Info {
    pub device: String,
    pub pid: u32,
    pub size: (i32, i32),
    pub interrupts: bool,
    pub shows: u64,
    pub uploaded: u64,
    pub unchanged_px: u64,
    pub restarts: u32,
    pub crashes: Vec<String>,
    pub stopped: Option<String>,
}

pub fn info() -> Option<Info> {
    let g = GPU.lock();
    let g = g.as_ref()?;
    let uploaded = if g.dead.is_none() { unsafe { core::ptr::read_volatile((phys_to_virt(g.mb) + MB_UPLOADED) as *const u64) } } else { 0 };
    Some(Info {
        device: super::describe(&g.dev),
        pid: g.pid,
        size: (g.w, g.h),
        interrupts: g.irq,
        shows: g.shows,
        uploaded,
        unchanged_px: g.skipped_px,
        restarts: g.restarts,
        crashes: g.crashes.clone(),
        stopped: g.dead.clone(),
    })
}

/// A line for the device graph, if `bdf` is the GPU this module drives.
pub fn describe(bdf: u16) -> Option<String> {
    let g = GPU.try_lock()?;
    let g = g.as_ref()?;
    if super::pci::bdf(&g.dev) != bdf {
        return None;
    }
    Some(match &g.dead {
        Some(d) => format!("stopped: {}", d),
        None => format!(
            "running, pid {}, {}×{} surface, hardware cursor, {} restart{}",
            g.pid,
            g.w,
            g.h,
            g.restarts,
            if g.restarts == 1 { "" } else { "s" }
        ),
    })
}
