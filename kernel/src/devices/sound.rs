//! Sound (H7, ADR-0020): the kernel side of the HD Audio driver cell (`hdadrv`).
//!
//! The kernel writes 48 kHz 16-bit stereo samples into the driver's sound ring (pages the
//! kernel verified are the driver's own DMA memory) and asks the driver to play them. The
//! controller interrupts when the clip ends; the idle loop then wakes the driver to stop
//! the stream. Apps play sound only with the `sound` capability (`SYS_SOUND`).

use super::pci::Device;
use crate::memory::phys_to_virt;
use crate::sync::SpinLock;
use crate::task::{self, Event, State};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const MB_OP: u64 = 0;
const MB_COUNT: u64 = 16;
const MB_STATUS: u64 = 20;
const MB_IRQ: u64 = 36;
const MB_PLAYING: u64 = 64;
const MB_CODEC: u64 = 68;
const MB_PATH: u64 = 72;

pub const RATE: u32 = 48_000;

struct Snd {
    dev: Device,
    pid: u32,
    mb: u64,
    ring: Vec<u64>,
    irq: Option<usize>,
    seen: u64,
    interrupts: bool,
    clips: u64,
    restarts: u32,
    crashes: Vec<String>,
    dead: Option<String>,
}

static SND: SpinLock<Option<Snd>> = SpinLock::new(None);
static CRASH_NEXT: AtomicBool = AtomicBool::new(false);
static SEQ: AtomicU32 = AtomicU32::new(1);

fn rd(mb: u64, off: u64) -> u32 {
    unsafe { core::ptr::read_volatile((phys_to_virt(mb) + off) as *const u32) }
}
fn wr(mb: u64, off: u64, v: u32) {
    unsafe { core::ptr::write_volatile((phys_to_virt(mb) + off) as *mut u32, v) }
}

fn launch(dev: &Device) -> Result<(u32, u64, Vec<u64>, Option<usize>, bool), String> {
    let (pid, mb, _) = super::service::launch_with("hdadrv", dev, &[])?;
    let ring = task::driver_surface(pid);
    if ring.len() < 16 {
        task::stop_driver(pid);
        return Err(String::from("the driver registered no sound ring"));
    }
    Ok((pid, mb, ring, task::driver_irq(pid), rd(mb, MB_IRQ) != 0))
}

/// Start the sound driver for the first HD Audio controller. Returns a boot-trace summary.
pub fn start() -> String {
    let dev = super::list_devices().into_iter().find(|d| (d.class, d.subclass) == (0x04, 0x03));
    let Some(dev) = dev else { return String::from("no HD Audio controller") };
    match launch(&dev) {
        Ok((pid, mb, ring, irq, interrupts)) => {
            let codec = rd(mb, MB_CODEC);
            let seen = irq.map_or(0, |k| super::IRQ_COUNT[k].load(Ordering::Relaxed));
            *SND.lock() = Some(Snd { dev, pid, mb, ring, irq, seen, interrupts, clips: 0, restarts: 0, crashes: Vec::new(), dead: None });
            format!("{}: driver cell 'hdadrv' running, codec {:04x}:{:04x}", super::describe(&dev), codec >> 16, codec & 0xFFFF)
        }
        Err(e) => format!("{}: driver did not start: {}", super::describe(&dev), e),
    }
}

fn restart(why: String) {
    let dev = {
        let mut s = SND.lock();
        let Some(s) = s.as_mut() else { return };
        s.ring.clear(); // its pages are freed: forget them first
        s.crashes.push(why.clone());
        s.dead = Some(String::from("restarting"));
        s.dev
    };
    crate::klog!("sound: driver STOPPED ({}); restarting", why);
    let fresh = launch(&dev);
    let mut s = SND.lock();
    let Some(s) = s.as_mut() else { return };
    match fresh {
        Ok((pid, mb, ring, irq, interrupts)) => {
            s.pid = pid;
            s.mb = mb;
            s.ring = ring;
            s.irq = irq;
            s.seen = irq.map_or(0, |k| super::IRQ_COUNT[k].load(Ordering::Relaxed));
            s.interrupts = interrupts;
            s.dead = None;
            s.restarts += 1;
        }
        Err(e) => s.dead = Some(format!("restart failed: {}", e)),
    }
}

fn request(op: u32, count: u32) -> Result<(), String> {
    let (pid, mb) = match SND.lock().as_ref() {
        Some(s) if s.dead.is_none() => (s.pid, s.mb),
        Some(s) => return Err(format!("sound driver {}", s.dead.clone().unwrap_or_default())),
        None => return Err(String::from("no sound device")),
    };
    let op = if CRASH_NEXT.swap(false, Ordering::Relaxed) { 9 } else { op };
    wr(mb, MB_OP, op);
    wr(mb, MB_COUNT, count);
    wr(mb, MB_STATUS, u32::MAX);
    let ev = Event { kind: super::service::EV_REQUEST, id: SEQ.fetch_add(1, Ordering::Relaxed), key: 0 };
    match task::call_driver(pid, ev) {
        State::Waiting => Ok(()),
        State::Ended(o) => {
            let why = match (&o.ending, &o.message) {
                (_, Some(m)) => m.clone(),
                (task::Ending::Killed { reason, .. }, _) => reason.clone(),
                (task::Ending::Refused(r), _) => String::from(*r),
                (task::Ending::Exited(c), _) => format!("exited with {}", c),
            };
            restart(why.clone());
            Err(format!("the sound driver crashed ({}) and was restarted", why))
        }
    }
}

/// Play 48 kHz 16-bit stereo samples (interleaved little-endian bytes). Clips longer than
/// the ring are cut. Returns the bytes queued.
pub fn play(pcm: &[u8]) -> Result<usize, String> {
    let ring = SND.lock().as_ref().map(|s| s.ring.clone()).unwrap_or_default();
    if ring.is_empty() {
        return Err(String::from("no sound device"));
    }
    let n = pcm.len().min(ring.len() * 4096) & !3;
    // Copy, then pad to the page with silence (the stream stops at the end of the clip).
    let padded = (n + 4095) & !4095;
    for (k, &pg) in ring.iter().enumerate().take(padded / 4096) {
        let dst = phys_to_virt(pg) as *mut u8;
        let from = k * 4096;
        let take = n.saturating_sub(from).min(4096);
        unsafe {
            core::ptr::copy_nonoverlapping(pcm[from..from + take].as_ptr(), dst, take);
            core::ptr::write_bytes(dst.add(take), 0, 4096 - take);
        }
    }
    request(1, padded as u32)?;
    if let Some(s) = SND.lock().as_mut() {
        s.clips += 1;
    }
    Ok(n)
}

/// A sine tone, generated with integers only (the kernel has no floating point):
/// Bhaskara's approximation of sin, within 0.2 %.
pub fn tone(hz: u32, ms: u32, amplitude: i32) -> Vec<u8> {
    let n = (RATE as u64 * ms as u64 / 1000) as usize;
    let mut out = Vec::with_capacity(n * 4);
    const HALF: i64 = 1 << 15;
    for i in 0..n {
        let phase = ((i as u64 * hz as u64 * 65536) / RATE as u64 % 65536) as i64;
        let (p, sign) = if phase < HALF { (phase, 1) } else { (phase - HALF, -1) };
        let x = p * (HALF - p);
        let s = sign * (16 * x * amplitude as i64) / (5 * HALF * HALF - 4 * x);
        // A 5 ms fade at each end, so the clip starts and stops without a click.
        let edge = (RATE / 200) as usize;
        let g = i.min(n - 1 - i).min(edge) as i64;
        let v = (s * g / edge as i64) as i16;
        out.extend_from_slice(&v.to_le_bytes());
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// Has the controller interrupted since the driver last looked?
pub fn pending() -> bool {
    SND.try_lock().is_some_and(|s| {
        s.as_ref().is_some_and(|s| s.dead.is_none() && s.irq.is_some_and(|k| super::IRQ_COUNT[k].load(Ordering::Relaxed) != s.seen))
    })
}

/// From the idle loop: the stream interrupted (end of clip) → let the driver stop it.
pub fn pump() {
    let due = {
        let mut s = SND.lock();
        let Some(s) = s.as_mut() else { return };
        let now = s.irq.map_or(s.seen, |k| super::IRQ_COUNT[k].load(Ordering::Relaxed));
        if s.dead.is_some() || now == s.seen {
            false
        } else {
            s.seen = now;
            true
        }
    };
    if due {
        let _ = request(2, 0);
    }
}

pub fn crash_next() {
    CRASH_NEXT.store(true, Ordering::Relaxed);
}

pub struct Info {
    pub device: String,
    pub pid: u32,
    pub codec: u32,
    pub path: u32,
    pub interrupts: bool,
    pub playing: bool,
    pub clips: u64,
    pub restarts: u32,
    pub crashes: Vec<String>,
    pub stopped: Option<String>,
}

pub fn info() -> Option<Info> {
    let s = SND.lock();
    let s = s.as_ref()?;
    let live = s.dead.is_none();
    Some(Info {
        device: super::describe(&s.dev),
        pid: s.pid,
        codec: if live { rd(s.mb, MB_CODEC) } else { 0 },
        path: if live { rd(s.mb, MB_PATH) } else { 0 },
        interrupts: s.interrupts,
        playing: live && rd(s.mb, MB_PLAYING) != 0,
        clips: s.clips,
        restarts: s.restarts,
        crashes: s.crashes.clone(),
        stopped: s.dead.clone(),
    })
}

/// A line for the device graph, if `bdf` is the sound controller this module drives.
pub fn describe(bdf: u16) -> Option<String> {
    let s = SND.try_lock()?;
    let s = s.as_ref()?;
    if super::pci::bdf(&s.dev) != bdf {
        return None;
    }
    Some(match &s.dead {
        Some(d) => format!("stopped: {}", d),
        None => format!("running, pid {}, {} clip(s) played, {} restart(s)", s.pid, s.clips, s.restarts),
    })
}
