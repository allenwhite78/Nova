//! The network (ADR-0022): the kernel side of the network service cell (`netdrv`).
//!
//! `netdrv` drives the virtio network card and runs the TCP/IP stack (smoltcp) in ring 3:
//! the kernel never parses a packet. What crosses the mailbox is a small connection
//! interface (open a host and port, send, receive, close). The idle loop wakes the cell
//! when the card interrupts or the stack's timers are due. If the cell crashes, the card
//! is fenced by the release order and a fresh cell is started (open connections are lost
//! and reported as failed).

use super::pci::Device;
use crate::memory::phys_to_virt;
use crate::sync::SpinLock;
use crate::task::{self, Event, State};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const MB_OP: u64 = 0;
const MB_ARG0: u64 = 4;
const MB_ARG1: u64 = 8;
const MB_COUNT: u64 = 16;
const MB_STATUS: u64 = 20;
const MB_IRQ: u64 = 36;
const MB_RESULT: u64 = 60;
const MB_STATE: u64 = 64;
const MB_IP: u64 = 68;
const MB_GW: u64 = 72;
const MB_DNS: u64 = 76;
const MB_MAC: u64 = 80;
const MB_RXF: u64 = 88;
const MB_TXF: u64 = 96;
const MB_NEXT_POLL: u64 = 104;
const MB_IRQS: u64 = 112;
const MB_PREFIX: u64 = 120;
const MB_MODE: u64 = 124;
const MB_REFUSED: u64 = 128;

// Connection states (the service's MB_STATE): 0 looking up the name, 1 connecting, then:
pub const ST_OPEN: u32 = 2;
pub const ST_CLOSED: u32 = 3;
pub const ST_FAILED: u32 = 4;
pub const ST_NONE: u32 = 5;

struct Net {
    dev: Device,
    pid: u32,
    mb: u64,
    data: Vec<u64>,
    irq: Option<usize>,
    seen: u64,
    restarts: u32,
    crashes: Vec<String>,
    dead: Option<String>,
    opened: u64,
    sent: u64,
    received: u64,
}

static NET: SpinLock<Option<Net>> = SpinLock::new(None);
static CRASH_NEXT: AtomicBool = AtomicBool::new(false);
static SEQ: AtomicU32 = AtomicU32::new(1);
/// When the stack next needs time (microseconds since boot; 0 = not waiting).
static NEXT_POLL_US: AtomicU64 = AtomicU64::new(0);
/// Bumped on every driver restart: connection ids from before are void.
static GENERATION: AtomicU32 = AtomicU32::new(0);

fn rd(mb: u64, off: u64) -> u32 {
    unsafe { core::ptr::read_volatile((phys_to_virt(mb) + off) as *const u32) }
}
fn rd64(mb: u64, off: u64) -> u64 {
    unsafe { core::ptr::read_volatile((phys_to_virt(mb) + off) as *const u64) }
}
fn wr(mb: u64, off: u64, v: u32) {
    unsafe { core::ptr::write_volatile((phys_to_virt(mb) + off) as *mut u32, v) }
}

fn put_data(pages: &[u64], bytes: &[u8]) -> usize {
    let n = bytes.len().min(pages.len() * 4096);
    for (k, chunk) in bytes[..n].chunks(4096).enumerate() {
        unsafe {
            core::ptr::copy_nonoverlapping(
                chunk.as_ptr(),
                phys_to_virt(pages[k]) as *mut u8,
                chunk.len(),
            )
        };
    }
    n
}
fn get_data(pages: &[u64], n: usize) -> Vec<u8> {
    let n = n.min(pages.len() * 4096);
    let mut out = alloc::vec![0u8; n];
    for (k, chunk) in out.chunks_mut(4096).enumerate() {
        unsafe {
            core::ptr::copy_nonoverlapping(
                phys_to_virt(pages[k]) as *const u8,
                chunk.as_mut_ptr(),
                chunk.len(),
            )
        };
    }
    out
}

fn launch(dev: &Device) -> Result<(u32, u64, Vec<u64>, Option<usize>), String> {
    let (pid, mb, data) = super::service::launch_with("netdrv", dev, &[])?;
    if data.len() < 16 {
        task::stop_driver(pid);
        return Err(String::from(
            "the network service registered too little memory",
        ));
    }
    Ok((pid, mb, data, task::driver_irq(pid)))
}

/// `opt/nova/netpolicy=off`: the negative control for per-app network allow-lists (every
/// app with any `net` entry may then connect anywhere).
pub static POLICY_OFF: AtomicBool = AtomicBool::new(false);

/// Start the network service for the first virtio network card. Returns a summary.
pub fn start() -> String {
    let mut b = [0u8; 8];
    let off =
        crate::fwcfg::read_file("opt/nova/netpolicy", &mut b).is_some_and(|n| &b[..n] == b"off");
    POLICY_OFF.store(off, Ordering::Relaxed);
    let dev = super::list_devices()
        .into_iter()
        .find(|d| (d.vendor, d.device) == (0x1af4, 0x1041));
    let Some(dev) = dev else {
        return String::from("no network card");
    };
    match launch(&dev) {
        Ok((pid, mb, data, irq)) => {
            let seen = irq.map_or(0, |k| super::IRQ_COUNT[k].load(Ordering::Relaxed));
            let mac = mac_of(mb);
            *NET.lock() = Some(Net {
                dev,
                pid,
                mb,
                data,
                irq,
                seen,
                restarts: 0,
                crashes: Vec::new(),
                dead: None,
                opened: 0,
                sent: 0,
                received: 0,
            });
            note_next_poll(mb);
            let how = apply_saved();
            format!(
                "{}: service cell 'netdrv' (driver + TCP/IP) running, MAC {}, {}{}",
                super::describe(&dev),
                mac,
                how,
                if off {
                    " · app allow-lists OFF (negative control)"
                } else {
                    ""
                }
            )
        }
        Err(e) => format!(
            "{}: network service did not start: {}",
            super::describe(&dev),
            e
        ),
    }
}

fn mac_of(mb: u64) -> String {
    let b: Vec<String> = (0..6)
        .map(|i| {
            format!("{:02x}", unsafe {
                core::ptr::read_volatile((phys_to_virt(mb) + MB_MAC + i) as *const u8)
            })
        })
        .collect();
    b.join(":")
}

fn note_next_poll(mb: u64) {
    let d = rd64(mb, MB_NEXT_POLL);
    let now = crate::time::now_us();
    // Stack timers, but at least every 2 s (DHCP lease renewals and the like).
    NEXT_POLL_US.store(now + d.min(2_000_000).max(1_000), Ordering::Relaxed);
}

fn restart(why: String) {
    let dev = {
        let mut s = NET.lock();
        let Some(s) = s.as_mut() else { return };
        s.data.clear();
        s.crashes.push(why.clone());
        s.dead = Some(String::from("restarting"));
        s.dev
    };
    GENERATION.fetch_add(1, Ordering::Relaxed);
    crate::klog!("net: service STOPPED ({}); restarting", why);
    let fresh = launch(&dev);
    {
        let mut guard = NET.lock();
        let Some(s) = guard.as_mut() else { return };
        match fresh {
            Ok((pid, mb, data, irq)) => {
                s.pid = pid;
                s.mb = mb;
                s.data = data;
                s.irq = irq;
                s.seen = irq.map_or(0, |k| super::IRQ_COUNT[k].load(Ordering::Relaxed));
                s.dead = None;
                s.restarts += 1;
                note_next_poll(mb);
            }
            Err(e) => {
                s.dead = Some(format!("restart failed: {}", e));
                return;
            }
        }
    }
    apply_saved(); // the owner's settings again, in the fresh service
}

// ---- The owner's settings (ADR-0026): DHCP, or a static address ---------------------------

const SETTINGS_NS: &str = "nova:net";
const SETTINGS_KEY: &str = "ipv4";
const SETTINGS_MAX: usize = 128;

/// The saved settings ("dhcp" when none are saved, or no store).
pub fn settings() -> String {
    crate::storage::get(SETTINGS_NS, SETTINGS_KEY)
        .and_then(|v| String::from_utf8(v).ok())
        .filter(|t| t.len() <= SETTINGS_MAX && t.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
        .unwrap_or_else(|| String::from("dhcp"))
}

/// "dhcp", or "static <a.b.c.d>/<prefix> <gateway> <name server>": checked here for shape,
/// and in full by the service (address, prefix and gateway in one network).
fn well_formed(t: &str) -> bool {
    if t == "dhcp" {
        return true;
    }
    let parts: Vec<&str> = t.split(' ').collect();
    let dotted = |x: &str| {
        x.split('.').count() == 4
            && x.split('.').all(|o| {
                !o.is_empty()
                    && o.len() <= 3
                    && o.bytes().all(|b| b.is_ascii_digit())
                    && o.parse::<u16>().is_ok_and(|v| v <= 255)
            })
    };
    parts.len() == 4
        && parts[0] == "static"
        && parts[1]
            .split_once('/')
            .is_some_and(|(a, p)| dotted(a) && p.parse::<u8>().is_ok_and(|p| (1..=30).contains(&p)))
        && dotted(parts[2])
        && dotted(parts[3])
}

fn apply(t: &str) -> Result<(), String> {
    let mb = request(7, 0, 0, t.as_bytes())?;
    match rd(mb, MB_STATUS) {
        0 => Ok(()),
        3 => Err(String::from("refused: the address, prefix, router and name server must be usable, with the router in the address's network")),
        st => Err(status_error(st).unwrap_or_default()),
    }
}

fn apply_saved() -> String {
    let t = settings();
    if t == "dhcp" {
        return String::from("address by DHCP");
    }
    match apply(&t) {
        Ok(()) => format!("owner's address {}", &t[7..]),
        Err(e) => {
            crate::klog!("net: saved settings not applied ({}); using DHCP", e);
            String::from("address by DHCP (saved settings refused)")
        }
    }
}

/// Change the settings (the owner, through the Network panel or the agent's `net-set`):
/// applied first, saved only if the service took them, so a bad one never sticks.
pub fn set(text: &str) -> Result<(), String> {
    let t: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.len() > SETTINGS_MAX || !well_formed(&t) {
        return Err(String::from(
            "say 'dhcp' or 'static <address>/<prefix> <router> <name server>'",
        ));
    }
    apply(&t)?;
    if t == "dhcp" {
        let _ = crate::storage::delete(SETTINGS_NS, SETTINGS_KEY);
        Ok(())
    } else {
        crate::storage::put(SETTINGS_NS, SETTINGS_KEY, t.as_bytes())
            .map_err(|_| String::from("applied, but there is no NOVA store to keep it on"))
    }
}

/// One mailbox request. `setup` fills the mailbox and data; returns the mailbox address
/// for reading the answer.
fn request(op: u32, id: u32, arg1: u32, data: &[u8]) -> Result<u64, String> {
    let (pid, mb, pages) = match NET.lock().as_ref() {
        Some(s) if s.dead.is_none() => (s.pid, s.mb, s.data.clone()),
        Some(s) => {
            return Err(format!(
                "network service {}",
                s.dead.clone().unwrap_or_default()
            ))
        }
        None => return Err(String::from("no network card")),
    };
    let op = if CRASH_NEXT.swap(false, Ordering::Relaxed) {
        9
    } else {
        op
    };
    let n = put_data(&pages, data);
    wr(mb, MB_OP, op);
    wr(mb, MB_ARG0, id);
    wr(mb, MB_ARG1, arg1);
    wr(mb, MB_COUNT, n as u32);
    wr(mb, MB_STATUS, u32::MAX);
    let ev = Event {
        kind: super::service::EV_REQUEST,
        id: SEQ.fetch_add(1, Ordering::Relaxed),
        key: 0,
    };
    match task::call_driver(pid, ev) {
        State::Waiting => {
            note_next_poll(mb);
            Ok(mb)
        }
        State::Ended(o) => {
            let why = match (&o.ending, &o.message) {
                (_, Some(m)) => m.clone(),
                (task::Ending::Killed { reason, .. }, _) => reason.clone(),
                (task::Ending::Refused(r), _) => String::from(*r),
                (task::Ending::Exited(c), _) => format!("exited with {}", c),
            };
            restart(why.clone());
            Err(format!(
                "the network service crashed ({}) and was restarted",
                why
            ))
        }
    }
}

fn status_error(st: u32) -> Option<String> {
    Some(String::from(match st {
        0 => return None,
        2 => "bad host name or port",
        3 => "unknown request",
        5 => "too many connections",
        6 => "no network address yet",
        7 => "no name server",
        8 => "the connection can't send",
        9 => "no such connection",
        _ => "network error",
    }))
}

/// A connection handle: the service's id plus the service generation it belongs to.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Conn {
    id: u32,
    generation: u32,
}

fn live(c: Conn) -> Result<u32, String> {
    if c.generation != GENERATION.load(Ordering::Relaxed) {
        return Err(String::from(
            "the connection was lost when the network service restarted",
        ));
    }
    Ok(c.id)
}

/// Open a TCP connection to `host` (a name or dotted address) and `port`. It completes in
/// the background: watch `state`.
pub fn open(host: &str, port: u16) -> Result<Conn, String> {
    open_with(host, port, false)
}

/// `open`, and with `public_only` the network service refuses any address that isn't
/// public, checked after the name is resolved (ADR-0028).
pub fn open_with(host: &str, port: u16, public_only: bool) -> Result<Conn, String> {
    let mb = request(2, public_only as u32, port as u32, host.as_bytes())?;
    if let Some(e) = status_error(rd(mb, MB_STATUS)) {
        return Err(e);
    }
    if let Some(s) = NET.lock().as_mut() {
        s.opened += 1;
    }
    Ok(Conn {
        id: rd(mb, MB_RESULT),
        generation: GENERATION.load(Ordering::Relaxed),
    })
}

pub fn state(c: Conn) -> Result<u32, String> {
    let id = live(c)?;
    let mb = request(6, id, 0, &[])?;
    Ok(rd(mb, MB_STATE))
}

/// A connection's state, whether it has bytes to read, and whether it can take more.
pub fn readiness(c: Conn) -> Result<(u32, bool, bool), String> {
    let id = live(c)?;
    let mb = request(6, id, 0, &[])?;
    let bits = rd(mb, MB_RESULT);
    Ok((rd(mb, MB_STATE), bits & 1 != 0, bits & 2 != 0))
}

/// Queue bytes to send; returns how many were taken (0 while the send buffer is full).
pub fn send(c: Conn, bytes: &[u8]) -> Result<usize, String> {
    let id = live(c)?;
    let mb = request(3, id, 0, &bytes[..bytes.len().min(16 * 4096)])?;
    if let Some(e) = status_error(rd(mb, MB_STATUS)) {
        return Err(e);
    }
    let n = rd(mb, MB_RESULT) as usize;
    if let Some(s) = NET.lock().as_mut() {
        s.sent += n as u64;
    }
    Ok(n)
}

/// Bytes received so far (up to `max`), and the connection's state.
pub fn recv(c: Conn, max: usize) -> Result<(Vec<u8>, u32), String> {
    let id = live(c)?;
    let mb = request(4, id, max.min(16 * 4096) as u32, &[])?;
    if let Some(e) = status_error(rd(mb, MB_STATUS)) {
        return Err(e);
    }
    let n = rd(mb, MB_COUNT) as usize;
    let pages = NET
        .lock()
        .as_ref()
        .map(|s| s.data.clone())
        .unwrap_or_default();
    let out = get_data(&pages, n);
    if let Some(s) = NET.lock().as_mut() {
        s.received += out.len() as u64;
    }
    Ok((out, rd(mb, MB_STATE)))
}

pub fn close(c: Conn) {
    if let Ok(id) = live(c) {
        let _ = request(5, id, 0, &[]);
    }
}

/// Wait a little for the network (up to `us`): the card's interrupt or a stack timer.
pub fn wait_a_bit(us: u64) {
    let irq = NET.lock().as_ref().and_then(|s| s.irq.map(|k| (k, s.seen)));
    match irq {
        Some((k, _)) => {
            let now = super::IRQ_COUNT[k].load(Ordering::Relaxed);
            super::wait_irq(k, now, us);
        }
        None => {
            let end = crate::time::now_us() + us;
            while crate::time::now_us() < end {
                crate::timer::arm_at_us(end);
                crate::arch::sti_hlt();
                crate::arch::cli();
            }
        }
    }
}

/// Has the card interrupted, or is the stack due for time?
pub fn pending() -> bool {
    let due = NEXT_POLL_US.load(Ordering::Relaxed);
    if due != 0 && crate::time::now_us() >= due {
        return true;
    }
    NET.try_lock().is_some_and(|s| {
        s.as_ref().is_some_and(|s| {
            s.dead.is_none()
                && s.irq
                    .is_some_and(|k| super::IRQ_COUNT[k].load(Ordering::Relaxed) != s.seen)
        })
    })
}

/// When the idle loop should wake for the network (milliseconds since boot).
pub fn next_poll_ms() -> Option<u64> {
    let due = NEXT_POLL_US.load(Ordering::Relaxed);
    (due != 0).then_some(due / 1000)
}

/// From the idle loop: let the stack handle received frames and its timers.
pub fn pump() {
    let due = {
        let mut s = NET.lock();
        let Some(s) = s.as_mut() else { return };
        let now = s
            .irq
            .map_or(s.seen, |k| super::IRQ_COUNT[k].load(Ordering::Relaxed));
        let timer = crate::time::now_us() >= NEXT_POLL_US.load(Ordering::Relaxed);
        if s.dead.is_some() || (now == s.seen && !timer) {
            false
        } else {
            s.seen = now;
            true
        }
    };
    if due {
        let _ = request(1, 0, 0, &[]);
    }
}

pub fn crash_next() {
    CRASH_NEXT.store(true, Ordering::Relaxed);
}

/// Fetch `path` from an HTTP server (plain HTTP/1.0; for tests and diagnostics). Returns
/// the whole response (headers and body).
pub fn http_get(host: &str, port: u16, path: &str, timeout_us: u64) -> Result<Vec<u8>, String> {
    if path.bytes().any(|b| b < 0x21 || b == 0x7F)
        || !path.starts_with('/')
        || host.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(String::from("bad host or path"));
    }
    let end = crate::time::now_us() + timeout_us;
    let c = open(host, port)?;
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: NOVA\r\nConnection: close\r\n\r\n",
        path, host
    );
    let mut sent = 0;
    let mut out = Vec::new();
    loop {
        if crate::time::now_us() > end {
            close(c);
            return Err(format!("timed out ({} bytes received)", out.len()));
        }
        let st = state(c)?;
        match st {
            ST_FAILED => {
                close(c);
                return Err(String::from("could not connect"));
            }
            ST_NONE => return Err(String::from("the connection vanished")),
            ST_OPEN if sent < req.len() => sent += send(c, &req.as_bytes()[sent..])?,
            _ => {}
        }
        let (bytes, st) = recv(c, 65536)?;
        out.extend_from_slice(&bytes);
        if out.len() > 4 << 20 {
            close(c);
            return Err(String::from("response too large"));
        }
        if st == ST_CLOSED && sent >= req.len() {
            close(c);
            return Ok(out);
        }
        if bytes.is_empty() {
            wait_a_bit(5_000);
        }
    }
}

/// Wait (up to `us`) until the network has given NOVA an address.
pub fn wait_for_address(us: u64) -> bool {
    let end = crate::time::now_us() + us;
    loop {
        if info().is_some_and(|i| i.ip != [0; 4]) {
            return true;
        }
        if crate::time::now_us() > end || request(1, 0, 0, &[]).is_err() {
            return false;
        }
        wait_a_bit(20_000);
    }
}

pub struct Info {
    pub device: String,
    pub pid: u32,
    pub mac: String,
    pub ip: [u8; 4],
    pub gateway: [u8; 4],
    pub dns: [u8; 4],
    pub prefix: u8,
    /// "dhcp" or "static"
    pub mode: &'static str,
    pub frames_in: u64,
    pub frames_out: u64,
    pub interrupts: u64,
    pub irq: bool,
    pub opened: u64,
    pub sent: u64,
    pub received: u64,
    pub restarts: u32,
    /// Connections refused as not public (since the service started).
    pub refused_private: u32,
    pub crashes: Vec<String>,
    pub stopped: Option<String>,
}

pub fn info() -> Option<Info> {
    let s = NET.lock();
    let s = s.as_ref()?;
    let live = s.dead.is_none();
    let ip4 = |off| {
        if live {
            rd(s.mb, off).to_le_bytes()
        } else {
            [0; 4]
        }
    };
    Some(Info {
        device: super::describe(&s.dev),
        pid: s.pid,
        mac: if live { mac_of(s.mb) } else { String::new() },
        ip: ip4(MB_IP),
        gateway: ip4(MB_GW),
        dns: ip4(MB_DNS),
        prefix: if live { rd(s.mb, MB_PREFIX) as u8 } else { 0 },
        mode: if live && rd(s.mb, MB_MODE) == 1 {
            "static"
        } else {
            "dhcp"
        },
        frames_in: if live { rd64(s.mb, MB_RXF) } else { 0 },
        frames_out: if live { rd64(s.mb, MB_TXF) } else { 0 },
        interrupts: if live { rd64(s.mb, MB_IRQS) } else { 0 },
        irq: s.irq.is_some() && live && rd(s.mb, MB_IRQ) != 0,
        opened: s.opened,
        sent: s.sent,
        received: s.received,
        restarts: s.restarts,
        refused_private: if live { rd(s.mb, MB_REFUSED) } else { 0 },
        crashes: s.crashes.clone(),
        stopped: s.dead.clone(),
    })
}

/// A line for the device graph, if `bdf` is the network card this module serves.
pub fn describe(bdf: u16) -> Option<String> {
    let s = NET.try_lock()?;
    let s = s.as_ref()?;
    if super::pci::bdf(&s.dev) != bdf {
        return None;
    }
    Some(match &s.dead {
        Some(d) => format!("stopped: {}", d),
        None => format!(
            "running, pid {}, {} connection(s) opened, {} restart(s)",
            s.pid, s.opened, s.restarts
        ),
    })
}
