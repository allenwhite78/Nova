//! USB devices, as NOVA sees them (H2, ADR-0018). The `xhcidrv` driver cell does all the
//! talking to the controller and the devices; it reports what it found as records. This
//! module keeps the list of what is plugged in, turns keyboard and mouse reports into
//! input, and decides **whether a new keyboard is believed**.
//!
//! The keyboard gate. A USB device can claim to be a keyboard and start typing
//! ("BadUSB", "Rubber Ducky"): plug it in and it opens a terminal and runs commands faster
//! than a person can react. NOVA delivers nothing from a new keyboard until a person
//! proves they are at that keyboard: it shows three random digits on screen, and the
//! keyboard must type them. A device that types blindly can't see the screen. Until then
//! its keystrokes are held and counted, never delivered. Mice can't type and are
//! accepted at once. Trust lasts while the keyboard stays plugged into the same socket
//! (it survives a restart of the USB driver; it does not survive unplugging).
//! The `opt/nova/usbgate=off` switch turns the gate off for the negative control.

use crate::keyboard::{Key, KeyEvent, Keyboard};
use crate::mouse::Packet;
use crate::sync::SpinLock;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const R_ATTACH: u8 = 1;
pub const R_DETACH: u8 = 2;
pub const R_KEYS: u8 = 3;
pub const R_MOUSE: u8 = 4;

#[derive(Clone, Copy, PartialEq)]
pub enum Trust {
    /// A mouse, or a keyboard someone confirmed at it.
    Trusted,
    /// A new keyboard: its keystrokes are held until it types `code`.
    Pending { code: [u8; 3], typed: u8 },
    /// Not an input device (storage, hub, other): nothing to deliver.
    NoInput,
}

pub struct UsbDevice {
    pub slot: u8,
    pub port: u8,
    pub class: u8,
    pub vid: u16,
    pub pid: u16,
    pub speed: u8,
    pub name: String,
    pub trust: Trust,
    pub held: u32,
    pub delivered: u32,
    last_keys: [u8; 8],
    kbd: Keyboard,
}

/// A USB stick came or went; applied to storage from the idle loop (never while storage
/// is busy).
pub enum StorageChange {
    Attach { port: u8, sectors: u64, name: String },
    Detach { port: u8 },
    /// The USB driver restarted: every stick it served must be found again.
    DetachAll,
}

struct State {
    storage: Vec<StorageChange>,
    devices: Vec<UsbDevice>,
    /// (port, vid, pid) of keyboards confirmed and never unplugged (survive driver restarts).
    trusted: Vec<(u8, u16, u16)>,
    log: Vec<String>,
}

/// Bumped whenever the list or a device's state changes (for windows that show it).
static GENERATION: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

pub fn generation() -> u64 {
    GENERATION.load(core::sync::atomic::Ordering::Relaxed)
}

static STATE: SpinLock<State> = SpinLock::new(State { storage: Vec::new(), devices: Vec::new(), trusted: Vec::new(), log: Vec::new() });

fn gate_on() -> bool {
    let mut b = [0u8; 8];
    let n = crate::fwcfg::read_file("opt/nova/usbgate", &mut b).unwrap_or(0);
    &b[..n] != b"off"
}

pub fn class_name(c: u8) -> &'static str {
    match c {
        1 => "keyboard",
        2 => "mouse",
        3 => "storage",
        4 => "hub",
        _ => "device",
    }
}

fn speed_name(s: u8) -> &'static str {
    match s {
        1 => "12 Mb/s",
        2 => "1.5 Mb/s",
        3 => "480 Mb/s",
        4 => "5 Gb/s",
        _ => "?",
    }
}

/// Input produced by USB devices, for the desktop.
pub enum Input {
    Key(KeyEvent),
    Mouse(Packet),
}

/// HID usage → PC scancode set 1 (make code; 0xE0xx = extended). Releases add 0x80.
fn usage_to_set1(u: u8) -> u16 {
    const LETTERS: [u8; 26] = [
        0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31, 0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D,
        0x15, 0x2C,
    ];
    match u {
        0x04..=0x1D => LETTERS[(u - 0x04) as usize] as u16,
        0x1E..=0x26 => (u - 0x1E + 0x02) as u16, // 1..9
        0x27 => 0x0B,                            // 0
        0x28 => 0x1C,
        0x29 => 0x01,
        0x2A => 0x0E,
        0x2B => 0x0F,
        0x2C => 0x39,
        0x2D => 0x0C,
        0x2E => 0x0D,
        0x2F => 0x1A,
        0x30 => 0x1B,
        0x31 => 0x2B,
        0x33 => 0x27,
        0x34 => 0x28,
        0x35 => 0x29,
        0x36 => 0x33,
        0x37 => 0x34,
        0x38 => 0x35,
        0x39 => 0x3A,
        0x3A..=0x43 => (u - 0x3A + 0x3B) as u16, // F1..F10
        0x44 => 0x57,
        0x45 => 0x58,
        0x49 => 0xE052,
        0x4A => 0xE047,
        0x4B => 0xE049,
        0x4C => 0xE053,
        0x4D => 0xE04F,
        0x4E => 0xE051,
        0x4F => 0xE04D,
        0x50 => 0xE04B,
        0x51 => 0xE050,
        0x52 => 0xE048,
        _ => 0,
    }
}

const MODIFIERS: [u16; 8] = [0x1D, 0x2A, 0x38, 0xE05B, 0xE01D, 0x36, 0xE038, 0xE05C];

/// One boot-protocol keyboard report → the scancodes a PC keyboard would have sent.
fn report_to_scancodes(old: &[u8; 8], new: &[u8; 8], out: &mut Vec<u8>) {
    let mut emit = |code: u16, release: bool| {
        if code == 0 {
            return;
        }
        if code > 0xFF {
            out.push(0xE0);
        }
        out.push((code as u8) | if release { 0x80 } else { 0 });
    };
    for (bit, &code) in MODIFIERS.iter().enumerate() {
        let (was, is) = (old[0] >> bit & 1, new[0] >> bit & 1);
        if was != is {
            emit(code, is == 0);
        }
    }
    for &u in &old[2..8] {
        if u > 3 && !new[2..8].contains(&u) {
            emit(usage_to_set1(u), true);
        }
    }
    for &u in &new[2..8] {
        if u > 3 && !old[2..8].contains(&u) {
            emit(usage_to_set1(u), false);
        }
    }
}

fn new_code() -> [u8; 3] {
    let mut r = [0u8; 3];
    crate::random::fill(&mut r);
    [b'0' + r[0] % 10, b'0' + r[1] % 10, b'0' + r[2] % 10]
}

fn note(st: &mut State, line: String) {
    GENERATION.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    crate::klog!("usb: {}", line);
    st.log.push(line);
    if st.log.len() > 32 {
        st.log.remove(0);
    }
}

/// Handle a batch of records from the USB driver; returns input for the desktop.
pub fn records(recs: &[[u8; 64]]) -> Vec<Input> {
    let mut out = Vec::new();
    let mut toasts: Vec<String> = Vec::new();
    {
        let mut st = STATE.lock();
        let st = &mut *st;
        let gate = gate_on();
        for r in recs {
            let (kind, slot, port, class) = (r[0], r[1], r[2], r[3]);
            match kind {
                R_ATTACH => {
                    let vid = u16::from_le_bytes([r[4], r[5]]);
                    let pid = u16::from_le_bytes([r[6], r[7]]);
                    let raw = &r[24..64];
                    let n = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    let mut name = String::from(core::str::from_utf8(&raw[..n]).unwrap_or("").trim());
                    if name.is_empty() {
                        name = format!("USB {}", class_name(class));
                    }
                    let trust = match class {
                        1 if !gate || st.trusted.contains(&(port, vid, pid)) => Trust::Trusted,
                        1 => Trust::Pending { code: new_code(), typed: 0 },
                        2 => Trust::Trusted,
                        _ => Trust::NoInput,
                    };
                    st.devices.retain(|d| d.port != port);
                    let sectors = u64::from_le_bytes([r[16], r[17], r[18], r[19], r[20], r[21], r[22], r[23]]);
                    if class == 3 && r[10] == 1 && sectors > 0 {
                        st.storage.push(StorageChange::Attach { port, sectors, name: name.clone() });
                    }
                    let line = format!("{} plugged into port {} ({}, {:04x}:{:04x})", name, port, speed_name(r[8]), vid, pid);
                    note(st, line);
                    if let Trust::Pending { code, .. } = trust {
                        toasts.push(format!(
                            "New keyboard: {}. To use it, type {} {} {} on it",
                            name, code[0] as char, code[1] as char, code[2] as char
                        ));
                    } else if class == 1 {
                        toasts.push(format!("{} is ready", name));
                    }
                    st.devices.push(UsbDevice {
                        slot,
                        port,
                        class,
                        vid,
                        pid,
                        speed: r[8],
                        name,
                        trust,
                        held: 0,
                        delivered: 0,
                        last_keys: [0; 8],
                        kbd: Keyboard::new(),
                    });
                }
                R_DETACH => {
                    if let Some(i) = st.devices.iter().position(|d| d.port == port && d.slot == slot) {
                        let d = st.devices.remove(i);
                        st.trusted.retain(|t| t.0 != port);
                        if d.class == 3 {
                            st.storage.push(StorageChange::Detach { port });
                        }
                        note(st, format!("{} unplugged from port {}", d.name, port));
                        toasts.push(format!("{} unplugged", d.name));
                    }
                }
                R_KEYS => {
                    let Some(d) = st.devices.iter_mut().find(|d| d.slot == slot && d.port == port) else { continue };
                    let mut new = [0u8; 8];
                    new.copy_from_slice(&r[16..24]);
                    let mut sc = Vec::new();
                    report_to_scancodes(&d.last_keys, &new, &mut sc);
                    d.last_keys = new;
                    let mut confirmed = None;
                    for b in sc {
                        let Some(ev) = d.kbd.feed(b) else { continue };
                        match &mut d.trust {
                            Trust::Trusted => {
                                d.delivered += 1;
                                out.push(Input::Key(ev));
                            }
                            Trust::Pending { code, typed } => {
                                d.held += 1;
                                GENERATION.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                let want = code[*typed as usize] as char;
                                *typed = match ev.key {
                                    Key::Char(c) if c == want => *typed + 1,
                                    Key::Char(c) if c == code[0] as char => 1,
                                    _ => 0,
                                };
                                if *typed == 3 {
                                    confirmed = Some((d.port, d.vid, d.pid, d.name.clone(), d.held - 3));
                                }
                            }
                            Trust::NoInput => {}
                        }
                    }
                    if let Some((p, v, i, name, held)) = confirmed {
                        d.trust = Trust::Trusted;
                        d.held = held;
                        st.trusted.push((p, v, i));
                        note(st, format!("{} confirmed by typing its code; {} keystrokes before it were held", name, held));
                        toasts.push(format!("{} is ready", name));
                    }
                }
                R_MOUSE => {
                    let Some(d) = st.devices.iter_mut().find(|d| d.slot == slot && d.port == port) else { continue };
                    if d.trust == Trust::Trusted {
                        d.delivered += 1;
                        out.push(Input::Mouse(Packet {
                            dx: r[17] as i8 as i32,
                            dy: r[18] as i8 as i32,
                            left: r[16] & 1 != 0,
                            right: r[16] & 2 != 0,
                        }));
                    }
                }
                _ => {}
            }
        }
    }
    let now = crate::time::now_us() / 1000;
    for t in toasts {
        crate::ui::notify(&t, now, 6000);
    }
    out
}

/// The controller's driver restarted: devices will be reported again (trust kept by socket).
pub fn driver_restarted() {
    let mut st = STATE.lock();
    st.devices.clear();
    st.storage.push(StorageChange::DetachAll);
    note(&mut st, String::from("USB driver restarted; re-reading devices"));
}

pub struct Info {
    pub port: u8,
    pub name: String,
    pub class: &'static str,
    pub id: String,
    pub speed: &'static str,
    pub state: String,
    pub code: Option<String>,
    pub held: u32,
    pub delivered: u32,
}

pub fn list() -> Vec<Info> {
    STATE
        .lock()
        .devices
        .iter()
        .map(|d| Info {
            port: d.port,
            name: d.name.clone(),
            class: class_name(d.class),
            id: format!("{:04x}:{:04x}", d.vid, d.pid),
            speed: speed_name(d.speed),
            state: String::from(match d.trust {
                Trust::Trusted => "ready",
                Trust::Pending { .. } => "waiting for its code",
                Trust::NoInput if d.class == 3 => "ready (storage)",
                Trust::NoInput => "attached (no driver for its class yet)",
            }),
            code: match d.trust {
                Trust::Pending { code, .. } => Some(code.iter().map(|&c| c as char).collect()),
                _ => None,
            },
            held: d.held,
            delivered: d.delivered,
        })
        .collect()
}

pub fn events() -> Vec<String> {
    STATE.lock().log.clone()
}

pub fn gate_enabled() -> bool {
    gate_on()
}

pub fn take_storage_changes() -> Vec<StorageChange> {
    core::mem::take(&mut STATE.lock().storage)
}
