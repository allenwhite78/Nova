//! PS/2 mouse (the 8042 auxiliary port). Relative motion, three buttons.

use crate::arch::{inb, outb};

fn wait_write() -> bool {
    for _ in 0..100_000 {
        if unsafe { inb(0x64) } & 2 == 0 {
            return true;
        }
    }
    false
}

fn wait_read() -> Option<u8> {
    for _ in 0..100_000 {
        if unsafe { inb(0x64) } & 1 != 0 {
            return Some(unsafe { inb(0x60) });
        }
    }
    None
}

fn command(cmd: u8) -> bool {
    wait_write() && {
        unsafe { outb(0x64, cmd) };
        true
    }
}

fn to_mouse(b: u8) -> Option<u8> {
    if !command(0xD4) || !wait_write() {
        return None;
    }
    unsafe { outb(0x60, b) };
    wait_read()
}

/// Enable the aux port and streaming. Call with interrupts disabled.
pub fn init() -> bool {
    if !command(0xA8) || !command(0x20) {
        return false;
    }
    let Some(mut cfg) = wait_read() else { return false };
    cfg |= 0x02; // IRQ12 on
    cfg &= !0x20; // mouse clock on
    if !command(0x60) || !wait_write() {
        return false;
    }
    unsafe { outb(0x60, cfg) };
    to_mouse(0xF6) == Some(0xFA) && to_mouse(0xF4) == Some(0xFA)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Packet {
    pub dx: i32,
    pub dy: i32, // screen direction: positive = down
    pub left: bool,
    pub right: bool,
}

pub struct Decoder {
    buf: [u8; 3],
    n: usize,
}

impl Decoder {
    pub const fn new() -> Self {
        Self { buf: [0; 3], n: 0 }
    }

    pub fn feed(&mut self, b: u8) -> Option<Packet> {
        if self.n == 0 && b & 0x08 == 0 {
            return None; // not a first byte: resynchronise
        }
        self.buf[self.n] = b;
        self.n += 1;
        if self.n < 3 {
            return None;
        }
        self.n = 0;
        let [s, x, y] = self.buf;
        if s & 0xC0 != 0 {
            return None; // overflow: drop
        }
        let dx = x as i32 - (((s as i32) << 4) & 0x100);
        let dy = y as i32 - (((s as i32) << 3) & 0x100);
        Some(Packet { dx, dy: -dy, left: s & 1 != 0, right: s & 2 != 0 })
    }
}
