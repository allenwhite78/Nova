//! Kernel log: timestamped lines to COM1, mirrored into an in-memory ring buffer
//! so the agent port can read recent history without a serial cable.

use alloc::string::String;
use core::fmt::Write;

use crate::serial::COM1;
use crate::sync::{FixedStr, SpinLock};
use crate::time;

const RING: usize = 16 * 1024;

struct Ring {
    buf: [u8; RING],
    start: usize,
    len: usize,
}

static LOG: SpinLock<Ring> = SpinLock::new(Ring { buf: [0; RING], start: 0, len: 0 });

impl Ring {
    fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            let idx = (self.start + self.len) % RING;
            self.buf[idx] = b;
            if self.len < RING {
                self.len += 1;
            } else {
                self.start = (self.start + 1) % RING;
            }
        }
    }
}

pub fn log(args: core::fmt::Arguments) {
    let mut line: FixedStr<320> = FixedStr::new();
    let t = time::now_us();
    let _ = write!(line, "[{:>4}.{:03}] ", t / 1000, t % 1000);
    let _ = line.write_fmt(args);
    let _ = line.write_str("\n");
    let mut ring = LOG.lock();
    COM1.write_str(line.as_str());
    ring.push(line.as_str().as_bytes());
}

/// Lock-free path for fault handlers: straight to the wire.
pub fn emergency(args: core::fmt::Arguments) {
    let mut port = COM1;
    let _ = port.write_fmt(args);
    let _ = port.write_str("\n");
}

/// The last `n` complete lines of the log.
pub fn tail(n: usize) -> String {
    let ring = LOG.lock();
    let mut bytes = alloc::vec::Vec::with_capacity(ring.len);
    for i in 0..ring.len {
        bytes.push(ring.buf[(ring.start + i) % RING]);
    }
    drop(ring);
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let lines: alloc::vec::Vec<&str> = text.lines().collect();
    let from = lines.len().saturating_sub(n);
    lines[from..].join("\n")
}

#[macro_export]
macro_rules! klog {
    ($($arg:tt)*) => { $crate::log::log(format_args!($($arg)*)) };
}
