//! The terminal device a Linux program sees when it runs in a terminal window: Linux's
//! line discipline (termios), on bytes. Pure `no_std` + `alloc`; the window feeds it keys and
//! drains its output, `linux.rs` answers the program's reads, writes and ioctls from it.
//!
//! Keys are the person's input; output is the program's. Both are bounded: input beyond
//! `INPUT_CAP` is dropped (as Linux drops beyond its 4 KiB line), and a program writing
//! faster than the screen shows waits once `OUTPUT_CAP` bytes are queued.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

pub const INPUT_CAP: usize = 64 * 1024;
pub const OUTPUT_CAP: usize = 64 * 1024;
const LINE_MAX: usize = 4095;

// termios bits (Linux values).
pub const ICRNL: u32 = 0o400;
pub const INLCR: u32 = 0o100;
pub const IGNCR: u32 = 0o200;
pub const ISTRIP: u32 = 0o40;
pub const IXON: u32 = 0o2000;
pub const IUTF8: u32 = 0o40000;
pub const OPOST: u32 = 1;
pub const ONLCR: u32 = 4;
pub const ISIG: u32 = 1;
pub const ICANON: u32 = 2;
pub const ECHO: u32 = 0o10;
pub const ECHOE: u32 = 0o20;
pub const ECHOK: u32 = 0o40;
pub const ECHONL: u32 = 0o100;
pub const NOFLSH: u32 = 0o200;
pub const ECHOCTL: u32 = 0o1000;
pub const ECHOKE: u32 = 0o4000;
pub const IEXTEN: u32 = 0o100000;

pub const VINTR: usize = 0;
pub const VQUIT: usize = 1;
pub const VERASE: usize = 2;
pub const VKILL: usize = 3;
pub const VEOF: usize = 4;
pub const VTIME: usize = 5;
pub const VMIN: usize = 6;
pub const VSTART: usize = 8;
pub const VSTOP: usize = 9;
pub const VSUSP: usize = 10;
pub const VEOL: usize = 11;
pub const VWERASE: usize = 14;

pub const SIGINT: u8 = 2;
pub const SIGQUIT: u8 = 3;
pub const SIGWINCH: u8 = 28;

pub struct Tty {
    pub cols: u16,
    pub rows: u16,
    pub iflag: u32,
    pub oflag: u32,
    pub cflag: u32,
    pub lflag: u32,
    pub cc: [u8; 19],
    /// Bytes ready for read(), with end-of-file marks (absolute positions) from ^D.
    input: VecDeque<u8>,
    eofs: VecDeque<u64>,
    consumed: u64,
    /// The line being edited (canonical mode).
    line: Vec<u8>,
    /// For the screen.
    pub output: Vec<u8>,
    /// The foreground process group (gets ^C, ^\ and SIGWINCH).
    pub pgrp: u32,
    /// Signals the keys raised, for the foreground group.
    pub signals: Vec<u8>,
    /// Events so far (keys arrived, output taken): edges for edge-triggered epoll.
    pub gen: u64,
}

/// What a read gets.
#[derive(Debug, PartialEq)]
pub enum Read {
    Data(Vec<u8>),
    Eof,
    /// Nothing yet: wait (for at most this many microseconds, if Some).
    Wait(Option<u64>),
}

impl Tty {
    pub fn new(cols: u16, rows: u16, pgrp: u32) -> Self {
        Tty {
            cols,
            rows,
            iflag: ICRNL | IXON | IUTF8,
            oflag: OPOST | ONLCR,
            cflag: 0o277, // B38400 | CS8 | CREAD
            lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
            cc: [3, 0x1C, 0x7F, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1A, 0, 0x12, 0x0F, 0x17, 0x16, 0, 0, 0],
            input: VecDeque::new(),
            eofs: VecDeque::new(),
            consumed: 0,
            line: Vec::new(),
            output: Vec::new(),
            pgrp,
            signals: Vec::new(),
            gen: 0,
        }
    }

    /// The kernel's `struct termios` (36 bytes), as TCGETS returns it.
    pub fn termios(&self) -> [u8; 36] {
        let mut t = [0u8; 36];
        t[0..4].copy_from_slice(&self.iflag.to_le_bytes());
        t[4..8].copy_from_slice(&self.oflag.to_le_bytes());
        t[8..12].copy_from_slice(&self.cflag.to_le_bytes());
        t[12..16].copy_from_slice(&self.lflag.to_le_bytes());
        t[17..36].copy_from_slice(&self.cc);
        t
    }

    /// TCSETS: any combination of flags is accepted (only those above have an effect).
    pub fn set_termios(&mut self, t: &[u8]) {
        let w = |i: usize| u32::from_le_bytes([t[i], t[i + 1], t[i + 2], t[i + 3]]);
        let was_canon = self.canonical();
        self.iflag = w(0);
        self.oflag = w(4);
        self.cflag = w(8);
        self.lflag = w(12);
        self.cc.copy_from_slice(&t[17..36]);
        if was_canon && !self.canonical() && !self.line.is_empty() {
            // A half-typed line becomes readable at once, as on Linux.
            let l = core::mem::take(&mut self.line);
            self.queue(&l);
        }
    }

    pub fn canonical(&self) -> bool {
        self.lflag & ICANON != 0
    }

    pub fn flush_input(&mut self) {
        self.consumed += self.input.len() as u64;
        self.input.clear();
        self.eofs.clear();
        self.line.clear();
    }

    pub fn available(&self) -> usize {
        self.input.len()
    }

    fn queue(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.input.len() < INPUT_CAP {
                self.input.push_back(b);
            }
        }
    }

    /// Can a read return now (data, or end of file)?
    pub fn readable(&self) -> bool {
        if !self.eofs.is_empty() {
            return true;
        }
        if self.canonical() {
            self.input.contains(&b'\n') || (!self.input.is_empty() && self.cc[VEOL] != 0 && self.input.contains(&self.cc[VEOL]))
        } else {
            !self.input.is_empty() || (self.cc[VMIN] == 0 && self.cc[VTIME] == 0)
        }
    }

    pub fn writable(&self) -> bool {
        self.output.len() < OUTPUT_CAP
    }

    pub fn read(&mut self, max: usize) -> Read {
        if max == 0 {
            return Read::Data(Vec::new());
        }
        if self.canonical() {
            // One line at most; a ^D with text before it ends that read without a newline.
            let eof_at = self.eofs.front().map(|&e| (e - self.consumed) as usize);
            if eof_at == Some(0) {
                self.eofs.pop_front();
                return Read::Eof;
            }
            let nl = self.input.iter().position(|&b| b == b'\n' || (self.cc[VEOL] != 0 && b == self.cc[VEOL])).map(|i| i + 1);
            let end = match (nl, eof_at) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => return Read::Wait(None),
            };
            let n = end.min(max);
            let data: Vec<u8> = self.input.drain(..n).collect();
            self.consumed += n as u64;
            if eof_at == Some(n) {
                self.eofs.pop_front(); // the ^D only ended this line
            }
            return Read::Data(data);
        }
        let (vmin, vtime) = (self.cc[VMIN] as usize, self.cc[VTIME] as u64);
        if self.input.is_empty() {
            self.eofs.clear();
            return match (vmin, vtime) {
                (0, 0) => Read::Data(Vec::new()),
                (0, t) => Read::Wait(Some(t * 100_000)),
                _ => Read::Wait(None),
            };
        }
        let n = self.input.len().min(max);
        let data: Vec<u8> = self.input.drain(..n).collect();
        self.consumed += n as u64;
        while self.eofs.front().is_some_and(|&e| e <= self.consumed) {
            self.eofs.pop_front();
        }
        Read::Data(data)
    }

    /// The program writes: output processing, then queued for the screen. Returns how many
    /// of `data`'s bytes were taken (fewer once the queue is full).
    /// A write is taken whole while the queue has room (as Linux's terminal finishes a
    /// blocking write); once it is full, nothing more until the screen catches up. So the
    /// queue holds at most `OUTPUT_CAP` plus one write (callers bound a write to 1 MiB).
    pub fn write(&mut self, data: &[u8]) -> usize {
        if self.output.len() >= OUTPUT_CAP {
            return 0;
        }
        if self.oflag & (OPOST | ONLCR) == OPOST | ONLCR {
            for &b in data {
                if b == b'\n' {
                    self.output.extend_from_slice(b"\r\n");
                } else {
                    self.output.push(b);
                }
            }
        } else {
            self.output.extend_from_slice(data);
        }
        data.len()
    }

    fn echo(&mut self, b: u8) {
        if self.lflag & ECHO == 0 {
            if b == b'\n' && self.lflag & (ECHONL | ICANON) == ECHONL | ICANON {
                self.write(b"\n");
            }
            return;
        }
        if self.lflag & ECHOCTL != 0 && (b < 0x20 && b != b'\n' && b != b'\t' || b == 0x7F) {
            self.write(&[b'^', if b == 0x7F { b'?' } else { b + 0x40 }]);
        } else {
            self.write(&[b]);
        }
    }

    /// Erase the last character of the line (all its UTF-8 bytes); returns its width as echoed.
    fn erase_char(&mut self) -> bool {
        let Some(&last) = self.line.last() else { return false };
        if self.iflag & IUTF8 != 0 && last >= 0x80 {
            while let Some(b) = self.line.pop() {
                if b & 0xC0 != 0x80 {
                    break;
                }
            }
        } else {
            self.line.pop();
        }
        if self.lflag & ECHO != 0 && self.lflag & ECHOE != 0 {
            let w = if self.lflag & ECHOCTL != 0 && (last < 0x20 && last != b'\t' || last == 0x7F) { 2 } else { 1 };
            for _ in 0..w {
                self.write(b"\x08 \x08");
            }
        }
        true
    }

    /// Keys typed in the window.
    pub fn input(&mut self, bytes: &[u8]) {
        self.gen += 1;
        for &b0 in bytes {
            let mut b = b0;
            if self.iflag & ISTRIP != 0 {
                b &= 0x7F;
            }
            if b == b'\r' {
                if self.iflag & IGNCR != 0 {
                    continue;
                }
                if self.iflag & ICRNL != 0 {
                    b = b'\n';
                }
            } else if b == b'\n' && self.iflag & INLCR != 0 {
                b = b'\r';
            }
            if self.lflag & ISIG != 0 && b != 0 {
                let sig = if b == self.cc[VINTR] {
                    Some(SIGINT)
                } else if b == self.cc[VQUIT] {
                    Some(SIGQUIT)
                } else if b == self.cc[VSUSP] {
                    Some(0) // suspend: NOVA has no job control yet; the key is swallowed
                } else {
                    None
                };
                if let Some(sig) = sig {
                    if sig != 0 {
                        self.signals.push(sig);
                        if self.lflag & NOFLSH == 0 {
                            self.flush_input();
                        }
                    }
                    self.echo(b);
                    continue;
                }
            }
            if self.iflag & IXON != 0 && b != 0 && (b == self.cc[VSTART] || b == self.cc[VSTOP]) {
                continue; // flow control keys: taken by the terminal
            }
            if !self.canonical() {
                self.queue(&[b]);
                self.echo(b);
                continue;
            }
            if b != 0 && b == self.cc[VERASE] {
                self.erase_char();
            } else if b != 0 && b == self.cc[VKILL] {
                if self.lflag & ECHOKE != 0 {
                    while self.erase_char() {}
                } else {
                    self.line.clear();
                    self.echo(b);
                    if self.lflag & ECHOK != 0 {
                        self.write(b"\n");
                    }
                }
            } else if b != 0 && b == self.cc[VWERASE] && self.lflag & IEXTEN != 0 {
                while self.line.last().is_some_and(|&c| c == b' ' || c == b'\t') {
                    self.erase_char();
                }
                while self.line.last().is_some_and(|&c| c != b' ' && c != b'\t') {
                    self.erase_char();
                }
            } else if b != 0 && b == self.cc[VEOF] {
                let l = core::mem::take(&mut self.line);
                self.queue(&l);
                self.eofs.push_back(self.consumed + self.input.len() as u64);
            } else if b == b'\n' || (b != 0 && b == self.cc[VEOL]) {
                self.line.push(b);
                let l = core::mem::take(&mut self.line);
                self.queue(&l);
                self.echo(b);
            } else if self.line.len() < LINE_MAX {
                self.line.push(b);
                self.echo(b);
            }
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        if (cols, rows) != (self.cols, self.rows) {
            self.cols = cols;
            self.rows = rows;
            self.signals.push(SIGWINCH);
        }
    }

    /// TIOCGWINSZ's `struct winsize`.
    pub fn winsize(&self) -> [u8; 8] {
        let mut w = [0u8; 8];
        w[0..2].copy_from_slice(&self.rows.to_le_bytes());
        w[2..4].copy_from_slice(&self.cols.to_le_bytes());
        w
    }
}

/// Known-answer checks of the line discipline (also run at boot).
pub fn self_test() -> Result<usize, &'static str> {
    let mut n = 0;
    let mut t = Tty::new(80, 24, 1);
    t.input(b"helo\x7flo wrld\x17world\r");
    if t.read(100) != Read::Data(b"hello world\n".to_vec()) {
        return Err("line editing");
    }
    if t.output != b"helo\x08 \x08lo wrld\x08 \x08\x08 \x08\x08 \x08\x08 \x08world\r\n" {
        return Err("echo");
    }
    n += 1;
    t.output.clear();
    t.input(b"partial");
    if t.read(100) != Read::Wait(None) || t.readable() {
        return Err("a line isn't readable until Enter");
    }
    t.input(b"\x15\x04");
    if t.read(100) != Read::Eof {
        return Err("kill line, then end of file");
    }
    n += 1;
    t.input(b"ab\x04cd\n");
    if t.read(100) != Read::Data(b"ab".to_vec()) || t.read(100) != Read::Data(b"cd\n".to_vec()) {
        return Err("^D after text");
    }
    n += 1;
    t.input(b"x\x03y\n");
    if t.signals != [SIGINT] || t.read(100) != Read::Data(b"y\n".to_vec()) {
        return Err("^C");
    }
    n += 1;
    // Raw mode, as an editor sets it: no echo, no signals, bytes as they come.
    let mut raw = t.termios();
    let lflag = t.lflag & !(ICANON | ECHO | ISIG);
    raw[12..16].copy_from_slice(&lflag.to_le_bytes());
    raw[17 + VMIN] = 1;
    t.set_termios(&raw);
    t.output.clear();
    t.signals.clear();
    t.input(b"\x03\x1b[A");
    if t.read(2) != Read::Data(b"\x03\x1b".to_vec()) || t.read(100) != Read::Data(b"[A".to_vec()) || !t.output.is_empty() || !t.signals.is_empty() {
        return Err("raw mode");
    }
    if t.read(1) != Read::Wait(None) {
        return Err("raw mode waits for a byte");
    }
    n += 1;
    // Output processing; a full queue takes no more.
    let mut o = Tty::new(80, 24, 1);
    o.write(b"a\nb");
    let big = alloc::vec![b'x'; OUTPUT_CAP * 2];
    if o.output != b"a\r\nb" || o.write(&big) != big.len() || o.writable() || o.write(b"more") != 0 {
        return Err("output");
    }
    n += 1;
    // Input is bounded.
    let mut i = Tty::new(80, 24, 1);
    i.input(&alloc::vec![b'q'; 10_000]);
    i.input(b"\n");
    match i.read(100_000) {
        Read::Data(d) if d.len() == LINE_MAX + 1 => {}
        _ => return Err("line limit"),
    }
    n += 1;
    i.resize(100, 30);
    if i.signals != [SIGWINCH] || i.winsize()[0..4] != [30, 0, 100, 0] {
        return Err("window size");
    }
    n += 1;
    Ok(n)
}
