//! The screen side of a terminal: turns a program's output (text plus VT100/xterm control
//! sequences) into a grid of character cells.
//!
//! Everything a program prints is hostile input. Numbers in sequences are clamped, strings
//! (window titles, device-control strings) are bounded, replies to the program are bounded
//! and limited to harmless ones (status, cursor position, device attributes; never the
//! title, which is a known way to type commands into a shell), and no sequence can make the
//! emulator allocate beyond the grid, its scroll-back and a few small buffers.
//!
//! Pure `no_std` + `alloc`, no kernel dependencies: `tools/vtcheck` builds this same file
//! for the host, where `tools/vtref.py` compares it with pyte and fuzzes it.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub const MAX_COLS: usize = 400;
pub const MAX_ROWS: usize = 200;
const MAX_PARAMS: usize = 16;
const MAX_PARAM: u32 = 9999;
const MAX_OSC: usize = 512;
const MAX_REPLY: usize = 1024;
const MAX_TITLE: usize = 96;
pub const SCROLLBACK: usize = 1000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Color {
    Default,
    Idx(u8),
    Rgb(u8, u8, u8),
}

pub const BOLD: u8 = 1;
pub const DIM: u8 = 2;
pub const ITALIC: u8 = 4;
pub const UNDERLINE: u8 = 8;
pub const BLINK: u8 = 16;
pub const REVERSE: u8 = 32;
pub const HIDDEN: u8 = 64;
pub const STRIKE: u8 = 128;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cell {
    pub ch: char,
    pub fg: Color,
    pub bg: Color,
    pub attr: u8,
}

impl Cell {
    pub const BLANK: Cell = Cell { ch: ' ', fg: Color::Default, bg: Color::Default, attr: 0 };
}

#[derive(Clone, Copy)]
struct Pen {
    fg: Color,
    bg: Color,
    attr: u8,
}

const PLAIN: Pen = Pen { fg: Color::Default, bg: Color::Default, attr: 0 };

#[derive(Clone, Copy)]
struct Saved {
    x: usize,
    y: usize,
    pen: Pen,
    origin: bool,
    pending: bool,
    g: [bool; 2],
    gl: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Ground,
    Esc,
    EscInter(u8),
    Csi,
    CsiIgnore,
    Osc,
    OscEsc,
    Str,
    StrEsc,
}

pub struct Term {
    pub cols: usize,
    pub rows: usize,
    grid: Vec<Cell>,
    other: Vec<Cell>,
    /// The alternate screen (full-screen programs) is showing.
    pub alt: bool,
    pub x: usize,
    pub y: usize,
    /// The cursor is past the last column: the next character wraps first.
    pending: bool,
    pen: Pen,
    saved: Saved,
    saved_alt: Saved,
    top: usize,
    bottom: usize,
    origin: bool,
    autowrap: bool,
    insert: bool,
    newline_mode: bool,
    pub cursor_visible: bool,
    /// Arrow keys send `ESC O A` rather than `ESC [ A` (DECCKM).
    pub app_cursor: bool,
    pub app_keypad: bool,
    pub bracketed_paste: bool,
    tabs: Vec<bool>,
    /// G0/G1 hold the DEC line-drawing set; which of them is in use (SO/SI).
    g: [bool; 2],
    gl: usize,
    state: State,
    params: [u32; MAX_PARAMS],
    np: usize,
    private: u8,
    inter: u8,
    osc: Vec<u8>,
    utf8_cp: u32,
    utf8_need: u8,
    utf8_min: u32,
    last: char,
    pub title: String,
    replies: Vec<u8>,
    scrollback: VecDeque<Vec<Cell>>,
    dirty: Vec<bool>,
    pub bells: u32,
}

/// DEC special graphics (`ESC ( 0`), for 0x5F..=0x7E.
const LINE_DRAWING: [char; 32] = [
    ' ', '◆', '▒', '␉', '␌', '␍', '␊', '°', '±', '␤', '␋', '┘', '┐', '┌', '└', '┼', '⎺', '⎻', '─', '⎼', '⎽', '├', '┤', '┴', '┬', '│', '≤', '≥', 'π', '≠', '£', '·',
];

impl Term {
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.clamp(2, MAX_COLS);
        let rows = rows.clamp(2, MAX_ROWS);
        let saved = Saved { x: 0, y: 0, pen: PLAIN, origin: false, pending: false, g: [false; 2], gl: 0 };
        Self {
            cols,
            rows,
            grid: vec![Cell::BLANK; cols * rows],
            other: vec![Cell::BLANK; cols * rows],
            alt: false,
            x: 0,
            y: 0,
            pending: false,
            pen: PLAIN,
            saved,
            saved_alt: saved,
            top: 0,
            bottom: rows - 1,
            origin: false,
            autowrap: true,
            insert: false,
            newline_mode: false,
            cursor_visible: true,
            app_cursor: false,
            app_keypad: false,
            bracketed_paste: false,
            tabs: (0..cols).map(|c| c % 8 == 0 && c != 0).collect(),
            g: [false; 2],
            gl: 0,
            state: State::Ground,
            params: [0; MAX_PARAMS],
            np: 0,
            private: 0,
            inter: 0,
            osc: Vec::new(),
            utf8_cp: 0,
            utf8_need: 0,
            utf8_min: 0,
            last: ' ',
            title: String::new(),
            replies: Vec::new(),
            scrollback: VecDeque::new(),
            dirty: vec![true; rows],
            bells: 0,
        }
    }

    pub fn cell(&self, x: usize, y: usize) -> Cell {
        self.grid[y * self.cols + x]
    }

    /// Row `y` of the screen as text (trailing spaces kept).
    pub fn row_text(&self, y: usize) -> String {
        self.grid[y * self.cols..(y + 1) * self.cols].iter().map(|c| c.ch).collect()
    }

    /// The cursor's column as a program sees it: one past the last column while a wrap is pending.
    pub fn cursor_col(&self) -> usize {
        self.x + self.pending as usize
    }

    pub fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    /// A line of the scroll-back, 0 being the oldest.
    pub fn scrollback_line(&self, i: usize) -> Option<&[Cell]> {
        self.scrollback.get(i).map(|v| v.as_slice())
    }

    /// Replies the terminal owes the program (cursor position and so on), in order.
    pub fn take_replies(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.replies)
    }

    /// Rows changed since the last call.
    pub fn take_dirty(&mut self) -> Vec<bool> {
        let n = self.rows;
        core::mem::replace(&mut self.dirty, vec![false; n])
    }

    fn touch(&mut self, y: usize) {
        if let Some(d) = self.dirty.get_mut(y) {
            *d = true;
        }
    }

    fn touch_all(&mut self) {
        self.dirty.iter_mut().for_each(|d| *d = true);
    }

    fn blank(&self) -> Cell {
        // Erased cells take the current background (xterm's "background colour erase").
        Cell { ch: ' ', fg: Color::Default, bg: self.pen.bg, attr: 0 }
    }

    fn reply(&mut self, s: &[u8]) {
        if self.replies.len() + s.len() <= MAX_REPLY {
            self.replies.extend_from_slice(s);
        }
    }

    /// Change the size. Rows that no longer fit above the cursor go to the scroll-back;
    /// text is not re-wrapped.
    pub fn resize(&mut self, cols: usize, rows: usize) {
        let cols = cols.clamp(2, MAX_COLS);
        let rows = rows.clamp(2, MAX_ROWS);
        if cols == self.cols && rows == self.rows {
            return;
        }
        for alt_grid in [false, true] {
            let old = if alt_grid == self.alt { core::mem::take(&mut self.grid) } else { core::mem::take(&mut self.other) };
            let mut lines: Vec<Vec<Cell>> = old.chunks(self.cols).map(|r| r.to_vec()).collect();
            // Keep the cursor's row on screen: drop rows from the top (into the scroll-back on the main screen).
            let cy = if alt_grid == self.alt { self.y } else { 0 };
            let drop = (cy + 1).saturating_sub(rows);
            for l in lines.drain(..drop) {
                if !alt_grid {
                    self.push_scrollback(l);
                }
            }
            lines.truncate(rows);
            let mut g = Vec::with_capacity(cols * rows);
            for l in &lines {
                for x in 0..cols {
                    g.push(l.get(x).copied().unwrap_or(Cell::BLANK));
                }
            }
            g.resize(cols * rows, Cell::BLANK);
            if alt_grid == self.alt {
                self.grid = g;
                self.y -= drop;
            } else {
                self.other = g;
            }
        }
        for s in [&mut self.saved, &mut self.saved_alt] {
            s.x = s.x.min(cols - 1);
            s.y = s.y.min(rows - 1);
        }
        self.tabs = (0..cols).map(|c| if c < self.cols { self.tabs[c] } else { c % 8 == 0 }).collect();
        self.cols = cols;
        self.rows = rows;
        self.x = self.x.min(cols - 1);
        self.y = self.y.min(rows - 1);
        self.pending = false;
        self.top = 0;
        self.bottom = rows - 1;
        self.dirty = vec![true; rows];
    }

    fn push_scrollback(&mut self, line: Vec<Cell>) {
        if self.scrollback.len() >= SCROLLBACK {
            self.scrollback.pop_front();
        }
        self.scrollback.push_back(line);
    }

    // ---- input ----------------------------------------------------------------------

    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.byte(b);
        }
    }

    fn byte(&mut self, b: u8) {
        if self.utf8_need > 0 {
            if b & 0xC0 == 0x80 {
                self.utf8_cp = (self.utf8_cp << 6) | (b & 0x3F) as u32;
                self.utf8_need -= 1;
                if self.utf8_need == 0 {
                    let cp = self.utf8_cp;
                    let c = if cp < self.utf8_min { None } else { char::from_u32(cp) };
                    self.ch(c.unwrap_or('\u{FFFD}'));
                }
                return;
            }
            self.utf8_need = 0;
            self.ch('\u{FFFD}');
        }
        match b {
            0..=0x7F => self.ch(b as char),
            0xC2..=0xDF => (self.utf8_need, self.utf8_cp, self.utf8_min) = (1, (b & 0x1F) as u32, 0x80),
            0xE0..=0xEF => (self.utf8_need, self.utf8_cp, self.utf8_min) = (2, (b & 0x0F) as u32, 0x800),
            0xF0..=0xF4 => (self.utf8_need, self.utf8_cp, self.utf8_min) = (3, (b & 0x07) as u32, 0x10000),
            _ => self.ch('\u{FFFD}'),
        }
    }

    fn ch(&mut self, c: char) {
        let u = c as u32;
        match self.state {
            State::Osc => {
                match u {
                    7 => self.end_osc(),
                    0x1B => self.state = State::OscEsc,
                    0x18 | 0x1A => self.state = State::Ground,
                    _ if u < 0x20 => {}
                    _ => {
                        let mut buf = [0u8; 4];
                        let s = c.encode_utf8(&mut buf);
                        if self.osc.len() + s.len() <= MAX_OSC {
                            self.osc.extend_from_slice(s.as_bytes());
                        }
                    }
                }
                return;
            }
            State::OscEsc => {
                if c == '\\' {
                    self.end_osc();
                } else {
                    self.state = State::Esc;
                    self.esc(c);
                }
                return;
            }
            State::Str => {
                match u {
                    0x1B => self.state = State::StrEsc,
                    0x18 | 0x1A => self.state = State::Ground,
                    _ => {}
                }
                return;
            }
            State::StrEsc => {
                if c == '\\' {
                    self.state = State::Ground;
                } else {
                    self.state = State::Esc;
                    self.esc(c);
                }
                return;
            }
            _ => {}
        }
        if u < 0x20 || u == 0x7F {
            self.control(u);
            return;
        }
        if (0x80..0xA0).contains(&u) {
            return; // C1 controls as characters: ignored
        }
        match self.state {
            State::Ground => self.print(c),
            State::Esc => self.esc(c),
            State::EscInter(i) => self.esc_inter(i, c),
            State::Csi => self.csi_byte(c),
            State::CsiIgnore => {
                if (0x40..=0x7E).contains(&u) {
                    self.state = State::Ground;
                }
            }
            _ => {}
        }
    }

    fn control(&mut self, u: u32) {
        match u {
            0x1B => {
                self.state = State::Esc;
            }
            0x18 | 0x1A => self.state = State::Ground,
            7 => {
                if self.state == State::Ground {
                    self.bells = self.bells.saturating_add(1);
                }
            }
            8 => {
                if self.pending {
                    self.pending = false;
                }
                self.x = self.x.saturating_sub(1);
            }
            9 => {
                self.pending = false;
                let mut x = self.x + 1;
                while x < self.cols - 1 && !self.tabs[x] {
                    x += 1;
                }
                self.x = x.min(self.cols - 1);
            }
            10..=12 => {
                self.index();
                if self.newline_mode {
                    self.x = 0;
                }
            }
            13 => {
                self.x = 0;
                self.pending = false;
            }
            14 => self.gl = 1,
            15 => self.gl = 0,
            _ => {}
        }
    }

    fn print(&mut self, mut c: char) {
        let u = c as u32;
        if (0x300..0x370).contains(&u) || (0x200B..0x2010).contains(&u) || (0xFE00..0xFE10).contains(&u) {
            return; // combining marks and zero-width characters: not drawn
        }
        if self.g[self.gl] && (0x5F..=0x7E).contains(&u) {
            c = LINE_DRAWING[(u - 0x5F) as usize];
        }
        if self.pending && self.autowrap {
            self.x = 0;
            self.pending = false;
            self.index();
        }
        let (x, y, w) = (self.x, self.y, self.cols);
        if self.insert {
            let row = &mut self.grid[y * w..(y + 1) * w];
            row.copy_within(x..w - 1, x + 1);
        }
        self.grid[y * w + x] = Cell { ch: c, fg: self.pen.fg, bg: self.pen.bg, attr: self.pen.attr };
        self.touch(y);
        if x + 1 >= w {
            self.pending = self.autowrap;
        } else {
            self.x += 1;
        }
        self.last = c;
    }

    fn index(&mut self) {
        self.pending = false;
        if self.y == self.bottom {
            self.scroll_up(1);
        } else if self.y + 1 < self.rows {
            self.y += 1;
        }
    }

    fn reverse_index(&mut self) {
        self.pending = false;
        if self.y == self.top {
            self.scroll_down(1);
        } else if self.y > 0 {
            self.y -= 1;
        }
    }

    fn scroll_up(&mut self, n: usize) {
        let (t, b, w) = (self.top, self.bottom, self.cols);
        let n = n.min(b - t + 1);
        if t == 0 && b == self.rows - 1 && !self.alt {
            for i in 0..n {
                let line = self.grid[i * w..(i + 1) * w].to_vec();
                self.push_scrollback(line);
            }
        }
        self.grid.copy_within((t + n) * w..(b + 1) * w, t * w);
        let blank = self.blank();
        self.grid[(b + 1 - n) * w..(b + 1) * w].fill(blank);
        for y in t..=b {
            self.touch(y);
        }
    }

    fn scroll_down(&mut self, n: usize) {
        let (t, b, w) = (self.top, self.bottom, self.cols);
        let n = n.min(b - t + 1);
        self.grid.copy_within(t * w..(b + 1 - n) * w, (t + n) * w);
        let blank = self.blank();
        self.grid[t * w..(t + n) * w].fill(blank);
        for y in t..=b {
            self.touch(y);
        }
    }

    fn save(&mut self) {
        let s = Saved { x: self.x, y: self.y, pen: self.pen, origin: self.origin, pending: self.pending, g: self.g, gl: self.gl };
        if self.alt {
            self.saved_alt = s;
        } else {
            self.saved = s;
        }
    }

    fn restore(&mut self) {
        let s = if self.alt { self.saved_alt } else { self.saved };
        self.x = s.x.min(self.cols - 1);
        self.y = s.y.min(self.rows - 1);
        self.pen = s.pen;
        self.origin = s.origin;
        self.pending = s.pending && self.x == self.cols - 1;
        self.g = s.g;
        self.gl = s.gl;
    }

    fn reset(&mut self) {
        let mut t = Term::new(self.cols, self.rows);
        core::mem::swap(&mut t.scrollback, &mut self.scrollback);
        t.bells = self.bells;
        t.replies = core::mem::take(&mut self.replies);
        *self = t;
    }

    fn set_alt(&mut self, on: bool, clear: bool) {
        if on == self.alt {
            if on && clear {
                self.grid.fill(Cell::BLANK);
                self.touch_all();
            }
            return;
        }
        core::mem::swap(&mut self.grid, &mut self.other);
        self.alt = on;
        if on && clear {
            let blank = self.blank();
            self.grid.fill(blank);
        }
        self.touch_all();
    }

    fn esc(&mut self, c: char) {
        self.state = State::Ground;
        match c {
            '[' => {
                self.state = State::Csi;
                self.params = [0; MAX_PARAMS];
                self.np = 0;
                self.private = 0;
                self.inter = 0;
            }
            ']' => {
                self.state = State::Osc;
                self.osc.clear();
            }
            'P' | 'X' | '^' | '_' => self.state = State::Str,
            'D' => self.index(),
            'E' => {
                self.index();
                self.x = 0;
            }
            'M' => self.reverse_index(),
            '7' => self.save(),
            '8' => self.restore(),
            'c' => self.reset(),
            '=' => self.app_keypad = true,
            '>' => self.app_keypad = false,
            'H' => self.tabs[self.x] = true,
            '(' | ')' | '*' | '+' | '#' | ' ' | '%' => self.state = State::EscInter(c as u8),
            _ => {}
        }
    }

    fn esc_inter(&mut self, i: u8, c: char) {
        self.state = State::Ground;
        match i {
            b'(' => self.g[0] = c == '0',
            b')' => self.g[1] = c == '0',
            b'#' if c == '8' => {
                // DECALN: fill the screen with 'E' (alignment test).
                self.grid.fill(Cell { ch: 'E', ..Cell::BLANK });
                self.top = 0;
                self.bottom = self.rows - 1;
                self.x = 0;
                self.y = 0;
                self.pending = false;
                self.touch_all();
            }
            _ => {}
        }
    }

    fn csi_byte(&mut self, c: char) {
        let u = c as u32;
        match c {
            '0'..='9' => {
                if self.np == 0 {
                    self.np = 1;
                }
                let p = &mut self.params[self.np - 1];
                *p = (*p * 10 + (u - 0x30)).min(MAX_PARAM);
            }
            ';' | ':' => {
                if self.np == 0 {
                    self.np = 1;
                }
                if self.np < MAX_PARAMS {
                    self.np += 1;
                }
            }
            '<'..='?' => {
                if self.np == 0 && self.private == 0 {
                    self.private = u as u8;
                } else {
                    self.state = State::CsiIgnore;
                }
            }
            ' '..='/' => self.inter = u as u8,
            '@'..='~' => {
                self.state = State::Ground;
                self.dispatch(c);
            }
            _ => {}
        }
    }

    fn p(&self, i: usize, default: u32) -> u32 {
        if i < self.np && self.params[i] != 0 { self.params[i] } else { default }
    }

    fn end_osc(&mut self) {
        self.state = State::Ground;
        let s = core::mem::take(&mut self.osc);
        let Ok(s) = core::str::from_utf8(&s) else { return };
        let (code, text) = s.split_once(';').unwrap_or((s, ""));
        if code == "0" || code == "2" {
            // Only printable characters, bounded: the desktop shows it next to the cell's own name.
            self.title = text.chars().filter(|c| !c.is_control()).take(MAX_TITLE).collect();
        }
        // Everything else (colours, clipboard, hyperlinks, notifications) is ignored.
    }

    fn dispatch(&mut self, f: char) {
        let (cols, rows) = (self.cols, self.rows);
        if self.private == b'?' {
            match f {
                'h' | 'l' => {
                    let on = f == 'h';
                    for i in 0..self.np.max(1) {
                        let m = if i < self.np { self.params[i] } else { 0 };
                        self.private_mode(m, on);
                    }
                }
                'n' if self.p(0, 0) == 6 => {
                    let r = alloc::format!("\x1b[?{};{}R", self.y + 1 - if self.origin { self.top } else { 0 }, self.x + 1);
                    self.reply(r.as_bytes());
                }
                _ => {}
            }
            return;
        }
        if self.private != 0 || self.inter != 0 {
            return; // secondary device attributes, cursor style, soft reset...: not needed
        }
        let n = self.p(0, 1) as usize;
        match f {
            '@' => {
                self.pending = false;
                let (x, y) = (self.x, self.y);
                let n = n.min(cols - x);
                let blank = self.blank();
                let row = &mut self.grid[y * cols..(y + 1) * cols];
                row.copy_within(x..cols - n, x + n);
                row[x..x + n].fill(blank);
                self.touch(y);
            }
            'A' => {
                self.pending = false;
                self.y = if self.y >= self.top { self.y.saturating_sub(n).max(self.top) } else { self.y.saturating_sub(n) };
            }
            'B' | 'e' => {
                self.pending = false;
                self.y = if self.y <= self.bottom { (self.y + n).min(self.bottom) } else { (self.y + n).min(rows - 1) };
            }
            'C' | 'a' => {
                self.pending = false;
                self.x = (self.x + n).min(cols - 1);
            }
            'D' => {
                self.pending = false;
                self.x = self.x.saturating_sub(n);
            }
            'E' | 'F' => {
                self.dispatch(if f == 'E' { 'B' } else { 'A' });
                self.x = 0;
            }
            'G' | '`' => {
                self.pending = false;
                self.x = (n - 1).min(cols - 1);
            }
            'H' | 'f' => {
                self.pending = false;
                let row = self.p(0, 1) as usize - 1;
                let col = self.p(1, 1) as usize - 1;
                self.y = if self.origin { (row + self.top).min(self.bottom) } else { row.min(rows - 1) };
                self.x = col.min(cols - 1);
            }
            'd' => {
                self.pending = false;
                let row = n - 1;
                self.y = if self.origin { (row + self.top).min(self.bottom) } else { row.min(rows - 1) };
            }
            'I' => {
                for _ in 0..n.min(cols) {
                    self.control(9);
                }
            }
            'Z' => {
                self.pending = false;
                for _ in 0..n.min(cols) {
                    let mut x = self.x;
                    while x > 0 {
                        x -= 1;
                        if self.tabs[x] {
                            break;
                        }
                    }
                    self.x = x;
                }
            }
            'J' => {
                let (x, y) = (self.x, self.y);
                let blank = self.blank();
                match self.p(0, 0) {
                    0 => {
                        self.grid[y * cols + x..].fill(blank);
                        (y..rows).for_each(|r| self.touch(r));
                    }
                    1 => {
                        self.grid[..y * cols + x + 1].fill(blank);
                        (0..=y).for_each(|r| self.touch(r));
                    }
                    2 => {
                        self.grid.fill(blank);
                        self.touch_all();
                    }
                    3 => self.scrollback.clear(),
                    _ => {}
                }
            }
            'K' => {
                let (x, y) = (self.x, self.y);
                let blank = self.blank();
                let how = self.p(0, 0);
                let row = &mut self.grid[y * cols..(y + 1) * cols];
                match how {
                    0 => row[x..].fill(blank),
                    1 => row[..=x].fill(blank),
                    2 => row.fill(blank),
                    _ => {}
                }
                self.touch(y);
            }
            'L' | 'M' => {
                if self.y >= self.top && self.y <= self.bottom {
                    let saved_top = self.top;
                    self.top = self.y;
                    if f == 'L' {
                        self.scroll_down(n);
                    } else {
                        self.scroll_up_no_history(n);
                    }
                    self.top = saved_top;
                    self.x = 0;
                    self.pending = false;
                }
            }
            'P' => {
                self.pending = false;
                let (x, y) = (self.x, self.y);
                let n = n.min(cols - x);
                let blank = self.blank();
                let row = &mut self.grid[y * cols..(y + 1) * cols];
                row.copy_within(x + n..cols, x);
                row[cols - n..].fill(blank);
                self.touch(y);
            }
            'S' => self.scroll_up_no_history(n),
            'T' if self.np <= 1 => self.scroll_down(n),
            'X' => {
                let (x, y) = (self.x, self.y);
                let n = n.min(cols - x);
                let blank = self.blank();
                self.grid[y * cols + x..y * cols + x + n].fill(blank);
                self.touch(y);
            }
            'b' => {
                let c = self.last;
                for _ in 0..n.min(cols * rows) {
                    self.print(c);
                }
            }
            'c' if self.p(0, 0) == 0 => self.reply(b"\x1b[?6c"),
            'g' => match self.p(0, 0) {
                0 => self.tabs[self.x] = false,
                3 => self.tabs.iter_mut().for_each(|t| *t = false),
                _ => {}
            },
            'h' | 'l' => {
                let on = f == 'h';
                for i in 0..self.np {
                    match self.params[i] {
                        4 => self.insert = on,
                        20 => self.newline_mode = on,
                        _ => {}
                    }
                }
            }
            'm' => self.sgr(),
            'n' => match self.p(0, 0) {
                5 => self.reply(b"\x1b[0n"),
                6 => {
                    let r = alloc::format!("\x1b[{};{}R", self.y + 1 - if self.origin { self.top } else { 0 }, self.x + 1);
                    self.reply(r.as_bytes());
                }
                _ => {}
            },
            'r' => {
                let t = self.p(0, 1) as usize - 1;
                let b = (self.p(1, rows as u32) as usize).min(rows) - 1;
                if t < b {
                    self.top = t;
                    self.bottom = b;
                    self.pending = false;
                    self.x = 0;
                    self.y = if self.origin { t } else { 0 };
                }
            }
            's' if self.np == 0 => self.save(),
            'u' => self.restore(),
            _ => {} // window manipulation ('t') and anything else: ignored, never answered
        }
    }

    fn scroll_up_no_history(&mut self, n: usize) {
        // Deleting lines or SU inside the screen doesn't add to the scroll-back (only lines that
        // leave the top of a full-screen region by a line feed do).
        let saved = self.alt;
        self.alt = true;
        self.scroll_up(n);
        self.alt = saved;
    }

    fn private_mode(&mut self, m: u32, on: bool) {
        match m {
            1 => self.app_cursor = on,
            6 => {
                self.origin = on;
                self.x = 0;
                self.y = if on { self.top } else { 0 };
                self.pending = false;
            }
            7 => {
                self.autowrap = on;
                if !on {
                    self.pending = false;
                }
            }
            25 => self.cursor_visible = on,
            47 | 1047 => self.set_alt(on, on && m == 1047),
            1048 => {
                if on {
                    self.save()
                } else {
                    self.restore()
                }
            }
            1049 => {
                if on {
                    self.save();
                    self.set_alt(true, true);
                } else {
                    self.set_alt(false, false);
                    self.restore();
                }
            }
            2004 => self.bracketed_paste = on,
            _ => {} // mouse reporting, focus events, synchronized output...: not supported
        }
    }

    fn sgr(&mut self) {
        if self.np == 0 {
            self.pen = PLAIN;
            return;
        }
        let mut i = 0;
        while i < self.np {
            let v = self.params[i];
            match v {
                0 => self.pen = PLAIN,
                1 => self.pen.attr |= BOLD,
                2 => self.pen.attr |= DIM,
                3 => self.pen.attr |= ITALIC,
                4 => self.pen.attr |= UNDERLINE,
                5 | 6 => self.pen.attr |= BLINK,
                7 => self.pen.attr |= REVERSE,
                8 => self.pen.attr |= HIDDEN,
                9 => self.pen.attr |= STRIKE,
                21 | 22 => self.pen.attr &= !(BOLD | DIM),
                23 => self.pen.attr &= !ITALIC,
                24 => self.pen.attr &= !UNDERLINE,
                25 => self.pen.attr &= !BLINK,
                27 => self.pen.attr &= !REVERSE,
                28 => self.pen.attr &= !HIDDEN,
                29 => self.pen.attr &= !STRIKE,
                30..=37 => self.pen.fg = Color::Idx((v - 30) as u8),
                39 => self.pen.fg = Color::Default,
                40..=47 => self.pen.bg = Color::Idx((v - 40) as u8),
                49 => self.pen.bg = Color::Default,
                90..=97 => self.pen.fg = Color::Idx((v - 90 + 8) as u8),
                100..=107 => self.pen.bg = Color::Idx((v - 100 + 8) as u8),
                38 | 48 => {
                    let mode = if i + 1 < self.np { self.params[i + 1] } else { 0 };
                    let col = match mode {
                        5 if i + 2 < self.np => {
                            let c = Color::Idx(self.params[i + 2].min(255) as u8);
                            i += 2;
                            Some(c)
                        }
                        2 if i + 4 < self.np => {
                            let c = Color::Rgb(self.params[i + 2].min(255) as u8, self.params[i + 3].min(255) as u8, self.params[i + 4].min(255) as u8);
                            i += 4;
                            Some(c)
                        }
                        _ => {
                            i = self.np; // malformed: ignore the rest
                            None
                        }
                    };
                    if let Some(c) = col {
                        if v == 38 {
                            self.pen.fg = c;
                        } else {
                            self.pen.bg = c;
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
}

/// The xterm 256-colour palette as RGB.
pub fn palette(i: u8) -> (u8, u8, u8) {
    const BASE: [(u8, u8, u8); 16] = [
        (0, 0, 0),
        (205, 0, 0),
        (0, 205, 0),
        (205, 205, 0),
        (0, 0, 238),
        (205, 0, 205),
        (0, 205, 205),
        (229, 229, 229),
        (127, 127, 127),
        (255, 0, 0),
        (0, 255, 0),
        (255, 255, 0),
        (92, 92, 255),
        (255, 0, 255),
        (0, 255, 255),
        (255, 255, 255),
    ];
    match i {
        0..=15 => BASE[i as usize],
        16..=231 => {
            let n = i - 16;
            let l = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
            (l(n / 36), l((n / 6) % 6), l(n % 6))
        }
        _ => {
            let g = 8 + (i - 232) * 10;
            (g, g, g)
        }
    }
}

/// What a key sends to the program, xterm-style. `app_cursor`: DECCKM is on.
pub fn key_bytes(key: Key, ctrl: bool, alt: bool, shift: bool, app_cursor: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let modifier = 1 + shift as u8 + 2 * alt as u8 + 4 * ctrl as u8;
    let csi_key = |out: &mut Vec<u8>, final_: u8| {
        if modifier > 1 {
            out.extend_from_slice(b"\x1b[1;");
            out.push(b'0' + modifier);
            out.push(final_);
        } else if app_cursor {
            out.extend_from_slice(&[0x1b, b'O', final_]);
        } else {
            out.extend_from_slice(&[0x1b, b'[', final_]);
        }
    };
    let tilde = |out: &mut Vec<u8>, n: &[u8]| {
        out.extend_from_slice(b"\x1b[");
        out.extend_from_slice(n);
        if modifier > 1 {
            out.push(b';');
            out.push(b'0' + modifier);
        }
        out.push(b'~');
    };
    match key {
        Key::Char(c) => {
            if alt {
                out.push(0x1b);
            }
            if ctrl {
                let l = c.to_ascii_lowercase();
                match l {
                    'a'..='z' => out.push(l as u8 - b'a' + 1),
                    '@' | ' ' | '2' => out.push(0),
                    '[' | '3' => out.push(0x1b),
                    '\\' | '4' => out.push(0x1c),
                    ']' | '5' => out.push(0x1d),
                    '^' | '6' => out.push(0x1e),
                    '_' | '-' | '7' => out.push(0x1f),
                    '?' | '8' => out.push(0x7f),
                    _ => {
                        let mut b = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
                    }
                }
            } else {
                let mut b = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
            }
        }
        Key::Enter => {
            if alt {
                out.push(0x1b);
            }
            out.push(b'\r');
        }
        Key::Backspace => {
            if alt {
                out.push(0x1b);
            }
            out.push(if ctrl { 0x08 } else { 0x7f });
        }
        Key::Tab => out.extend_from_slice(if shift { b"\x1b[Z" } else { b"\t" }),
        Key::Esc => out.push(0x1b),
        Key::Up => csi_key(&mut out, b'A'),
        Key::Down => csi_key(&mut out, b'B'),
        Key::Right => csi_key(&mut out, b'C'),
        Key::Left => csi_key(&mut out, b'D'),
        Key::Home => csi_key(&mut out, b'H'),
        Key::End => csi_key(&mut out, b'F'),
        Key::Delete => tilde(&mut out, b"3"),
        Key::PageUp => tilde(&mut out, b"5"),
        Key::PageDown => tilde(&mut out, b"6"),
        Key::F(n @ 1..=4) => {
            if modifier > 1 {
                out.extend_from_slice(b"\x1b[1;");
                out.push(b'0' + modifier);
                out.push(b'P' + n - 1);
            } else {
                out.extend_from_slice(&[0x1b, b'O', b'P' + n - 1]);
            }
        }
        Key::F(n @ 5..=12) => {
            let code: &[u8] = match n {
                5 => b"15",
                6 => b"17",
                7 => b"18",
                8 => b"19",
                9 => b"20",
                10 => b"21",
                11 => b"23",
                _ => b"24",
            };
            tilde(&mut out, code);
        }
        _ => {}
    }
    out
}

/// The keys `key_bytes` knows (the kernel's `keyboard::Key`, mirrored so this file builds alone).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Key {
    Char(char),
    Enter,
    Backspace,
    Tab,
    Esc,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Delete,
    PageUp,
    PageDown,
    F(u8),
}

/// Known-answer checks (also run at boot).
pub fn self_test() -> Result<usize, &'static str> {
    let mut n = 0;
    let mut t = Term::new(10, 4);
    t.feed(b"hello\r\nworld");
    if t.row_text(0) != "hello     " || t.row_text(1) != "world     " || (t.x, t.y) != (5, 1) {
        return Err("text and newlines");
    }
    n += 1;
    // Wrap at the edge happens only when the next character arrives.
    t.feed(b"\x1b[2J\x1b[H0123456789");
    if (t.x, t.cursor_col(), t.y) != (9, 10, 0) || t.row_text(1).trim() != "" {
        return Err("pending wrap");
    }
    t.feed(b"X");
    if t.row_text(1) != "X         " {
        return Err("wrap");
    }
    n += 1;
    // Absurd numbers are clamped; nothing panics or allocates.
    t.feed(b"\x1b[99999999999;99999999999H\x1b[99999999@\x1b[99999999M\x1b[99999999P\x1b[999999999b");
    if t.x >= t.cols || t.y >= t.rows {
        return Err("clamping");
    }
    n += 1;
    // Colours.
    t.feed(b"\x1b[H\x1b[2J\x1b[1;31mA\x1b[38;5;200mB\x1b[38;2;1;2;3mC\x1b[0mD");
    let c = [t.cell(0, 0), t.cell(1, 0), t.cell(2, 0), t.cell(3, 0)];
    if c[0].fg != Color::Idx(1) || c[0].attr != BOLD || c[1].fg != Color::Idx(200) || c[2].fg != Color::Rgb(1, 2, 3) || c[3].fg != Color::Default || c[3].attr != 0 {
        return Err("colours");
    }
    n += 1;
    // Cursor position report; the title is never reported back.
    t.feed(b"\x1b[3;4H\x1b[6n\x1b]0;safe\ttitle\x07\x1b[21t\x1b[20t");
    if t.take_replies() != b"\x1b[3;4R" || t.title != "safetitle" {
        return Err("replies");
    }
    n += 1;
    // Unbounded strings stay bounded.
    let mut big = alloc::vec![b'A'; 100_000];
    big.splice(0..0, b"\x1b]0;".iter().copied());
    t.feed(&big);
    t.feed(b"\x07");
    if t.title.chars().count() > MAX_TITLE {
        return Err("title bound");
    }
    n += 1;
    // Alternate screen keeps the main one.
    t.feed(b"\x1b[2J\x1b[Hmain\x1b[?1049h\x1b[Halt\x1b[?1049l");
    if t.row_text(0).trim_end() != "main" {
        return Err("alternate screen");
    }
    n += 1;
    // Scroll region.
    let mut s = Term::new(4, 4);
    s.feed(b"a\r\nb\r\nc\r\nd\x1b[2;3r\x1b[3;1H\n");
    if [s.row_text(0), s.row_text(1), s.row_text(2), s.row_text(3)].map(|r| r.chars().next().unwrap()) != ['a', 'c', ' ', 'd'] {
        return Err("scroll region");
    }
    n += 1;
    // DEC line drawing (as xterm, even in UTF-8 mode) and back-tab.
    let mut d = Term::new(20, 2);
    d.feed(b"\x1b(0lqk\x1b(B q\x1b)0\x0ex\x0f x\tA\x1b[ZB");
    if d.row_text(0) != "┌─┐ q│ x        B   " {
        return Err("line drawing, back-tab");
    }
    n += 1;
    // Scroll up and down (CSI S / T) and CSI s / u.
    let mut q = Term::new(3, 4);
    q.feed(b"a\r\nb\r\nc\r\nd\x1b[2S\x1b[1T\x1b[1;2H\x1b[s\x1b[4;1H\x1b[uz");
    if (0..4).map(|y| q.row_text(y)).collect::<Vec<_>>() != [" z ", "c  ", "d  ", "   "] {
        return Err("scroll up/down");
    }
    n += 1;
    // Device-control strings are swallowed whole.
    let mut k = Term::new(12, 1);
    k.feed(b"\x1bP1$r junk\x1b\\ok");
    if k.row_text(0).trim_end() != "ok" {
        return Err("DCS");
    }
    n += 1;
    // Keys.
    if key_bytes(Key::Up, false, false, false, true) != b"\x1bOA" || key_bytes(Key::Char('c'), true, false, false, false) != [3] || key_bytes(Key::Up, true, false, false, false) != b"\x1b[1;5A" {
        return Err("keys");
    }
    n += 1;
    // Resizing keeps the cursor's line.
    let mut r = Term::new(10, 5);
    r.feed(b"1\r\n2\r\n3\r\n4\r\n5");
    r.resize(6, 3);
    if r.row_text(2).trim_end() != "5" || r.scrollback_len() != 2 || r.y != 2 {
        return Err("resize");
    }
    n += 1;
    Ok(n)
}
