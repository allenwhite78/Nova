//! A terminal window around a Linux program (ADR-0024): keys go to its terminal (`tty.rs`,
//! via the task), its output goes through the terminal emulator (`vt.rs`) onto the screen.
//!
//! The program shares the CPU with the desktop: each tick gives it a turn of at most
//! `linux::TERM_TURN_US` if it wants one (keys arrived, output was taken, a timer is due).
//! The window's title is the cell's signed title; a title the program sets is shown after
//! it, never instead of it.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::vt::{self, Cell, Color, Term};
use super::{Action, App, Env};
use crate::gfx::{rgb, Canvas, Rect, Rgb, MONO, UI_SMALL};
use crate::keyboard::{Key, KeyEvent};
use crate::task;

const PAD: i32 = 8;
const STATUS_H: i32 = 22;
/// Output taken from the program per tick, at most (it waits for the rest).
const OUTPUT_PER_TICK: usize = 64 * 1024;

const BG: Rgb = rgb(16, 18, 30);
const FG: Rgb = rgb(214, 220, 240);
const BASE: [Rgb; 16] = [
    rgb(32, 34, 48),
    rgb(240, 98, 120),
    rgb(126, 214, 120),
    rgb(232, 186, 98),
    rgb(110, 152, 250),
    rgb(196, 140, 250),
    rgb(92, 206, 228),
    rgb(200, 206, 226),
    rgb(98, 104, 136),
    rgb(255, 128, 148),
    rgb(160, 236, 150),
    rgb(250, 212, 130),
    rgb(146, 182, 255),
    rgb(218, 172, 255),
    rgb(134, 228, 246),
    rgb(244, 246, 255),
];

fn colour(c: Color, default: Rgb) -> Rgb {
    match c {
        Color::Default => default,
        Color::Idx(i) if i < 16 => BASE[i as usize],
        Color::Idx(i) => {
            let (r, g, b) = vt::palette(i);
            rgb(r, g, b)
        }
        Color::Rgb(r, g, b) => rgb(r, g, b),
    }
}

fn mix(a: Rgb, b: Rgb, t: u32) -> Rgb {
    let f = |x: u32, y: u32| (x * (256 - t) + y * t) / 256;
    let (ar, ag, ab) = ((a >> 16) & 255, (a >> 8) & 255, a & 255);
    let (br, bg, bb) = ((b >> 16) & 255, (b >> 8) & 255, b & 255);
    (f(ar, br) << 16) | (f(ag, bg) << 8) | f(ab, bb)
}

pub struct TermApp {
    pid: Option<u32>,
    name: String,
    title: String,
    vt: Term,
    ended: Option<String>,
    /// Lines scrolled back into the history (0: the live screen).
    view_off: usize,
    cell_w: i32,
    cell_h: i32,
    /// Bytes the program printed in all, and turns it got (for the description).
    printed: u64,
    turns: u64,
    last_cursor_row: usize,
    drawn_size: (usize, usize),
    starting: bool,
    /// NOVA asking the owner for the secret the app's manifest declares (ADR-0025), before
    /// the program starts. Drawn by NOVA, outside the program's screen.
    prompt: Option<SecretPrompt>,
}

struct SecretPrompt {
    var: String,
    input: String,
    error: Option<&'static str>,
}

impl SecretPrompt {
    fn wipe(&mut self) {
        wipe(&mut self.input);
    }
}

/// Overwrite a string's bytes before its memory goes back to the heap.
fn wipe(s: &mut String) {
    let n = s.len();
    s.clear();
    for _ in 0..n {
        s.push('\0');
    }
    s.clear();
}

impl TermApp {
    /// The window opens at once; the program starts on its first tick, once the window has
    /// been laid out, so it sees its real size from the start.
    pub fn start(name: &str) -> Self {
        let title = task::app_manifest(name)
            .map(|(t, _)| t)
            .unwrap_or_else(|| String::from(name));
        TermApp {
            pid: None,
            name: String::from(name),
            title,
            vt: Term::new(80, 24),
            ended: None,
            view_off: 0,
            cell_w: MONO.measure("M", 0).max(1),
            cell_h: MONO.line as i32,
            printed: 0,
            turns: 0,
            last_cursor_row: 0,
            drawn_size: (0, 0),
            starting: true,
            prompt: None,
        }
    }

    fn launch(&mut self) {
        self.starting = false;
        // A manifest that declares a secret gets it from the owner, never from the program.
        let secret = match task::manifest_secret(&self.name) {
            None => None,
            Some(var) => match task::secret_get(&self.name) {
                Some(v) => Some(v),
                None => {
                    self.prompt = Some(SecretPrompt {
                        var,
                        input: String::new(),
                        error: None,
                    });
                    return;
                }
            },
        };
        self.start_program(secret.as_deref());
    }

    /// A key while NOVA asks for the secret. Enter keeps it and starts the program.
    fn prompt_key(&mut self, k: &Key, ctrl: bool) {
        let Some(pr) = self.prompt.as_mut() else {
            return;
        };
        pr.error = None;
        match k {
            Key::Char(c) if !ctrl && (' '..='~').contains(c) => {
                if pr.input.len() < task::SECRET_MAX {
                    pr.input.push(*c);
                }
            }
            Key::Backspace => {
                pr.input.pop();
            }
            Key::Char('u') if ctrl => pr.wipe(),
            Key::Esc => {
                pr.wipe();
                self.prompt = None;
                self.ended = Some(format!(
                    "{} did not start: no {} was given.",
                    self.title, "key"
                ));
            }
            Key::Enter => {
                let mut value = String::from(pr.input.trim());
                match task::secret_set(&self.name, &value) {
                    Ok(()) => {
                        pr.wipe();
                        self.prompt = None;
                        self.start_program(Some(&value));
                    }
                    Err(e) => pr.error = Some(e),
                }
                wipe(&mut value);
            }
            _ => {}
        }
    }

    fn start_program(&mut self, secret: Option<&str>) {
        match task::spawn_terminal(&self.name, self.vt.cols as u16, self.vt.rows as u16, secret) {
            Ok((pid, state)) => {
                self.pid = Some(pid);
                self.turns = 1;
                self.pump();
                self.absorb(state);
            }
            Err(o) => self.ended = Some(ended_text(&o)),
        }
    }

    fn absorb(&mut self, s: task::State) {
        if let task::State::Ended(o) = s {
            // What it printed last (still queued in its terminal when it ended) comes with it.
            self.printed += o.emitted.len() as u64;
            self.vt.feed(&o.emitted);
            self.pid = None;
            self.ended = Some(ended_text(&o));
        }
    }

    /// Move the program's output onto the screen, and the terminal's replies back to it.
    fn pump(&mut self) -> bool {
        let Some(pid) = self.pid else { return false };
        let out = task::term_output(pid, OUTPUT_PER_TICK);
        if out.is_empty() {
            return false;
        }
        self.printed += out.len() as u64;
        self.vt.feed(&out);
        let replies = self.vt.take_replies();
        if !replies.is_empty() {
            task::term_input(pid, &replies);
        }
        true
    }

    /// One turn for the program (if it wants it), then its output.
    fn run(&mut self) -> bool {
        let Some(pid) = self.pid else { return false };
        let before = self.pump();
        let Some(state) = task::term_turn(pid) else {
            return before;
        };
        self.turns += 1;
        let printed = self.pump();
        let ended = matches!(state, task::State::Ended(_));
        self.absorb(state);
        before || printed || ended
    }

    fn send(&mut self, bytes: &[u8]) -> bool {
        let Some(pid) = self.pid else { return false };
        self.view_off = 0;
        task::term_input(pid, bytes);
        self.run();
        true
    }

    fn fit(&mut self, w: i32, h: i32) {
        let cols = ((w - 2 * PAD) / self.cell_w).clamp(10, vt::MAX_COLS as i32) as usize;
        let rows = ((h - 2 * PAD - STATUS_H) / self.cell_h).clamp(4, vt::MAX_ROWS as i32) as usize;
        if (cols, rows) != (self.vt.cols, self.vt.rows) {
            self.vt.resize(cols, rows);
            if let Some(pid) = self.pid {
                task::term_resize(pid, cols as u16, rows as u16);
            }
        }
    }

    /// Text of row `y` of what is shown (history when scrolled back).
    fn shown_row(&self, y: usize) -> Vec<Cell> {
        let hist = self.vt.scrollback_len();
        let off = self.view_off.min(hist);
        if y < off {
            let line = self.vt.scrollback_line(hist - off + y).unwrap_or(&[]);
            (0..self.vt.cols)
                .map(|x| line.get(x).copied().unwrap_or(Cell::BLANK))
                .collect()
        } else {
            (0..self.vt.cols)
                .map(|x| self.vt.cell(x, y - off))
                .collect()
        }
    }
}

/// NOVA's own prompt for an app's secret: drawn in the system's colours, never by the app.
fn render_prompt(c: &mut Canvas, env: &Env, title: &str, pr: &SecretPrompt) {
    let th = &env.th;
    c.fill(Rect::new(0, 0, c.w, c.h), th.surface, 255);
    let w = (c.w - 4 * PAD).min(560);
    let x = (c.w - w) / 2;
    let mut y = (c.h / 2 - 110).max(PAD);
    let card = Rect::new(x, y, w, 220);
    c.rrect(card, 12, th.surface_alt, 255);
    c.rrect_outline(card, 12, env.accent, 255);
    y += 30;
    c.text_fit(
        &UI_SMALL,
        x + 20,
        y,
        "NOVA · a secret for an app",
        env.accent,
        w - 40,
    );
    y += 26;
    c.text_fit(
        &crate::gfx::UI,
        x + 20,
        y,
        &format!("{} needs {}", title, pr.var),
        th.text,
        w - 40,
    );
    y += 24;
    c.text_fit(
        &UI_SMALL,
        x + 20,
        y,
        "NOVA keeps it on this computer's store, for this app only,",
        th.dim,
        w - 40,
    );
    y += 18;
    c.text_fit(
        &UI_SMALL,
        x + 20,
        y,
        "and gives it to the app each time it starts.",
        th.dim,
        w - 40,
    );
    y += 18;
    let field = Rect::new(x + 20, y, w - 40, 32);
    c.rrect(field, 6, th.surface, 255);
    c.rrect_outline(field, 6, if env.focused { env.accent } else { th.dim }, 255);
    let dots: String = core::iter::repeat('•')
        .take(pr.input.len().min(48))
        .collect();
    c.text_fit(
        &MONO,
        field.x + 10,
        field.y + 21,
        &dots,
        th.text,
        field.w - 20,
    );
    y += 52;
    match pr.error {
        Some(e) => c.text_fit(&UI_SMALL, x + 20, y, e, th.warn, w - 40),
        None => c.text_fit(
            &UI_SMALL,
            x + 20,
            y,
            "Enter keeps it and starts the app · Esc cancels",
            th.dim,
            w - 40,
        ),
    };
}

fn ended_text(o: &task::Outcome) -> String {
    match &o.ending {
        task::Ending::Exited(c) => format!("{} exited with code {}.", o.app, c),
        task::Ending::Killed { reason, .. } => format!(
            "NOVA stopped {}: {}. The rest of the system was not affected.",
            o.app, reason
        ),
        task::Ending::Refused(r) => format!("{} could not start: {}", o.app, r),
    }
}

/// Box-drawing characters as lines from the cell's centre: (left, right, up, down), 0 none,
/// 1 light, 2 heavy (double lines are drawn heavy).
fn box_lines(ch: char) -> Option<[u8; 4]> {
    Some(match ch {
        '─' | '╌' | '┄' | '┈' => [1, 1, 0, 0],
        '━' | '═' | '╍' | '┅' => [2, 2, 0, 0],
        '│' | '╎' | '┆' | '┊' => [0, 0, 1, 1],
        '┃' | '║' | '╏' | '┇' => [0, 0, 2, 2],
        '┌' | '╭' => [0, 1, 0, 1],
        '┐' | '╮' => [1, 0, 0, 1],
        '└' | '╰' => [0, 1, 1, 0],
        '┘' | '╯' => [1, 0, 1, 0],
        '├' => [0, 1, 1, 1],
        '┤' => [1, 0, 1, 1],
        '┬' => [1, 1, 0, 1],
        '┴' => [1, 1, 1, 0],
        '┼' => [1, 1, 1, 1],
        '┏' | '╔' => [0, 2, 0, 2],
        '┓' | '╗' => [2, 0, 0, 2],
        '┗' | '╚' => [0, 2, 2, 0],
        '┛' | '╝' => [2, 0, 2, 0],
        '┣' | '╠' => [0, 2, 2, 2],
        '┫' | '╣' => [2, 0, 2, 2],
        '┳' | '╦' => [2, 2, 0, 2],
        '┻' | '╩' => [2, 2, 2, 0],
        '╋' | '╬' => [2, 2, 2, 2],
        '╴' => [1, 0, 0, 0],
        '╶' => [0, 1, 0, 0],
        '╵' => [0, 0, 1, 0],
        '╷' => [0, 0, 0, 1],
        _ => return None,
    })
}

/// Draw `ch` as shapes if it is a box-drawing or block character; true if drawn.
fn draw_shape(c: &mut Canvas, ch: char, r: Rect, col: Rgb) -> bool {
    if let Some([l, rt, u, d]) = box_lines(ch) {
        let cx = r.x + r.w / 2;
        let cy = r.y + r.h / 2;
        let t = |k: u8| if k == 2 { 2 } else { 1 };
        let th = t(l.max(rt)).max(t(u.max(d)));
        if l > 0 {
            c.fill(
                Rect::new(r.x, cy - (t(l) - 1) / 2, cx - r.x + th, t(l)),
                col,
                255,
            );
        }
        if rt > 0 {
            c.fill(
                Rect::new(cx, cy - (t(rt) - 1) / 2, r.x + r.w - cx, t(rt)),
                col,
                255,
            );
        }
        if u > 0 {
            c.fill(
                Rect::new(cx - (t(u) - 1) / 2, r.y, t(u), cy - r.y + th),
                col,
                255,
            );
        }
        if d > 0 {
            c.fill(
                Rect::new(cx - (t(d) - 1) / 2, cy, t(d), r.y + r.h - cy),
                col,
                255,
            );
        }
        return true;
    }
    let u = ch as u32;
    match u {
        0x2588 => c.fill(r, col, 255),
        0x2580 => c.fill(Rect::new(r.x, r.y, r.w, r.h / 2), col, 255),
        0x2584 => c.fill(Rect::new(r.x, r.y + r.h / 2, r.w, r.h - r.h / 2), col, 255),
        0x258C => c.fill(Rect::new(r.x, r.y, r.w / 2, r.h), col, 255),
        0x2590 => c.fill(Rect::new(r.x + r.w / 2, r.y, r.w - r.w / 2, r.h), col, 255),
        0x2591 => c.fill(r, col, 64),
        0x2592 => c.fill(r, col, 128),
        0x2593 => c.fill(r, col, 192),
        0x2581..=0x2587 => {
            let h = r.h * (u - 0x2580) as i32 / 8;
            c.fill(Rect::new(r.x, r.y + r.h - h, r.w, h), col, 255)
        }
        0x2589..=0x258F => {
            let w = r.w * (0x2590 - u) as i32 / 8;
            c.fill(Rect::new(r.x, r.y, w, r.h), col, 255)
        }
        _ => return false,
    }
    true
}

impl App for TermApp {
    fn name(&self) -> &'static str {
        "linux-terminal"
    }
    fn title(&self) -> String {
        if self.vt.title.is_empty() {
            self.title.clone()
        } else {
            format!("{} — {}", self.title, self.vt.title)
        }
    }
    fn badge(&self) -> Option<&'static str> {
        Some("LINUX")
    }
    fn takes_ctrl_keys(&self) -> bool {
        true
    }
    fn render(&mut self, c: &mut Canvas, env: &Env) {
        if let Some(pr) = &self.prompt {
            render_prompt(c, env, &self.title, pr);
            return;
        }
        self.fit(c.w, c.h);
        self.drawn_size = (self.vt.cols, self.vt.rows);
        c.fill(Rect::new(0, 0, c.w, c.h), BG, 255);
        let (cw, chh) = (self.cell_w, self.cell_h);
        let live = self.view_off == 0;
        for y in 0..self.vt.rows {
            let row = self.shown_row(y);
            let py = PAD + y as i32 * chh;
            for (x, cell) in row.iter().enumerate() {
                let px = PAD + x as i32 * cw;
                let r = Rect::new(px, py, cw, chh);
                let mut fg = colour(cell.fg, FG);
                let mut bg = colour(cell.bg, BG);
                if cell.attr & vt::BOLD != 0 {
                    if let Color::Idx(i @ 0..=7) = cell.fg {
                        fg = BASE[i as usize + 8]; // bold brightens the eight base colours
                    }
                }
                if cell.attr & vt::REVERSE != 0 {
                    core::mem::swap(&mut fg, &mut bg);
                }
                if cell.attr & vt::DIM != 0 {
                    fg = mix(fg, bg, 110);
                }
                let cursor_here = live
                    && self.ended.is_none()
                    && self.vt.cursor_visible
                    && x == self.vt.x
                    && y == self.vt.y;
                if cursor_here && env.focused {
                    core::mem::swap(&mut fg, &mut bg);
                    bg = env.accent;
                }
                if bg != BG {
                    c.fill(r, bg, 255);
                }
                if cursor_here && !env.focused {
                    c.rrect_outline(r, 2, env.accent, 255);
                }
                if cell.ch != ' ' && cell.attr & vt::HIDDEN == 0 && !draw_shape(c, cell.ch, r, fg) {
                    let mut b = [0u8; 4];
                    let s = cell.ch.encode_utf8(&mut b);
                    let base = py + MONO.ascent as i32 + 1;
                    c.text(&MONO, px, base, s, fg, 0);
                    if cell.attr & vt::BOLD != 0 {
                        c.text(&MONO, px + 1, base, s, fg, 0);
                    }
                }
                if cell.attr & vt::UNDERLINE != 0 {
                    c.fill(Rect::new(px, py + chh - 2, cw, 1), fg, 255);
                }
                if cell.attr & vt::STRIKE != 0 {
                    c.fill(Rect::new(px, py + chh / 2, cw, 1), fg, 255);
                }
            }
        }
        // Status line: what runs, how big, and how it ended.
        let sy = c.h - STATUS_H + 15;
        let status = match &self.ended {
            Some(m) => format!("{}  ·  Ctrl+Shift+W closes", m),
            None if !live => format!(
                "history: {} lines up  ·  Shift+PageDown to return",
                self.view_off
            ),
            None => {
                let mode = self
                    .pid
                    .and_then(task::term_info)
                    .map(|(_, raw, _)| if raw { "raw" } else { "line" })
                    .unwrap_or("");
                format!(
                    "{}  ·  {}×{}  ·  {} input",
                    self.name, self.vt.cols, self.vt.rows, mode
                )
            }
        };
        let col = if self.ended.is_some() {
            env.th.warn
        } else {
            rgb(110, 116, 150)
        };
        c.text_fit(&UI_SMALL, PAD, sy, &status, col, c.w - 2 * PAD);
    }
    fn key(&mut self, k: &KeyEvent, _out: &mut Vec<Action>) -> bool {
        if self.prompt.is_some() {
            self.prompt_key(&k.key, k.ctrl);
            return true;
        }
        // Shift+PageUp / PageDown: the history (local to the window).
        if k.shift && matches!(k.key, Key::PageUp | Key::PageDown) {
            let page = self.vt.rows.saturating_sub(1).max(1);
            self.view_off = if k.key == Key::PageUp {
                (self.view_off + page).min(self.vt.scrollback_len())
            } else {
                self.view_off.saturating_sub(page)
            };
            return true;
        }
        let key = match k.key {
            Key::Char(c) => vt::Key::Char(c),
            Key::Enter => vt::Key::Enter,
            Key::Backspace => vt::Key::Backspace,
            Key::Tab => vt::Key::Tab,
            Key::Esc => vt::Key::Esc,
            Key::Up => vt::Key::Up,
            Key::Down => vt::Key::Down,
            Key::Left => vt::Key::Left,
            Key::Right => vt::Key::Right,
            Key::Home => vt::Key::Home,
            Key::End => vt::Key::End,
            Key::Delete => vt::Key::Delete,
            Key::PageUp => vt::Key::PageUp,
            Key::PageDown => vt::Key::PageDown,
            Key::F(n) => vt::Key::F(n),
            Key::Super => return false,
        };
        let bytes = vt::key_bytes(key, k.ctrl, k.alt, k.shift, self.vt.app_cursor);
        !bytes.is_empty() && self.send(&bytes)
    }
    fn input_bytes(&mut self, b: &[u8]) -> bool {
        if self.prompt.is_some() {
            // Agents and tests answer NOVA's prompt as keys.
            for &c in b {
                let key = match c {
                    b'\r' | b'\n' => Key::Enter,
                    0x7f | 0x08 => Key::Backspace,
                    0x1b => Key::Esc,
                    0x20..=0x7e => Key::Char(c as char),
                    _ => continue,
                };
                self.prompt_key(&key, false);
            }
            return true;
        }
        self.send(b)
    }
    /// Only rows that changed (and the cursor's old and new rows, and the status line).
    fn damage_hint(&mut self) -> Option<Vec<Rect>> {
        let dirty = self.vt.take_dirty();
        let cur = self.vt.y;
        let last = core::mem::replace(&mut self.last_cursor_row, cur);
        if self.view_off != 0 || self.drawn_size != (self.vt.cols, self.vt.rows) {
            return None;
        }
        let w = self.vt.cols as i32 * self.cell_w + 2 * PAD;
        let mut rects: Vec<Rect> = dirty
            .iter()
            .enumerate()
            .filter(|&(y, &d)| d || y == cur || y == last)
            .map(|(y, _)| Rect::new(0, PAD + y as i32 * self.cell_h, w, self.cell_h))
            .collect();
        if rects.len() > self.vt.rows / 2 {
            return None;
        }
        rects.push(Rect::new(
            0,
            PAD + self.vt.rows as i32 * self.cell_h,
            w + 400,
            STATUS_H + 8,
        ));
        Some(rects)
    }
    fn tick_interval_ms(&self) -> Option<u64> {
        (self.starting || self.pid.is_some()).then_some(16)
    }
    fn tick(&mut self, _now_ms: u64) -> bool {
        if self.starting {
            self.launch();
            return true;
        }
        self.run()
    }
    fn on_close(&mut self) {
        if let Some(pid) = self.pid.take() {
            task::kill(pid);
        }
    }
    fn describe(&self) -> String {
        if let Some(pr) = &self.prompt {
            // Never the value: only how much has been typed.
            return format!(
                "terminal {} NOVA asks the owner for {} (kept by NOVA for this app only) · {} characters entered{}",
                self.name,
                pr.var,
                pr.input.len(),
                pr.error.map(|e| format!(" · {}", e)).unwrap_or_default()
            );
        }
        let mut rows: Vec<String> = (0..self.vt.rows)
            .map(|y| self.vt.row_text(y).trim_end().into())
            .collect();
        while rows.last().is_some_and(|r| r.is_empty()) {
            rows.pop();
        }
        let state = match (&self.ended, self.pid.and_then(task::term_info)) {
            (Some(m), _) => format!("[ended] {}", m),
            (None, Some((pg, raw, echo))) => format!(
                "running pid {} · foreground group {} · {} mode · echo {}",
                self.pid.unwrap_or(0),
                pg,
                if raw { "raw" } else { "line" },
                if echo { "on" } else { "off" }
            ),
            (None, None) => String::from(if self.starting { "starting" } else { "gone" }),
        };
        format!(
            "terminal {} {}x{} cursor {},{} {}{} · printed {} bytes in {} turns · title {:?}\n{}",
            self.name,
            self.vt.cols,
            self.vt.rows,
            self.vt.cursor_col(),
            self.vt.y,
            if self.vt.alt { "alternate-screen " } else { "" },
            state,
            self.printed,
            self.turns,
            self.vt.title,
            rows.join("\n")
        )
    }
}
