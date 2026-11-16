//! Lumen Studio: write an app in NOVA's own language and run it, inside NOVA.
//!
//! The editor lives in the desktop; compiling does not. Pressing Run hands the source to the
//! `lumenc` cell (a ring-3 program whose only capability is to return its result). The
//! module it produces runs as a LOCAL app, sandboxed and compiled like any Wasm app, with
//! exactly the capabilities its `needs` line declares. Errors come back with a line and
//! column, and the editor jumps there.

use super::{Action, App, Env, KeyEvent, Line};
use crate::shell::Tone;
use crate::gfx::{rgb, Canvas, Rect, BOLD, MONO, UI_SMALL};
use crate::keyboard::Key;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

const MAX_LINES: usize = 2000;
const MAX_COLS: usize = 200;
const TOOLBAR: i32 = 46;
const GUTTER: i32 = 46;
const PANEL: i32 = 96;

const STARTER: &str = "# A new Lumen app. Press Run (F5) to try it.\napp \"Hello\" needs window\n\nstate taps = 0\n\nview {\n  title \"Hello, NOVA\"\n  text \"You have tapped {taps} times.\"\n  row {\n    accent \"Tap\" { taps = taps + 1 }\n    button \"Reset\" { taps = 0 }\n  }\n}\n";

/// The result of a compile-and-run, delivered after the desktop lock is released.
pub struct Report {
    pub ok: bool,
    pub line: u32,
    pub col: u32,
    pub message: String,
    pub output: Vec<String>,
}

pub struct Studio {
    lines: Vec<String>,
    row: usize,
    col: usize, // in characters
    top: usize,
    status: (Tone, String),
    error: Option<(usize, usize)>,
    output: Vec<String>,
    pending: Option<String>,
    examples: Vec<(String, String)>,
    buttons: Vec<(Rect, usize)>, // toolbar hit boxes: 0 = run, 1 = new, 2.. = examples
    visible_rows: usize,
    char_w: i32,
}

fn load(src: &str) -> Vec<String> {
    let mut v: Vec<String> = src.lines().take(MAX_LINES).map(|l| l.chars().take(MAX_COLS).collect()).collect();
    if v.is_empty() {
        v.push(String::new());
    }
    v
}

impl Studio {
    pub fn new() -> Self {
        let mut examples = Vec::new();
        crate::cells::with_cells(|cells, _| {
            for c in cells {
                if let Some(e) = c.entries.iter().find(|e| e.name == "source.lm") {
                    if let Ok(src) = core::str::from_utf8(e.data) {
                        examples.push((c.name.clone(), String::from(src)));
                    }
                }
            }
        });
        examples.sort_by(|a, b| a.0.cmp(&b.0));
        // Apps written on this machine (saved in the NOVA store) come first.
        let mut mine: Vec<(String, String)> = crate::storage::list(crate::task::STUDIO_NS)
            .into_iter()
            .filter_map(|(t, _)| {
                let src = crate::storage::get(crate::task::STUDIO_NS, &t)?;
                Some((format!("★ {}", t), String::from_utf8(src).ok()?))
            })
            .collect();
        mine.extend(examples);
        let examples = mine;
        Studio {
            lines: load(STARTER),
            row: 3,
            col: 0,
            top: 0,
            status: (Tone::Dim, String::from("Write Lumen, then Run (F5). Apps get only what their 'needs' line declares.")),
            error: None,
            output: Vec::new(),
            pending: None,
            examples,
            buttons: Vec::new(),
            visible_rows: 20,
            char_w: 9,
        }
    }

    fn source(&self) -> String {
        let mut s = self.lines.join("\n");
        s.push('\n');
        s
    }

    fn line_len(&self, r: usize) -> usize {
        self.lines[r].chars().count()
    }

    fn byte_at(&self, r: usize, c: usize) -> usize {
        self.lines[r].char_indices().nth(c).map(|(i, _)| i).unwrap_or(self.lines[r].len())
    }

    fn run(&mut self) {
        self.pending = Some(self.source());
        self.status = (Tone::Dim, String::from("Compiling in the sandboxed compiler…"));
        self.error = None;
    }

    fn open(&mut self, src: &str, what: &str) {
        self.lines = load(src);
        self.row = 0;
        self.col = 0;
        self.top = 0;
        self.error = None;
        self.output.clear();
        self.status = (Tone::Dim, format!("Opened {}. Press Run (F5) to try it.", what));
    }

    fn keep_visible(&mut self) {
        if self.row < self.top {
            self.top = self.row;
        }
        if self.row >= self.top + self.visible_rows {
            self.top = self.row + 1 - self.visible_rows;
        }
    }

    fn insert(&mut self, ch: char) {
        if self.line_len(self.row) >= MAX_COLS {
            return;
        }
        let at = self.byte_at(self.row, self.col);
        self.lines[self.row].insert(at, ch);
        self.col += 1;
    }

    fn edit(&mut self, k: &KeyEvent) -> bool {
        match k.key {
            Key::F(5) => self.run(),
            Key::Enter if k.ctrl => self.run(),
            Key::Char('r') | Key::Char('R') if k.ctrl => self.run(),
            Key::Char(c) if !k.ctrl && !k.alt => {
                // Typing '}' on a blank line steps the indent back.
                if c == '}' && self.lines[self.row].trim().is_empty() && self.col >= 2 {
                    let keep = self.col - 2;
                    self.lines[self.row] = " ".repeat(keep);
                    self.col = keep;
                }
                self.insert(c);
            }
            Key::Tab => {
                self.insert(' ');
                self.insert(' ');
            }
            Key::Enter => {
                if self.lines.len() >= MAX_LINES {
                    return true;
                }
                let at = self.byte_at(self.row, self.col);
                let rest = self.lines[self.row].split_off(at);
                let mut indent = self.lines[self.row].chars().take_while(|c| *c == ' ').count();
                if self.lines[self.row].trim_end().ends_with('{') {
                    indent += 2;
                }
                let rest = rest.trim_start().to_string();
                self.lines.insert(self.row + 1, format!("{}{}", " ".repeat(indent), rest));
                self.row += 1;
                self.col = indent;
            }
            Key::Backspace => {
                if self.col > 0 {
                    let at = self.byte_at(self.row, self.col - 1);
                    self.lines[self.row].remove(at);
                    self.col -= 1;
                } else if self.row > 0 {
                    let line = self.lines.remove(self.row);
                    self.row -= 1;
                    self.col = self.line_len(self.row);
                    self.lines[self.row].push_str(&line);
                }
            }
            Key::Delete => {
                if self.col < self.line_len(self.row) {
                    let at = self.byte_at(self.row, self.col);
                    self.lines[self.row].remove(at);
                } else if self.row + 1 < self.lines.len() {
                    let next = self.lines.remove(self.row + 1);
                    self.lines[self.row].push_str(&next);
                }
            }
            Key::Left => {
                if self.col > 0 {
                    self.col -= 1;
                } else if self.row > 0 {
                    self.row -= 1;
                    self.col = self.line_len(self.row);
                }
            }
            Key::Right => {
                if self.col < self.line_len(self.row) {
                    self.col += 1;
                } else if self.row + 1 < self.lines.len() {
                    self.row += 1;
                    self.col = 0;
                }
            }
            Key::Up => {
                if self.row > 0 {
                    self.row -= 1;
                    self.col = self.col.min(self.line_len(self.row));
                }
            }
            Key::Down => {
                if self.row + 1 < self.lines.len() {
                    self.row += 1;
                    self.col = self.col.min(self.line_len(self.row));
                }
            }
            Key::Home => self.col = 0,
            Key::End => self.col = self.line_len(self.row),
            Key::PageUp => {
                self.row = self.row.saturating_sub(self.visible_rows);
                self.col = self.col.min(self.line_len(self.row));
            }
            Key::PageDown => {
                self.row = (self.row + self.visible_rows).min(self.lines.len() - 1);
                self.col = self.col.min(self.line_len(self.row));
            }
            _ => return false,
        }
        self.keep_visible();
        true
    }

    /// Paint one line with syntax colours: keywords, strings, numbers, comments.
    fn paint_line(&self, c: &mut Canvas, env: &Env, x: i32, y: i32, line: &str) {
        const KW: [&str; 32] = [
            "app", "needs", "state", "fn", "view", "main", "on", "key", "char", "let", "if", "else", "while", "for",
            "in", "return", "print", "notify", "exit", "true", "false", "and", "or", "not", "row", "spacer", "title",
            "text", "display", "status", "button", "accent",
        ];
        let string = rgb(110, 214, 140);
        let number = rgb(255, 176, 92);
        let cw = self.char_w;
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let start = i;
            let ch = chars[i];
            let color = if ch == '#' {
                i = chars.len();
                env.th.faint
            } else if ch == '"' {
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i = (i + 1).min(chars.len());
                string
            } else if ch.is_ascii_digit() {
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '_') {
                    i += 1;
                }
                number
            } else if ch.is_ascii_alphabetic() || ch == '_' {
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let w: String = chars[start..i].iter().collect();
                if KW.contains(&w.as_str()) || w == "wide" || w == "field" || w == "area" {
                    env.accent
                } else {
                    env.th.text
                }
            } else {
                i += 1;
                env.th.dim
            };
            let s: String = chars[start..i].iter().collect();
            c.text(&MONO, x + start as i32 * cw, y, &s, color, 0);
        }
    }
}

impl App for Studio {
    fn name(&self) -> &'static str {
        "studio"
    }
    fn title(&self) -> String {
        String::from("Lumen Studio")
    }

    fn render(&mut self, c: &mut Canvas, env: &Env) {
        let th = env.th;
        self.char_w = MONO.measure("M", 0).max(1);
        let lh = MONO.size as i32 + 7;
        // Toolbar: Run, New, then one button per example.
        self.buttons.clear();
        let mut x = 12;
        let mut labels: Vec<(String, usize)> = alloc::vec![(String::from("Run"), 0), (String::from("New"), 1)];
        for (i, (name, _)) in self.examples.iter().enumerate() {
            labels.push((name.clone(), 2 + i));
        }
        for (label, id) in labels {
            let w = UI_SMALL.measure(&label, 0) + 24;
            if x + w > c.w - 12 {
                break;
            }
            let r = Rect::new(x, 9, w, 28);
            if id == 0 {
                c.rrect(r, 8, env.accent, 255);
                c.text(&UI_SMALL, r.x + 12, r.y + 19, &label, rgb(255, 255, 255), 0);
            } else {
                c.rrect(r, 8, th.surface_alt, 255);
                c.text(&UI_SMALL, r.x + 12, r.y + 19, &label, th.text, 0);
            }
            self.buttons.push((r, id));
            x += w + 8;
            if id == 1 {
                c.text(&UI_SMALL, x + 4, 28, "Examples:", th.faint, 0);
                x += UI_SMALL.measure("Examples:", 0) + 14;
            }
        }
        // Editor.
        let ed = Rect::new(0, TOOLBAR, c.w, c.h - TOOLBAR - PANEL);
        c.fill(ed, th.surface_alt, 120);
        self.visible_rows = ((ed.h - 10) / lh).max(1) as usize;
        self.keep_visible();
        for vis in 0..self.visible_rows {
            let r = self.top + vis;
            if r >= self.lines.len() {
                break;
            }
            let y = ed.y + 6 + vis as i32 * lh;
            let base = y + MONO.ascent as i32 + 2;
            if self.error.map(|e| e.0) == Some(r) {
                c.fill(Rect::new(0, y, c.w, lh), th.err, 50);
            } else if r == self.row && env.focused {
                c.fill(Rect::new(0, y, c.w, lh), th.text, 10);
            }
            let num = format!("{:>3}", r + 1);
            c.text(&MONO, 8, base, &num, if r == self.row { th.dim } else { th.faint }, 0);
            self.paint_line(c, env, GUTTER + 8, base, &self.lines[r]);
            if r == self.row && env.focused {
                let cx = GUTTER + 8 + self.col as i32 * self.char_w;
                c.fill(Rect::new(cx, y + 3, 2, lh - 6), env.accent, 255);
            }
            if let Some((er, ec)) = self.error {
                if er == r {
                    let ux = GUTTER + 8 + ec as i32 * self.char_w;
                    c.fill(Rect::new(ux, y + lh - 3, self.char_w.max(6), 2), th.err, 255);
                }
            }
        }
        // Problems and output.
        let p = Rect::new(0, c.h - PANEL, c.w, PANEL);
        c.fill(Rect::new(0, p.y, c.w, 1), th.border, 255);
        let tone = match self.status.0 {
            Tone::Ok => th.ok,
            Tone::Warn => th.warn,
            Tone::Err => th.err,
            _ => th.dim,
        };
        c.text_fit(&BOLD, 12, p.y + 24, &self.status.1, tone, c.w - 24);
        for (i, l) in self.output.iter().rev().take(3).rev().enumerate() {
            c.text_fit(&MONO, 12, p.y + 46 + i as i32 * 17, l, th.text, c.w - 24);
        }
    }

    fn key(&mut self, k: &KeyEvent, _out: &mut Vec<Action>) -> bool {
        self.edit(k)
    }

    fn click(&mut self, x: i32, y: i32, _out: &mut Vec<Action>) -> bool {
        if let Some(&(_, id)) = self.buttons.iter().find(|(r, _)| x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h) {
            match id {
                0 => self.run(),
                1 => {
                    self.open(STARTER, "a new app");
                    self.row = 3;
                }
                n => {
                    if let Some((name, src)) = self.examples.get(n - 2).cloned() {
                        self.open(&src, &format!("{}", name));
                    }
                }
            }
            return true;
        }
        // Click in the text: move the cursor there.
        let lh = MONO.size as i32 + 7;
        if y > TOOLBAR && x > GUTTER {
            let r = self.top + ((y - TOOLBAR - 6).max(0) / lh) as usize;
            if r < self.lines.len() {
                self.row = r;
                self.col = (((x - GUTTER - 8).max(0) + self.char_w / 2) / self.char_w.max(1)) as usize;
                self.col = self.col.min(self.line_len(r));
                return true;
            }
        }
        false
    }

    fn take_compile(&mut self) -> Option<String> {
        self.pending.take()
    }

    fn compiled(&mut self, r: Report) {
        if r.ok {
            self.status = (Tone::Ok, r.message);
            self.error = None;
            self.output = r.output;
        } else {
            self.status = (Tone::Err, if r.line > 0 { format!("Line {}, column {}: {}", r.line, r.col, r.message) } else { r.message });
            if r.line > 0 && (r.line as usize) <= self.lines.len() {
                self.row = r.line as usize - 1;
                self.col = (r.col as usize).saturating_sub(1).min(self.line_len(self.row));
                self.error = Some((self.row, self.col));
                self.keep_visible();
            }
            self.output.clear();
        }
    }

    fn deliver(&mut self, _lines: Vec<Line>) {}

    fn describe(&self) -> String {
        let mut s = String::new();
        for (i, l) in self.lines.iter().enumerate().take(200) {
            s.push_str(&format!("{:>3} {}\n", i + 1, l));
        }
        s.push_str(&format!("[status] {}\n", self.status.1));
        for l in &self.output {
            s.push_str(&format!("[output] {}\n", l));
        }
        s
    }
}
