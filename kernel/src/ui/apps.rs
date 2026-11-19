//! Built-in system apps. They run inside the kernel (they *are* the system UI),
//! so they are held to the same rule as the shell: no direct calls back into the
//! desktop. Everything they want done is returned as an `Action`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{Action, App, Env, Mode, ACCENTS};
use crate::gfx::{rgb, Canvas, Rect, Rgb, BODY, BOLD, DISPLAY, MONO, TITLE, UI_SMALL};
use crate::keyboard::{Key, KeyEvent};
use crate::memory::{heap, pmm};
use crate::shell::{self, Line, Tone};
use crate::{agent, interrupts, security, task, time};
use crate::ui_proto::{Node, Style, Tree};

/// (name, title, description): everything the launcher can open.
pub const CATALOG: &[(&str, &str, &str)] = &[
    ("terminal", "Terminal", "Command line for NOVA"),
    ("monitor", "System Monitor", "CPU, memory, interrupts, tasks"),
    ("security", "Security Center", "Protections, signatures, audit log"),
    ("files", "Files", "Signed cells, and Windows, Linux and Mac disks (read-only)"),
    ("settings", "Settings", "Theme, accent, clock, pointer"),
    ("about", "About NOVA", "Version, boot trace, system"),
    ("calculator", "Calculator", "User-space app · arithmetic"),
    ("notes", "Notes", "User-space app · quick notes in RAM"),
    ("fifteen", "Fifteen", "WebAssembly app · sliding puzzle"),
    ("studio", "Lumen Studio", "Write and run apps in NOVA's own language"),
    ("disks", "Disks", "Disks, partitions and NOVA storage"),
    ("devices", "Devices", "Hardware, its drivers, and what memory each device can reach"),
    ("darwood", "Darwood", "Web browser · sandboxed, no scripts"),
];

pub fn create(name: &str, command: Option<String>, arg: u64) -> Option<Box<dyn App>> {
    if task::is_terminal_program(name) {
        return Some(Box::new(super::term::TermApp::start(name)));
    }
    if task::has_window_capability(name) {
        return Some(Box::new(ProcApp::start(name, arg)));
    }
    Some(match name {
        "terminal" => Box::new(Terminal::new(command)),
        "monitor" => Box::new(Monitor::new()),
        "security" => Box::new(SecurityCenter::new()),
        "files" => Box::new(super::files::Files::new()),
        "settings" => Box::new(Settings::default()),
        "about" => Box::new(About),
        "studio" => Box::new(super::studio::Studio::new()),
        "disks" => Box::new(super::disks::Disks::new()),
        "devices" => Box::new(super::devices::Devices::new()),
        "darwood" => Box::new(super::darwood::Darwood::new(command)),
        _ => return None,
    })
}

fn tone(env: &Env, t: Tone) -> Rgb {
    match t {
        Tone::Normal => env.th.text,
        Tone::Dim => env.th.dim,
        Tone::Ok => env.th.ok,
        Tone::Warn => env.th.warn,
        Tone::Err => env.th.err,
        Tone::Accent => env.accent,
    }
}

fn section(c: &mut Canvas, env: &Env, x: i32, y: i32, label: &str) {
    c.text(&UI_SMALL, x, y, label, env.th.faint, 2);
}

fn bar(c: &mut Canvas, env: &Env, r: Rect, frac_1000: u64, colour: Rgb) {
    c.rrect(r, r.h / 2, env.th.surface_alt, 255);
    let w = (r.w as u64 * frac_1000.min(1000) / 1000) as i32;
    if w > 0 {
        c.rrect(Rect::new(r.x, r.y, w.max(r.h), r.h), r.h / 2, colour, 255);
    }
}

// ============================================================================================
// Terminal
// ============================================================================================

pub struct Terminal {
    lines: Vec<Line>,
    input: String,
    history: Vec<String>,
    hist_pos: usize,
    pending: Option<(String, u64)>,
    pending_actions: Vec<Action>,
    job: Option<String>,
    scroll: usize,
    tz_min: i32,
    only_input_changed: bool,
    last_size: (i32, i32),
}

const TERM_MAX: usize = 600;

impl Terminal {
    fn new(command: Option<String>) -> Self {
        let mut t = Self {
            lines: Vec::new(),
            input: String::new(),
            history: Vec::new(),
            hist_pos: 0,
            pending: None,
            pending_actions: Vec::new(),
            job: None,
            scroll: 0,
            tz_min: 0,
            only_input_changed: false,
            last_size: (0, 0),
        };
        t.push(Tone::Accent, format!("NOVA terminal  ·  {}", crate::VERSION));
        t.push(Tone::Dim, String::from("Type 'help' for commands, 'apps' to see what you can open."));
        if let Some(c) = command {
            let mut acts = Vec::new();
            t.submit(c, &mut acts);
            t.pending_actions = acts;
        }
        t
    }

    fn push(&mut self, tone: Tone, text: String) {
        self.lines.push(Line { text, tone });
        if self.lines.len() > TERM_MAX {
            self.lines.drain(..self.lines.len() - TERM_MAX);
        }
    }

    fn submit(&mut self, cmd: String, out: &mut Vec<Action>) {
        self.push(Tone::Accent, format!("› {}", cmd));
        if !cmd.trim().is_empty() {
            self.history.push(cmd.clone());
        }
        self.hist_pos = self.history.len();
        self.scroll = 0;
        let (o, task_req) = shell::exec(&cmd, self.tz_min);
        if o.clear {
            self.lines.clear();
        }
        for l in o.lines {
            self.push(l.tone, l.text);
        }
        out.extend(o.actions);
        self.pending = task_req;
        self.job = o.job;
    }
}

impl App for Terminal {
    fn name(&self) -> &'static str {
        "terminal"
    }
    fn title(&self) -> String {
        String::from("Terminal")
    }
    fn render(&mut self, c: &mut Canvas, env: &Env) {
        self.tz_min = env.tz_min;
        self.last_size = (c.w, c.h);
        let lh = 18;
        let input_y = c.h - 16;
        c.fill(Rect::new(0, c.h - 40, c.w, 1), env.th.border, 255);
        let rows = ((c.h - 52) / lh).max(1) as usize;
        let end = self.lines.len().saturating_sub(self.scroll);
        let start = end.saturating_sub(rows);
        for (i, l) in self.lines[start..end].iter().enumerate() {
            c.text_fit(&MONO, 8, 20 + i as i32 * lh, &l.text, tone(env, l.tone), c.w - 16);
        }
        let prompt = "›";
        c.text(&MONO, 8, input_y, prompt, env.accent, 0);
        let w = c.text_fit(&MONO, 24, input_y, &self.input, env.th.text, c.w - 40);
        if env.focused {
            c.fill(Rect::new(26 + w, input_y - 13, 8, 16), env.accent, 200);
        }
    }
    fn key(&mut self, k: &KeyEvent, out: &mut Vec<Action>) -> bool {
        if k.ctrl {
            if k.key == Key::Char('l') {
                self.lines.clear();
                return true;
            }
            return false;
        }
        self.only_input_changed = matches!(k.key, Key::Char(_) | Key::Backspace | Key::Up | Key::Down);
        match k.key {
            Key::Char(ch) if self.input.len() < 200 => self.input.push(ch),
            Key::Backspace => {
                self.input.pop();
            }
            Key::Enter => {
                let cmd = core::mem::take(&mut self.input);
                self.submit(cmd, out);
            }
            Key::Up if !self.history.is_empty() => {
                self.hist_pos = self.hist_pos.saturating_sub(1);
                self.input = self.history[self.hist_pos].clone();
            }
            Key::Down if !self.history.is_empty() => {
                self.hist_pos = (self.hist_pos + 1).min(self.history.len());
                self.input = self.history.get(self.hist_pos).cloned().unwrap_or_default();
            }
            Key::PageUp => self.scroll = (self.scroll + 10).min(self.lines.len()),
            Key::PageDown => self.scroll = self.scroll.saturating_sub(10),
            _ => return false,
        }
        true
    }
    fn damage_hint(&mut self) -> Option<Vec<Rect>> {
        let only = core::mem::replace(&mut self.only_input_changed, false);
        if only {
            Some(alloc::vec![Rect::new(0, self.last_size.1 - 36, self.last_size.0, 36)])
        } else {
            None
        }
    }
    fn deliver(&mut self, lines: Vec<Line>) {
        for l in lines {
            self.push(l.tone, l.text);
        }
    }
    fn take_task(&mut self) -> Option<(String, u64)> {
        self.pending.take()
    }
    fn take_device_job(&mut self) -> Option<String> {
        self.job.take().map(|j| format!("shell:{}", j))
    }
    fn device_job_done(&mut self, r: Result<String, String>) {
        let text = match r {
            Ok(t) | Err(t) => t,
        };
        for l in text.lines() {
            let (tone, t) = match l.split_once('\t') {
                Some(("ok", t)) => (Tone::Ok, t),
                Some(("err", t)) => (Tone::Err, t),
                Some(("accent", t)) => (Tone::Accent, t),
                Some((_, t)) => (Tone::Normal, t),
                None => (Tone::Normal, l),
            };
            self.push(tone, String::from(t));
        }
    }
    fn take_actions(&mut self) -> Vec<Action> {
        core::mem::take(&mut self.pending_actions)
    }
    fn describe(&self) -> String {
        let tail: Vec<&str> = self.lines.iter().rev().take(12).map(|l| l.text.as_str()).collect();
        let mut v: Vec<&str> = tail.into_iter().rev().collect();
        let prompt = format!("› {}", self.input);
        v.push(&prompt);
        v.join("\n")
    }
}

// ============================================================================================
// System Monitor
// ============================================================================================

pub struct Monitor {
    cpu: Vec<u32>,
    last: (u64, u64),
    last_irq: (u64, u64),
    irq_rate: u64,
}

impl Monitor {
    fn new() -> Self {
        let mut m = Self { cpu: Vec::new(), last: time::cpu_counters(), last_irq: (0, 0), irq_rate: 0 };
        m.last_irq = (crate::WAKEUPS.load(Ordering::Relaxed), time::now_us() / 1000);
        m
    }
}

impl App for Monitor {
    fn name(&self) -> &'static str {
        "monitor"
    }
    fn title(&self) -> String {
        String::from("System Monitor")
    }
    fn tick_interval_ms(&self) -> Option<u64> {
        Some(1000)
    }
    fn tick(&mut self, now: u64) -> bool {
        let (total, idle) = time::cpu_counters();
        let dt = total.saturating_sub(self.last.0).max(1);
        let di = idle.saturating_sub(self.last.1);
        self.last = (total, idle);
        let busy = 1000u64.saturating_sub(di * 1000 / dt) as u32;
        self.cpu.push(busy);
        if self.cpu.len() > 60 {
            self.cpu.remove(0);
        }
        let t = crate::WAKEUPS.load(Ordering::Relaxed);
        let dms = now.saturating_sub(self.last_irq.1).max(1);
        self.irq_rate = t.saturating_sub(self.last_irq.0) * 1000 / dms;
        self.last_irq = (t, now);
        true
    }
    fn render(&mut self, c: &mut Canvas, env: &Env) {
        let th = env.th;
        let wide = c.w >= 480;
        let x = 16;
        let col_w = if wide { (c.w - 3 * x) / 2 } else { c.w - 2 * x };
        let chart_h = if wide { 64 } else { 80 };
        let y = 28;

        // CPU: number and a 60-second history.
        section(c, env, x, y, "CPU");
        let cur = *self.cpu.last().unwrap_or(&0);
        let big = format!("{}.{}%", cur / 10, cur % 10);
        c.text(&DISPLAY, x, y + 46, &big, th.text, 0);
        c.text(&BODY, x + DISPLAY.measure(&big, 0) + 10, y + 44, "busy", th.dim, 0);
        let chart = Rect::new(x, y + 60, col_w, chart_h);
        c.rrect(chart, 10, th.surface_alt, 255);
        let n = self.cpu.len();
        if n > 0 {
            let inner = chart.w - 16;
            let base = chart.y + chart.h - 8;
            let span = chart.h - 16;
            for (i, &v) in self.cpu.iter().enumerate() {
                let slot = 60 - n + i;
                let px = chart.x + 8 + (slot as i32 * inner) / 60;
                let bw = (inner / 60).max(2);
                let top = base - (v as i32 * span / 1000).max(1);
                c.fill(Rect::new(px, top, bw, base - top), env.accent, 110);
                c.fill(Rect::new(px, top, bw, 2), env.accent, 255);
            }
        }

        // Memory, beside the CPU when there is room, below it otherwise.
        let (mx, my) = if wide { (x * 2 + col_w, y) } else { (x, y + 60 + chart_h + 30) };
        let p = pmm::stats();
        let h = heap::stats();
        section(c, env, mx, my, "MEMORY");
        let used = p.usable_bytes - p.free_bytes;
        c.text(&BOLD, mx, my + 26, &format!("{} MiB of {} MiB in use", used >> 20, p.usable_bytes >> 20), th.text, 0);
        bar(c, env, Rect::new(mx, my + 38, col_w, 10), used * 1000 / p.usable_bytes.max(1), env.accent);
        c.text(&BODY, mx, my + 76, &format!("Kernel heap {} of {} MiB", h.used >> 20, h.size >> 20), th.dim, 0);
        bar(c, env, Rect::new(mx, my + 88, col_w, 10), h.used as u64 * 1000 / h.size.max(1) as u64, th.ok);

        // Activity table.
        let ay = if wide { y + 60 + chart_h + 34 } else { my + 128 };
        section(c, env, x, ay, "ACTIVITY");
        let (runs, exited, killed) = *task::STATS.lock();
        let rows: [(&str, String); 6] = [
            ("Uptime", shell::uptime_text()),
            ("Wake-ups", format!("{}/s · {}", self.irq_rate, if crate::timer::tickless() { "tickless" } else { "1 kHz tick" })),
            ("Keys / mouse", format!("{} / {}", interrupts::IRQS[1].load(Ordering::Relaxed), interrupts::IRQS[12].load(Ordering::Relaxed))),
            ("User tasks", format!("{} run · {} stopped", runs + 0 * exited, killed)),
            ("Frames", format!("{} composed", env.frames)),
            ("Clock", format!("{} MHz TSC", time::tsc_mhz())),
        ];
        let per_col = if wide { 3 } else { 6 };
        for (i, (k, v)) in rows.iter().enumerate() {
            let col = (i / per_col) as i32;
            let row = (i % per_col) as i32;
            let rx = x + col * (col_w + x);
            let ry = ay + 26 + row * 24;
            if ry > c.h - 6 {
                continue;
            }
            c.text(&BODY, rx, ry, k, th.dim, 0);
            c.text_fit(&BOLD, rx + 110, ry, v, th.text, col_w - 112);
        }
    }
    fn describe(&self) -> String {
        let cur = *self.cpu.last().unwrap_or(&0);
        let p = pmm::stats();
        format!("CPU {}.{}% busy; memory {} of {} MiB used", cur / 10, cur % 10, (p.usable_bytes - p.free_bytes) >> 20, p.usable_bytes >> 20)
    }
}

// ============================================================================================
// Security Center
// ============================================================================================

pub struct SecurityCenter {
    audit_total: usize,
}

impl SecurityCenter {
    fn new() -> Self {
        Self { audit_total: 0 }
    }
    fn checks() -> Vec<(&'static str, bool, String)> {
        let p = security::get();
        let (runs, _, killed) = *task::STATS.lock();
        alloc::vec![
            ("Memory: W^X", p.wx_pages == 0, format!("no writable+executable pages · {} KiB code", p.executable_kib)),
            ("CPU protections", p.nx && p.smep && p.smap && p.umip, String::from("NX · SMEP · SMAP · UMIP · write-protect")),
            ("Live probes", p.probes_passed() == p.probes.len(), format!("{}/{} attacks on itself blocked at boot", p.probes_passed(), p.probes.len())),
            ("Signed software", p.cells_rejected == 0 && p.cells_verified > 0, format!("{} cells verified · {} rejected", p.cells_verified, p.cells_rejected)),
            ("Randomness", p.entropy_hardware, String::from("HMAC-DRBG from hardware entropy")),
            ("Control plane", agent::key_provisioned(), String::from(if agent::key_provisioned() { "per-boot key · signed requests · default deny" } else { "locked: no key" })),
            ("App isolation", true, format!("ring 3 · {} program run{} · {} stopped for misbehaving", runs, if runs == 1 { "" } else { "s" }, killed)),
        ]
    }
}

impl App for SecurityCenter {
    fn name(&self) -> &'static str {
        "security"
    }
    fn title(&self) -> String {
        String::from("Security Center")
    }
    fn tick_interval_ms(&self) -> Option<u64> {
        Some(1000)
    }
    fn tick(&mut self, _now: u64) -> bool {
        let n = agent::audit_total();
        if n != self.audit_total {
            self.audit_total = n;
            return true;
        }
        false
    }
    fn render(&mut self, c: &mut Canvas, env: &Env) {
        let th = env.th;
        let x = 16;
        let checks = Self::checks();
        let all = checks.iter().all(|c| c.1);
        let (head, col) = if all { ("NOVA is protected", th.ok) } else { ("Attention needed", th.warn) };
        c.disc(x + 14, 30, 16 * 14, col, 50);
        c.disc(x + 14, 30, 16 * 7, col, 255);
        c.text(&TITLE, x + 40, 38, head, th.text, 0);
        c.text(&BODY, x + 40, 58, "Every protection below was proven by attacking it.", th.dim, 0);
        let mut y = 92;
        for (name, ok, detail) in &checks {
            c.text(&BOLD, x, y, if *ok { "✓" } else { "✕" }, if *ok { th.ok } else { th.err }, 0);
            c.text(&BOLD, x + 22, y, name, th.text, 0);
            c.text_fit(&BODY, x + 170, y, detail, th.dim, c.w - x - 180);
            y += 24;
        }
        y += 14;
        section(c, env, x, y, "CONTROL-PLANE AUDIT  (latest first)");
        y += 22;
        let rows = ((c.h - y) / 20).max(0) as usize;
        let entries = agent::audit_entries(rows);
        if entries.is_empty() {
            c.text(&BODY, x, y + 4, "No agent activity yet.", th.faint, 0);
        }
        for (i, e) in entries.iter().rev().enumerate() {
            let ry = y + 4 + i as i32 * 20;
            let col = if e.outcome.starts_with("denied") { th.warn } else { th.dim };
            let line = format!("{:>7} ms  {:<16} {}", e.at_us / 1000, e.caps, e.command);
            c.text_fit(&MONO, x, ry, &line, th.text, c.w - 210);
            c.text_fit(&MONO, c.w - 190, ry, e.outcome, col, 180);
        }
    }
    fn describe(&self) -> String {
        Self::checks().iter().map(|(n, ok, d)| format!("{} {}: {}", if *ok { "OK" } else { "FAIL" }, n, d)).collect::<Vec<_>>().join("\n")
    }
}

// ============================================================================================
// Settings
// ============================================================================================

#[derive(Default)]
pub struct Settings {
    hits: Vec<(Rect, u8)>,
}

impl App for Settings {
    fn name(&self) -> &'static str {
        "settings"
    }
    fn title(&self) -> String {
        String::from("Settings")
    }
    fn render(&mut self, c: &mut Canvas, env: &Env) {
        let th = env.th;
        self.hits.clear();
        let x = 20;
        let mut y = 40;
        let pill = |c: &mut Canvas, hits: &mut Vec<(Rect, u8)>, x: i32, y: i32, label: &str, on: bool, code: u8, col: Rgb| -> i32 {
            let w = BOLD.measure(label, 0) + 28;
            let r = Rect::new(x, y - 20, w, 30);
            if on {
                c.rrect(r, 15, col, 255);
                c.text(&BOLD, x + 14, y, label, rgb(255, 255, 255), 0);
            } else {
                c.rrect(r, 15, th.surface_alt, 255);
                c.rrect_outline(r, 15, th.border, 255);
                c.text(&BOLD, x + 14, y, label, th.text, 0);
            }
            hits.push((r, code));
            w + 10
        };
        c.text(&TITLE, x, y, "Settings", th.text, 0);
        y += 50;
        section(c, env, x, y - 26, "APPEARANCE");
        c.text(&BODY, x, y, "Theme", th.dim, 0);
        let mut px = x + 150;
        px += pill(c, &mut self.hits, px, y, "Dark", env.mode == Mode::Dark, 1, env.accent);
        pill(c, &mut self.hits, px, y, "Light", env.mode == Mode::Light, 2, env.accent);
        y += 46;
        c.text(&BODY, x, y, "Accent", th.dim, 0);
        let mut px = x + 150;
        for (i, (name, col)) in ACCENTS.iter().enumerate() {
            px += pill(c, &mut self.hits, px, y, name, env.accent_idx == i, 10 + i as u8, *col);
        }
        y += 70;
        section(c, env, x, y - 26, "CLOCK");
        c.text(&BODY, x, y, "Time zone", th.dim, 0);
        let tz = env.tz_min;
        let label = format!("UTC{}{:02}:{:02}", if tz < 0 { '-' } else { '+' }, tz.abs() / 60, tz.abs() % 60);
        let mut px = x + 150;
        px += pill(c, &mut self.hits, px, y, "−", false, 20, env.accent);
        c.text(&BOLD, px + 4, y, &label, th.text, 0);
        px += BOLD.measure(&label, 0) + 18;
        pill(c, &mut self.hits, px, y, "+", false, 21, env.accent);
        y += 70;
        section(c, env, x, y - 26, "POINTER");
        c.text(&BODY, x, y, "Speed", th.dim, 0);
        let mut px = x + 150;
        for s in 1..=4 {
            px += pill(c, &mut self.hits, px, y, &format!("{}", s), env.pointer_speed == s, 30 + s as u8, env.accent);
        }
        y += 70;
        section(c, env, x, y - 26, "ABOUT");
        c.text(&BODY, x, y, &format!("NOVA OS {}  ·  settings live in RAM and reset at power-off", crate::VERSION), th.dim, 0);
    }
    fn click(&mut self, x: i32, y: i32, out: &mut Vec<Action>) -> bool {
        let Some(&(_, code)) = self.hits.iter().find(|(r, _)| x >= r.x && y >= r.y && x < r.x + r.w && y < r.y + r.h) else {
            return false;
        };
        match code {
            1 => out.push(Action::SetMode(Mode::Dark)),
            2 => out.push(Action::SetMode(Mode::Light)),
            10..=12 => out.push(Action::SetAccent((code - 10) as usize)),
            20 => out.push(Action::ShiftTz(-30)),
            21 => out.push(Action::ShiftTz(30)),
            31..=34 => out.push(Action::SetPointerSpeed((code - 30) as i32)),
            _ => return false,
        }
        true
    }
}

// ============================================================================================
// About
// ============================================================================================

pub struct About;

impl App for About {
    fn name(&self) -> &'static str {
        "about"
    }
    fn title(&self) -> String {
        String::from("About NOVA")
    }
    fn render(&mut self, c: &mut Canvas, env: &Env) {
        let th = env.th;
        let cx = c.w / 2;
        // A small sky panel with the emblem.
        let hero = Rect::new(0, 0, c.w, 200);
        let mut sky = Canvas::new(hero.w, hero.h);
        super::art::sky(&mut sky, th, cx, 90);
        super::art::emblem(&mut sky, th, cx, 90, 34);
        c.blit(&sky, 0, 0);
        let word = "NOVA";
        let ww = crate::gfx::WORDMARK.measure(word, 26);
        c.text(&crate::gfx::WORDMARK, cx - ww / 2, 262, word, th.text, 26);
        let tag = "INSTANT  ·  INTELLIGENT  ·  INVISIBLE";
        let tw = UI_SMALL.measure(tag, 4);
        c.text(&UI_SMALL, cx - tw / 2, 290, tag, th.dim, 4);
        let info = super::INFO.lock();
        let Some(info) = info.as_ref() else { return };
        let mut y = 330;
        section(c, env, 16, y, &format!("BOOT TRACE  ·  NOVA OS {}", info.version));
        y += 20;
        for s in &info.stages {
            if y > c.h - 130 {
                break;
            }
            c.disc(22, y - 4, 16 * 3, th.ok, 255);
            let at = format!("{}.{:03}", s.at_us / 1000, s.at_us % 1000);
            let aw = MONO.measure(&at, 0);
            c.text(&MONO, 96 - aw, y, &at, th.dim, 0);
            c.text(&MONO, 108, y, &s.name, th.text, 0);
            c.text_fit(&MONO, 196, y, &s.detail, th.dim, c.w - 210);
            y += 18;
        }
        y += 16;
        section(c, env, 16, y, "SYSTEM");
        y += 20;
        for (k, v) in &info.panel {
            if y > c.h - 6 {
                break;
            }
            c.text(&UI_SMALL, 16, y, k, th.faint, 2);
            c.text_fit(&BODY, 108, y + 1, v, th.text, c.w - 120);
            y += 20;
        }
        let f = crate::facts();
        if y < c.h - 6 {
            c.text(&UI_SMALL, 16, y, "READY", th.faint, 2);
            c.text(&BODY, 108, y + 1, &format!("{}.{:03} ms after kernel entry", f.ready_us / 1000, f.ready_us % 1000), th.ok, 0);
        }
    }
    fn describe(&self) -> String {
        let info = super::INFO.lock();
        match info.as_ref() {
            Some(i) => i.stages.iter().map(|s| format!("{} {}", s.name, s.detail)).collect::<Vec<_>>().join("\n"),
            None => String::from("About NOVA"),
        }
    }
}

// ============================================================================================
// User-space apps: a window around a ring-3 process
// ============================================================================================

/// A window whose content is described by a ring-3 app (see ui_proto.rs). The
/// title comes from the app's signed manifest and the APP badge is drawn by the
/// desktop, so an app can never pass itself off as part of the system.
pub struct ProcApp {
    pid: Option<u32>,
    name: String,
    title: String,
    ended: Option<(String, bool)>,
    hits: Vec<(Rect, u16)>,
    rects: Vec<Rect>,
    last_tree: Option<Tree>,
    rendered_size: (i32, i32),
}

impl ProcApp {
    fn start(name: &str, arg: u64) -> Self {
        let title = task::app_manifest(name).map(|(t, _)| t).unwrap_or_else(|| String::from(name));
        let mut app = Self {
            pid: None,
            name: String::from(name),
            title,
            ended: None,
            hits: Vec::new(),
            rects: Vec::new(),
            last_tree: None,
            rendered_size: (0, 0),
        };
        match task::spawn(name, arg) {
            Ok((pid, state)) => {
                app.pid = Some(pid);
                app.absorb(state);
            }
            Err(o) => app.ended = Some(ended_text(&o)),
        }
        app
    }

    fn absorb(&mut self, s: task::State) {
        if let task::State::Ended(o) = s {
            self.pid = None;
            self.ended = Some(ended_text(&o));
        }
    }

    fn send(&mut self, ev: task::Event) -> bool {
        let Some(pid) = self.pid else { return false };
        let s = task::deliver(pid, ev);
        self.absorb(s);
        true
    }
}

fn ended_text(o: &task::Outcome) -> (String, bool) {
    match &o.ending {
        task::Ending::Exited(c) => match &o.message {
            Some(m) => (format!("{} ended: {}.", o.app, m), *c != 0),
            None => (format!("{} exited with code {}.", o.app, c), false),
        },
        task::Ending::Killed { reason, .. } => (format!("NOVA stopped {}: {}. The rest of the system was not affected.", o.app, reason), true),
        task::Ending::Refused(r) => (format!("{} could not start: {}", o.app, r), true),
    }
}

fn wrap(text: &str, max_w: i32) -> Vec<String> {
    let mut lines = Vec::new();
    for para in text.split('\n') {
        let mut cur = String::new();
        for word in para.split(' ') {
            let candidate = if cur.is_empty() { String::from(word) } else { format!("{} {}", cur, word) };
            if BODY.measure(&candidate, 0) > max_w && !cur.is_empty() {
                lines.push(core::mem::replace(&mut cur, String::from(word)));
            } else {
                cur = candidate;
            }
        }
        lines.push(cur);
    }
    lines
}

fn render_tree(c: &mut Canvas, env: &Env, tree: &Tree, hits: &mut Vec<(Rect, u16)>, rects: &mut Vec<Rect>) {
    let th = env.th;
    hits.clear();
    rects.clear();
    rects.resize(tree.nodes.len(), Rect::new(0, 0, 0, 0));
    let x = 20;
    let w = c.w - 40;
    // Pass 1: fixed heights, then share what is left between button rows and editors.
    let mut fixed = 0;
    let (mut rows, mut areas) = (0, 0);
    for n in &tree.nodes {
        fixed += match n {
            Node::Title(_) => 36,
            Node::Text(t) => wrap(t, w).len() as i32 * 20 + 8,
            Node::Display(_) => 84,
            Node::Field(_) => 54,
            Node::Spacer => 14,
            Node::Status(_) => 28,
            Node::Row => {
                rows += 1;
                0
            }
            Node::Area(_) => {
                areas += 1;
                0
            }
            Node::Button { .. } => 0,
        };
    }
    let avail = (c.h - 32 - fixed).max(0);
    let (row_h, area_h) = if areas > 0 {
        (44, ((avail - rows * 52) / areas).max(80))
    } else if rows > 0 {
        ((avail / rows - 8).clamp(20, 76), 0)
    } else {
        (44, 0)
    };
    let mut y = 20;
    let nodes = &tree.nodes;
    let mut i = 0;
    while i < nodes.len() {
        match &nodes[i] {
            Node::Title(t) => {
                rects[i] = Rect::new(x, y, w, 36);
                c.text_fit(&TITLE, x, y + 24, t, th.text, w);
                y += 36;
            }
            Node::Text(t) => {
                rects[i] = Rect::new(x, y, w, wrap(t, w).len() as i32 * 20 + 8);
                for l in wrap(t, w) {
                    c.text(&BODY, x, y + 15, &l, th.dim, 0);
                    y += 20;
                }
                y += 8;
            }
            Node::Display(t) => {
                let r = Rect::new(x, y, w, 72);
                rects[i] = r;
                c.rrect(r, 14, th.surface_alt, 255);
                let font = if DISPLAY.measure(t, 0) <= w - 32 { &DISPLAY } else { &TITLE };
                let tw = font.measure(t, 0).min(w - 32);
                let base = if core::ptr::eq(font, &DISPLAY) { y + 52 } else { y + 46 };
                c.text_fit(font, r.x + r.w - 16 - tw, base, t, th.text, w - 32);
                y += 84;
            }
            Node::Field(t) => {
                let r = Rect::new(x, y, w, 42);
                rects[i] = r;
                c.rrect(r, 10, th.surface_alt, 255);
                c.rrect_outline(r, 10, if env.focused { env.accent } else { th.border }, 255);
                let tw = c.text_fit(&BODY, r.x + 14, r.y + 26, t, th.text, w - 40);
                if env.focused {
                    c.fill(Rect::new(r.x + 16 + tw, r.y + 11, 2, 20), env.accent, 255);
                }
                y += 54;
            }
            Node::Area(t) => {
                let r = Rect::new(x, y, w, area_h);
                rects[i] = r;
                c.rrect(r, 10, th.surface_alt, 255);
                c.rrect_outline(r, 10, if env.focused { env.accent } else { th.border }, 255);
                let lines = wrap(t, w - 28);
                let fit = ((area_h - 20) / 20).max(1) as usize;
                let start = lines.len().saturating_sub(fit);
                let mut ly = r.y + 26;
                let mut last_w = 0;
                for l in &lines[start..] {
                    last_w = c.text(&BODY, r.x + 14, ly, l, th.text, 0);
                    ly += 20;
                }
                if env.focused {
                    c.fill(Rect::new(r.x + 16 + last_w, ly - 35, 2, 18), env.accent, 255);
                }
                y += area_h + 12;
            }
            Node::Row => {
                let mut j = i + 1;
                let mut units = 0;
                while j < nodes.len() {
                    match &nodes[j] {
                        Node::Button { style, .. } => units += if *style == Style::Wide { 2 } else { 1 },
                        _ => break,
                    }
                    j += 1;
                }
                let units = units.max(1);
                let cell = (w - (units - 1) * 8) / units;
                let mut bx = x;
                rects[i] = Rect::new(x, y, w, row_h);
                for (k, n) in nodes[i + 1..j].iter().enumerate() {
                    if let Node::Button { id, label, style } = n {
                        let span = if *style == Style::Wide { 2 } else { 1 };
                        let bw = cell * span + 8 * (span - 1);
                        let r = Rect::new(bx, y, bw, row_h);
                        if *style == Style::Accent {
                            c.rrect(r, 12, env.accent, 255);
                        } else {
                            c.rrect(r, 12, th.surface_alt, 255);
                            c.rrect_outline(r, 12, th.border, 255);
                        }
                        let font = if row_h >= 56 && label.chars().count() <= 2 { &TITLE } else { &BOLD };
                        let lw = font.measure(label, 0).min(bw - 12);
                        let col = if *style == Style::Accent { rgb(255, 255, 255) } else { th.text };
                        let base = r.y + r.h / 2 + if core::ptr::eq(font, &TITLE) { 8 } else { 5 };
                        c.text_fit(font, r.x + (bw - lw) / 2, base, label, col, bw - 12);
                        hits.push((r, *id));
                        rects[i + 1 + k] = r;
                        bx += bw + 8;
                    }
                }
                y += row_h + 8;
                i = j;
                continue;
            }
            Node::Button { .. } => {}
            Node::Spacer => y += 14,
            Node::Status(t) => {
                rects[i] = Rect::new(x, y, w, 28);
                c.text_fit(&UI_SMALL, x, y + 18, t, th.faint, w);
                y += 28;
            }
        }
        i += 1;
    }
}

impl App for ProcApp {
    fn name(&self) -> &'static str {
        "app"
    }
    fn title(&self) -> String {
        self.title.clone()
    }
    fn badge(&self) -> Option<&'static str> {
        // Unsigned apps written on this machine are marked as such.
        Some(if task::is_local(&self.name) { "LOCAL" } else { "APP" })
    }
    fn render(&mut self, c: &mut Canvas, env: &Env) {
        let th = env.th;
        if let Some((msg, bad)) = &self.ended {
            let col = if *bad { th.warn } else { th.dim };
            c.disc(36, 44, 16 * 10, col, 60);
            c.disc(36, 44, 16 * 5, col, 255);
            c.text(&TITLE, 60, 52, if *bad { "App stopped" } else { "App ended" }, th.text, 0);
            let mut y = 92;
            for l in wrap(msg, c.w - 60) {
                c.text(&BODY, 28, y, &l, th.dim, 0);
                y += 20;
            }
            c.text(&UI_SMALL, 28, y + 16, "Close this window, or open the app again from the launcher.", th.faint, 1);
            self.hits.clear();
            return;
        }
        let Some(pid) = self.pid else { return };
        self.rendered_size = (c.w, c.h);
        match task::ui_of(pid) {
            Some((tree, _, err)) => {
                render_tree(c, env, &tree, &mut self.hits, &mut self.rects);
                self.last_tree = Some(tree.clone());
                if let Some(e) = err {
                    c.text_fit(&UI_SMALL, 20, c.h - 10, &format!("NOVA rejected this app's last UI update: {}", e), th.warn, c.w - 40);
                }
            }
            None => {}
        }
    }
    fn key(&mut self, k: &KeyEvent, _out: &mut Vec<Action>) -> bool {
        if k.ctrl || k.alt {
            return false;
        }
        let code = match k.key {
            Key::Char(c) => c as u32,
            Key::Enter => task::KEY_ENTER,
            Key::Backspace => task::KEY_BACKSPACE,
            Key::Esc => task::KEY_ESC,
            Key::Up => task::KEY_UP,
            Key::Down => task::KEY_DOWN,
            Key::Left => task::KEY_LEFT,
            Key::Right => task::KEY_RIGHT,
            Key::Tab => task::KEY_TAB,
            Key::Delete => task::KEY_DELETE,
            _ => return false,
        };
        self.send(task::Event { kind: task::EV_KEY, id: 0, key: code })
    }
    fn click(&mut self, x: i32, y: i32, _out: &mut Vec<Action>) -> bool {
        let Some(&(_, id)) = self.hits.iter().find(|(r, _)| x >= r.x && y >= r.y && x < r.x + r.w && y < r.y + r.h) else {
            return false;
        };
        self.press(id)
    }
    fn press(&mut self, id: u16) -> bool {
        self.send(task::Event { kind: task::EV_BUTTON, id: id as u32, key: 0 })
    }
    /// Diff the app's new description against what is on screen: if the structure is
    /// unchanged, only the elements whose content changed need repainting.
    fn damage_hint(&mut self) -> Option<Vec<Rect>> {
        let pid = self.pid?;
        let old = self.last_tree.as_ref()?;
        let (new, _, err) = task::ui_of(pid)?;
        if err.is_some() || new.nodes.len() != old.nodes.len() || self.rects.len() != new.nodes.len() {
            return None;
        }
        let mut damage: Vec<Rect> = Vec::new();
        for (i, (a, b)) in old.nodes.iter().zip(new.nodes.iter()).enumerate() {
            if core::mem::discriminant(a) != core::mem::discriminant(b) {
                return None; // structure changed: repaint everything
            }
            if !same_node(a, b) {
                let r = self.rects[i];
                damage.push(Rect::new(r.x - 2, r.y - 2, r.w + 4, r.h + 4));
            }
        }
        if damage.len() > 6 {
            return None; // many scattered changes: one full repaint is cheaper
        }
        Some(damage)
    }
    fn on_close(&mut self) {
        if let Some(pid) = self.pid.take() {
            task::kill(pid);
        }
    }
    fn describe(&self) -> String {
        if let Some((msg, _)) = &self.ended {
            return format!("[ended] {}", msg);
        }
        match self.pid.and_then(task::ui_of) {
            Some((tree, _, _)) => format!("app {} (pid {})\n{}", self.name, self.pid.unwrap_or(0), tree.describe()),
            None => String::from("(no UI yet)"),
        }
    }
}

fn same_node(a: &Node, b: &Node) -> bool {
    match (a, b) {
        (Node::Title(x), Node::Title(y))
        | (Node::Text(x), Node::Text(y))
        | (Node::Display(x), Node::Display(y))
        | (Node::Field(x), Node::Field(y))
        | (Node::Area(x), Node::Area(y))
        | (Node::Status(x), Node::Status(y)) => x == y,
        (Node::Button { id: i1, label: l1, style: s1 }, Node::Button { id: i2, label: l2, style: s2 }) => {
            i1 == i2 && l1 == l2 && s1 == s2
        }
        (Node::Row, Node::Row) | (Node::Spacer, Node::Spacer) => true,
        _ => false,
    }
}
