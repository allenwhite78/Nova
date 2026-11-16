//! Devices: every device in plain words, who drives it, and what memory it can reach.
//! The DMA fence (IOMMU) is shown as a fact, with the attempts it blocked, and you can
//! run the driver self-test, the DMA attack, or crash the disk driver mid-read yourself.

use super::{Action, App, Env};
use crate::devices;
use crate::gfx::{rgb, Canvas, Rect, BODY, BOLD, TITLE, UI_SMALL};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub struct Devices {
    job: Option<String>,
    running: bool,
    last: Option<Result<String, String>>,
    hits: Vec<(Rect, u16)>, // 1 self-test, 2 attack
    seen: u64,
}

impl Devices {
    pub fn new() -> Self {
        Devices { job: None, running: false, last: None, hits: Vec::new(), seen: 0 }
    }
}

impl App for Devices {
    /// Plug and unplug show up while the window is open (checked twice a second, only
    /// while it is visible; a counter, so an idle check costs nothing).
    fn tick_interval_ms(&self) -> Option<u64> {
        Some(500)
    }
    fn tick(&mut self, _now_ms: u64) -> bool {
        let g = devices::usb::generation();
        core::mem::replace(&mut self.seen, g) != g
    }
    fn name(&self) -> &'static str {
        "devices"
    }
    fn title(&self) -> String {
        String::from("Devices")
    }

    fn take_device_job(&mut self) -> Option<String> {
        self.job.take()
    }

    fn device_job_done(&mut self, r: Result<String, String>) {
        self.running = false;
        self.last = Some(r);
    }

    fn render(&mut self, c: &mut Canvas, env: &Env) {
        let th = env.th;
        self.hits.clear();
        let mut y = 34;
        c.text(&TITLE, 24, y, "Devices", th.text, 0);
        let on = devices::iommu_on();
        let st = devices::iommu::status();
        let (label, col) = if on { ("DMA fence on · default deny", th.ok) } else { ("DMA fence OFF · devices can read any memory", th.err) };
        let lw = UI_SMALL.measure(label, 0) + 30;
        let chip = Rect::new(c.w - lw - 24, 16, lw, 26);
        c.rrect(chip, 13, col, 40);
        c.disc(chip.x + 13, chip.y + 13, 48, col, 255);
        c.text(&UI_SMALL, chip.x + 22, chip.y + 18, label, col, 0);
        y += 18;
        c.text_fit(
            &BODY,
            24,
            y + 6,
            "Devices can copy memory by themselves (DMA). NOVA's IOMMU lets each one reach only what its driver was given.",
            th.dim,
            c.w - 48,
        );
        y += 30;
        for d in devices::list() {
            if y > c.h - 200 {
                break;
            }
            let (chip_text, chip_col) = match d.dma {
                "blocked" => ("no DMA", th.dim),
                "own domain" => ("own buffers only", env.accent),
                "pass-through" => ("kernel driver", th.warn),
                _ => ("UNFENCED", th.err),
            };
            let cw = UI_SMALL.measure(chip_text, 0) + 20;
            let r = Rect::new(c.w - cw - 24, y - 4, cw, 22);
            c.rrect(r, 11, chip_col, 36);
            c.text(&UI_SMALL, r.x + 10, r.y + 15, chip_text, chip_col, 0);
            c.text_fit(&BOLD, 24, y + 12, &d.name, th.text, r.x - 40);
            c.text_fit(
                &UI_SMALL,
                24,
                y + 30,
                &format!("{:02x}:{:02x}.{} · {:04x}:{:04x} · driver: {}", d.bdf >> 8, (d.bdf >> 3) & 31, d.bdf & 7, d.vendor, d.device, d.driver),
                th.faint,
                c.w - 60,
            );
            y += 44;
            if d.driver.contains("xhcidrv") {
                // What's plugged into this controller, indented under it.
                for u in devices::usb::list() {
                    if y > c.h - 200 {
                        break;
                    }
                    let (chip, col) = match &u.code {
                        Some(code) => (format!("type {} on it", code.chars().map(String::from).collect::<alloc::vec::Vec<_>>().join(" ")), th.warn),
                        None if u.state == "ready" => (String::from("ready"), th.ok),
                        None => (String::from("attached"), th.dim),
                    };
                    let cw = UI_SMALL.measure(&chip, 0) + 20;
                    let r = Rect::new(c.w - cw - 24, y - 6, cw, 22);
                    c.rrect(r, 11, col, 36);
                    c.text(&UI_SMALL, r.x + 10, r.y + 15, &chip, col, 0);
                    c.fill(Rect::new(32, y - 6, 2, 22), th.border, 255);
                    let line = format!("{}  ·  {} on port {} · {} · {}", u.name, u.class, u.port, u.speed, u.id);
                    c.text_fit(&BODY, 44, y + 10, &line, th.text, r.x - 60);
                    if u.held > 0 {
                        let held = format!("{} keystroke{} held", u.held, if u.held == 1 { "" } else { "s" });
                        let hw = UI_SMALL.measure(&held, 0);
                        c.text(&UI_SMALL, r.x - hw - 16, y + 10, &held, th.warn, 0);
                    }
                    y += 30;
                }
            }
        }
        // Security events and actions.
        y = y.max(c.h - 190);
        c.fill(Rect::new(24, y, c.w - 48, 1), th.border, 255);
        y += 24;
        c.text(&UI_SMALL, 24, y, &format!("BLOCKED DMA ATTEMPTS · {}", st.fault_count), th.faint, 2);
        y += 8;
        if st.faults.is_empty() {
            c.text(&BODY, 24, y + 18, "None so far.", th.dim, 0);
            y += 26;
        }
        for f in st.faults.iter().rev().take(2) {
            y += 20;
            let what = format!("{} tried to {} {:#x}: {}", devices::name_of(f.source), if f.read { "read" } else { "write" }, f.addr, devices::iommu::reason(f.reason));
            c.text_fit(&BODY, 24, y, &what, th.warn, c.w - 48);
        }
        y += 18;
        let buttons = [(1u16, "Test the edu driver"), (2u16, "Try the DMA attack"), (3u16, "Crash the disk driver")];
        let mut x = 24;
        for (id, label) in buttons {
            let w = UI_SMALL.measure(label, 0) + 30;
            let r = Rect::new(x, y, w, 30);
            c.rrect(r, 8, if id == 1 { env.accent } else { th.err }, if self.running { 120 } else { 255 });
            c.text(&UI_SMALL, r.x + 15, r.y + 20, label, rgb(255, 255, 255), 0);
            self.hits.push((r, id));
            x += w + 12;
        }
        let msg = if self.running {
            Some((true, String::from("Running…")))
        } else {
            self.last.as_ref().map(|r| match r {
                Ok(m) => (!m.starts_with("LEAKED"), m.clone()),
                Err(e) => (false, e.clone()),
            })
        };
        if let Some((good, m)) = msg {
            c.text_fit(&BODY, 24, y + 52, &m, if good { th.ok } else { th.err }, c.w - 48);
        }
    }

    fn click(&mut self, x: i32, y: i32, _out: &mut Vec<Action>) -> bool {
        let Some(&(_, id)) = self.hits.iter().find(|(r, _)| x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h) else {
            return false;
        };
        self.press(id)
    }

    fn press(&mut self, id: u16) -> bool {
        if self.running {
            return false;
        }
        self.job = Some(String::from(match id {
            1 => "selftest",
            2 => "attack",
            3 => "crash",
            _ => return false,
        }));
        self.running = true;
        true
    }

    fn describe(&self) -> String {
        let mut s = format!("dma fence: {}\n", if devices::iommu_on() { "on" } else { "off" });
        for d in devices::list() {
            s.push_str(&format!("{} [{}] driver: {} dma: {}\n", d.name, format!("{:02x}:{:02x}.{}", d.bdf >> 8, (d.bdf >> 3) & 31, d.bdf & 7), d.driver, d.dma));
        }
        for u in devices::usb::list() {
            s.push_str(&format!(
                "usb port {}: {} ({}, {}, {}) state: {}{} held: {}\n",
                u.port,
                u.name,
                u.class,
                u.speed,
                u.id,
                u.state,
                u.code.as_deref().map(|c| format!(" (type {} on it)", c)).unwrap_or_default(),
                u.held
            ));
        }
        let st = devices::iommu::status();
        s.push_str(&format!("blocked attempts: {}\n", st.fault_count));
        if let Some(r) = &self.last {
            s.push_str(&format!("[result] {}\n", match r {
                Ok(m) => m.clone(),
                Err(e) => e.clone(),
            }));
        }
        s.push_str("[button 1] Test the edu driver [button 2] Try the DMA attack [button 3] Crash the disk driver\n");
        s
    }
}
