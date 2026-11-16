//! Disks: what is on each disk, who it belongs to, and a safe way to give NOVA room.
//!
//! The only change this app can make is the one the storage layer allows: add one NOVA
//! partition in *unallocated* space (or give a blank disk a partition table). It always
//! shows exactly what will change and asks first.

use super::{Action, App, Env};
use crate::gfx::{rgb, Canvas, Rect, Rgb, BODY, BOLD, TITLE, UI_SMALL};
use crate::storage;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub struct Disks {
    confirm: Option<(usize, String)>, // (disk, what will change)
    message: Option<(bool, String)>,
    hits: Vec<(Rect, u32)>, // 100+d: make room on disk d; 1: confirm; 2: cancel
}

impl Disks {
    pub fn new() -> Self {
        Disks { confirm: None, message: None, hits: Vec::new() }
    }
}

fn colour(owner: &str, accent: Rgb) -> Rgb {
    if owner.starts_with("Windows") {
        rgb(64, 140, 230)
    } else if owner.starts_with("Linux") {
        rgb(240, 170, 60)
    } else if owner.starts_with("macOS") {
        rgb(170, 170, 185)
    } else if owner.starts_with("EFI") {
        rgb(120, 200, 140)
    } else if owner == "NOVA" {
        accent
    } else {
        rgb(150, 110, 200)
    }
}

/// Plan with up to 4 GiB of the free space (leave the rest for the user to decide).
fn default_plan(d: usize) -> Result<storage::Plan, String> {
    storage::plan(d, Some(4096))
}

impl App for Disks {
    fn name(&self) -> &'static str {
        "disks"
    }
    fn title(&self) -> String {
        String::from("Disks")
    }

    fn render(&mut self, c: &mut Canvas, env: &Env) {
        let th = env.th;
        self.hits.clear();
        let mut y = 34;
        c.text(&TITLE, 24, y, "Disks", th.text, 0);
        y += 14;
        let disks = storage::disks();
        if disks.is_empty() {
            c.text(&BODY, 24, y + 24, "No disks. NOVA is running entirely from memory, so nothing is kept after a restart.", th.dim, 0);
            return;
        }
        let store = storage::store_info();
        for (di, d) in disks.iter().enumerate() {
            y += 26;
            c.text(&BOLD, 24, y, &format!("{} · {} · {}", d.name, storage::size(d.sectors), d.scheme.to_uppercase()), th.text, 0);
            y += 12;
            // The disk as a bar: partitions in their owners' colours, free space hatched.
            let bar = Rect::new(24, y, c.w - 48, 26);
            c.rrect(bar, 6, th.surface_alt, 255);
            let scale = |s: u64| (s as u128 * bar.w as u128 / d.sectors.max(1) as u128) as i32;
            for p in &d.parts {
                let r = Rect::new(bar.x + scale(p.first), bar.y + 3, scale(p.sectors).max(3), bar.h - 6);
                c.rrect(r, 4, colour(p.owner, env.accent), 230);
            }
            for f in &d.free {
                let r = Rect::new(bar.x + scale(f.first), bar.y + 3, scale(f.last - f.first + 1).max(3), bar.h - 6);
                c.rrect(r, 4, th.dim, 40);
            }
            y += 40;
            for p in &d.parts {
                let dot = Rect::new(28, y - 10, 10, 10);
                c.rrect(dot, 5, colour(p.owner, env.accent), 255);
                let line = format!("{}  {}  ·  {}  ·  {}", p.number, p.owner, p.fs, storage::size(p.sectors));
                c.text_fit(&BODY, 46, y, &line, th.text, c.w - 70);
                y += 22;
            }
            for f in &d.free {
                c.text(&BODY, 46, y, &format!("Unallocated  ·  {}", storage::size(f.last - f.first + 1)), th.dim, 0);
                y += 22;
            }
            for p in &d.problems {
                c.text_fit(&BODY, 46, y, &format!("⚠ {}", p), th.warn, c.w - 70);
                y += 22;
            }
            let has_nova = d.parts.iter().any(|p| p.owner == "NOVA");
            if !has_nova && (!d.free.is_empty() || (d.scheme == "none" && d.problems.is_empty())) && !d.read_only {
                let label = "Make room for NOVA";
                let r = Rect::new(46, y - 4, UI_SMALL.measure(label, 0) + 28, 30);
                c.rrect(r, 8, env.accent, 255);
                c.text(&UI_SMALL, r.x + 14, r.y + 20, label, rgb(255, 255, 255), 0);
                self.hits.push((r, 100 + di as u32));
                y += 34;
            }
        }
        y += 16;
        let (ok, text) = match &store {
            Ok(i) => (true, format!("NOVA store: {} on {} · {} objects · {}% of the log used", storage::size(i.bytes / 512), i.disk, i.objects, i.used_percent)),
            Err(e) => (false, format!("NOVA store: {}", e)),
        };
        c.text_fit(&BOLD, 24, y, &text, if ok { th.ok } else { th.dim }, c.w - 48);
        y += 28;
        if let Some((_, what)) = &self.confirm {
            let panel = Rect::new(24, y, c.w - 48, 92);
            c.rrect(panel, 12, th.surface_alt, 255);
            c.text_fit(&BOLD, panel.x + 16, panel.y + 28, what, th.text, panel.w - 32);
            let yes = Rect::new(panel.x + 16, panel.y + 46, 110, 32);
            let no = Rect::new(panel.x + 136, panel.y + 46, 100, 32);
            c.rrect(yes, 8, env.accent, 255);
            c.text(&UI_SMALL, yes.x + 30, yes.y + 21, "Create", rgb(255, 255, 255), 0);
            c.rrect(no, 8, th.surface, 255);
            c.text(&UI_SMALL, no.x + 28, no.y + 21, "Cancel", th.text, 0);
            self.hits.push((yes, 1));
            self.hits.push((no, 2));
        } else if let Some((good, m)) = &self.message {
            c.text_fit(&BODY, 24, y, m, if *good { th.ok } else { th.warn }, c.w - 48);
        }
    }

    fn click(&mut self, x: i32, y: i32, _out: &mut Vec<Action>) -> bool {
        let Some(&(_, id)) = self.hits.iter().find(|(r, _)| x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h) else {
            return false;
        };
        self.press(id as u16)
    }

    fn press(&mut self, id: u16) -> bool {
        match id {
            1 => {
                if let Some((d, _)) = self.confirm.take() {
                    self.message = Some(match default_plan(d).and_then(|p| storage::create(&p)) {
                        Ok(m) => (true, format!("Done. {}", m)),
                        Err(e) => (false, e),
                    });
                }
            }
            2 => {
                self.confirm = None;
                self.message = Some((true, String::from("Nothing was changed.")));
            }
            n if n >= 100 => {
                let d = (n - 100) as usize;
                match default_plan(d) {
                    Ok(p) => {
                        let size = storage::size(p.extent.last - p.extent.first + 1);
                        let what = if p.blank {
                            format!("Give this empty disk a partition table and a {} NOVA partition?", size)
                        } else {
                            format!("Add a {} NOVA partition in unallocated space? No other partition changes.", size)
                        };
                        self.confirm = Some((d, what));
                    }
                    Err(e) => self.message = Some((false, e)),
                }
            }
            _ => return false,
        }
        true
    }

    fn describe(&self) -> String {
        let mut s = String::new();
        for d in storage::disks() {
            s.push_str(&format!("{} {} {}\n", d.name, storage::size(d.sectors), d.scheme));
            for p in d.parts {
                s.push_str(&format!("  {} {} {} {}\n", p.number, p.owner, p.fs, storage::size(p.sectors)));
            }
            for f in d.free {
                s.push_str(&format!("  unallocated {}\n", storage::size(f.last - f.first + 1)));
            }
        }
        if let Some((d, w)) = &self.confirm {
            s.push_str(&format!("[confirm disk{}] {} [button 1] Create [button 2] Cancel\n", d, w));
        }
        if let Some((_, m)) = &self.message {
            s.push_str(&format!("[status] {}\n", m));
        }
        s
    }
}
