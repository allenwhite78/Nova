//! The NOVA shell: a small command language shared by Terminal and the launcher.
//!
//! Commands return lines of text plus *actions* for the desktop to carry out
//! (open an app, change the theme...). The shell never touches the UI directly:
//! it runs while the desktop is locked, so it describes what it wants instead.
//! Running a ring-3 task is likewise returned as a deferred request.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::memory::{heap, pmm};
use crate::ui::{Action, Mode};
use crate::{agent, cells, crypto, interrupts, security, task, time};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Normal,
    Dim,
    Ok,
    Warn,
    Err,
    Accent,
}

#[derive(Clone)]
pub struct Line {
    pub text: String,
    pub tone: Tone,
}

pub struct Output {
    pub lines: Vec<Line>,
    pub actions: Vec<Action>,
    pub clear: bool,
    /// Work that reaches the store or a driver: done once the desktop is unlocked, its
    /// answer printed then (`job_lines`).
    pub job: Option<String>,
}

impl Output {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            actions: Vec::new(),
            clear: false,
            job: None,
        }
    }
    fn say(&mut self, tone: Tone, text: impl Into<String>) {
        self.lines.push(Line {
            text: text.into(),
            tone,
        });
    }
    fn row(&mut self, label: &str, value: impl AsRef<str>) {
        self.say(Tone::Normal, format!("  {:<14}{}", label, value.as_ref()));
    }
}

const HELP: &[(&str, &str)] = &[
    ("help", "this list"),
    ("apps", "apps you can open"),
    ("open <app>", "open an app in a window (e.g. open monitor)"),
    (
        "run <app> [arg]",
        "run a signed program in ring 3 (e.g. run hello)",
    ),
    ("about", "version and boot summary"),
    ("uptime / date", "time since boot / wall clock"),
    ("mem", "memory use"),
    ("cpu", "processor and features"),
    ("cells", "signed software in RAM"),
    ("cat <cell/file>", "show a file from a cell"),
    ("security", "protections and their proofs"),
    ("audit [n]", "control-plane audit log"),
    ("tasks", "user-mode task statistics"),
    ("log [n]", "kernel log"),
    ("selftest", "run every self-test"),
    ("theme dark|light", "switch theme"),
    ("notify <text>", "show a notification"),
    ("echo <text>", "print text"),
    ("clear", "clear the terminal"),
    (
        "forget-secret <app>",
        "forget the key or token kept for an app",
    ),
    ("network", "the network: address, router, name server"),
    ("network dhcp", "take the address from the network (DHCP)"),
    (
        "network static <a>/<p> <router> <dns>",
        "a fixed address, e.g. network static 192.168.1.20/24 192.168.1.1 1.1.1.1",
    ),
    ("reboot", "restart the machine"),
];

fn mib(b: u64) -> String {
    format!("{}.{} MiB", b >> 20, ((b & 0xFFFFF) * 10) >> 20)
}

pub fn uptime_text() -> String {
    let s = time::now_us() / 1_000_000;
    format!("{}h {:02}m {:02}s", s / 3600, (s / 60) % 60, s % 60)
}

/// Civil date from Unix seconds (UTC), Howard Hinnant's algorithm.
pub fn civil(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d, rem / 3600, (rem / 60) % 60, rem % 60)
}

pub fn exec(line: &str, tz_min: i32) -> (Output, Option<(String, u64)>) {
    let mut o = Output::new();
    let line = line.trim();
    let (cmd, arg) = match line.split_once(' ') {
        Some((c, a)) => (c, a.trim()),
        None => (line, ""),
    };
    let mut task_req = None;
    match cmd {
        "" => {}
        "help" | "?" => {
            o.say(Tone::Accent, "NOVA shell commands");
            for (c, d) in HELP {
                o.say(Tone::Normal, format!("  {:<20}{}", c, d));
            }
            o.say(
                Tone::Dim,
                "Shortcuts: Ctrl+Space launcher · Alt+Tab focus · Ctrl+W close · Ctrl+1-4 spaces",
            );
        }
        "apps" => {
            o.say(Tone::Accent, "Apps");
            for (name, title, desc) in crate::ui::apps::CATALOG {
                o.say(Tone::Normal, format!("  {:<12}{:<18}{}", name, title, desc));
            }
            o.say(Tone::Dim, "Open one with: open <name>");
        }
        "open" => {
            if crate::ui::apps::CATALOG.iter().any(|(n, _, _)| *n == arg) {
                o.actions.push(Action::Launch(String::from(arg)));
                o.say(Tone::Dim, format!("opening {}", arg));
            } else {
                o.say(Tone::Err, format!("no app called '{}' (try: apps)", arg));
            }
        }
        "run" => {
            let (app, a) = match arg.split_once(' ') {
                Some((x, y)) => (x, y.trim()),
                None => (arg, ""),
            };
            if app.is_empty() {
                o.say(Tone::Err, "usage: run <app> [arg]");
            } else {
                match a.parse::<u64>() {
                    Ok(n) => task_req = Some((String::from(app), n)),
                    Err(_) if a.is_empty() => task_req = Some((String::from(app), 0)),
                    Err(_) => o.say(Tone::Err, "arg must be a number"),
                }
                if task_req.is_some() {
                    o.say(Tone::Dim, format!("running '{}' in ring 3 …", app));
                }
            }
        }
        "about" | "version" => {
            let f = crate::facts();
            o.say(Tone::Accent, format!("NOVA OS {}", crate::VERSION));
            o.row(
                "kernel ready",
                format!(
                    "{}.{:03} ms after entry",
                    f.ready_us / 1000,
                    f.ready_us % 1000
                ),
            );
            o.row("bootloader", f.bootloader);
            o.row("security", security::get().summary());
        }
        "uptime" => o.say(Tone::Normal, uptime_text()),
        "date" | "time" => match time::unix_now() {
            Some(t) => {
                let (y, m, d, hh, mm, ss) = civil(t + tz_min as i64 * 60);
                let sign = if tz_min < 0 { '-' } else { '+' };
                o.say(
                    Tone::Normal,
                    format!(
                        "{}-{:02}-{:02} {:02}:{:02}:{:02} UTC{}{:02}:{:02}",
                        y,
                        m,
                        d,
                        hh,
                        mm,
                        ss,
                        sign,
                        tz_min.abs() / 60,
                        tz_min.abs() % 60
                    ),
                );
            }
            None => o.say(Tone::Warn, "the firmware did not supply a clock"),
        },
        "mem" => {
            let p = pmm::stats();
            let h = heap::stats();
            o.say(Tone::Accent, "Memory");
            o.row(
                "physical",
                format!("{} usable, {} free", mib(p.usable_bytes), mib(p.free_bytes)),
            );
            o.row(
                "kernel heap",
                format!(
                    "{} of {} in use (peak {})",
                    mib(h.used as u64),
                    mib(h.size as u64),
                    mib(h.peak as u64)
                ),
            );
            o.row(
                "allocations",
                format!(
                    "{} allocs, {} frees, {} free blocks",
                    h.allocs, h.frees, h.free_blocks
                ),
            );
        }
        "cpu" => {
            let f = crate::facts();
            o.say(Tone::Accent, "Processor");
            o.row(
                "model",
                if f.cpu_brand.is_empty() {
                    f.cpu_vendor.clone()
                } else {
                    f.cpu_brand.clone()
                },
            );
            o.row("timebase", format!("{} MHz TSC", time::tsc_mhz()));
            let p = security::get();
            o.row("protections", p.summary());
        }
        "cells" => {
            cells::with_cells(|cs, rej| {
                o.say(
                    Tone::Accent,
                    format!(
                        "Signed cells (trusted signer {})",
                        crypto::hex(&cells::trusted_key_id())
                    ),
                );
                for c in cs {
                    o.say(
                        Tone::Normal,
                        format!(
                            "  {:<10}{:>7} bytes  sha512 {}…",
                            c.name,
                            c.size,
                            &cells::measurement_hex(c)[..16]
                        ),
                    );
                    for e in &c.entries {
                        o.say(
                            Tone::Dim,
                            format!("      {:<22}{:>7} bytes", e.name, e.data.len()),
                        );
                    }
                }
                for r in rej {
                    o.say(Tone::Err, format!("  REJECTED {}: {}", r.name, r.reason));
                }
            });
        }
        "cat" => match cells::read(arg) {
            Some(d) if core::str::from_utf8(d).is_ok() => {
                for l in core::str::from_utf8(d).unwrap().lines() {
                    o.say(Tone::Normal, l);
                }
            }
            Some(d) => o.say(Tone::Warn, format!("{}: binary, {} bytes", arg, d.len())),
            None => o.say(Tone::Err, format!("no such file: {} (try: cells)", arg)),
        },
        "security" => {
            let p = security::get();
            o.say(Tone::Accent, "Security posture");
            let mark = |b: bool| if b { "✓" } else { "✕" };
            for (name, on) in [
                ("W^X (no writable+executable pages)", p.wx_pages == 0),
                ("NX", p.nx),
                ("Kernel write-protect", p.write_protect),
                ("SMEP", p.smep),
                ("SMAP", p.smap),
                ("UMIP", p.umip),
                ("Hardware entropy", p.entropy_hardware),
                (
                    "All cells signed and verified",
                    p.cells_rejected == 0 && p.cells_verified > 0,
                ),
                (
                    "Agent port locked to a per-boot key",
                    agent::key_provisioned(),
                ),
            ] {
                o.say(
                    if on { Tone::Ok } else { Tone::Err },
                    format!("  {} {}", mark(on), name),
                );
            }
            o.say(
                Tone::Normal,
                format!(
                    "  {}/{} live protection probes held",
                    p.probes_passed(),
                    p.probes.len()
                ),
            );
            for pr in p.probes.iter().filter(|x| !x.pass()) {
                o.say(Tone::Err, format!("  FAILED probe: {}", pr.name));
            }
        }
        "audit" => {
            let n = arg.parse().unwrap_or(12usize);
            let entries = agent::audit_entries(n);
            o.say(Tone::Accent, format!("Audit log ({} shown)", entries.len()));
            for e in entries {
                let tone = if e.outcome.starts_with("denied") {
                    Tone::Warn
                } else {
                    Tone::Normal
                };
                o.say(
                    tone,
                    format!(
                        "  {:>8} ms  #{:<3} {:<16} {:<28} {}",
                        e.at_us / 1000,
                        e.session,
                        e.caps,
                        e.command,
                        e.outcome
                    ),
                );
            }
        }
        "tasks" => {
            let (runs, exited, killed) = *task::STATS.lock();
            o.say(
                Tone::Normal,
                format!(
                    "{} runs · {} exited · {} killed · budget {} ms",
                    runs,
                    exited,
                    killed,
                    task::BUDGET_US / 1000
                ),
            );
        }
        "log" => {
            for l in crate::log::tail(arg.parse().unwrap_or(20usize).min(200)).lines() {
                o.say(Tone::Dim, l);
            }
        }
        "selftest" => {
            let mut all = true;
            let mut t = |name: &str, r: Result<(), &'static str>| {
                all &= r.is_ok();
                match r {
                    Ok(()) => o.say(Tone::Ok, format!("  ✓ {}", name)),
                    Err(e) => o.say(Tone::Err, format!("  ✕ {}: {}", name, e)),
                }
            };
            t("heap", heap::self_test());
            t("paging", crate::memory::vmm::self_test());
            t("crypto", crypto::self_test());
            t("random", crate::random::self_test());
            t(
                "cell signatures (35 tamper cases)",
                cells::self_test(true).map(|_| ()),
            );
            t(
                "ELF loader (7 malicious executables)",
                task::loader_self_test().map(|_| ()),
            );
            t(
                "UI protocol (9 hostile descriptions)",
                crate::ui_proto::self_test(),
            );
            t(
                "intent bar (arithmetic, units, hostile input)",
                crate::intent::self_test().map(|_| ()),
            );
            let probes = security::run_probes();
            t(
                "protection probes",
                if probes.iter().all(|p| p.pass()) {
                    Ok(())
                } else {
                    Err("a probe failed")
                },
            );
            o.say(
                if all { Tone::Ok } else { Tone::Err },
                if all {
                    "all self-tests passed"
                } else {
                    "SELF-TEST FAILURE"
                },
            );
        }
        "theme" => match arg {
            "dark" => o.actions.push(Action::SetMode(Mode::Dark)),
            "light" => o.actions.push(Action::SetMode(Mode::Light)),
            _ => o.say(Tone::Err, "usage: theme dark|light"),
        },
        "notify" => {
            if arg.is_empty() {
                o.say(Tone::Err, "usage: notify <text>");
            } else {
                o.actions.push(Action::Notify(arg.to_string()));
            }
        }
        "echo" => o.say(Tone::Normal, arg),
        "clear" | "cls" => o.clear = true,
        "irq" => {
            o.say(
                Tone::Normal,
                format!(
                    "timer {} · keyboard {} · mouse {} · spurious {}",
                    interrupts::IRQS[0].load(core::sync::atomic::Ordering::Relaxed),
                    interrupts::IRQS[1].load(core::sync::atomic::Ordering::Relaxed),
                    interrupts::IRQS[12].load(core::sync::atomic::Ordering::Relaxed),
                    interrupts::SPURIOUS.load(core::sync::atomic::Ordering::Relaxed)
                ),
            );
        }
        "forget-secret" => {
            // The owner takes back an app's secret (ADR-0025); it asks again next start.
            if arg.is_empty() {
                o.say(Tone::Err, "usage: forget-secret <app>");
            } else if task::manifest_secret(arg).is_none() {
                o.say(Tone::Err, format!("'{}' keeps no secret", arg));
            } else {
                o.job = Some(format!("forget-secret {}", arg));
            }
        }
        "network" | "net" => {
            // The owner's network settings (ADR-0026): show them, or change them.
            if arg.is_empty() {
                o.job = Some(String::from("network"));
            } else {
                o.job = Some(format!("network {}", arg));
            }
        }
        "reboot" => o.actions.push(Action::Reboot),
        _ => {
            // Typing an app's name opens it.
            if crate::ui::apps::CATALOG.iter().any(|(n, _, _)| *n == cmd) {
                o.actions.push(Action::Launch(String::from(cmd)));
            } else {
                o.say(Tone::Err, format!("unknown command: {} (try: help)", cmd));
            }
        }
    }
    (o, task_req)
}

/// Run a deferred shell job (the desktop is unlocked): its answer, as lines.
pub fn job_lines(job: &str) -> Vec<Line> {
    let mut o = Output::new();
    let (verb, arg) = job.split_once(' ').unwrap_or((job, ""));
    match verb {
        "forget-secret" => {
            if task::secret_clear(arg) {
                o.say(
                    Tone::Ok,
                    format!(
                        "forgot the secret for '{}'; it will ask again when it starts",
                        arg
                    ),
                );
            } else {
                o.say(Tone::Normal, format!("'{}' had no secret kept", arg));
            }
        }
        "network" => {
            if !arg.is_empty() {
                match crate::devices::net::set(arg) {
                    Ok(()) => o.say(Tone::Ok, "network settings applied and kept"),
                    Err(e) => o.say(Tone::Err, e),
                }
            }
            match crate::devices::net::info() {
                None => o.say(Tone::Err, "no network card"),
                Some(i) => {
                    let ip = |a: [u8; 4]| format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
                    o.say(Tone::Accent, "Network");
                    o.row(
                        "mode",
                        if i.mode == "static" {
                            "fixed address (owner)"
                        } else {
                            "DHCP"
                        },
                    );
                    o.row("address", format!("{}/{}", ip(i.ip), i.prefix));
                    o.row("router", ip(i.gateway));
                    o.row("name server", ip(i.dns));
                    o.row("card", format!("{} · MAC {}", i.device, i.mac));
                    if let Some(s) = &i.stopped {
                        o.row("service", format!("stopped: {}", s));
                    }
                }
            }
        }
        _ => o.say(Tone::Err, "unknown job"),
    }
    o.lines
}

/// Human description of how a ring-3 task ended.
pub fn outcome_lines(r: &task::Outcome) -> Vec<Line> {
    let mut v = Vec::new();
    for l in &r.output {
        v.push(Line {
            text: format!("  {}", l),
            tone: Tone::Dim,
        });
    }
    for d in &r.denied {
        v.push(Line {
            text: format!("  capability '{}' denied (not in its signed manifest)", d),
            tone: Tone::Warn,
        });
    }
    let (text, tone) = match &r.ending {
        task::Ending::Exited(c) => match &r.message {
            Some(m) => (
                format!(
                    "{} ({}) exited with {}: {} · kernel unaffected",
                    r.app, r.kind, c, m
                ),
                if *c == 0 { Tone::Ok } else { Tone::Warn },
            ),
            None => (
                format!(
                    "{} ({}) exited with {} · {} syscalls · {}.{} ms",
                    r.app,
                    r.kind,
                    c,
                    r.syscalls,
                    r.runtime_us / 1000,
                    r.runtime_us / 100 % 10
                ),
                Tone::Ok,
            ),
        },
        task::Ending::Killed { reason, rip, .. } => (
            format!(
                "{} stopped by NOVA: {} (rip {:#x}) · kernel unaffected",
                r.app, reason, rip
            ),
            Tone::Warn,
        ),
        task::Ending::Refused(why) => (format!("{} refused: {}", r.app, why), Tone::Err),
    };
    v.push(Line { text, tone });
    v
}
