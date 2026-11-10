//! The agent port: a structured, line-oriented control channel on COM2.
//!
//! This is NOVA's first machine interface. Humans get a screen; agents (Claude Code,
//! test harnesses, future NOVA AI services) get a typed protocol instead of
//! scraping pixels. Request: one line of text. Response: one line, either
//! `ok <json>` or `err <json-string>`. See docs/AGENT_API.md.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::interrupts;
use crate::memory::{heap, pmm, vmm};
use crate::serial::COM2;
use crate::{arch, cells, log, time, ui};

pub const PROTOCOL: u32 = 1;

static COMMANDS: AtomicU64 = AtomicU64::new(0);

pub struct Port {
    line: Vec<u8>,
}

impl Port {
    pub const fn new() -> Self {
        Self { line: Vec::new() }
    }

    pub fn announce(&self) {
        COM2.write_str(&format!("NOVA-AGENT READY protocol={} version={}\n", PROTOCOL, crate::VERSION));
    }

    /// Drain the UART, executing each complete line.
    pub fn poll(&mut self) {
        while let Some(b) = COM2.read_byte() {
            match b {
                b'\r' => {}
                b'\n' => {
                    let line = core::mem::take(&mut self.line);
                    let text = String::from_utf8_lossy(&line).into_owned();
                    let text = text.trim();
                    if !text.is_empty() {
                        COMMANDS.fetch_add(1, Ordering::Relaxed);
                        let reply = match execute(text) {
                            Ok(json) => format!("ok {}\n", json),
                            Err(e) => format!("err {}\n", q(&e)),
                        };
                        COM2.write_str(&reply);
                    }
                }
                _ if self.line.len() < 4096 => self.line.push(b),
                _ => {}
            }
        }
    }
}

/// JSON string literal.
pub fn q(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

const HELP: &[(&str, &str)] = &[
    ("help", "list commands"),
    ("ping", "liveness check"),
    ("info", "system identity: version, CPU, bootloader, display, boot time"),
    ("mem", "physical memory and heap statistics"),
    ("trace", "boot trace: each bring-up stage with its timestamp"),
    ("irq", "interrupt and exception counters"),
    ("log [n]", "last n kernel log lines (default 40)"),
    ("cells", "RAM cells loaded at boot"),
    ("cat <cell/file>", "read a file from a RAM cell"),
    ("notify <text>", "show a notification on screen"),
    ("theme dark|light|toggle", "switch the visual theme"),
    ("selftest", "re-run heap, paging and trap self-tests"),
    ("crash", "deliberately page-fault the kernel (tests the stop screen)"),
    ("exit <code>", "end the QEMU session with an exit code (test harness)"),
    ("reboot", "reset the machine"),
];

fn execute(line: &str) -> Result<String, String> {
    let (cmd, arg) = match line.split_once(' ') {
        Some((c, a)) => (c, a.trim()),
        None => (line, ""),
    };
    match cmd {
        "help" => {
            let items: Vec<String> =
                HELP.iter().map(|(c, d)| format!("{{\"command\":{},\"summary\":{}}}", q(c), q(d))).collect();
            Ok(format!("{{\"protocol\":{},\"commands\":[{}]}}", PROTOCOL, items.join(",")))
        }
        "ping" => Ok(format!("{{\"pong\":true,\"uptime_us\":{}}}", time::now_us())),
        "info" => Ok(info()),
        "mem" => Ok(mem()),
        "trace" => Ok(trace()),
        "irq" => Ok(irq()),
        "log" => {
            let n = arg.parse().unwrap_or(40usize).min(400);
            let lines: Vec<String> = log::tail(n).lines().map(q).collect();
            Ok(format!("{{\"lines\":[{}]}}", lines.join(",")))
        }
        "cells" => Ok(cells_json()),
        "cat" => {
            let data = cells::read(arg).ok_or_else(|| format!("no such file: {}", arg))?;
            let shown = &data[..data.len().min(16 * 1024)];
            Ok(format!(
                "{{\"path\":{},\"size\":{},\"content\":{}}}",
                q(arg),
                data.len(),
                q(&String::from_utf8_lossy(shown))
            ))
        }
        "notify" => {
            if arg.is_empty() {
                return Err("usage: notify <text>".into());
            }
            ui::notify(arg, time::now_us() / 1000, 4000);
            crate::klog!("agent: notify {:?}", arg);
            Ok("{\"shown\":true}".into())
        }
        "theme" => {
            let current = ui::mode().ok_or("no display")?;
            let next = match arg {
                "dark" => ui::Mode::Dark,
                "light" => ui::Mode::Light,
                "toggle" | "" => {
                    if current == ui::Mode::Dark { ui::Mode::Light } else { ui::Mode::Dark }
                }
                _ => return Err("usage: theme dark|light|toggle".into()),
            };
            let t0 = time::now_us();
            ui::set_mode(next);
            let name = if next == ui::Mode::Dark { "dark" } else { "light" };
            Ok(format!("{{\"theme\":{},\"render_us\":{}}}", q(name), time::now_us() - t0))
        }
        "selftest" => Ok(selftest()),
        "exit" => {
            let code: u8 = arg.parse().unwrap_or(0);
            crate::klog!("agent: exit({}) requested", code);
            unsafe { arch::outl(0xF4, code as u32) }; // isa-debug-exit: QEMU exits with (code << 1) | 1
            Err("isa-debug-exit device not present".into())
        }
        "crash" => {
            // Deliberate fault, to prove the failure path stays diagnosable.
            crate::klog!("agent: deliberate page fault requested");
            unsafe { core::ptr::read_volatile(0xDEAD_0000 as *const u64) };
            Err("the fault did not fire".into())
        }
        "reboot" => {
            crate::klog!("agent: reboot requested");
            unsafe { arch::outb(0x64, 0xFE) };
            Err("reset did not take effect".into())
        }
        _ => Err(format!("unknown command: {} (try help)", cmd)),
    }
}

fn info() -> String {
    let f = crate::facts();
    let (w, h, frames) = ui::stats().unwrap_or((0, 0, 0));
    format!(
        concat!(
            "{{\"os\":\"NOVA\",\"version\":{},\"milestone\":1,\"arch\":\"x86_64\",",
            "\"bootloader\":{},\"firmware\":\"UEFI\",",
            "\"cpu\":{{\"vendor\":{},\"brand\":{},\"tsc_mhz\":{},\"nx\":{},\"smep\":{},\"smap\":{},",
            "\"rdrand\":{},\"x2apic\":{},\"invariant_tsc\":{},\"hypervisor\":{}}},",
            "\"display\":{{\"width\":{},\"height\":{},\"frames_presented\":{}}},",
            "\"boot\":{{\"kernel_ready_us\":{},\"unix_time_at_boot\":{}}},",
            "\"uptime_us\":{},\"agent_commands\":{}}}"
        ),
        q(crate::VERSION),
        q(&f.bootloader),
        q(&f.cpu_vendor),
        q(&f.cpu_brand),
        time::tsc_mhz(),
        f.nx,
        f.smep,
        f.smap,
        f.rdrand,
        f.x2apic,
        f.invariant_tsc,
        f.hypervisor,
        w,
        h,
        frames,
        f.ready_us,
        f.boot_unix_time,
        time::now_us(),
        COMMANDS.load(Ordering::Relaxed)
    )
}

fn mem() -> String {
    let p = pmm::stats();
    let h = heap::stats();
    format!(
        concat!(
            "{{\"physical\":{{\"reported_bytes\":{},\"usable_bytes\":{},\"free_bytes\":{},\"regions\":{}}},",
            "\"heap\":{{\"size\":{},\"used\":{},\"peak\":{},\"allocs\":{},\"frees\":{},",
            "\"free_blocks\":{},\"largest_free\":{}}},",
            "\"paging\":{{\"cr3\":{},\"hhdm_offset\":{},\"kernel_dynamic_base\":{}}}}}"
        ),
        p.reported_bytes,
        p.usable_bytes,
        p.free_bytes,
        p.regions,
        h.size,
        h.used,
        h.peak,
        h.allocs,
        h.frees,
        h.free_blocks,
        h.largest_free,
        arch::read_cr3() & !0xFFF,
        crate::memory::hhdm_offset(),
        vmm::DYNAMIC_BASE
    )
}

fn trace() -> String {
    let stages: Vec<String> = crate::trace_snapshot()
        .iter()
        .map(|(n, us, d)| format!("{{\"stage\":{},\"at_us\":{},\"detail\":{}}}", q(n), us, q(d)))
        .collect();
    format!("{{\"stages\":[{}],\"kernel_ready_us\":{}}}", stages.join(","), crate::facts().ready_us)
}

fn irq() -> String {
    let irqs: Vec<String> = interrupts::IRQS.iter().map(|c| format!("{}", c.load(Ordering::Relaxed))).collect();
    let exc: Vec<String> = interrupts::EXCEPTIONS
        .iter()
        .enumerate()
        .filter(|(_, c)| c.load(Ordering::Relaxed) > 0)
        .map(|(v, c)| format!("{{\"vector\":{},\"name\":{},\"count\":{}}}", v, q(interrupts::exception_name(v as u64)), c.load(Ordering::Relaxed)))
        .collect();
    format!(
        "{{\"timer_hz\":{},\"ticks\":{},\"irq\":[{}],\"exceptions\":[{}],\"spurious\":{}}}",
        interrupts::TIMER_HZ,
        interrupts::ticks(),
        irqs.join(","),
        exc.join(","),
        interrupts::SPURIOUS.load(Ordering::Relaxed)
    )
}

fn cells_json() -> String {
    cells::with_cells(|cs| {
        let items: Vec<String> = cs
            .iter()
            .map(|c| {
                let files: Vec<String> =
                    c.entries.iter().map(|e| format!("{{\"name\":{},\"size\":{}}}", q(e.name), e.data.len())).collect();
                format!(
                    "{{\"name\":{},\"path\":{},\"size\":{},\"checksum\":\"{:016x}\",\"files\":[{}]}}",
                    q(&c.name),
                    q(&c.path),
                    c.size,
                    c.checksum,
                    files.join(",")
                )
            })
            .collect();
        format!("{{\"cells\":[{}]}}", items.join(","))
    })
}

fn selftest() -> String {
    let mut results = Vec::new();
    let mut run = |name: &str, r: Result<(), &'static str>| {
        results.push(match r {
            Ok(()) => format!("{{\"test\":{},\"pass\":true}}", q(name)),
            Err(e) => format!("{{\"test\":{},\"pass\":false,\"error\":{}}}", q(name), q(e)),
        });
    };
    run("heap", heap::self_test());
    run("paging", vmm::self_test());
    run("trap", crate::trap_self_test());
    let all = results.iter().all(|r| r.contains("\"pass\":true"));
    format!("{{\"pass\":{},\"results\":[{}]}}", all, results.join(","))
}
