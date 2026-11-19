//! The agent port: NOVA's authenticated machine control plane, on COM2.
//!
//! Humans get a screen; agents (Claude Code, test harnesses, future NOVA AI
//! services) get a typed protocol, and it is held to a security bar:
//!
//! * **Default deny.** Only `help`, `ping` and `hello` work without authentication.
//! * **Authenticated requests.** Each privileged request carries an HMAC-SHA-512
//!   over a fresh per-session nonce, a strictly increasing sequence number, the
//!   capabilities claimed and the exact command. No key, no access; no replays.
//! * **Least privilege.** Every command needs one capability (observe, control,
//!   power, debug) and a request carries only the ones it claims.
//! * **Brute-force resistance.** A bad MAC burns the nonce; repeated failures lock
//!   the port out for exponentially longer.
//! * **Audited and visible.** Every privileged request, granted or not, is written
//!   to an audit log, and the screen shows whenever an agent is active.
//!
//! The key is provisioned per boot by the host via fw_cfg (`fwcfg.rs`). Without one
//! the port stays locked. Protocol: docs/AGENT_API.md.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::crypto::{ct_eq, hex, hmac_sha512, unhex};
use crate::interrupts;
use crate::memory::{heap, pmm, vmm};
use crate::serial::COM2;
use crate::sync::SpinLock;
use crate::{arch, cells, log, random, time, ui};

pub const PROTOCOL: u32 = 2;
const KEY_NAME: &str = "opt/nova/agent-key";
const MAC_CONTEXT: &[u8] = b"NOVA-AGENT-v2";
const MAX_LINE: usize = 4096;

/// `\r \n \t \e \xNN \\` escapes into bytes.
fn unescape(t: &str) -> Option<Vec<u8>> {
    let b = t.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let c = *b.get(i + 1)?;
        i += 2;
        match c {
            b'r' => out.push(b'\r'),
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'e' => out.push(0x1b),
            b'\\' => out.push(b'\\'),
            b'x' => {
                let h = core::str::from_utf8(b.get(i..i + 2)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 2;
            }
            _ => return None,
        }
    }
    Some(out)
}
const LOCKOUT_AFTER: u32 = 3;
const ACTIVE_WINDOW_US: u64 = 15_000_000;

static COMMANDS: AtomicU64 = AtomicU64::new(0);

// ---- capabilities -------------------------------------------------------------------

pub const PUBLIC: u8 = 0;
pub const OBSERVE: u8 = 1;
pub const CONTROL: u8 = 2;
pub const POWER: u8 = 4;
pub const DEBUG: u8 = 8;
const ALL_CAPS: [(u8, &str); 4] = [
    (OBSERVE, "observe"),
    (CONTROL, "control"),
    (POWER, "power"),
    (DEBUG, "debug"),
];

fn caps_parse(s: &str) -> Option<u8> {
    let mut m = 0;
    for part in s.split(',') {
        m |= ALL_CAPS.iter().find(|(_, n)| *n == part)?.0;
    }
    Some(m)
}

pub fn caps_names(m: u8) -> String {
    let v: Vec<&str> = ALL_CAPS
        .iter()
        .filter(|(b, _)| m & b != 0)
        .map(|(_, n)| *n)
        .collect();
    v.join("+")
}

fn cap_name(c: u8) -> &'static str {
    ALL_CAPS
        .iter()
        .find(|(b, _)| *b == c)
        .map(|(_, n)| *n)
        .unwrap_or("public")
}

const COMMAND_TABLE: &[(&str, u8, &str)] = &[
    ("help", PUBLIC, "list commands and the capability each needs"),
    ("ping", PUBLIC, "liveness check"),
    ("hello", PUBLIC, "start a session: returns a fresh nonce for request authentication"),
    ("info", OBSERVE, "system identity: version, CPU, bootloader, display, boot time"),
    ("mem", OBSERVE, "physical memory and heap statistics"),
    ("trace", OBSERVE, "boot trace: each bring-up stage with its timestamp"),
    ("irq", OBSERVE, "interrupt and exception counters"),
    ("log [n]", OBSERVE, "last n kernel log lines (default 40)"),
    ("cells", OBSERVE, "signed RAM cells: signer, SHA-512 measurement, files, rejections"),
    ("cat <cell/file>", OBSERVE, "read a file from a RAM cell"),
    ("security", OBSERVE, "security posture: CPU protections, W^X, entropy, signatures, probes, agent port"),
    ("audit [n]", OBSERVE, "last n entries of the agent audit log (default 40)"),
    ("tasks", OBSERVE, "user-mode task statistics"),
    ("windows", OBSERVE, "desktop state: current space, pointer, every window and what it shows"),
    ("intent <text>", OBSERVE, "what the intent bar answers and finds for some text, ranked (nothing is done)"),
    ("lumen <source>", CONTROL, "compile a Lumen program (newlines as \\n) on NOVA and launch it as a LOCAL app; errors come back with line and column"),
    ("disks", OBSERVE, "disks and partitions (with the OS that owns each), free space, and the NOVA store"),
    ("disk-plan <disk> [MiB]", OBSERVE, "what NOVA would do to make room for itself on a disk (nothing is written); returns a fingerprint"),
    ("install-plan <disk> [store MiB]", OBSERVE, "what installing NOVA on a disk would do: its own boot partition (the signed image) and its store, in unallocated space only; nothing is written"),
    ("install <disk> <fingerprint> [store MiB]", CONTROL, "carry out an install plan: add NOVA's boot partition and store in unallocated space, write and read back the signed boot image"),
    ("disk-create <disk> <fingerprint> [MiB]", CONTROL, "carry out a plan: add NOVA's partition in unallocated space only, format and mount the store"),
    ("store", OBSERVE, "the NOVA store: size, objects, use"),
    ("volumes", OBSERVE, "other systems' file systems NOVA can read (FAT, exFAT, NTFS, ext, HFS+, APFS): read-only"),
    ("vol-ls <volume> [path]", CONTROL, "list a folder on another system's volume (read by the sandboxed fsread cell)"),
    ("vol-walk <volume> [max]", CONTROL, "every file on a volume: path and size"),
    ("vol-get <volume> <path>", CONTROL, "a file's size, SHA-512 and the start of its text"),
    ("vol-view <volume> <path> [sheet]", CONTROL, "open a file with the sandboxed viewer: what it is, plus its text, table rows or picture size, and a SHA-512 of the viewer's output"),
    ("devices", OBSERVE, "the device graph: every PCI device, in plain words, who drives it, and what memory it may reach (DMA policy)"),
    ("iommu", OBSERVE, "the DMA fence: on or off, per-device domains, and the DMA attempts it blocked (security events)"),
    ("driver <name> <request>", CONTROL, "run a sandboxed driver cell with its device granted (edudrv: selftest | regs)"),
    ("drivers", OBSERVE, "driver services: sandboxed drivers that stay running (the disk driver), whether they sleep on interrupts, requests served, crashes and restarts"),
    ("disk-bench <disk> <MiB>", DEBUG, "read the start of a disk through its driver cell: MB/s, SHA-512, interrupts taken"),
    ("display", OBSERVE, "the display output: the GPU and its sandboxed driver, surface size, frames shown, bytes uploaded, unchanged pixels skipped, crashes and restarts"),
    ("gpu-crash", DEBUG, "fault injection: the GPU driver crashes the next time it is asked to show something; the desktop continues and NOVA restarts it"),
    ("repo-log", OBSERVE, "repo-log <repo> [branch]: the branches of a NOVA repository, or a branch's history (newest first)"),
    ("repo-files", OBSERVE, "repo-files <repo> <branch|commit>: the files of a commit"),
    ("repo-show", OBSERVE, "repo-show <repo> <branch|commit> <path>: one file's contents at a commit"),
    ("repo-diff", OBSERVE, "repo-diff <repo> <from> <to>: which files were added, removed or changed"),
    ("repo-export", DEBUG, "repo-export <repo>: every object (hex) and branch, to rebuild the repository with git"),
    ("repo-tamper", DEBUG, "fault injection: repo-tamper <repo> <commit|object prefix> flips a byte of a stored object"),
    ("net", OBSERVE, "the network: card, the sandboxed network service (driver + TCP/IP), address from DHCP, router, name server, traffic, crashes and restarts"),
    ("net-set", CONTROL, "net-set dhcp | net-set static <address>/<prefix> <router> <name server>: the owner's network settings, applied then kept on the store (a refused one changes nothing)"),
    ("net-fetch", DEBUG, "net-fetch <host> <port> <path>: plain HTTP GET through the network service (diagnostics and tests); returns the response"),
    ("net-crash", DEBUG, "fault injection: the network service crashes on its next request; NOVA restarts it"),
    ("sound", OBSERVE, "the sound output: controller, codec, the sandboxed driver, whether it is playing, clips played, crashes and restarts"),
    ("sound-test <hz> <ms>", CONTROL, "play a sine tone through the sound driver (e.g. sound-test 440 1000)"),
    ("sound-crash", DEBUG, "fault injection: the sound driver crashes on its next request; NOVA restarts it"),
    ("cpu", OBSERVE, "the processor's features in plain words, whether this CPU has each, and what NOVA uses it for"),
    ("usb", OBSERVE, "USB devices plugged in: name, kind, port, speed, whether a new keyboard is still waiting for its code, keystrokes held and delivered, and recent plug/unplug events"),
    ("threads", OBSERVE, "Linux program threads: time slice, limit, timer preemptions since boot"),
    ("lx-state <pid>", OBSERVE, "a parked Linux program: what each thread waits for, and its latest system calls"),
    ("usb-crash", DEBUG, "fault injection: the USB driver crashes the next time its controller interrupts; NOVA restarts it and re-reads the devices"),
    ("blk-crash", DEBUG, "fault injection: the disk driver crashes in the middle of the next disk request; NOVA should restart it and replay the request"),
    ("dma-after-crash", DEBUG, "a driver starts a DMA into its buffer and crashes; reports whether the device still wrote into the freed memory"),
    ("dma-attack", DEBUG, "a hostile driver points its device's DMA engine at a kernel secret; reports what it got and what the IOMMU recorded"),
    ("vol-probe <volume>", DEBUG, "the reader attacks the bounds of its own read grant; returns what the kernel answered"),
    ("disk-read <disk> <lba>", DEBUG, "one raw sector, as hex"),
    ("store-read <cell> <file>", DEBUG, "a file in a Linux app's home folder (for tests; never secrets: the app's own files only)"),
    ("store-test", DEBUG, "write, read, overwrite, delete and compact test objects in the store, and check each step"),
    ("do <phrase>", CONTROL, "carry out the best action for a plain-language phrase, e.g. 'open notes', 'dark mode'"),
    ("launch <app> [arg]", CONTROL, "open an app in a window (user-space apps get the optional argument)"),
    ("close <window-id>", CONTROL, "close a window"),
    ("press <window-id> <button-id>", CONTROL, "press a button in an app window by its id"),
    ("browse <window-id> <address>", CONTROL, "open a web address in a Darwood window (as if the owner typed it)"),
    ("web-fetch <address> [local] [grant=host:port] [cell=name]", DEBUG, "fetch with Darwood's sandboxed fetcher and page engine, and return the page format (tests: the per-run grant, public-only connections)"),
    ("type <window-id> <text>", CONTROL, "type text into a window"),
    ("term-send <window-id> <bytes>", CONTROL, "send bytes to a terminal window as keys (\\r \\n \\t \\e \\xNN \\\\ escapes): control keys, arrows, raw input"),
    ("ps", OBSERVE, "running user-space processes"),
    ("power", OBSERVE, "timer mode, wake-ups, idle time and frame statistics"),
    ("run <app> [arg]", CONTROL, "run an app from a signed cell in ring 3 and report how it ended"),
    ("notify <text>", CONTROL, "show a notification on screen"),
    ("theme dark|light|toggle", CONTROL, "switch the visual theme"),
    ("selftest", DEBUG, "re-run heap, paging, trap, crypto, RNG, signature and protection self-tests"),
    ("overflow", DEBUG, "deliberately overflow the kernel stack (tests the guard page)"),
    ("crash", DEBUG, "deliberately page-fault the kernel (tests the stop screen)"),
    ("exit <code>", POWER, "end the QEMU session with an exit code (test harness)"),
    ("reboot", POWER, "reset the machine"),
];

fn required_cap(cmd: &str) -> Option<u8> {
    COMMAND_TABLE
        .iter()
        .find(|(c, _, _)| c.split(' ').next() == Some(cmd))
        .map(|(_, cap, _)| *cap)
}

// ---- session and audit state ----------------------------------------------------------

struct Session {
    key: Option<[u8; 32]>,
    nonce: Option<[u8; 32]>,
    session_id: u64,
    last_seq: u64,
    failures: u32,
    locked_until_us: u64,
    total_failures: u64,
    lockouts: u64,
    last_active_us: u64,
    last_caps: u8,
}

static SESSION: SpinLock<Session> = SpinLock::new(Session {
    key: None,
    nonce: None,
    session_id: 0,
    last_seq: 0,
    failures: 0,
    locked_until_us: 0,
    total_failures: 0,
    lockouts: 0,
    last_active_us: 0,
    last_caps: 0,
});

#[derive(Clone)]
struct AuditEntry {
    at_us: u64,
    session: u64,
    caps: u8,
    command: String,
    outcome: &'static str,
}

const AUDIT_MAX: usize = 256;
static AUDIT: SpinLock<Vec<AuditEntry>> = SpinLock::new(Vec::new());
static AUDIT_TOTAL: AtomicU64 = AtomicU64::new(0);

/// What the audit log keeps of a command: typed text (keys sent to a window, which may be a
/// password or an API key) is reduced to its length.
fn audit_text(command: &str) -> String {
    let mut parts = command.splitn(3, ' ');
    let (verb, win, rest) = (parts.next().unwrap_or(""), parts.next(), parts.next());
    match (verb, win, rest) {
        ("term-send" | "type", Some(w), Some(t)) => {
            format!("{} {} [{} characters]", verb, w, t.chars().count())
        }
        _ => String::from(command),
    }
}

fn audit(session: u64, caps: u8, command: &str, outcome: &'static str) {
    let command = &audit_text(command);
    let mut cmd: String = command
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    if command.len() > 80 {
        cmd.push('…');
    }
    crate::klog!(
        "audit: session {} [{}] {} -> {}",
        session,
        caps_names(caps),
        cmd,
        outcome
    );
    let mut a = AUDIT.lock();
    if a.len() == AUDIT_MAX {
        a.remove(0);
    }
    a.push(AuditEntry {
        at_us: time::now_us(),
        session,
        caps,
        command: cmd,
        outcome,
    });
    AUDIT_TOTAL.fetch_add(1, Ordering::Relaxed);
}

/// Read the per-boot key from the host. Called once at boot.
pub fn provision() -> bool {
    let mut key = [0u8; 32];
    let ok = matches!(crate::fwcfg::read_file(KEY_NAME, &mut key), Some(n) if n >= 32);
    if ok {
        SESSION.lock().key = Some(key);
    }
    ok
}

pub fn key_provisioned() -> bool {
    SESSION.lock().key.is_some()
}

/// When the on-screen agent indicator should go out (ms since boot), if it is lit.
pub fn active_until_ms() -> Option<u64> {
    let s = SESSION.lock();
    if s.last_active_us == 0 {
        return None;
    }
    let until = (s.last_active_us + ACTIVE_WINDOW_US) / 1000;
    if until > time::now_us() / 1000 {
        Some(until + 1)
    } else {
        None
    }
}

/// The caps of the most recent authorised request, if an agent is active right now.
pub fn active() -> Option<u8> {
    let s = SESSION.lock();
    if s.last_active_us != 0 && time::now_us().saturating_sub(s.last_active_us) < ACTIVE_WINDOW_US {
        Some(s.last_caps)
    } else {
        None
    }
}

// ---- the port --------------------------------------------------------------------------

pub struct Port {
    line: Vec<u8>,
    overlong: bool,
}

impl Port {
    pub const fn new() -> Self {
        Self {
            line: Vec::new(),
            overlong: false,
        }
    }

    pub fn announce(&self) {
        COM2.write_str(&format!(
            "NOVA-AGENT READY protocol={} version={} auth={}\n",
            PROTOCOL,
            crate::VERSION,
            if key_provisioned() {
                "hmac-sha512"
            } else {
                "locked"
            }
        ));
    }

    /// Drain the UART, executing each complete line.
    pub fn poll(&mut self) {
        while let Some(b) = COM2.read_byte() {
            match b {
                b'\r' => {}
                b'\n' => {
                    let line = core::mem::take(&mut self.line);
                    if core::mem::replace(&mut self.overlong, false) {
                        COM2.write_str("err \"request too long\"\n");
                        continue;
                    }
                    let Ok(text) = core::str::from_utf8(&line) else {
                        COM2.write_str("err \"request is not valid UTF-8\"\n");
                        continue;
                    };
                    let text = text.trim();
                    if !text.is_empty() {
                        COMMANDS.fetch_add(1, Ordering::Relaxed);
                        let reply = match handle(text) {
                            Ok(json) => format!("ok {}\n", json),
                            Err(e) => format!("err {}\n", q(&e)),
                        };
                        COM2.write_str(&reply);
                    }
                }
                _ if self.line.len() < MAX_LINE => self.line.push(b),
                _ => self.overlong = true,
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

fn split(line: &str) -> (&str, &str) {
    match line.split_once(' ') {
        Some((c, a)) => (c, a.trim()),
        None => (line, ""),
    }
}

/// Entry point for one request line: public commands, `hello`, or an authenticated `req`.
fn handle(line: &str) -> Result<String, String> {
    let (cmd, rest) = split(line);
    match cmd {
        "help" => {
            let items: Vec<String> = COMMAND_TABLE
                .iter()
                .map(|(c, cap, d)| {
                    format!(
                        "{{\"command\":{},\"capability\":{},\"summary\":{}}}",
                        q(c),
                        q(cap_name(*cap)),
                        q(d)
                    )
                })
                .collect();
            Ok(format!(
                "{{\"protocol\":{},\"auth\":{},\"request_format\":\"req <seq> <caps> <mac> <command>\",\"commands\":[{}]}}",
                PROTOCOL,
                q(if key_provisioned() { "hmac-sha512" } else { "locked" }),
                items.join(",")
            ))
        }
        "ping" => Ok(format!(
            "{{\"pong\":true,\"uptime_us\":{}}}",
            time::now_us()
        )),
        "hello" => hello(),
        "req" => authenticated(rest),
        _ => {
            if required_cap(cmd).is_some() {
                audit(0, 0, line, "denied: unauthenticated");
                Err(format!(
                    "authentication required: use hello, then req (command '{}')",
                    cmd
                ))
            } else {
                Err(format!("unknown command: {} (try help)", cmd))
            }
        }
    }
}

fn hello() -> Result<String, String> {
    random::reseed();
    let mut nonce = [0u8; 32];
    random::fill(&mut nonce);
    let mut s = SESSION.lock();
    if s.key.is_none() {
        return Err("agent port locked: no key provisioned".into());
    }
    s.nonce = Some(nonce);
    s.session_id += 1;
    s.last_seq = 0;
    let now = time::now_us();
    Ok(format!(
        "{{\"protocol\":{},\"session\":{},\"nonce\":\"{}\",\"mac\":\"HMAC-SHA-512(key, 'NOVA-AGENT-v2' | nonce | seq | caps | command)\",\"locked_for_ms\":{}}}",
        PROTOCOL,
        s.session_id,
        hex(&nonce),
        s.locked_until_us.saturating_sub(now) / 1000
    ))
}

/// The MAC a request must carry. Fields are length-prefixed so no two different
/// (seq, caps, command) triples can produce the same MAC input.
fn request_mac(key: &[u8], nonce: &[u8], seq: u64, caps: &str, command: &str) -> [u8; 64] {
    hmac_sha512(
        key,
        &[
            MAC_CONTEXT,
            nonce,
            &seq.to_le_bytes(),
            &(caps.len() as u32).to_le_bytes(),
            caps.as_bytes(),
            &(command.len() as u32).to_le_bytes(),
            command.as_bytes(),
        ],
    )
}

fn authenticated(rest: &str) -> Result<String, String> {
    // req <seq> <caps> <mac> <command...>
    let mut it = rest.splitn(4, ' ');
    let (seq, caps_s, mac_s, command) = match (it.next(), it.next(), it.next(), it.next()) {
        (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d.trim()),
        _ => return Err("usage: req <seq> <caps> <mac> <command>".into()),
    };
    let now = time::now_us();
    let (session, caps) = {
        let mut s = SESSION.lock();
        let session = s.session_id;
        if s.key.is_none() {
            return Err("agent port locked: no key provisioned".into());
        }
        if now < s.locked_until_us {
            drop(s);
            audit(session, 0, command, "denied: locked out");
            return Err(format!(
                "locked out after repeated authentication failures; retry in {} ms",
                (s_locked_left(now)) / 1000
            ));
        }
        let Some(nonce) = s.nonce else {
            return Err("no session: send hello first".into());
        };
        let seq: u64 = seq
            .parse()
            .map_err(|_| String::from("bad sequence number"))?;
        let caps = caps_parse(caps_s).ok_or_else(|| String::from("unknown capability"))?;
        let mut mac = [0u8; 64];
        let want = request_mac(&s.key.unwrap(), &nonce, seq, caps_s, command);
        if !unhex(mac_s, &mut mac) || !ct_eq(&mac, &want) {
            // Burn the nonce so the attacker cannot keep guessing against it.
            s.nonce = None;
            s.failures += 1;
            s.total_failures += 1;
            if s.failures >= LOCKOUT_AFTER {
                let secs = 1u64 << (s.failures - LOCKOUT_AFTER).min(8);
                s.locked_until_us = now + secs * 1_000_000;
                s.lockouts += 1;
            }
            drop(s);
            audit(session, caps, command, "denied: bad MAC");
            return Err("authentication failed".into());
        }
        if seq <= s.last_seq {
            drop(s);
            audit(session, caps, command, "denied: replayed sequence");
            return Err("stale or replayed sequence number".into());
        }
        s.last_seq = seq;
        s.failures = 0;
        (session, caps)
    };

    let (cmd, arg) = split(command);
    let Some(need) = required_cap(cmd) else {
        audit(session, caps, command, "error: unknown command");
        return Err(format!("unknown command: {}", cmd));
    };
    if need != PUBLIC && caps & need == 0 {
        audit(session, caps, command, "denied: missing capability");
        return Err(format!(
            "permission denied: '{}' needs the '{}' capability",
            cmd,
            cap_name(need)
        ));
    }
    let was_active = active().is_some();
    {
        let mut s = SESSION.lock();
        s.last_active_us = now;
        s.last_caps = caps;
    }
    if !was_active {
        let mut m = String::new();
        let _ = write!(m, "Agent connected  ·  {}", caps_names(caps));
        ui::notify(&m, now / 1000, 3000);
    }
    ui::set_agent(Some(caps_names(caps)));
    // Audit before running: a command that halts the machine is still recorded.
    audit(
        session,
        caps,
        command,
        if need == OBSERVE { "ok" } else { "granted" },
    );
    execute(cmd, arg)
}

fn s_locked_left(now: u64) -> u64 {
    SESSION.lock().locked_until_us.saturating_sub(now)
}

/// Strip control characters and cap length for anything shown on screen.
fn sanitize(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

fn execute(cmd: &str, arg: &str) -> Result<String, String> {
    match cmd {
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
        "security" => Ok(security_json()),
        "tasks" => {
            let (runs, exited, killed) = *crate::task::STATS.lock();
            Ok(format!(
                "{{\"runs\":{},\"exited\":{},\"killed\":{},\"user_faults\":{},\"cpu_budget_ms\":{}}}",
                runs,
                exited,
                killed,
                interrupts::USER_FAULTS.load(Ordering::Relaxed),
                crate::task::BUDGET_US / 1000
            ))
        }
        "windows" => {
            let (space, list, ptr, launcher) = ui::windows();
            let palette = launcher.is_some();
            let launcher_json = match &launcher {
                Some((query, items)) => {
                    let r: Vec<String> = items
                        .iter()
                        .map(|(k, t, d)| format!("{{\"kind\":\"{}\",\"title\":{},\"detail\":{}}}", k, q(t), q(d)))
                        .collect();
                    format!("{{\"query\":{},\"results\":[{}]}}", q(query), r.join(","))
                }
                None => String::from("null"),
            };
            let items: Vec<String> = list
                .iter()
                .map(|w| {
                    format!(
                        "{{\"id\":{},\"app\":{},\"title\":{},\"space\":{},\"focused\":{},\"visible\":{},\"rect\":[{},{},{},{}],\"badge\":{},\"content\":{}}}",
                        w.id,
                        q(w.app),
                        q(&w.title),
                        w.space + 1,
                        w.focused,
                        w.visible,
                        w.rect.x,
                        w.rect.y,
                        w.rect.w,
                        w.rect.h,
                        w.badge.map(q).unwrap_or_else(|| String::from("null")),
                        q(&w.content)
                    )
                })
                .collect();
            let (cu, cmax) = ui::frame_times();
            Ok(format!(
                "{{\"space\":{},\"compose_us\":{},\"compose_us_max\":{},\"pointer\":[{},{}],\"launcher_open\":{},\"launcher\":{},\"windows\":[{}]}}",
                space + 1,
                cu,
                cmax,
                ptr.0,
                ptr.1,
                palette,
                launcher_json,
                items.join(",")
            ))
        }
        "launch" => {
            let (app, a) = split(arg);
            let n: u64 = if a.is_empty() { 0 } else { a.parse().map_err(|_| String::from("arg must be a number"))? };
            match ui::launch(app, n) {
                Some(id) => Ok(format!("{{\"window\":{}}}", id)),
                None => Err(format!("cannot open '{}' (unknown app, or every space is full)", app)),
            }
        }
        "press" => {
            let (w, b) = split(arg);
            let w: u32 = w.parse().map_err(|_| String::from("usage: press <window-id> <button-id>"))?;
            let b: u16 = b.parse().map_err(|_| String::from("usage: press <window-id> <button-id>"))?;
            if ui::press(w, b) { Ok("{\"pressed\":true}".into()) } else { Err(format!("window {} has no button {}", w, b)) }
        }
        "browse" => {
            let (w, url) = split(arg);
            let w: u32 = w.parse().map_err(|_| String::from("usage: browse <window-id> <address>"))?;
            if ui::navigate(w, url.trim()) { Ok("{\"browsing\":true}".into()) } else { Err(format!("window {} is not a browser", w)) }
        }
        "web-fetch" => {
            let mut it = arg.split_whitespace();
            let url = crate::weburl::from_typed(it.next().unwrap_or("")).map_err(String::from)?;
            let mut public_only = true;
            let mut grant: Option<(String, u16)> = None;
            let mut cell: Option<String> = None;
            for o in it {
                if o == "local" {
                    public_only = false;
                } else if let Some(g) = o.strip_prefix("grant=") {
                    let (h, p) = g.rsplit_once(':').ok_or_else(|| String::from("grant=host:port"))?;
                    grant = Some((String::from(h), p.parse().map_err(|_| String::from("bad port"))?));
                } else if let Some(c) = o.strip_prefix("cell=") {
                    cell = Some(String::from(c));
                } else {
                    return Err(format!("unknown option {}", o));
                }
            }
            let t0 = time::now_us();
            let req = crate::web::Request { url: url.clone(), post: None, public_only };
            let raw = crate::web::fetch_debug(&req, grant.as_ref().map(|(h, p)| (h.as_str(), *p)), cell.as_deref());
            let ms = (time::now_us() - t0) / 1000;
            match raw {
                Err(e) => Ok(format!("{{\"ok\":false,\"error\":{},\"private\":{},\"ms\":{}}}", q(&e.text()), e == crate::web::FetchError::Private, ms)),
                Ok(raw) => {
                    let page = crate::web::engine("page", &url, &raw);
                    let parsed = page.as_ref().map_err(|e| e.clone()).and_then(|p| crate::web::parse(p).map(|_| ()).map_err(String::from));
                    Ok(format!(
                        "{{\"ok\":true,\"bytes\":{},\"ms\":{},\"page\":{},\"parsed\":{}}}",
                        raw.len(),
                        ms,
                        q(&page.map(|p| String::from_utf8_lossy(&p).into_owned()).unwrap_or_else(|e| format!("ERR {}", e))),
                        match parsed { Ok(()) => String::from("true"), Err(e) => q(&e) }
                    ))
                }
            }
        }
        "term-send" => {
            let (w, text) = split(arg);
            let w: u32 = w.parse().map_err(|_| String::from("usage: term-send <window-id> <bytes>"))?;
            let bytes = unescape(text).ok_or_else(|| String::from("bad escape (use \\r \\n \\t \\e \\xNN \\\\)"))?;
            if ui::send_bytes(w, &bytes) { Ok(format!("{{\"sent\":{}}}", bytes.len())) } else { Err(format!("window {} is not a running terminal", w)) }
        }
        "type" => {
            let (w, text) = split(arg);
            let w: u32 = w.parse().map_err(|_| String::from("usage: type <window-id> <text>"))?;
            let text = text.replace("\\n", "\n");
            if ui::type_into(w, &text) { Ok("{\"typed\":true}".into()) } else { Err(format!("no window {}", w)) }
        }
        "power" => {
            let (total, idle) = time::cpu_counters();
            let f = ui::frame_stats();
            Ok(format!(
                concat!(
                    "{{\"timer\":{},\"wakeups\":{},\"timer_fires\":{},\"timer_arms\":{},\"watchdog_checks\":{},\"uptime_us\":{},",
                    "\"idle_percent\":{},\"frames\":{{\"full\":{},\"partial\":{},\"last_us\":{},\"partial_last_us\":{},",
                    "\"full_max_us\":{},\"partial_avg_pixels\":{},\"app_render_us\":{},\"last_region\":[{},{},{},{}],\"last_window_update\":{{\"region\":[{},{},{},{}],\"us\":{},\"app_render_us\":{},\"pixels\":{},\"rects\":{}}}}}}}"
                ),
                q(crate::timer::mode_name()),
                crate::WAKEUPS.load(Ordering::Relaxed),
                crate::timer::FIRES.load(Ordering::Relaxed),
                crate::timer::ARMS.load(Ordering::Relaxed),
                crate::task::WATCHDOG_CHECKS.load(Ordering::Relaxed),
                time::now_us(),
                idle * 100 / total.max(1),
                f.full_frames,
                f.partial_frames,
                f.last_us,
                f.partial_last_us,
                f.full_max_us,
                f.partial_avg_px,
                f.app_render_us,
                f.last_region.x,
                f.last_region.y,
                f.last_region.w,
                f.last_region.h,
                f.last_window_update.0.x,
                f.last_window_update.0.y,
                f.last_window_update.0.w,
                f.last_window_update.0.h,
                f.last_window_update.1,
                f.last_window_update.2,
                f.last_window_update.3,
                f.last_window_update.4
            ))
        }
        "ps" => {
            let items: Vec<String> = crate::task::list()
                .iter()
                .map(|p| {
                    format!(
                        "{{\"pid\":{},\"app\":{},\"kind\":\"{}\",\"caps\":{},\"syscalls\":{},\"heap_bytes\":{}}}",
                        p.pid,
                        q(&p.name),
                        p.kind,
                        q(&p.caps),
                        p.syscalls,
                        p.heap_bytes
                    )
                })
                .collect();
            Ok(format!("{{\"processes\":[{}]}}", items.join(",")))
        }
        "intent" => {
            let (items, us) = ui::intent(arg);
            let r: Vec<String> = items
                .iter()
                .map(|i| {
                    format!(
                        "{{\"kind\":\"{}\",\"title\":{},\"detail\":{},\"action\":{}}}",
                        i.kind.label(),
                        q(&i.title),
                        q(&i.detail),
                        q(&i.act.describe())
                    )
                })
                .collect();
            Ok(format!("{{\"query\":{},\"us\":{},\"results\":[{}]}}", q(arg), us, r.join(",")))
        }
        "lumen" => {
            // Newlines arrive escaped (the agent protocol is line-based).
            let mut src = String::new();
            let mut it = arg.chars();
            while let Some(c) = it.next() {
                if c == '\\' {
                    match it.next() {
                        Some('n') => src.push('\n'),
                        Some('\\') => src.push('\\'),
                        Some(o) => {
                            src.push('\\');
                            src.push(o);
                        }
                        None => src.push('\\'),
                    }
                } else {
                    src.push(c);
                }
            }
            match crate::task::compile_lumen(&src) {
                crate::task::Compiled::Err { line, col, msg } => {
                    Ok(format!("{{\"ok\":false,\"line\":{},\"col\":{},\"error\":{}}}", line, col, q(&msg)))
                }
                crate::task::Compiled::Ok { name, title, caps, windowed, wasm_bytes, us } => {
                    let head = format!(
                        "\"ok\":true,\"app\":{},\"title\":{},\"capabilities\":{},\"wasm_bytes\":{},\"compile_us\":{}",
                        q(&name),
                        q(&title),
                        q(&caps),
                        wasm_bytes,
                        us
                    );
                    if windowed {
                        match ui::launch(&name, 0) {
                            Some(id) => Ok(format!("{{{},\"window\":{}}}", head, id)),
                            None => Err(String::from("compiled, but the window could not open")),
                        }
                    } else {
                        let o = crate::task::run(&name, 0);
                        Ok(format!("{{{},\"run\":{}}}", head, outcome_json(&o)))
                    }
                }
            }
        }
        "disks" => {
            let ds: Vec<String> = crate::storage::disks()
                .iter()
                .map(|d| {
                    let parts: Vec<String> = d
                        .parts
                        .iter()
                        .map(|p| {
                            format!(
                                "{{\"number\":{},\"first\":{},\"sectors\":{},\"size\":{},\"owner\":{},\"fs\":{},\"name\":{}}}",
                                p.number,
                                p.first,
                                p.sectors,
                                q(&crate::storage::size(p.sectors)),
                                q(p.owner),
                                q(p.fs),
                                q(&p.name)
                            )
                        })
                        .collect();
                    let free: Vec<String> = d.free.iter().map(|f| format!("{{\"first\":{},\"last\":{},\"size\":{}}}", f.first, f.last, q(&crate::storage::size(f.last - f.first + 1)))).collect();
                    let probs: Vec<String> = d.problems.iter().map(|p| q(p)).collect();
                    format!(
                        "{{\"name\":{},\"sectors\":{},\"size\":{},\"scheme\":{},\"read_only\":{},\"problems\":[{}],\"partitions\":[{}],\"free\":[{}],\"reads\":{},\"writes\":{}}}",
                        q(&d.name),
                        d.sectors,
                        q(&crate::storage::size(d.sectors)),
                        q(d.scheme),
                        d.read_only,
                        probs.join(","),
                        parts.join(","),
                        free.join(","),
                        d.reads,
                        d.writes
                    )
                })
                .collect();
            let store = match crate::storage::store_info() {
                Ok(i) => format!(
                    "{{\"disk\":{},\"bytes\":{},\"objects\":{},\"live_bytes\":{},\"used_percent\":{},\"compactions\":{}}}",
                    q(&i.disk),
                    i.bytes,
                    i.objects,
                    i.live_bytes,
                    i.used_percent,
                    i.compactions
                ),
                Err(e) => format!("{{\"error\":{}}}", q(&e)),
            };
            Ok(format!("{{\"disks\":[{}],\"store\":{}}}", ds.join(","), store))
        }
        "store" => match crate::storage::store_info() {
            Ok(i) => Ok(format!(
                "{{\"disk\":{},\"bytes\":{},\"objects\":{},\"live_bytes\":{},\"used_percent\":{},\"compactions\":{}}}",
                q(&i.disk),
                i.bytes,
                i.objects,
                i.live_bytes,
                i.used_percent,
                i.compactions
            )),
            Err(e) => Err(e),
        },
        "volumes" => {
            let v: Vec<String> = crate::storage::volumes()
                .iter()
                .map(|v| format!("{{\"id\":{},\"fs\":{},\"owner\":{},\"size\":{},\"name\":{}}}", q(&v.id), q(v.fs), q(v.owner), q(&crate::storage::size(v.sectors)), q(&v.name)))
                .collect();
            Ok(format!("{{\"read_only\":true,\"volumes\":[{}]}}", v.join(",")))
        }
        "vol-ls" => {
            let (id, path) = arg.split_once(' ').unwrap_or((arg, "/"));
            let t0 = crate::time::now_us();
            let l = crate::storage::vol_list(id.trim(), path.trim())?;
            let e: Vec<String> = l.entries.iter().map(|(k, n, name)| format!("{{\"kind\":\"{}\",\"size\":{},\"name\":{}}}", k, n, q(name))).collect();
            Ok(format!("{{\"volume\":{},\"fs\":{},\"label\":{},\"path\":{},\"us\":{},\"entries\":[{}]}}", q(id), q(&l.fs), q(&l.label), q(path), crate::time::now_us() - t0, e.join(",")))
        }
        "vol-view" => {
            let (id, rest) = arg.split_once(' ').ok_or("usage: vol-view <volume> <path> [sheet]")?;
            // A trailing number is the sheet (paths may contain spaces).
            let (path, sheet) = match rest.trim().rsplit_once(' ') {
                Some((p, n)) if n.parse::<usize>().is_ok() && rest.trim().starts_with('/') && !n.is_empty() && p.starts_with('/') => (p, n.parse().unwrap_or(0)),
                _ => (rest.trim(), 0usize),
            };
            let t0 = crate::time::now_us();
            let bytes = crate::view::read_volume_file(id, path)?;
            let t1 = crate::time::now_us();
            let name = path.rsplit('/').next().unwrap_or("");
            let out = crate::view::raw(name, &bytes, 4096, 4096, sheet)?;
            let t2 = crate::time::now_us();
            // The hash covers the viewer's whole answer, so a test can compare it with the
            // same decoders built for the host.
            let digest = crate::crypto::hex(&crate::crypto::sha512(&out));
            let body = match crate::view::parse(&out)? {
                crate::view::Viewed::Text { what, text } => format!(
                    "\"kind\":\"text\",\"what\":{},\"chars\":{},\"text\":{}",
                    q(&what),
                    text.chars().count(),
                    q(&text.chars().take(2000).collect::<String>())
                ),
                crate::view::Viewed::Table { what, rows } => {
                    let first: Vec<String> = rows.iter().take(20).map(|r| format!("[{}]", r.iter().map(|c| q(c)).collect::<Vec<_>>().join(","))).collect();
                    format!("\"kind\":\"table\",\"what\":{},\"rows\":{},\"first_rows\":[{}]", q(&what), rows.len(), first.join(","))
                }
                crate::view::Viewed::Image { what, w, h, shown_w, shown_h, rgba } => format!(
                    "\"kind\":\"image\",\"what\":{},\"width\":{},\"height\":{},\"shown\":[{},{}],\"rgba_sha512\":\"{}\"",
                    q(&what),
                    w,
                    h,
                    shown_w,
                    shown_h,
                    crate::crypto::hex(&crate::crypto::sha512(&rgba))
                ),
                crate::view::Viewed::Binary { what } => format!("\"kind\":\"binary\",\"what\":{}", q(&what)),
            };
            Ok(format!(
                "{{\"volume\":{},\"path\":{},\"bytes\":{},\"read_us\":{},\"view_us\":{},\"output_sha512\":\"{}\",{}}}",
                q(id),
                q(path),
                bytes.len(),
                t1 - t0,
                t2 - t1,
                digest,
                body
            ))
        }
        "devices" => {
            let list: Vec<String> = crate::devices::list()
                .iter()
                .map(|d| {
                    format!(
                        "{{\"bdf\":\"{:02x}:{:02x}.{}\",\"id\":\"{:04x}:{:04x}\",\"class\":\"{:02x}{:02x}\",\"name\":{},\"driver\":{},\"dma\":\"{}\"}}",
                        d.bdf >> 8,
                        (d.bdf >> 3) & 31,
                        d.bdf & 7,
                        d.vendor,
                        d.device,
                        d.class.0,
                        d.class.1,
                        q(&d.name),
                        q(&d.driver),
                        d.dma
                    )
                })
                .collect();
            Ok(format!("{{\"iommu\":{},\"devices\":[{}]}}", crate::devices::iommu_on(), list.join(",")))
        }
        "iommu" => {
            let s = crate::devices::iommu::status();
            let bdf = |b: u16| format!("{:02x}:{:02x}.{}", b >> 8, (b >> 3) & 31, b & 7);
            let faults: Vec<String> = s
                .faults
                .iter()
                .map(|f| {
                    format!(
                        "{{\"device\":\"{}\",\"name\":{},\"address\":\"{:#x}\",\"access\":\"{}\",\"reason\":{}}}",
                        bdf(f.source),
                        q(&crate::devices::name_of(f.source)),
                        f.addr,
                        if f.read { "read" } else { "write" },
                        q(crate::devices::iommu::reason(f.reason))
                    )
                })
                .collect();
            let doms: Vec<String> = s.domains.iter().map(|(b, d, n)| format!("{{\"device\":\"{}\",\"domain\":{},\"pages\":{}}}", bdf(*b), d, n)).collect();
            let pt: Vec<String> = s.passthrough.iter().map(|b| format!("\"{}\"", bdf(*b))).collect();
            Ok(format!(
                "{{\"on\":{},\"levels\":{},\"domains\":[{}],\"passthrough\":[{}],\"blocked_attempts\":{},\"faults\":[{}]}}",
                s.on,
                s.levels,
                doms.join(","),
                pt.join(","),
                s.fault_count,
                faults.join(",")
            ))
        }
        "driver" => {
            let (name, req) = arg.split_once(' ').unwrap_or((arg, ""));
            if req.trim().starts_with("steal") {
                return Err(String::from("use dma-attack (debug) for the attack"));
            }
            let t0 = crate::time::now_us();
            let out = crate::devices::run_driver(name.trim(), req.trim())?;
            let text = String::from_utf8_lossy(&out).into_owned();
            Ok(format!("{{\"driver\":{},\"us\":{},\"result\":{}}}", q(name.trim()), crate::time::now_us() - t0, q(&text)))
        }
        "dma-after-crash" => {
            let before = crate::devices::iommu::status().fault_count;
            let o = crate::devices::run_driver_outcome("edudrv", "dma-then-crash")?;
            let ending = match &o.ending {
                crate::task::Ending::Killed { reason, .. } => format!("crashed: {}", reason),
                crate::task::Ending::Exited(c) => format!("exited {}", c),
                crate::task::Ending::Refused(r) => format!("refused: {}", r),
            };
            // The device finishes its transfer about 100 ms (QEMU virtual time) later.
            let t0 = crate::time::now_us();
            while crate::time::now_us() - t0 < 400_000 {
                core::hint::spin_loop();
            }
            let pages = crate::devices::last_freed();
            // Only the destination buffer counts (the first one is the source the driver filled).
            let mut landed = false;
            for &p in pages.iter().skip(1) {
                let b = unsafe { core::slice::from_raw_parts(crate::memory::phys_to_virt(p) as *const u8, 4096) };
                landed |= b.windows(16).any(|w| w == b"DMA-AFTER-DEATH!");
            }
            let st = crate::devices::iommu::status();
            let again = crate::devices::run_driver("edudrv", "selftest").map(|o| String::from_utf8_lossy(&o).into_owned()).unwrap_or_else(|e| e);
            Ok(format!(
                "{{\"driver\":{},\"freed_pages\":{},\"dma_landed_in_freed_memory\":{},\"blocked\":{},\"driver_again\":{}}}",
                q(&ending),
                pages.len(),
                landed,
                st.fault_count - before,
                q(&again)
            ))
        }
        "dma-attack" => {
            let r = crate::devices::dma_attack()?;
            Ok(format!(
                "{{\"iommu\":{},\"target\":\"{:#x}\",\"secret_leaked\":{},\"driver_said\":{},\"blocked\":{},\"events\":[{}]}}",
                r.iommu,
                r.target,
                r.leaked,
                q(&r.driver_said),
                r.blocked,
                r.events.iter().map(|e| q(e)).collect::<Vec<_>>().join(",")
            ))
        }
        "vol-probe" => {
            let out = crate::storage::browse(arg.trim(), "probe")?;
            let text = String::from_utf8_lossy(&out);
            let cases: Vec<String> = text
                .lines()
                .skip(1)
                .filter_map(|l| l.split_once('\t'))
                .map(|(n, r)| format!("{{\"case\":{},\"result\":{}}}", q(n), r.parse::<i64>().unwrap_or(0)))
                .collect();
            Ok(format!("{{\"volume\":{},\"cases\":[{}]}}", q(arg.trim()), cases.join(",")))
        }
        "vol-walk" => {
            let mut a = arg.split_whitespace();
            let id = a.next().ok_or("usage: vol-walk <volume> [max]")?;
            let max: usize = a.next().and_then(|m| m.parse().ok()).unwrap_or(2000).min(5000);
            let t0 = crate::time::now_us();
            let out = crate::storage::browse(id, &format!("walk {}", max))?;
            let text = String::from_utf8_lossy(&out);
            let head: Vec<&str> = text.lines().next().unwrap_or("").split('\t').collect();
            let files: Vec<String> = text
                .lines()
                .skip(1)
                .filter_map(|l| l.split_once('\t'))
                .map(|(n, p)| format!("{{\"path\":{},\"size\":{}}}", q(p), n.parse::<u64>().unwrap_or(0)))
                .collect();
            Ok(format!(
                "{{\"volume\":{},\"count\":{},\"loops_skipped\":{},\"folders\":{},\"us\":{},\"files\":[{}]}}",
                q(id),
                files.len(),
                head.get(1).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0),
                head.get(2).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0),
                crate::time::now_us() - t0,
                files.join(",")
            ))
        }
        "vol-get" => {
            let (id, path) = arg.split_once(' ').ok_or("usage: vol-get <volume> <path>")?;
            let t0 = crate::time::now_us();
            // Whole file, 1 MiB at a time, hashed with the kernel's SHA-512 (max 64 MiB).
            let mut h = crate::crypto::Sha512::new();
            let (mut off, mut head) = (0u64, Vec::new());
            let size = loop {
                let (size, chunk) = crate::storage::vol_read(id, path.trim(), off, 1 << 20)?;
                if head.is_empty() {
                    head = chunk[..chunk.len().min(160)].to_vec();
                }
                h.update(&chunk);
                off += chunk.len() as u64;
                if chunk.is_empty() || off >= size || off > 64 << 20 {
                    break size;
                }
            };
            if off < size {
                return Err(format!("file too large to hash here ({} bytes)", size));
            }
            let preview: String = String::from_utf8_lossy(&head).chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
            Ok(format!("{{\"volume\":{},\"path\":{},\"size\":{},\"sha512\":\"{}\",\"us\":{},\"text\":{}}}", q(id), q(path.trim()), size, crate::crypto::hex(&h.finalize()), crate::time::now_us() - t0, q(&preview)))
        }
        "install-plan" | "install" => {
            let a: Vec<&str> = arg.split_whitespace().collect();
            let disk: usize = a.first().and_then(|x| x.trim_start_matches("disk").parse().ok()).ok_or("usage: install-plan <disk> [store MiB]")?;
            let mib: Option<u64> = a.get(if cmd == "install" { 2 } else { 1 }).and_then(|x| x.parse().ok());
            let plan = crate::storage::install_plan(disk, mib)?;
            let sz = |e: crate::storage::gpt::Extent| crate::storage::size(e.last - e.first + 1);
            if cmd == "install-plan" {
                return Ok(format!(
                    "{{\"disk\":{},\"fingerprint\":\"{:08x}\",\"blank_disk\":{},\"boot\":{{\"first\":{},\"last\":{},\"size\":{}}},\"store\":{{\"first\":{},\"last\":{},\"size\":{}}},\"changes\":{}}}",
                    disk,
                    plan.fingerprint,
                    plan.blank,
                    plan.boot.first,
                    plan.boot.last,
                    q(&sz(plan.boot)),
                    plan.store.first,
                    plan.store.last,
                    q(&sz(plan.store)),
                    q(&format!(
                        "{}add NOVA's boot partition ({}) and its store ({}) in unallocated space; no other partition changes",
                        if plan.blank { "give this blank disk a partition table, then " } else { "" },
                        sz(plan.boot),
                        sz(plan.store)
                    ))
                ));
            }
            let fp = a.get(1).and_then(|x| u32::from_str_radix(x, 16).ok()).ok_or("usage: install <disk> <fingerprint> [store MiB]")?;
            if fp != plan.fingerprint {
                return Err(String::from("fingerprint does not match the current plan (run install-plan again)"));
            }
            crate::storage::install(&plan).map(|m| format!("{{\"installed\":{}}}", q(&m)))
        }
        "disk-plan" | "disk-create" => {
            let a: Vec<&str> = arg.split_whitespace().collect();
            let disk: usize = a.first().and_then(|x| x.trim_start_matches("disk").parse().ok()).ok_or("usage: disk-plan <disk> [MiB]")?;
            let mib_at = if cmd == "disk-plan" { 1 } else { 2 };
            let mib: Option<u64> = a.get(mib_at).and_then(|x| x.parse().ok());
            let plan = crate::storage::plan(disk, mib)?;
            let size = crate::storage::size(plan.extent.last - plan.extent.first + 1);
            if cmd == "disk-plan" {
                Ok(format!(
                    "{{\"disk\":{},\"fingerprint\":\"{:08x}\",\"first\":{},\"last\":{},\"size\":{},\"blank_disk\":{},\"changes\":{}}}",
                    disk,
                    plan.fingerprint,
                    plan.extent.first,
                    plan.extent.last,
                    q(&size),
                    plan.blank,
                    q(&if plan.blank {
                        format!("give this blank disk a partition table, then add one {} NOVA partition", size)
                    } else {
                        format!("add one {} NOVA partition in unallocated space; no other partition changes", size)
                    })
                ))
            } else {
                let fp = a.get(1).and_then(|x| u32::from_str_radix(x, 16).ok()).ok_or("usage: disk-create <disk> <fingerprint> [MiB]")?;
                if fp != plan.fingerprint {
                    return Err(String::from("fingerprint does not match the current plan (run disk-plan again)"));
                }
                crate::storage::create(&plan).map(|m| format!("{{\"created\":{}}}", q(&m)))
            }
        }
        "drivers" => {
            let items: Vec<String> = crate::devices::service::list()
                .iter()
                .map(|d| {
                    let crashes: Vec<String> = d.crashes.iter().map(|c| q(c)).collect();
                    format!(
                        "{{\"device\":{},\"driver\":{},\"pid\":{},\"interrupts\":{},\"irqs\":{},\"sleeps\":{},\"requests\":{},\"restarts\":{},\"crashes\":[{}],\"stopped\":{}}}",
                        q(&d.name),
                        q(d.driver),
                        d.pid,
                        d.interrupts,
                        d.irqs,
                        d.sleeps,
                        d.requests,
                        d.restarts,
                        crashes.join(","),
                        d.dead.as_deref().map(q).unwrap_or_else(|| String::from("null"))
                    )
                })
                .collect();
            Ok(format!("{{\"in_kernel_disk_driver\":false,\"services\":[{}]}}", items.join(",")))
        }
        "disk-bench" => {
            let a: Vec<&str> = arg.split_whitespace().collect();
            let disk: usize = a.first().and_then(|x| x.trim_start_matches("disk").parse().ok()).ok_or("usage: disk-bench <disk> <MiB>")?;
            let mib: u64 = a.get(1).and_then(|x| x.parse().ok()).unwrap_or(16).min(256);
            let before: u64 = crate::devices::service::list().iter().map(|d| d.irqs).sum();
            let (n, h, us) = crate::storage::read_span(disk, mib << 20)?;
            let after: u64 = crate::devices::service::list().iter().map(|d| d.irqs).sum();
            Ok(format!(
                "{{\"bytes\":{},\"us\":{},\"mb_per_s\":{}.{},\"sha512\":\"{}\",\"interrupts\":{}}}",
                n,
                us,
                n / us.max(1),
                (n * 10 / us.max(1)) % 10,
                crate::crypto::hex(&h),
                after - before
            ))
        }
        "display" => match crate::devices::display::info() {
            None => Ok(String::from("{\"gpu\":null,\"output\":\"firmware framebuffer\"}")),
            Some(i) => {
                let crashes: Vec<String> = i.crashes.iter().map(|c| q(c)).collect();
                Ok(format!(
                    "{{\"gpu\":{},\"driver\":\"gpudrv\",\"pid\":{},\"size\":[{},{}],\"interrupts\":{},\"shows\":{},\"uploaded_bytes\":{},\"unchanged_pixels_skipped\":{},\"cursor\":\"hardware\",\"restarts\":{},\"crashes\":[{}],\"stopped\":{}}}",
                    q(&i.device),
                    i.pid,
                    i.size.0,
                    i.size.1,
                    i.interrupts,
                    i.shows,
                    i.uploaded,
                    i.unchanged_px,
                    i.restarts,
                    crashes.join(","),
                    i.stopped.as_deref().map(q).unwrap_or_else(|| String::from("null"))
                ))
            }
        },
        "gpu-crash" => {
            crate::devices::display::crash_next();
            Ok(String::from("{\"armed\":true}"))
        }
        "repo-log" | "repo-files" | "repo-show" | "repo-diff" | "repo-export" | "repo-tamper" => {
            use crate::repo;
            let a: Vec<&str> = arg.split_whitespace().collect();
            let Some(r) = a.first().copied().filter(|r| repo::valid_repo(r)) else {
                return Err(String::from("usage: give a repository name first"));
            };
            match (cmd, a.get(1), a.get(2)) {
                ("repo-log", None, _) => {
                    let b: Vec<String> = repo::branches(r).iter().map(|(n, h)| format!("{{\"branch\":{},\"head\":\"{}\"}}", q(n), repo::hex(h))).collect();
                    Ok(format!("{{\"repo\":{},\"branches\":[{}]}}", q(r), b.join(",")))
                }
                ("repo-log", Some(b), _) => {
                    let l = repo::log(r, b, 200)?;
                    let e: Vec<String> = l.iter().map(|e| format!("{{\"commit\":\"{}\",\"author\":{},\"time\":{},\"message\":{},\"files\":{}}}", repo::hex(&e.id), q(&e.author), e.time, q(&e.message), e.files)).collect();
                    Ok(format!("{{\"repo\":{},\"branch\":{},\"commits\":[{}]}}", q(r), q(b), e.join(",")))
                }
                ("repo-files", Some(w), _) => {
                    let f = repo::files(r, w)?;
                    let e: Vec<String> = f.iter().map(|(p, id)| format!("{{\"path\":{},\"blob\":\"{}\"}}", q(p), repo::hex(id))).collect();
                    Ok(format!("{{\"files\":[{}]}}", e.join(",")))
                }
                ("repo-show", Some(w), Some(p)) => {
                    let d = repo::show(r, w, p)?;
                    Ok(format!("{{\"path\":{},\"bytes\":{},\"text\":{}}}", q(p), d.len(), q(&String::from_utf8_lossy(&d[..d.len().min(8192)]))))
                }
                ("repo-diff", Some(x), Some(y)) => {
                    let d = repo::diff(r, x, y)?;
                    let e: Vec<String> = d.iter().map(|(p, k)| format!("{{\"path\":{},\"change\":\"{}\"}}", q(p), k)).collect();
                    Ok(format!("{{\"changes\":[{}]}}", e.join(",")))
                }
                ("repo-export", None, _) => {
                    let (objs, refs) = repo::export(r);
                    let o: Vec<String> = objs.iter().map(|(h, v)| format!("[\"{}\",\"{}\"]", h, crate::crypto::hex(v))).collect();
                    let b: Vec<String> = refs.iter().map(|(n, h)| format!("[{},\"{}\"]", q(n), repo::hex(h))).collect();
                    Ok(format!("{{\"objects\":[{}],\"branches\":[{}]}}", o.join(","), b.join(",")))
                }
                ("repo-tamper", Some(w), _) => Ok(format!("{{\"tampered\":\"{}\"}}", repo::tamper(r, w)?)),
                _ => Err(String::from("usage: see help")),
            }
        }
        "net" => match crate::devices::net::info() {
            None => Ok(String::from("{\"device\":null}")),
            Some(i) => {
                let ip = |a: [u8; 4]| format!("\"{}.{}.{}.{}\"", a[0], a[1], a[2], a[3]);
                let crashes: Vec<String> = i.crashes.iter().map(|c| q(c)).collect();
                Ok(format!(
                    "{{\"mode\":{},\"prefix\":{},\"saved\":{},\"device\":{},\"service\":\"netdrv\",\"pid\":{},\"mac\":{},\"address\":{},\"router\":{},\"name_server\":{},\"frames_in\":{},\"frames_out\":{},\"interrupts\":{},\"irq\":{},\"connections_opened\":{},\"bytes_sent\":{},\"bytes_received\":{},\"refused_private\":{},\"restarts\":{},\"crashes\":[{}],\"stopped\":{}}}",
                    q(i.mode),
                    i.prefix,
                    q(&crate::devices::net::settings()),
                    q(&i.device),
                    i.pid,
                    q(&i.mac),
                    ip(i.ip),
                    ip(i.gateway),
                    ip(i.dns),
                    i.frames_in,
                    i.frames_out,
                    i.interrupts,
                    i.irq,
                    i.opened,
                    i.sent,
                    i.received,
                    i.refused_private,
                    i.restarts,
                    crashes.join(","),
                    i.stopped.as_deref().map(q).unwrap_or_else(|| String::from("null"))
                ))
            }
        },
        "net-set" => match crate::devices::net::set(arg) {
            Ok(()) => Ok(format!("{{\"set\":{}}}", q(&crate::devices::net::settings()))),
            Err(e) => Err(e),
        },
        "net-fetch" => {
            let a: Vec<&str> = arg.split_whitespace().collect();
            let (Some(host), Some(port), Some(path)) = (a.first(), a.get(1).and_then(|p| p.parse::<u16>().ok()), a.get(2)) else {
                return Err(String::from("usage: net-fetch <host> <port> <path>"));
            };
            if !crate::devices::net::wait_for_address(5_000_000) {
                return Err(String::from("the network gave NOVA no address"));
            }
            let t0 = crate::time::now_us();
            let r = crate::devices::net::http_get(host, port, path, 15_000_000)?;
            let split = r.windows(4).position(|w| w == b"\r\n\r\n").map_or(r.len(), |p| p + 4);
            let head = String::from_utf8_lossy(&r[..split]);
            let status = head.lines().next().unwrap_or("").trim();
            let body = &r[split..];
            Ok(format!(
                "{{\"status\":{},\"bytes\":{},\"body\":{},\"sha512\":\"{}\",\"ms\":{}}}",
                q(status),
                body.len(),
                q(&String::from_utf8_lossy(&body[..body.len().min(4096)])),
                crate::crypto::hex(&crate::crypto::sha512(body)),
                (crate::time::now_us() - t0) / 1000
            ))
        }
        "net-crash" => {
            crate::devices::net::crash_next();
            Ok(String::from("{\"armed\":true}"))
        }
        "sound" => match crate::devices::sound::info() {
            None => Ok(String::from("{\"device\":null}")),
            Some(i) => {
                let crashes: Vec<String> = i.crashes.iter().map(|c| q(c)).collect();
                Ok(format!(
                    "{{\"device\":{},\"driver\":\"hdadrv\",\"pid\":{},\"codec\":\"{:04x}:{:04x}\",\"converter_nid\":{},\"pin_nid\":{},\"interrupts\":{},\"playing\":{},\"clips\":{},\"restarts\":{},\"crashes\":[{}],\"stopped\":{}}}",
                    q(&i.device),
                    i.pid,
                    i.codec >> 16,
                    i.codec & 0xFFFF,
                    i.path >> 8,
                    i.path & 0xFF,
                    i.interrupts,
                    i.playing,
                    i.clips,
                    i.restarts,
                    crashes.join(","),
                    i.stopped.as_deref().map(q).unwrap_or_else(|| String::from("null"))
                ))
            }
        },
        "sound-test" => {
            let a: Vec<&str> = arg.split_whitespace().collect();
            let hz: u32 = a.first().and_then(|x| x.parse().ok()).filter(|h| (20..=20_000).contains(h)).ok_or("usage: sound-test <hz 20..20000> <ms>")?;
            let ms: u32 = a.get(1).and_then(|x| x.parse().ok()).unwrap_or(1000).clamp(10, 5000);
            let pcm = crate::devices::sound::tone(hz, ms, 12_000);
            let n = crate::devices::sound::play(&pcm)?;
            Ok(format!("{{\"hz\":{},\"ms\":{},\"bytes\":{}}}", hz, ms, n))
        }
        "lx-state" => {
            let pid: u32 = arg.trim().parse().map_err(|_| String::from("usage: lx-state <pid>"))?;
            let s = crate::task::linux_state(pid).ok_or_else(|| format!("no process {}", pid))?;
            Ok(format!("{{\"state\":{}}}", q(&s)))
        }
        "threads" => Ok(format!(
            "{{\"slice_ms\":{},\"max_threads_per_program\":{},\"preemptions\":{}}}",
            crate::task::SLICE_US / 1000,
            crate::task::linux_max_threads(),
            crate::task::PREEMPTIONS.load(core::sync::atomic::Ordering::Relaxed)
        )),
        "sound-crash" => {
            crate::devices::sound::crash_next();
            Ok(String::from("{\"armed\":true}"))
        }
        "cpu" => {
            let f: Vec<String> = crate::arch::features()
                .iter()
                .map(|x| format!("{{\"name\":{},\"what\":{},\"present\":{},\"nova_uses_it_for\":{}}}", q(x.name), q(x.what), x.present, q(x.used)))
                .collect();
            Ok(format!(
                "{{\"brand\":{},\"protection_keys\":{},\"features\":[{}]}}",
                q(crate::facts().cpu_brand.trim()),
                crate::arch::PKU_ON.load(core::sync::atomic::Ordering::Relaxed),
                f.join(",")
            ))
        }
        "usb" => {
            let devs: Vec<String> = crate::devices::usb::list()
                .iter()
                .map(|d| {
                    format!(
                        "{{\"port\":{},\"name\":{},\"kind\":\"{}\",\"id\":\"{}\",\"speed\":\"{}\",\"state\":{},\"code\":{},\"held\":{},\"delivered\":{}}}",
                        d.port,
                        q(&d.name),
                        d.class,
                        d.id,
                        d.speed,
                        q(&d.state),
                        d.code.as_deref().map(q).unwrap_or_else(|| String::from("null")),
                        d.held,
                        d.delivered
                    )
                })
                .collect();
            let ev: Vec<String> = crate::devices::usb::events().iter().map(|e| q(e)).collect();
            Ok(format!(
                "{{\"gate\":{},\"devices\":[{}],\"events\":[{}]}}",
                crate::devices::usb::gate_enabled(),
                devs.join(","),
                ev.join(",")
            ))
        }
        "usb-crash" => {
            crate::devices::service::usb_crash_next();
            Ok(String::from("{\"armed\":true}"))
        }
        "blk-crash" => {
            crate::devices::service::crash_next();
            Ok(String::from("{\"armed\":true}"))
        }
        "disk-read" => {
            let a: Vec<&str> = arg.split_whitespace().collect();
            let disk: usize = a.first().and_then(|x| x.trim_start_matches("disk").parse().ok()).ok_or("usage: disk-read <disk> <lba>")?;
            let lba: u64 = a.get(1).and_then(|x| x.parse().ok()).ok_or("usage: disk-read <disk> <lba>")?;
            let b = crate::storage::read_raw(disk, lba)?;
            Ok(format!("{{\"hex\":\"{}\"}}", crate::crypto::hex(&b)))
        }
        "store-read" => {
            let (cell, key) = split(arg);
            if cell.is_empty() || key.is_empty() || !cell.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
                return Err(String::from("usage: store-read <cell> <file>"));
            }
            let v = crate::storage::get(&crate::task::linux_folder(cell), key).ok_or_else(|| String::from("no such file"))?;
            Ok(format!("{{\"bytes\":{},\"text\":{}}}", v.len(), q(&String::from_utf8_lossy(&v[..v.len().min(4096)]))))
        }
        "store-test" => {
            let ns = "selftest";
            let mut steps = Vec::new();
            let big: Vec<u8> = (0..200_000u32).map(|i| (i * 7 + 3) as u8).collect();
            let mut ok = true;
            let mut step = |name: &str, r: bool| {
                ok &= r;
                steps.push(format!("{{\"step\":{},\"ok\":{}}}", q(name), r));
            };
            step("put small", crate::storage::put(ns, "a", b"hello").is_ok());
            step("put 200 KB", crate::storage::put(ns, "big", &big).is_ok());
            step("read back", crate::storage::get(ns, "a").as_deref() == Some(&b"hello"[..]) && crate::storage::get(ns, "big").as_deref() == Some(&big[..]));
            step("overwrite", crate::storage::put(ns, "a", b"world").is_ok() && crate::storage::get(ns, "a").as_deref() == Some(&b"world"[..]));
            step("namespaces are separate", crate::storage::get("other", "a").is_none());
            step("delete", crate::storage::delete(ns, "big") == Ok(true) && crate::storage::get(ns, "big").is_none());
            step("compact keeps live data", crate::storage::compact().is_ok() && crate::storage::get(ns, "a").as_deref() == Some(&b"world"[..]));
            step("list", crate::storage::list(ns).iter().any(|(k, n)| k == "a" && *n == 5));
            Ok(format!("{{\"ok\":{},\"steps\":[{}]}}", ok, steps.join(",")))
        }
        "do" => match ui::intent_do(arg) {
            Some((action, title)) => Ok(format!("{{\"did\":{},\"title\":{}}}", q(&action), q(&title))),
            None => Err(format!("nothing to do for '{}'", arg)),
        },
        "close" => {
            let id: u32 = arg.parse().map_err(|_| String::from("usage: close <window-id>"))?;
            if ui::close(id) { Ok("{\"closed\":true}".into()) } else { Err(format!("no window {}", id)) }
        }
        "run" => {
            let (app, a) = split(arg);
            if app.is_empty() {
                return Err("usage: run <app> [arg]".into());
            }
            let n: u64 = if a.is_empty() { 0 } else { a.parse().map_err(|_| String::from("arg must be a number"))? };
            Ok(outcome_json(&crate::task::run(app, n)))
        }
        "audit" => Ok(audit_json(arg.parse().unwrap_or(40usize).min(AUDIT_MAX))),
        "cat" => {
            let data = cells::read(arg).ok_or_else(|| format!("no such file: {}", arg))?;
            let shown = &data[..data.len().min(16 * 1024)];
            Ok(format!("{{\"path\":{},\"size\":{},\"content\":{}}}", q(arg), data.len(), q(&String::from_utf8_lossy(shown))))
        }
        "notify" => {
            let text = sanitize(arg, 120);
            if text.is_empty() {
                return Err("usage: notify <text>".into());
            }
            ui::notify(&text, time::now_us() / 1000, 4000);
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
        "overflow" => {
            crate::security::overflow_stack(0);
            Err("the guard page did not fire".into())
        }
        "crash" => {
            unsafe { core::ptr::read_volatile(0xDEAD_0000 as *const u64) };
            Err("the fault did not fire".into())
        }
        "exit" => {
            let code: u8 = arg.parse().unwrap_or(0);
            unsafe { arch::outl(0xF4, code as u32) }; // isa-debug-exit: QEMU exits with (code << 1) | 1
            Err("isa-debug-exit device not present".into())
        }
        "reboot" => {
            unsafe { arch::outb(0x64, 0xFE) };
            Err("reset did not take effect".into())
        }
        _ => Err(format!("unknown command: {}", cmd)),
    }
}

fn outcome_json(o: &crate::task::Outcome) -> String {
    let (ending, detail) = match &o.ending {
        crate::task::Ending::Exited(c) => (
            "exited",
            match &o.message {
                Some(m) => format!("\"exit_code\":{},\"message\":{}", c, q(m)),
                None => format!("\"exit_code\":{}", c),
            },
        ),
        crate::task::Ending::Killed { reason, rip, addr } => {
            let m = o
                .message
                .as_deref()
                .map_or(String::new(), |m| format!(",\"message\":{}", q(m)));
            (
                "killed",
                format!(
                    "\"reason\":{},\"rip\":\"{:#x}\",\"address\":\"{:#x}\"{}",
                    q(reason),
                    rip,
                    addr,
                    m
                ),
            )
        }
        crate::task::Ending::Refused(r) => ("refused", format!("\"reason\":{}", q(r))),
    };
    let out: Vec<String> = o.output.iter().map(|s| q(s)).collect();
    let denied: Vec<String> = o.denied.iter().map(|s| q(s)).collect();
    format!(
        concat!(
            "{{\"app\":{},\"kind\":\"{}\",\"arg\":{},\"ending\":\"{}\",{},\"capabilities\":{},\"denied\":[{}],",
            "\"output\":[{}],\"syscalls\":{},\"runtime_us\":{},\"stack_top\":\"{:#x}\",\"frames_leaked\":{},\"heap_bytes\":{},\"code_bytes\":{},",
            "\"kernel_alive\":true}}"
        ),
        q(&o.app),
        o.kind,
        o.arg,
        ending,
        detail,
        q(&o.capabilities),
        denied.join(","),
        out.join(","),
        o.syscalls,
        o.runtime_us,
        o.stack_top,
        o.frames_leaked,
        o.heap_bytes,
        o.code_bytes
    )
}

/// A copy of an audit entry for in-kernel viewers (Security Center, shell).
pub struct AuditView {
    pub at_us: u64,
    pub session: u64,
    pub caps: String,
    pub command: String,
    pub outcome: &'static str,
}

pub fn audit_entries(n: usize) -> Vec<AuditView> {
    let a = AUDIT.lock();
    let from = a.len().saturating_sub(n);
    a[from..]
        .iter()
        .map(|e| AuditView {
            at_us: e.at_us,
            session: e.session,
            caps: caps_names(e.caps),
            command: e.command.clone(),
            outcome: e.outcome,
        })
        .collect()
}

pub fn audit_total() -> usize {
    AUDIT_TOTAL.load(Ordering::Relaxed) as usize
}

fn audit_json(n: usize) -> String {
    let a = AUDIT.lock();
    let from = a.len().saturating_sub(n);
    let items: Vec<String> = a[from..]
        .iter()
        .map(|e| {
            format!(
                "{{\"at_us\":{},\"session\":{},\"caps\":{},\"command\":{},\"outcome\":{}}}",
                e.at_us,
                e.session,
                q(&caps_names(e.caps)),
                q(&e.command),
                q(e.outcome)
            )
        })
        .collect();
    format!(
        "{{\"total\":{},\"entries\":[{}]}}",
        AUDIT_TOTAL.load(Ordering::Relaxed),
        items.join(",")
    )
}

pub fn agent_security_json() -> String {
    let s = SESSION.lock();
    let now = time::now_us();
    format!(
        concat!(
            "{{\"key_provisioned\":{},\"auth\":\"HMAC-SHA-512 per request, fresh nonce, monotonic sequence\",",
            "\"default\":\"deny\",\"failures_total\":{},\"lockouts\":{},\"locked_for_ms\":{},\"audit_entries\":{}}}"
        ),
        s.key.is_some(),
        s.total_failures,
        s.lockouts,
        s.locked_until_us.saturating_sub(now) / 1000,
        AUDIT_TOTAL.load(Ordering::Relaxed)
    )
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
        .map(|(n, us, d)| {
            format!(
                "{{\"stage\":{},\"at_us\":{},\"detail\":{}}}",
                q(n),
                us,
                q(d)
            )
        })
        .collect();
    format!(
        "{{\"stages\":[{}],\"kernel_ready_us\":{}}}",
        stages.join(","),
        crate::facts().ready_us
    )
}

fn irq() -> String {
    let irqs: Vec<String> = interrupts::IRQS
        .iter()
        .map(|c| format!("{}", c.load(Ordering::Relaxed)))
        .collect();
    let exc: Vec<String> = interrupts::EXCEPTIONS
        .iter()
        .enumerate()
        .filter(|(_, c)| c.load(Ordering::Relaxed) > 0)
        .map(|(v, c)| {
            format!(
                "{{\"vector\":{},\"name\":{},\"count\":{}}}",
                v,
                q(interrupts::exception_name(v as u64)),
                c.load(Ordering::Relaxed)
            )
        })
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
    cells::with_cells(|cs, rejected| {
        let items: Vec<String> = cs
            .iter()
            .map(|c| {
                let files: Vec<String> =
                    c.entries.iter().map(|e| format!("{{\"name\":{},\"size\":{}}}", q(e.name), e.data.len())).collect();
                format!(
                    "{{\"name\":{},\"path\":{},\"size\":{},\"signed\":true,\"signer\":\"{}\",\"sha512\":\"{}\",\"files\":[{}]}}",
                    q(&c.name),
                    q(&c.path),
                    c.size,
                    crate::crypto::hex(&c.signer),
                    cells::measurement_hex(c),
                    files.join(",")
                )
            })
            .collect();
        let rej: Vec<String> = rejected
            .iter()
            .map(|r| format!("{{\"name\":{},\"reason\":{}}}", q(&r.name), q(r.reason)))
            .collect();
        format!(
            "{{\"trusted_signer\":\"{}\",\"cells\":[{}],\"rejected\":[{}]}}",
            crate::crypto::hex(&cells::trusted_key_id()),
            items.join(","),
            rej.join(",")
        )
    })
}

fn security_json() -> String {
    let p = crate::security::get();
    let probes: Vec<String> = p
        .probes
        .iter()
        .map(|r| {
            format!(
                "{{\"probe\":{},\"expect_fault\":{},\"faulted\":{},\"pass\":{}}}",
                q(r.name),
                r.expect_fault,
                r.faulted,
                r.pass()
            )
        })
        .collect();
    let stacks: Vec<String> = vmm::stacks()
        .iter()
        .map(|(n, s)| {
            format!(
                "{{\"name\":{},\"guard\":{},\"bottom\":{},\"top\":{}}}",
                q(n),
                s.guard,
                s.bottom,
                s.top
            )
        })
        .collect();
    let rng = crate::random::sources();
    format!(
        concat!(
            "{{\"summary\":{},\"cpu\":{{\"nx\":{},\"write_protect\":{},\"smep\":{},\"smap\":{},\"umip\":{}}},",
            "\"memory\":{{\"wx_pages\":{},\"executable_kib\":{},\"guarded_stacks\":[{}]}},",
            "\"entropy\":{{\"rdseed\":{},\"rdrand\":{},\"jitter_samples\":{},\"hardware\":{}}},",
            "\"cells\":{{\"verified\":{},\"rejected\":{},\"tamper_cases_rejected\":{}}},",
            "\"dma\":{{\"iommu\":{},\"blocked_attempts\":{}}},",
            "\"agent_port\":{},\"probes_passed\":{},\"probes_total\":{},\"probes\":[{}]}}"
        ),
        q(&p.summary()),
        p.nx,
        p.write_protect,
        p.smep,
        p.smap,
        p.umip,
        p.wx_pages,
        p.executable_kib,
        stacks.join(","),
        rng.rdseed,
        rng.rdrand,
        rng.jitter_samples,
        rng.hardware,
        p.cells_verified,
        p.cells_rejected,
        p.tamper_cases_rejected,
        crate::devices::iommu_on(),
        crate::devices::iommu::status().fault_count,
        agent_security_json(),
        p.probes_passed(),
        p.probes.len(),
        probes.join(",")
    )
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
    run("crypto", crate::crypto::self_test());
    run("random", crate::random::self_test());
    run("cell-signatures", cells::self_test(true).map(|_| ()));
    run("elf-loader", crate::task::loader_self_test().map(|_| ()));
    run("ui-protocol", crate::ui_proto::self_test());
    run("intent", crate::intent::self_test().map(|_| ()));
    let probes = crate::security::run_probes();
    run(
        "protection-probes",
        if probes.iter().all(|p| p.pass()) {
            Ok(())
        } else {
            Err("a protection probe failed")
        },
    );
    let all = results.iter().all(|r| r.contains("\"pass\":true"));
    format!("{{\"pass\":{},\"results\":[{}]}}", all, results.join(","))
}
