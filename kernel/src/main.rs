//! NOVA kernel entry and Milestone 1 bring-up sequence.

#![no_std]
#![no_main]

extern crate alloc;

mod agent;
mod arch;
mod cells;
mod crypto;
mod devices;
mod fwcfg;
mod gdt;
#[allow(dead_code)] // drawing API surface, used incrementally
mod gfx;
mod intent;
mod interrupts;
mod keyboard;
#[allow(dead_code)] // full protocol definitions, not all used yet
mod limine;
mod log;
mod mouse;
mod shell;
mod storage;
mod memory;
mod probe;
mod random;
mod repo;
mod security;
mod serial;
mod sync;
mod task;
mod time;
mod timer;
mod tty;
mod ui;
mod ui_proto;
mod view;
mod web;
mod weburl;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::Ordering;

use memory::{heap, pmm, vmm};
use sync::{FixedStr, SpinLock};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const HEAP_BYTES: u64 = 32 * 1024 * 1024;
const KERNEL_STACK_PAGES: u64 = 16; // 64 KiB

#[global_allocator]
static ALLOCATOR: heap::KernelHeap = heap::KernelHeap;

// ---- boot trace (works before the heap exists) ----------------------------------

const MAX_STAGES: usize = 32;
type Detail = FixedStr<96>;

static TRACE: SpinLock<[Option<(&'static str, u64, Detail)>; MAX_STAGES]> = SpinLock::new([const { None }; MAX_STAGES]);

fn stage(name: &'static str, detail: core::fmt::Arguments) {
    let at = time::now_us();
    let mut d = Detail::new();
    let _ = d.write_fmt(detail);
    klog!("stage {:<10} {}", name, d.as_str());
    let mut t = TRACE.lock();
    if let Some(slot) = t.iter_mut().find(|s| s.is_none()) {
        *slot = Some((name, at, d));
    }
}

macro_rules! stage {
    ($name:expr, $($arg:tt)*) => { stage($name, format_args!($($arg)*)) };
}

pub fn trace_snapshot() -> Vec<(String, u64, String)> {
    TRACE.lock().iter().flatten().map(|(n, at, d)| (String::from(*n), *at, String::from(d.as_str()))).collect()
}

// ---- facts discovered during boot, served by the agent port ----------------------

#[derive(Clone, Default)]
pub struct Facts {
    pub bootloader: String,
    pub cpu_vendor: String,
    pub cpu_brand: String,
    pub nx: bool,
    pub smep: bool,
    pub smap: bool,
    pub rdrand: bool,
    pub x2apic: bool,
    pub invariant_tsc: bool,
    pub hypervisor: bool,
    pub ready_us: u64,
    pub boot_unix_time: i64,
}

static FACTS: SpinLock<Option<Facts>> = SpinLock::new(None);

pub fn facts() -> Facts {
    FACTS.lock().clone().unwrap_or_default()
}

// ---- entry ------------------------------------------------------------------------

#[no_mangle]
extern "C" fn kmain() -> ! {
    time::mark_kernel_entry();
    let com1 = serial::COM1.init();
    let com2 = serial::COM2.init();
    let mhz = time::calibrate();
    klog!("NOVA {} — kernel entry", VERSION);

    if !limine::BASE_REVISION.supported() {
        panic!("bootloader does not support Limine base revision 3");
    }
    stage!("serial", "COM1 log {}  ·  COM2 agent {}", if com1 { "on" } else { "absent" }, if com2 { "on" } else { "absent" });
    stage!("timebase", "TSC calibrated against PIT: {} MHz", mhz);

    // CPU: identity, protections, descriptor tables, a live trap round-trip.
    let cpu = arch::init();
    gdt::init();
    interrupts::init_idt();
    trap_self_test().unwrap_or_else(|e| panic!("trap self-test: {}", e));
    // Memory protection keys (the WebAssembly sandbox uses them); `opt/nova/pku=off` is the
    // negative control.
    let mut pk = [0u8; 8];
    let pku_off = fwcfg::read_file("opt/nova/pku", &mut pk).is_some_and(|n| &pk[..n] == b"off");
    let pku = !pku_off && arch::enable_pku(&cpu);
    stage!(
        "cpu",
        "GDT+TSS · IDT 64 vectors · int3 round-trip · NX {} WP on · protection keys {}",
        if cpu.nx { "on" } else { "off" },
        if pku { "on" } else if pku_off { "OFF (negative control)" } else { "not available" }
    );

    // Interrupts: PIC remapped, 1 kHz tick, prove the timer actually fires.
    let mouse_ok = mouse::init();
    interrupts::init_pic();
    interrupts::init_pit();
    arch::sti();
    let deadline = time::now_us() + 200_000;
    while interrupts::ticks() < 5 && time::now_us() < deadline {
        arch::sti_hlt();
    }
    if interrupts::ticks() < 5 {
        panic!("timer interrupt never arrived");
    }
    stage!(
        "irq",
        "8259 PIC remapped · PIT {} Hz · timer verified · mouse {}",
        interrupts::TIMER_HZ,
        if mouse_ok { "on" } else { "absent" }
    );

    // Memory: frames, then NOVA's own hardened address space.
    let hhdm = limine::HHDM.response().expect("no HHDM response").offset;
    memory::set_hhdm(hhdm);
    let map = limine::MEMMAP.response().expect("no memory map");
    pmm::init(map).unwrap_or_else(|e| panic!("pmm: {}", e));
    let ps = pmm::stats();
    stage!("frames", "{} MiB usable in {} regions · bitmap allocator", ps.usable_bytes >> 20, ps.regions);

    let ks = vmm::build_kernel_space(map, cpu.pat).unwrap_or_else(|e| panic!("kernel address space: {}", e));
    klog!(
        "paging: text {} pages RX, rodata {} R, data {} RW, direct map {} MiB, framebuffer {} KiB WC, {} table frames",
        ks.text_pages, ks.rodata_pages, ks.data_pages, ks.direct_map_bytes >> 20, ks.framebuffer_bytes >> 10, ks.table_frames
    );
    vmm::self_test().unwrap_or_else(|e| panic!("paging self-test: {}", e));
    let kstack = vmm::alloc_stack("kernel", KERNEL_STACK_PAGES).expect("kernel stack");
    let dfstack = vmm::alloc_stack("double-fault", 4).expect("double-fault stack");
    gdt::set_ist(1, dfstack.top);
    // NMI and machine-check can strike between SYSCALL and the stack switch, when RSP
    // still points at user memory; give them their own known-good stack.
    let nmistack = vmm::alloc_stack("nmi/mce", 4).expect("nmi stack");
    gdt::set_ist(2, nmistack.top);
    interrupts::set_ist(2, 2);
    interrupts::set_ist(18, 2);
    *CPU.lock() = Some(cpu);
    // Leave the bootloader's stack for good; everything from here runs on a stack
    // with an unmapped guard page beneath it.
    unsafe { switch_stack(kstack.top, kmain_hardened) }
}

/// Jump to `f` on a new stack. Never returns.
unsafe fn switch_stack(top: u64, f: extern "C" fn() -> !) -> ! {
    core::arch::asm!("mov rsp, {0}", "xor ebp, ebp", "call {1}", in(reg) top, in(reg) f, options(noreturn));
}

static CPU: SpinLock<Option<arch::CpuInfo>> = SpinLock::new(None);

extern "C" fn kmain_hardened() -> ! {
    let cpu = CPU.lock().expect("cpu info");
    let audit = vmm::wx_audit();
    if audit.writable_executable != 0 {
        panic!("W^X violated: {} writable+executable kernel pages", audit.writable_executable);
    }
    stage!(
        "paging",
        "own tables · 0 writable+exec pages · {} KiB exec · stack guards",
        audit.executable_bytes >> 10
    );

    let heap_phys = pmm::alloc(HEAP_BYTES / memory::PAGE).expect("no contiguous memory for the heap");
    heap::init(memory::phys_to_virt(heap_phys) as usize, HEAP_BYTES as usize);
    heap::self_test().unwrap_or_else(|e| panic!("heap self-test: {}", e));
    stage!("heap", "{} MiB · first-fit, coalescing · self-test passed", HEAP_BYTES >> 20);

    // Cryptography and randomness, each checked against known answers.
    crypto::self_test().unwrap_or_else(|e| panic!("crypto self-test: {}", e));
    let mut facts_seed = [0u8; 32];
    facts_seed[..8].copy_from_slice(&limine::DATE_AT_BOOT.response().map(|d| d.timestamp).unwrap_or(0).to_le_bytes());
    facts_seed[8..16].copy_from_slice(&pmm::stats().free_bytes.to_le_bytes());
    facts_seed[16..24].copy_from_slice(&arch::rdtsc().to_le_bytes());
    let rng = random::init(&cpu, &facts_seed);
    random::self_test().unwrap_or_else(|e| panic!("random self-test: {}", e));
    let sources = match (rng.rdseed, rng.rdrand) {
        (true, true) => "RDSEED+RDRAND+jitter",
        (false, true) => "RDRAND+jitter",
        (true, false) => "RDSEED+jitter",
        (false, false) => "jitter only (WEAK)",
    };
    stage!("crypto", "SHA-512/HMAC known answers · DRBG seeded: {}", sources);

    // RAM cells: verify every signature before trusting a single byte.
    if let Some(mods) = limine::MODULES.response() {
        for m in mods.modules() {
            match cells::load(m.string(), m.path(), m.bytes()) {
                Ok(()) => klog!("cell '{}' verified: signer {}", m.string(), crypto::hex(&cells::trusted_key_id())),
                Err(e) => klog!("SECURITY: cell '{}' REJECTED: {}", m.string(), e),
            }
        }
    }
    let tamper = cells::self_test(false).unwrap_or_else(|e| panic!("cell signature self-test: {}", e));
    let (cell_count, cell_files, rejected) = cells::count();
    stage!("cells", "{} signed cell(s), {} files · {} rejected · {} tamper cases refused", cell_count, cell_files, rejected, tamper);

    // Supervisor protections, then attack ourselves to prove everything holds.
    let (smep, smap, umip) = arch::enable_supervisor_protections(&cpu);
    let mut probes = security::run_probes();
    task::init().unwrap_or_else(|e| panic!("user-mode gate: {}", e));
    for (name, expect_fault, faulted) in task::supervisor_probes().unwrap_or_else(|e| panic!("user probes: {}", e)) {
        probes.push(security::ProbeResult { name, expect_fault, faulted });
    }
    let posture = security::Posture {
        nx: cpu.nx,
        write_protect: arch::read_cr0() & (1 << 16) != 0,
        smep,
        smap,
        umip,
        wx_pages: audit.writable_executable,
        executable_kib: audit.executable_bytes >> 10,
        entropy_hardware: rng.hardware,
        cells_verified: cell_count,
        cells_rejected: rejected,
        tamper_cases_rejected: tamper,
        probes,
    };
    for p in posture.probes.iter().filter(|p| !p.pass()) {
        klog!("SECURITY: probe FAILED: {} (expected fault: {}, faulted: {})", p.name, p.expect_fault, p.faulted);
    }
    stage!(
        "hardening",
        "SMEP {} · SMAP {} · UMIP {} · {}/{} protection probes held",
        onoff(smep),
        onoff(smap),
        onoff(umip),
        posture.probes_passed(),
        posture.probes.len()
    );
    let security_summary = posture.summary();
    security::set(posture);

    // User mode: prove the boundary by running the hello app at every boot.
    task::loader_self_test().unwrap_or_else(|e| panic!("ELF loader self-test: {}", e));
    ui_proto::self_test().unwrap_or_else(|e| panic!("UI protocol self-test: {}", e));
    let t_intent = time::now_us();
    let intent_cases = intent::self_test().unwrap_or_else(|e| panic!("intent self-test: {}", e));
    stage!("intent", "intent bar · {} known answers and hostile inputs in {} us", intent_cases, time::now_us() - t_intent);
    // Devices before storage: DMA is default-deny before any driver touches a device.
    let t_dev = time::now_us();
    let dev_summary = devices::init();
    stage!("devices", "{} · {} us", dev_summary, time::now_us() - t_dev);
    let t_storage = time::now_us();
    let storage_summary = storage::init();
    stage!("storage", "{} · {} us", storage_summary, time::now_us() - t_storage);
    repo::init();
    stage!(
        "repository",
        "git-compatible (sha256 objects), append-only branches · self-test {}{}",
        if repo::self_test().is_ok() { "passed" } else { "FAILED" },
        if repo::VERIFY_OFF.load(core::sync::atomic::Ordering::Relaxed) { " · object checks OFF (negative control)" } else { "" }
    );
    task::init_terminal();
    stage!(
        "terminal",
        "terminal emulator {} · line discipline {}{}",
        match ui::vt::self_test() {
            Ok(n) => alloc::format!("{} checks passed", n),
            Err(e) => alloc::format!("FAILED: {}", e),
        },
        match tty::self_test() {
            Ok(n) => alloc::format!("{} checks passed", n),
            Err(e) => alloc::format!("FAILED: {}", e),
        },
        if task::terminal_turns_off() { " · turns OFF (negative control)" } else { "" }
    );
    let t_usb = time::now_us();
    let usb_summary = devices::start_usb();
    stage!("usb", "{} · {} ms", usb_summary, (time::now_us() - t_usb) / 1000);
    let t_gpu = time::now_us();
    let gpu_summary = devices::display::start();
    stage!("gpu", "{} · {} ms", gpu_summary, (time::now_us() - t_gpu) / 1000);
    let t_snd = time::now_us();
    let snd_summary = devices::sound::start();
    stage!("sound", "{} · {} ms", snd_summary, (time::now_us() - t_snd) / 1000);
    let t_net = time::now_us();
    let net_summary = devices::net::start();
    stage!("network", "{} · {} ms", net_summary, (time::now_us() - t_net) / 1000);
    let web_summary = web::init();
    stage!("web", "Darwood (ADR-0028): fetcher {} · {}", web::fetcher(), web_summary);
    if storage::available() {
        let t_apps = time::now_us();
        let n = task::restore_local_apps();
        stage!("local-apps", "{} Lumen app(s) rebuilt from saved source in {} ms", n, (time::now_us() - t_apps) / 1000);
    }
    let hello = task::run("hello", 0);
    match &hello.ending {
        task::Ending::Exited(0) if hello.frames_leaked == 0 => stage!(
            "user",
            "ring 3 · syscall gate · hello exited 0 in {} us · 0 leaks",
            hello.runtime_us
        ),
        _ => stage!("user", "WARNING: hello app did not complete cleanly"),
    }

    // Agent port: take the per-boot key from the host, or stay locked.
    let provisioned = agent::provision();
    stage!(
        "agent",
        "{}",
        if provisioned { "key provisioned via fw_cfg · HMAC-SHA-512 requests · default deny" } else { "no key provisioned: control plane locked" }
    );

    let bootloader = limine::BOOTLOADER_INFO
        .response()
        .map(|b| alloc::format!("{} {}", b.name(), b.version()))
        .unwrap_or_else(|| String::from("unknown"));
    *FACTS.lock() = Some(Facts {
        bootloader: bootloader.clone(),
        cpu_vendor: String::from(cpu.vendor_str()),
        cpu_brand: String::from(cpu.brand_str()),
        nx: cpu.nx,
        smep: cpu.smep,
        smap: cpu.smap,
        rdrand: cpu.rdrand,
        x2apic: cpu.x2apic,
        invariant_tsc: cpu.invariant_tsc,
        hypervisor: cpu.hypervisor,
        ready_us: 0,
        boot_unix_time: limine::DATE_AT_BOOT.response().map(|d| d.timestamp).unwrap_or(0),
    });

    // Display.
    let display = limine::FRAMEBUFFER.response().and_then(|r| r.first()).and_then(gfx::Display::from_limine);
    if let Some(d) = display {
        PANIC_DISPLAY.lock().replace(d);
        stage!("display", "{} x {} · 32 bpp linear framebuffer", d.w, d.h);
        let stages = trace_snapshot()
            .into_iter()
            .map(|(name, at_us, detail)| ui::StageLine { name, at_us, detail })
            .collect();
        let ps = pmm::stats();
        let mut panel = Vec::new();
        let brand = cpu.brand_str();
        panel.push((String::from("CPU"), String::from(if brand.is_empty() { cpu.vendor_str() } else { brand })));
        panel.push((String::from("MEMORY"), alloc::format!("{} MiB · {} MiB free", ps.usable_bytes >> 20, ps.free_bytes >> 20)));
        panel.push((String::from("DISPLAY"), alloc::format!("{} × {}", d.w, d.h)));
        panel.push((String::from("BOOT"), alloc::format!("{} · UEFI", bootloader)));
        panel.push((String::from("STORAGE"), String::from("none required · running from RAM")));
        panel.push((String::from("SECURITY"), security_summary));
        ui::init(d, ui::Info { version: VERSION, stages, panel });
    } else {
        stage!("display", "no usable framebuffer: headless");
    }

    let ready = time::now_us();
    if let Some(f) = FACTS.lock().as_mut() {
        f.ready_us = ready;
    }
    ui::set_ready(ready);
    klog!("NOVA: kernel ready in {}.{:03} ms", ready / 1000, ready % 1000);

    // From here on, wake only when needed.
    serial::COM2.enable_rx_interrupt();
    let mode = timer::go_tickless();
    klog!("timer: {} (APIC timer {} kHz)", mode, timer::apic_khz());

    let agent = agent::Port::new();
    agent.announce();
    idle_loop(agent)
}

/// Everything after boot is event-driven: sleep until an interrupt, handle what is
/// pending, sleep again. No busy polling burns the CPU.
pub static WAKEUPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Everything after boot is event-driven. Each pass handles pending input, agent
/// requests and desktop work, then programs the timer for the next moment anything
/// is due and halts. No fixed tick: an idle NOVA wakes about once a minute.
fn idle_loop(mut agent: agent::Port) -> ! {
    let mut kbd = keyboard::Keyboard::new();
    let mut mouse = mouse::Decoder::new();
    loop {
        let now_ms = time::now_us() / 1000;
        while let Some(sc) = interrupts::pop_scancode() {
            if let Some(ev) = kbd.feed(sc) {
                ui::key(ev);
            }
        }
        // Coalesce mouse motion: one desktop update per batch of packets.
        let mut acc: Option<mouse::Packet> = None;
        while let Some(b) = interrupts::MOUSE.pop() {
            if let Some(p) = mouse.feed(b) {
                match acc.as_mut() {
                    Some(a) if a.left == p.left && a.right == p.right => {
                        a.dx += p.dx;
                        a.dy += p.dy;
                    }
                    _ => {
                        if let Some(prev) = acc.take() {
                            ui::mouse(prev);
                        }
                        acc = Some(p);
                    }
                }
            }
        }
        if let Some(p) = acc {
            ui::mouse(p);
        }
        // USB: wake the driver if its controller interrupted; deliver what it reported.
        for i in devices::service::pump() {
            match i {
                devices::usb::Input::Key(ev) => ui::key(ev),
                devices::usb::Input::Mouse(p) => ui::mouse(p),
            }
        }
        agent.poll();
        ui::tick(now_ms);
        // The GPU shows what changed this pass (and moves its hardware cursor).
        devices::display::flush();
        devices::sound::pump();
        devices::net::pump();
        ui::set_agent(agent::active().map(agent::caps_names));

        // Sleep until the next deadline, unless input slipped in meanwhile.
        arch::cli();
        if interrupts::KEYBOARD.has_data() || interrupts::MOUSE.has_data() || serial::COM2.has_data() || devices::service::pending() || devices::display::pending() || devices::sound::pending() || devices::net::pending() {
            arch::sti();
            continue;
        }
        if timer::tickless() {
            let now_ms = time::now_us() / 1000;
            let mut wake = ui::next_wake_ms(now_ms);
            if let Some(until) = agent::active_until_ms() {
                wake = wake.min(until);
            }
            if let Some(t) = devices::net::next_poll_ms() {
                wake = wake.min(t);
            }
            timer::arm_at_us(wake * 1000);
        }
        let t0 = arch::rdtsc();
        arch::sti_hlt();
        time::add_idle(arch::rdtsc().wrapping_sub(t0));
        WAKEUPS.fetch_add(1, Ordering::Relaxed);
    }
}

fn onoff(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

/// Raise a breakpoint and confirm the IDT delivered it and returned.
pub fn trap_self_test() -> Result<(), &'static str> {
    let before = interrupts::EXCEPTIONS[3].load(Ordering::Relaxed);
    unsafe { core::arch::asm!("int3") };
    if interrupts::EXCEPTIONS[3].load(Ordering::Relaxed) == before + 1 {
        Ok(())
    } else {
        Err("breakpoint was not delivered")
    }
}

// ---- failure paths ------------------------------------------------------------------

static PANIC_DISPLAY: SpinLock<Option<gfx::Display>> = SpinLock::new(None);

fn stop_screen(title: &str, detail: &str) {
    let d = PANIC_DISPLAY.try_lock().and_then(|g| *g);
    if let Some(d) = d {
        let bg = gfx::rgb(120, 16, 40);
        let band = gfx::Rect::new(0, 0, d.w, 132);
        d.fill_direct(band, bg);
        d.text_direct(&gfx::UI, 32, 44, "NOVA stopped", gfx::rgb(255, 255, 255), bg);
        d.text_direct(&gfx::MONO, 32, 78, title, gfx::rgb(255, 214, 224), bg);
        d.text_direct(&gfx::MONO, 32, 104, detail, gfx::rgb(255, 180, 200), bg);
    }
}

pub fn fatal_exception(f: &interrupts::TrapFrame) -> ! {
    let cr2 = arch::read_cr2();
    let overflow = if f.vector == 8 || f.vector == 14 { vmm::guard_hit(cr2).or_else(|| vmm::guard_hit(f.rsp)) } else { None };
    let name = match overflow {
        Some(_) => "kernel stack overflow (guard page hit)",
        None => interrupts::exception_name(f.vector),
    };
    log::emergency(format_args!(
        "\nNOVA FATAL: {} (vector {}, error {:#x})\n  rip={:#018x} rsp={:#018x} cr2={:#018x}\n  rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x}",
        name, f.vector, f.error, f.rip, f.rsp, cr2, f.rax, f.rbx, f.rcx, f.rdx
    ));
    let mut title: FixedStr<128> = FixedStr::new();
    let _ = write!(title, "CPU exception: {} (vector {}, error {:#x})", name, f.vector, f.error);
    let mut detail: FixedStr<128> = FixedStr::new();
    let _ = write!(detail, "rip {:#x}   rsp {:#x}   cr2 {:#x}", f.rip, f.rsp, cr2);
    stop_screen(title.as_str(), detail.as_str());
    arch::halt_forever()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    arch::cli();
    log::emergency(format_args!("\nNOVA PANIC: {}", info));
    let mut msg: FixedStr<128> = FixedStr::new();
    let _ = write!(msg, "{}", info.message());
    let mut loc: FixedStr<128> = FixedStr::new();
    if let Some(l) = info.location() {
        let _ = write!(loc, "at {}:{}", l.file(), l.line());
    }
    stop_screen(msg.as_str(), loc.as_str());
    arch::halt_forever()
}
