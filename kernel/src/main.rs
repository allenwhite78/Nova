//! NOVA kernel entry and Milestone 1 bring-up sequence.

#![no_std]
#![no_main]

extern crate alloc;

mod agent;
mod arch;
mod cells;
mod gdt;
#[allow(dead_code)] // drawing API surface, used incrementally
mod gfx;
mod interrupts;
mod keyboard;
#[allow(dead_code)] // full protocol definitions, not all used yet
mod limine;
mod log;
mod memory;
mod serial;
mod sync;
mod time;
mod ui;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::Ordering;

use memory::{heap, pmm, vmm};
use sync::{FixedStr, SpinLock};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const HEAP_BYTES: u64 = 32 * 1024 * 1024;

#[global_allocator]
static ALLOCATOR: heap::KernelHeap = heap::KernelHeap;

// ---- boot trace (works before the heap exists) ----------------------------------

const MAX_STAGES: usize = 16;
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
    stage!("cpu", "GDT+TSS · IDT 48 vectors · int3 round-trip · NX {} WP on", if cpu.nx { "on" } else { "off" });

    // Interrupts: PIC remapped, 1 kHz tick, prove the timer actually fires.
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
    stage!("irq", "8259 PIC remapped · PIT {} Hz · timer verified", interrupts::TIMER_HZ);

    // Memory: frames, paging, heap.
    let hhdm = limine::HHDM.response().expect("no HHDM response").offset;
    memory::set_hhdm(hhdm);
    let map = limine::MEMMAP.response().expect("no memory map");
    pmm::init(map).unwrap_or_else(|e| panic!("pmm: {}", e));
    let ps = pmm::stats();
    stage!("frames", "{} MiB usable in {} regions · bitmap allocator", ps.usable_bytes >> 20, ps.regions);

    vmm::self_test().unwrap_or_else(|e| panic!("paging self-test: {}", e));
    stage!("paging", "4-level walker · map/unmap self-test passed");

    let heap_phys = pmm::alloc(HEAP_BYTES / memory::PAGE).expect("no contiguous memory for the heap");
    heap::init(memory::phys_to_virt(heap_phys) as usize, HEAP_BYTES as usize);
    heap::self_test().unwrap_or_else(|e| panic!("heap self-test: {}", e));
    stage!("heap", "{} MiB · first-fit, coalescing · self-test passed", HEAP_BYTES >> 20);

    // RAM cells: the software the bootloader placed in memory beside the kernel.
    let mut cell_files = 0;
    let mut cell_count = 0;
    if let Some(mods) = limine::MODULES.response() {
        for m in mods.modules() {
            match cells::parse(m.string(), m.path(), m.bytes()) {
                Ok(c) => {
                    klog!("cell '{}' {} bytes, {} files, fnv1a {:016x}", c.name, c.size, c.entries.len(), c.checksum);
                    cell_files += c.entries.len();
                    cell_count += 1;
                    cells::register(c);
                }
                Err(e) => klog!("cell '{}' rejected: {}", m.string(), e),
            }
        }
    }
    stage!("cells", "{} cell(s) · {} files · checksums verified", cell_count, cell_files);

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

    let agent = agent::Port::new();
    agent.announce();
    idle_loop(agent)
}

/// Everything after boot is event-driven: sleep until an interrupt, handle what is
/// pending, sleep again. No busy polling burns the CPU.
fn idle_loop(mut agent: agent::Port) -> ! {
    let mut kbd = keyboard::Keyboard::new();
    loop {
        arch::sti_hlt();
        let now_ms = time::now_us() / 1000;
        while let Some(sc) = interrupts::pop_scancode() {
            if let Some(key) = kbd.feed(sc) {
                let mut msg: FixedStr<64> = FixedStr::new();
                match key {
                    keyboard::Key::Named("Tab") => {
                        let next = if ui::mode() == Some(ui::Mode::Dark) { ui::Mode::Light } else { ui::Mode::Dark };
                        ui::set_mode(next);
                        let _ = write!(msg, "Theme: {}", if next == ui::Mode::Dark { "dark" } else { "light" });
                    }
                    keyboard::Key::Named(n) => {
                        let _ = write!(msg, "Keyboard  ·  {}", n);
                    }
                    keyboard::Key::Char(c) => {
                        let _ = write!(msg, "Keyboard  ·  '{}'", c);
                    }
                }
                klog!("input: {}", msg.as_str());
                ui::notify(msg.as_str(), now_ms, 2500);
            }
        }
        agent.poll();
        ui::tick(now_ms);
    }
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
    let name = interrupts::exception_name(f.vector);
    let cr2 = arch::read_cr2();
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
