//! User-mode processes: NOVA's isolation boundary.
//!
//! An app is an ELF executable inside a **signed** cell. Running it means:
//!   1. parse the ELF defensively (it was signature-checked when the cell loaded),
//!   2. build a fresh address space: segments with exactly their declared rights
//!      (W^X: a writable+executable segment is refused), a stack at a randomised
//!      address over an unmapped guard page, the kernel half present but
//!      supervisor-only,
//!   3. drop to ring 3 with a CPU-time budget,
//!   4. serve its system calls, granting only the capabilities in its signed
//!      manifest and validating every pointer it passes,
//!   5. when it waits for an event: save its full CPU state (registers and SIMD)
//!      and return to the desktop; resume it when an event arrives,
//!   6. on exit, fault or timeout: tear the address space down and free every
//!      frame. A misbehaving app ends; NOVA does not.
//!
//! Scheduling model: event-driven and run-to-completion per event (no preemptive
//! time slicing yet). Each activation has a watchdog budget, so one app can
//! never hold the CPU.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::arch::global_asm;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::arch;
use crate::interrupts::TrapFrame;
use crate::memory::vmm::{self, Space, NO_EXECUTE, USER, WRITABLE};
use crate::memory::{phys_to_virt, pmm, PAGE};
use crate::sync::SpinLock;
use crate::ui_proto;
use crate::{cells, random, time};

#[path = "linux.rs"]
mod linux;

pub const USER_TOP: u64 = 0x0000_8000_0000_0000;
const MSR_FS_BASE: u32 = 0xC000_0100;
const LOAD_MIN: u64 = 0x40_0000;
const LOAD_MAX: u64 = 0x0000_6000_0000_0000;
const STACK_PAGES: u64 = 16;
const STACK_REGION: u64 = 0x0000_7000_0000_0000; // stack top is randomised within 1 GiB above this
const MAX_SEGMENTS: usize = 16;
const MAX_IMAGE_BYTES: u64 = 16 << 20;
/// Linux programs can be much larger (Node.js is ~110 MB of code and constants).
const MAX_LINUX_IMAGE_BYTES: u64 = 512 << 20; // Claude Code is 354 MiB in memory (ADR-0025)
/// Linux programs may start lower (linkers like lld put them at 2 MiB); the first 64 KiB stay
/// unmapped, as on Linux.
const LINUX_LOAD_MIN: u64 = 0x1_0000;
pub const BUDGET_US: u64 = 2_000_000;
/// The most CPU time a manifest may ask for per run (`cpu_ms`): big runtimes like Node.js
/// start slowly in the bytecode interpreter.
const MAX_BUDGET_MS: u64 = 60_000;
const MAX_LOG_BYTES: u64 = 512;
const MAX_OUTPUT_LINES: usize = 64;
const MAX_PROCESSES: usize = 16;
/// Memory an app can request with SYS_MAP (beyond its image and stack).
const HEAP_QUOTA: u64 = 64 << 20;
const HEAP_REGION: u64 = 0x0000_6000_0000_0000; // above every ELF segment, below the stack
/// Where an app may map memory at addresses it chooses, so it can grow a block in place.
const GROW_REGION: (u64, u64) = (0x0000_6400_0000_0000, 0x0000_6800_0000_0000);
/// Where the WebAssembly runtime writes compiled code before sealing it (ADR-0014).
const CODE_REGION: (u64, u64) = (0x0000_6C00_0000_0000, 0x0000_6C40_0000_0000);
const MODULE_REGION: u64 = 0x0000_6800_0000_0000; // a Wasm cell's module, read-only
/// A driver's view of its device's registers, and its DMA buffers.
const DEVICE_REGION: (u64, u64) = (0x0000_7000_0000_0000, 0x0000_7001_0000_0000);
const DMA_REGION: u64 = 0x0000_7100_0000_0000;
const MAX_DMA_PAGES: u64 = 2048; // 8 MiB: a display driver holds a full-screen surface
const MAX_WASM_BYTES: usize = 8 << 20;
const DEFAULT_FUEL: u64 = 200_000_000;
const MAX_EXIT_MESSAGE: u64 = 160;
/// Header the kernel puts in front of a Wasm module (read by apps/src/bin/wasm/main.rs).
const WASM_HEADER: usize = 80;

// ---- capabilities an app manifest may request ----------------------------------------

const CAP_LOG: u16 = 1;
const CAP_CLOCK: u16 = 2;
const CAP_RANDOM: u16 = 4;
const CAP_NOTIFY: u16 = 8;
const CAP_WINDOW: u16 = 16;
/// Return a result to whoever ran the program (SYS_EMIT). The Lumen compiler has this and
/// nothing else.
const CAP_EMIT: u16 = 32;
/// Keep data in the NOVA store, in the app's own namespace only.
const CAP_STORE: u16 = 64;
/// Read (never write) the one partition the kernel grants for a run (SYS_VOLUME_READ). The
/// manifest only makes a program *eligible*: without a grant from the kernel it reads nothing.
const CAP_VOLUME: u16 = 128;
/// Drive the one device the kernel grants for a run (SYS_DEV_MAP, SYS_DEV_DMA). Like
/// `volume`, the manifest only makes a program eligible; the grant comes from the kernel.
const CAP_DEVICE: u16 = 256;
/// Play sound (SYS_SOUND). Recording will be a separate capability.
const CAP_SOUND: u16 = 512;
/// Linux programs: start child processes (fork) and run the cell's own signed programs in
/// them (execve). ADR-0022.
const CAP_PROCESSES: u16 = 1024;

const CAP_NAMES: [(u16, &str); 11] = [
    (CAP_LOG, "log"),
    (CAP_CLOCK, "clock"),
    (CAP_RANDOM, "random"),
    (CAP_NOTIFY, "notify"),
    (CAP_WINDOW, "window"),
    (CAP_EMIT, "emit"),
    (CAP_STORE, "store"),
    (CAP_VOLUME, "volume"),
    (CAP_DEVICE, "device"),
    (CAP_SOUND, "sound"),
    (CAP_PROCESSES, "processes"),
];
/// Capabilities an app written on this machine may hold (never `emit`).
const LOCAL_CAPS: u16 = CAP_LOG | CAP_CLOCK | CAP_RANDOM | CAP_NOTIFY | CAP_WINDOW | CAP_STORE;
const MAX_EMIT: usize = 1 << 20;
const MAX_LOCAL_APPS: usize = 8;

/// An app written and compiled on this machine (Lumen Studio). It is not signed, so it is
/// marked LOCAL on screen, and it gets exactly the capabilities its source declares.
#[derive(Clone)]
pub struct LocalApp {
    pub name: String, // "local-<n>"
    pub title: String,
    pub caps: u16,
    pub wasm: Vec<u8>,
}

static LOCAL_APPS: SpinLock<Vec<LocalApp>> = SpinLock::new(Vec::new());
static LOCAL_SEQ: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

/// Register a freshly compiled local app; returns its name. The oldest is dropped past the limit.
pub fn register_local(title: &str, caps: &str, wasm: Vec<u8>) -> String {
    let name = alloc::format!("local-{}", LOCAL_SEQ.fetch_add(1, Ordering::Relaxed));
    let mut bits = 0u16;
    for c in caps.split(',') {
        bits |= CAP_NAMES
            .iter()
            .find(|(_, n)| *n == c.trim())
            .map(|(b, _)| *b)
            .unwrap_or(0);
    }
    let title: String = title.chars().filter(|c| !c.is_control()).take(40).collect();
    let mut list = LOCAL_APPS.lock();
    list.retain(|a| a.title != title);
    if list.len() >= MAX_LOCAL_APPS {
        list.remove(0);
    }
    list.push(LocalApp {
        name: name.clone(),
        title,
        caps: bits & LOCAL_CAPS,
        wasm,
    });
    name
}

fn local_app(name: &str) -> Option<LocalApp> {
    if !name.starts_with("local-") {
        return None;
    }
    LOCAL_APPS.lock().iter().find(|a| a.name == name).cloned()
}

pub fn is_local(name: &str) -> bool {
    name.starts_with("local-")
}

fn manifest_caps(manifest: &str) -> u16 {
    let mut caps = 0;
    for line in manifest.lines() {
        if let Some(rest) = line.trim().strip_prefix("capabilities") {
            for item in rest.split('"').skip(1).step_by(2) {
                // Unknown capabilities grant nothing.
                caps |= CAP_NAMES
                    .iter()
                    .find(|(_, n)| *n == item)
                    .map(|(b, _)| *b)
                    .unwrap_or(0);
            }
        }
    }
    caps
}

fn manifest_field(manifest: &str, key: &str) -> Option<String> {
    manifest_field_max(manifest, key, 32)
}

fn manifest_field_max(manifest: &str, key: &str, max: usize) -> Option<String> {
    for line in manifest.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(v) = rest.strip_prefix('=') {
                let v = v.trim().trim_matches('"');
                let v: String = v.chars().filter(|c| !c.is_control()).take(max).collect();
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn caps_list(c: u16) -> String {
    let names: Vec<&str> = CAP_NAMES
        .iter()
        .filter(|(b, _)| c & b != 0)
        .map(|(_, n)| *n)
        .collect();
    names.join(",")
}

/// The program a cell runs: its own `app.elf`, or, if its signed manifest says
/// `program = "<cell>"` and it has none, that Linux cell's signed `app.elf`, run with *this*
/// cell's manifest (its capabilities, network, arguments and environment). One large
/// program, several configurations (ADR-0025).
pub fn program_elf(name: &str) -> Option<&'static [u8]> {
    if let Some(e) = cells::read(&alloc::format!("{}/app.elf", name)) {
        return Some(e);
    }
    let m = String::from_utf8_lossy(cells::read(&alloc::format!("{}/manifest.toml", name))?)
        .into_owned();
    let other = manifest_field(&m, "program")?;
    if other == name
        || other.is_empty()
        || !other
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return None;
    }
    // Only Linux programs, and only for a Linux manifest.
    let om = String::from_utf8_lossy(cells::read(&alloc::format!("{}/manifest.toml", other))?)
        .into_owned();
    if manifest_field(&m, "abi").as_deref() != Some("linux")
        || manifest_field(&om, "abi").as_deref() != Some("linux")
    {
        return None;
    }
    cells::read(&alloc::format!("{}/app.elf", other))
}

/// The window title and capabilities an app's signed manifest grants (None if not an app).
/// The environment variable a Linux cell's signed manifest asks the owner to provide
/// (`secret = "NAME"`, ADR-0025): an uppercase name that the system itself never sets.
/// A cell's `net` manifest field.
fn manifest_net(name: &str) -> Option<String> {
    let m = cells::read(&alloc::format!("{}/manifest.toml", name))?;
    manifest_field_max(&String::from_utf8_lossy(m), "net", 512).map(|v| String::from(v.trim()))
}

pub fn manifest_secret(name: &str) -> Option<String> {
    let m = cells::read(&alloc::format!("{}/manifest.toml", name))?;
    let v = manifest_field_max(&String::from_utf8_lossy(m), "secret", 64)?;
    let ok = !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !v.as_bytes()[0].is_ascii_digit()
        && !v.starts_with("LD_")
        && !matches!(v.as_str(), "HOME" | "PATH" | "TERM" | "LANG" | "SHELL");
    ok.then_some(v)
}

/// First-start files for a Linux cell's private folder: `home_seed = "<cell file>:<folder
/// path> ..."` in its signed manifest. Each is written only while the folder lacks it, so the
/// app's own later changes stay (ADR-0025: Claude Code's settings for its first start).
fn seed_home(name: &str) {
    let Some(m) = cells::read(&alloc::format!("{}/manifest.toml", name)) else {
        return;
    };
    let m = String::from_utf8_lossy(m);
    if manifest_caps(&m) & CAP_STORE == 0 {
        return;
    }
    let Some(list) = manifest_field_max(&m, "home_seed", 256) else {
        return;
    };
    let ns = linux::folder(name);
    for pair in list.split_whitespace().take(4) {
        let Some((src, dst)) = pair.split_once(':') else {
            continue;
        };
        let ok = |p: &str| {
            !p.is_empty()
                && p.len() <= 150
                && !p.starts_with('/')
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
                && !p.split('/').any(|c| c.is_empty() || c == "." || c == "..")
        };
        if !ok(src) || !ok(dst) {
            continue;
        }
        let Some(data) = cells::read(&alloc::format!("{}/{}", name, src)) else {
            continue;
        };
        if data.len() <= 64 * 1024 && crate::storage::get(&ns, dst).is_none() {
            let _ = crate::storage::put(&ns, dst, data);
        }
    }
}

/// The owner's secret for a cell: kept on the NOVA store under the system's own namespace
/// (a ':' no cell name can contain, so no app's store or files reach it). Only
/// `spawn_terminal` hands it on, as the declared variable.
const SECRET_NS: &str = "nova:secret";
pub const SECRET_MIN: usize = 8;
pub const SECRET_MAX: usize = 256;

fn secret_key(cell: &str) -> String {
    String::from(cell)
}

pub fn secret_valid(v: &str) -> bool {
    (SECRET_MIN..=SECRET_MAX).contains(&v.len()) && v.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

pub fn secret_get(cell: &str) -> Option<String> {
    let v = crate::storage::get(SECRET_NS, &secret_key(cell))?;
    String::from_utf8(v).ok().filter(|v| secret_valid(v))
}

pub fn secret_set(cell: &str, v: &str) -> Result<(), &'static str> {
    if manifest_secret(cell).is_none() {
        return Err("this app asks for no secret");
    }
    if !secret_valid(v) {
        return Err("8 to 256 visible characters, no spaces");
    }
    crate::storage::put(SECRET_NS, &secret_key(cell), v.as_bytes())
        .map_err(|_| "no NOVA store to keep it on")
}

/// Forget a cell's secret. True if there was one.
pub fn secret_clear(cell: &str) -> bool {
    crate::storage::delete(SECRET_NS, &secret_key(cell)).unwrap_or(false)
}

pub fn app_manifest(name: &str) -> Option<(String, u16)> {
    if is_local(name) {
        return local_app(name).map(|a| (a.title, a.caps));
    }
    if program_elf(name).is_none() {
        cells::read(&alloc::format!("{}/app.wasm", name))?;
    }
    let m = cells::read(&alloc::format!("{}/manifest.toml", name))
        .map(|m| String::from_utf8_lossy(m).into_owned())?;
    let title = manifest_field(&m, "title").unwrap_or_else(|| String::from(name));
    Some((title, manifest_caps(&m)))
}

/// A Linux program whose signed manifest says `terminal = "yes"`: it opens in a terminal window.
pub fn is_terminal_program(name: &str) -> bool {
    let Some(m) = cells::read(&alloc::format!("{}/manifest.toml", name)) else {
        return false;
    };
    let m = String::from_utf8_lossy(m);
    manifest_field(&m, "abi").is_some_and(|v| v == "linux")
        && manifest_field(&m, "terminal").is_some_and(|v| v == "yes")
}

pub fn has_window_capability(name: &str) -> bool {
    app_manifest(name)
        .map(|(_, c)| c & CAP_WINDOW != 0)
        .unwrap_or(false)
}

// ---- the ring 3 boundary (assembly) ----------------------------------------------------

/// Saved user CPU state. Field order is fixed: the assembly below indexes it.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Ctx {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
}

/// A thread's SIMD state (ADR-0025): an XSAVE area (x87, SSE and AVX: 832 bytes) when the
/// CPU has XSAVE, else an FXSAVE image (512 bytes). Always `FX_MAX` bytes, 64-byte aligned.
pub const FX_MAX: usize = 1024;
#[repr(C, align(64))]
pub struct Fx(pub [u8; FX_MAX]);

/// XCR0 when XSAVE is on (x87 | SSE | AVX), 0 when only FXSAVE is used.
pub static XSAVE_FEATURES: AtomicU64 = AtomicU64::new(0);
/// Bytes of the save area in use (512 with FXSAVE).
pub static FX_SIZE: AtomicU64 = AtomicU64::new(512);

/// Turn on XSAVE and AVX if the CPU has them (CR4.OSXSAVE, XCR0 = x87|SSE|AVX), so programs
/// may use AVX and its registers are kept across switches and signals. AVX-512 stays off.
fn init_xsave() {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    let c1 = __cpuid(1);
    if c1.ecx & (1 << 26) == 0 || c1.ecx & (1 << 28) == 0 {
        return; // no XSAVE or no AVX: FXSAVE as before
    }
    unsafe {
        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        cr4 |= 1 << 18;
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nostack));
        let supported = __cpuid_count(0xD, 0).eax as u64;
        let xcr0 = supported & 0b111;
        core::arch::asm!("xsetbv", in("ecx") 0u32, in("eax") xcr0 as u32, in("edx") 0u32, options(nostack));
        let size = __cpuid_count(0xD, 0).ebx as u64; // for the features now enabled
        if size as usize > FX_MAX || xcr0 & 0b11 != 0b11 {
            core::arch::asm!("xsetbv", in("ecx") 0u32, in("eax") 3u32, in("edx") 0u32, options(nostack));
            return;
        }
        nova_xsave = 1;
        XSAVE_FEATURES.store(xcr0, Ordering::Relaxed);
        FX_SIZE.store(size, Ordering::Relaxed);
    }
}

/// Save the CPU's SIMD state into `p` (an `Fx`), with XSAVE or FXSAVE.
unsafe fn fx_save(p: *mut u8) {
    if nova_xsave != 0 {
        core::arch::asm!("xsave64 [{}]", in(reg) p, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack));
    } else {
        core::arch::asm!("fxsave64 [{}]", in(reg) p, options(nostack));
    }
}

/// Load the SIMD state from `p` (an `Fx` the kernel wrote or checked).
unsafe fn fx_restore(p: *const u8) {
    if nova_xsave != 0 {
        core::arch::asm!("xrstor64 [{}]", in(reg) p, in("eax") u32::MAX, in("edx") u32::MAX, options(nostack));
    } else {
        core::arch::asm!("fxrstor64 [{}]", in(reg) p, options(nostack));
    }
}

global_asm!(
    r#"
.section .bss
.balign 8
.global nova_trap_stack_top
nova_trap_stack_top: .quad 0
nova_user_rsp_scratch: .quad 0
.global nova_cur_fx
nova_cur_fx: .quad 0
.global nova_xsave
nova_xsave: .quad 0

.section .text
// fn nova_resume_user(ctx rdi, save_rsp_at rsi) -> u64
// Saves the kernel's callee-saved registers and stack pointer, loads the task's
// SIMD state and every register from *ctx, and irets to ring 3. Control returns
// here only through nova_resume_kernel.
.global nova_resume_user
nova_resume_user:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov [rsi], rsp
    mov rcx, [rip + nova_cur_fx]
    cmp qword ptr [rip + nova_xsave], 0
    je 2f
    mov eax, -1
    mov edx, -1
    xrstor64 [rcx]
    jmp 3f
2:  fxrstor64 [rcx]
3:
    push 0x1B                    // SS  (user data 0x18 | RPL 3)
    push qword ptr [rdi + 128]   // RSP
    mov rax, [rdi + 136]         // RFLAGS: keep arithmetic flags only, force IF on
    and rax, 0xCD5
    or rax, 0x202
    push rax
    push 0x23                    // CS  (user code 0x20 | RPL 3)
    push qword ptr [rdi + 120]   // RIP
    mov rax, [rdi + 0]
    mov rbx, [rdi + 8]
    mov rcx, [rdi + 16]
    mov rdx, [rdi + 24]
    mov rsi, [rdi + 32]
    mov rbp, [rdi + 48]
    mov r8,  [rdi + 56]
    mov r9,  [rdi + 64]
    mov r10, [rdi + 72]
    mov r11, [rdi + 80]
    mov r12, [rdi + 88]
    mov r13, [rdi + 96]
    mov r14, [rdi + 104]
    mov r15, [rdi + 112]
    mov rdi, [rdi + 40]
    iretq

// fn nova_resume_kernel(saved_rsp rdi, result rsi) -> !
.global nova_resume_kernel
nova_resume_kernel:
    mov rcx, [rip + nova_cur_fx]
    cmp qword ptr [rip + nova_xsave], 0
    je 2f
    mov eax, -1
    mov edx, -1
    xsave64 [rcx]
    jmp 3f
2:  fxsave64 [rcx]
3:
    mov rsp, rdi
    mov rax, rsi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

// SYSCALL lands here in ring 0 with interrupts masked (SFMASK), RCX = user RIP,
// R11 = user RFLAGS and RSP still the *user* stack, so switch stacks first.
// Every register is saved, so a waiting task can be resumed exactly.
.global nova_syscall_entry
nova_syscall_entry:
    mov [rip + nova_user_rsp_scratch], rsp
    mov rsp, [rip + nova_trap_stack_top]
    push qword ptr [rip + nova_user_rsp_scratch]
    push r11
    push rcx
    push rax
    push rdi
    push rsi
    push rdx
    push r10
    push r8
    push r9
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov rdi, rsp
    cld
    call nova_syscall
    cli                 // a nested driver call or device wait may have enabled interrupts;
                        // none may arrive once RSP is the user stack again
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    pop r9
    pop r8
    pop r10
    pop rdx
    pop rsi
    pop rdi
    add rsp, 8          // original rax: replaced by the result already in rax
    pop rcx
    pop r11
    pop rsp             // back to the user stack
    sysretq
"#
);

extern "C" {
    static mut nova_trap_stack_top: u64;
    static mut nova_cur_fx: u64;
    static mut nova_xsave: u64;
    fn nova_resume_user(ctx: *const Ctx, save_rsp_at: *mut u64) -> u64;
    fn nova_resume_kernel(saved_rsp: u64, result: u64) -> !;
    fn nova_syscall_entry();
}

#[repr(C)]
pub struct SyscallFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r9: u64,
    pub r8: u64,
    pub r10: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rax: u64,
    pub rcx: u64,
    pub r11: u64,
    pub rsp: u64,
}

const MSR_EFER: u32 = 0xC000_0080;
const MSR_STAR: u32 = 0xC000_0081;
const MSR_LSTAR: u32 = 0xC000_0082;
const MSR_SFMASK: u32 = 0xC000_0084;

/// A clean FPU/SSE image every new task starts from, so nothing crosses tasks.
static CLEAN_FX: SpinLock<Option<Box<Fx>>> = SpinLock::new(None);

fn clean_fx() -> Box<Fx> {
    let mut b = Box::new(Fx([0; FX_MAX]));
    if let Some(c) = CLEAN_FX.lock().as_ref() {
        b.0.copy_from_slice(&c.0);
    }
    b
}

/// Program the SYSCALL gate and the ring 3 → ring 0 stack.
pub fn init() -> Result<(), &'static str> {
    let trap = vmm::alloc_stack("user-trap", 16)?;
    crate::gdt::set_rsp0(trap.top);
    init_xsave();
    let mut clean = Box::new(Fx([0; FX_MAX]));
    unsafe {
        nova_trap_stack_top = trap.top;
        // Capture a pristine SIMD state: reset x87, zero every XMM register.
        core::arch::asm!(
            "fninit",
            "pxor xmm0, xmm0", "pxor xmm1, xmm1", "pxor xmm2, xmm2", "pxor xmm3, xmm3",
            "pxor xmm4, xmm4", "pxor xmm5, xmm5", "pxor xmm6, xmm6", "pxor xmm7, xmm7",
            "pxor xmm8, xmm8", "pxor xmm9, xmm9", "pxor xmm10, xmm10", "pxor xmm11, xmm11",
            "pxor xmm12, xmm12", "pxor xmm13, xmm13", "pxor xmm14, xmm14", "pxor xmm15, xmm15",
            "fxsave64 [{}]",
            in(reg) clean.0.as_mut_ptr(),
            options(nostack)
        );
        // With XSAVE: an all-zero header (XSTATE_BV 0) restores every component to its
        // initial state, except MXCSR, which comes from the legacy area set below.
        // MXCSR default: all SIMD exceptions masked.
        clean.0[24..28].copy_from_slice(&0x1F80u32.to_le_bytes());
        arch::wrmsr(MSR_EFER, arch::rdmsr(MSR_EFER) | 1); // SCE
                                                          // SYSCALL: CS=0x08, SS=0x10.  SYSRET (64-bit): CS=0x10+16=0x20|3, SS=0x10+8=0x18|3.
        arch::wrmsr(MSR_STAR, (0x10u64 << 48) | (0x08u64 << 32));
        arch::wrmsr(
            MSR_LSTAR,
            nova_syscall_entry as unsafe extern "C" fn() as usize as u64,
        );
        // Mask IF (no interrupts until on the kernel stack), TF, DF and AC (so SMAP holds).
        arch::wrmsr(MSR_SFMASK, (1 << 9) | (1 << 8) | (1 << 10) | (1 << 18));
    }
    *CLEAN_FX.lock() = Some(clean);
    Ok(())
}

// ---- processes --------------------------------------------------------------------------

struct Proc {
    pid: u32,
    name: String,
    space: Space,
    /// CPU time per run: BUDGET_US, or what the signed manifest asks for (`cpu_ms`, capped).
    budget_us: u64,
    caps: u16,
    ctx: Ctx,
    fx: Box<Fx>,
    wait_buf: u64,
    ui: Option<ui_proto::Tree>,
    ui_version: u64,
    ui_error: Option<&'static str>,
    output: Vec<String>,
    denied: Vec<String>,
    syscalls: u64,
    stack_top: u64,
    free_before: u64,
    started_us: u64,
    persistent: bool,
    heap_next: u64,
    heap_used: u64,
    exit_message: Option<String>,
    wasm: bool,
    code_bytes: u64,
    emitted: Vec<u8>,
    /// Where this app's stored data lives: its cell name, or "local:<title>" for apps
    /// written on this machine (so data survives recompiling).
    store_ns: String,
    /// The partition this run may read (set only by the kernel, in `run_with_volume`).
    volume: Option<crate::storage::Grant>,
    /// The device this run may drive (set only by the kernel, in `run_with_device`).
    device: Option<crate::devices::DeviceGrant>,
    /// Device register pages mapped into this process: unmapped before teardown, so they
    /// are never mistaken for RAM and freed.
    mmio_pages: Vec<u64>,
    dma_next: u64,
    /// A driver service's mailbox: (request page, data pages), physical (kernel use only).
    mailbox: Option<(u64, Vec<u64>)>,
    /// Memory protection keys: address ranges and their key (pages mapped there later get
    /// it too), and this process's rights register, saved while it isn't running.
    pkeys: Vec<(u64, u64, u8)>,
    pkru: u32,
    /// A display driver's surface pages, physical (kernel use only).
    surface: Vec<u64>,
    /// A Linux program (ADR-0021): its personality state.
    linux: Option<linux::Linux>,
}

/// The protection key bits for a page this process maps at `va`.
fn pkey_bits(p: &Proc, va: u64) -> u64 {
    p.pkeys
        .iter()
        .rev()
        .find(|(s, e, _)| va >= *s && va < *e)
        .map_or(0, |(_, _, k)| (*k as u64) << 59)
}

/// Data pages in a driver service's mailbox (64 KiB per request).
pub const MAILBOX_DATA_PAGES: u64 = 16;

/// (pid, physical page, device address) of every live DMA buffer.
static DMA_IOVAS: SpinLock<Vec<(u32, u64, u64)>> = SpinLock::new(Vec::new());

static PROCS: SpinLock<Vec<Proc>> = SpinLock::new(Vec::new());
static NEXT_PID: AtomicU32 = AtomicU32::new(1);
static CUR_PID: AtomicU32 = AtomicU32::new(0);
/// The running process speaks Linux system calls.
static CUR_LINUX: AtomicBool = AtomicBool::new(false);
static RUNNING: AtomicBool = AtomicBool::new(false);
static SAVED_RSP: AtomicU64 = AtomicU64::new(0);
static DEADLINE_US: AtomicU64 = AtomicU64::new(0);
static KILL_VECTOR: AtomicU64 = AtomicU64::new(0);
static KILL_RIP: AtomicU64 = AtomicU64::new(0);
static KILL_ADDR: AtomicU64 = AtomicU64::new(0);
static KILL_ERROR: AtomicU64 = AtomicU64::new(0);
static EXIT_CODE: AtomicU64 = AtomicU64::new(0);

const RESULT_EXIT: u64 = 0;
const RESULT_FAULT: u64 = 1;
const RESULT_WATCHDOG: u64 = 2;
const RESULT_WAIT: u64 = 3;
/// A Linux program's thread gave up the CPU (it waits, sleeps, yields, ended or its time
/// slice ran out): `activate` picks the next thread of the same process.
const RESULT_SWITCH: u64 = 4;
/// Every thread of a Linux program waits for another, with no timeout: it can never go on.
const RESULT_DEADLOCK: u64 = 5;
/// Resume the same thread with new registers (`SWITCH_CTX`, and `SWITCH_FX` if set): a
/// signal handler starts, or one returned (rt_sigreturn).
const RESULT_RESUME: u64 = 6;
static mut SWITCH_FX: Option<[u8; FX_MAX]> = None;

/// Run a Linux thread's signal handler as its system call returns `v`. Kept out of
/// `nova_syscall` so that function's stack frame stays small (driver services can run
/// nested beneath it).
#[inline(never)]
#[cold]
fn deliver_now(pid: u32, space: Space, f: &SyscallFrame, v: i64) {
    if PROCS
        .lock()
        .iter_mut()
        .find(|p| p.pid == pid)
        .is_some_and(linux::child_would_end)
    {
        // A child process's death by signal: give up the CPU; the switch ends just it.
        unsafe { SWITCH_CTX = frame_ctx(f, v as u64) };
        leave_user(RESULT_SWITCH)
    }
    let fx = fx_now();
    let mut ctx = frame_ctx(f, v as u64);
    let d = match PROCS.lock().iter_mut().find(|p| p.pid == pid) {
        Some(p) => linux::deliver(p, space, &mut ctx, &fx),
        None => linux::Delivery::None,
    };
    match d {
        linux::Delivery::None => {}
        linux::Delivery::End => leave_user(RESULT_EXIT),
        linux::Delivery::Delivered => unsafe {
            SWITCH_CTX = ctx;
            SWITCH_FX = None;
            leave_user(RESULT_RESUME)
        },
    }
}

/// The running thread's SIMD state, as it is in the CPU now (during a system call).
fn fx_now() -> [u8; FX_MAX] {
    let mut a = Fx([0; FX_MAX]);
    unsafe { fx_save(a.0.as_mut_ptr()) };
    a.0
}

/// The registers of the thread that just gave up the CPU. Written only with interrupts off
/// (system-call entry masks them; the timer interrupt runs with them off), read by
/// `activate` right after, on the one CPU.
static mut SWITCH_CTX: Ctx = Ctx {
    rax: 0,
    rbx: 0,
    rcx: 0,
    rdx: 0,
    rsi: 0,
    rdi: 0,
    rbp: 0,
    r8: 0,
    r9: 0,
    r10: 0,
    r11: 0,
    r12: 0,
    r13: 0,
    r14: 0,
    r15: 0,
    rip: 0,
    rsp: 0,
    rflags: 0,
};
/// When the running thread's time slice ends (0: no other thread is ready, no slicing), or,
/// while every thread sleeps, when the next one wakes.
static SLICE_END_US: AtomicU64 = AtomicU64::new(0);
pub const SLICE_US: u64 = 10_000;

/// The registers a thread resumes with after a system call that returns `rax`.
fn frame_ctx(f: &SyscallFrame, rax: u64) -> Ctx {
    Ctx {
        rax,
        rbx: f.rbx,
        rcx: f.rcx,
        rdx: f.rdx,
        rsi: f.rsi,
        rdi: f.rdi,
        rbp: f.rbp,
        r8: f.r8,
        r9: f.r9,
        r10: f.r10,
        r11: f.r11,
        r12: f.r12,
        r13: f.r13,
        r14: f.r14,
        r15: f.r15,
        rip: f.rcx,
        rsp: f.rsp,
        rflags: f.r11,
    }
}

fn leave_user(result: u64) -> ! {
    unsafe {
        arch::clac();
        vmm::kernel_space().activate();
        nova_resume_kernel(SAVED_RSP.load(Ordering::Relaxed), result)
    }
}

/// A Linux program touched memory it reserved but hadn't used yet: give it a zeroed page
/// (demand paging, as Linux does for anonymous memory). False: a real fault. Called from the
/// trap handler for page faults in ring 3 (synchronous, not an interrupt).
pub fn demand_page(addr: u64, error: u64) -> bool {
    if !CUR_LINUX.load(Ordering::Relaxed) {
        return false;
    }
    if error & 3 == 3 {
        return linux::cow_fault(Space::current(), addr); // a forked child writing a shared page
    }
    if error & 1 != 0 {
        return false; // only not-present pages of Linux programs
    }
    linux::fault_in(Space::current(), addr, error & 2 != 0)
}

/// Called by the trap handler for any exception raised in ring 3.
pub fn user_exception(f: &TrapFrame) -> ! {
    KILL_VECTOR.store(f.vector, Ordering::Relaxed);
    KILL_RIP.store(f.rip, Ordering::Relaxed);
    KILL_ADDR.store(arch::read_cr2(), Ordering::Relaxed);
    KILL_ERROR.store(f.error, Ordering::Relaxed);
    leave_user(RESULT_FAULT)
}

/// Called on every timer tick that interrupts ring 3 (after EOI).
pub fn user_tick() {
    if RUNNING.load(Ordering::Relaxed) && time::now_us() > DEADLINE_US.load(Ordering::Relaxed) {
        leave_user(RESULT_WATCHDOG)
    }
}

/// How often the watchdog checks in while user code runs.
const WATCHDOG_CHECK_US: u64 = 250_000;

/// Arm the next watchdog check: at the deadline or in 250 ms, whichever is first.
fn arm_watchdog() {
    let deadline = DEADLINE_US.load(Ordering::Relaxed);
    let now = time::now_us();
    let mut at = (deadline + 1000).min(now + WATCHDOG_CHECK_US);
    let slice = SLICE_END_US.load(Ordering::Relaxed);
    if slice != 0 {
        at = at.min(slice);
    }
    crate::timer::arm_at_us(at.max(now + 100));
}

/// The tickless timer fired. While a user task runs, every timer interrupt re-arms the
/// watchdog: a one-shot timer that fires early (calibration error, another deadline) must
/// never leave a runaway task without a deadline. Interrupt context: atomics only.
pub fn timer_fired(from_user: bool, f: &crate::interrupts::TrapFrame) {
    if !RUNNING.load(Ordering::Relaxed) {
        return;
    }
    WATCHDOG_CHECKS.fetch_add(1, Ordering::Relaxed);
    let now = time::now_us();
    if from_user && now > DEADLINE_US.load(Ordering::Relaxed) {
        leave_user(RESULT_WATCHDOG)
    }
    let slice = SLICE_END_US.load(Ordering::Relaxed);
    if from_user && slice != 0 && now >= slice && CUR_LINUX.load(Ordering::Relaxed) {
        // Time slice over and another thread of this Linux program is ready: switch.
        unsafe {
            SWITCH_CTX = Ctx {
                rax: f.rax,
                rbx: f.rbx,
                rcx: f.rcx,
                rdx: f.rdx,
                rsi: f.rsi,
                rdi: f.rdi,
                rbp: f.rbp,
                r8: f.r8,
                r9: f.r9,
                r10: f.r10,
                r11: f.r11,
                r12: f.r12,
                r13: f.r13,
                r14: f.r14,
                r15: f.r15,
                rip: f.rip,
                rsp: f.rsp,
                rflags: f.rflags,
            };
        }
        PREEMPTIONS.fetch_add(1, Ordering::Relaxed);
        leave_user(RESULT_SWITCH)
    }
    arm_watchdog(); // not yet due, or interrupted inside the kernel: check again soon
}

pub fn linux_max_threads() -> usize {
    linux::MAX_THREADS
}

/// Linux threads switched by the timer (time slice over) since boot.
pub static PREEMPTIONS: AtomicU64 = AtomicU64::new(0);

/// Watchdog check-ins since boot (each one re-armed the timer).
pub static WATCHDOG_CHECKS: AtomicU64 = AtomicU64::new(0);

// ---- system calls ------------------------------------------------------------------------

const EPERM: i64 = -1;
const ENOMEM: i64 = -12;
const ENOENT: i64 = -2;
const ENOSPC: i64 = -28;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOSYS: i64 = -38;
const ENODEV: i64 = -19;
/// Sentinel: the call finishes after the process table is unlocked (`Later`).
const LATER: i64 = i64::MIN + 1;

/// Work a system call does after unlocking the process table, because it may run another
/// task (the disk driver) or wait for a device interrupt.
enum Later {
    Get {
        ns: String,
        key: String,
        buf: u64,
        max: u64,
    },
    Put {
        ns: String,
        key: String,
        val: Vec<u8>,
    },
    Del {
        ns: String,
        key: String,
    },
    Volume {
        g: crate::storage::Grant,
        off: u64,
        buf: u64,
        len: u64,
    },
    Irq {
        slot: usize,
        seen: u64,
        timeout_us: u64,
    },
    Sound {
        pcm: Vec<u8>,
    },
}

pub const SYS_EXIT: u64 = 0;
pub const SYS_LOG: u64 = 1;
pub const SYS_UPTIME: u64 = 2;
pub const SYS_NOTIFY: u64 = 3;
pub const SYS_RANDOM: u64 = 4;
pub const SYS_WAIT: u64 = 5;
pub const SYS_UI: u64 = 6;
pub const SYS_MAP: u64 = 7;
pub const SYS_UNMAP: u64 = 8;
pub const SYS_SEAL: u64 = 9;
pub const SYS_EMIT: u64 = 10;
pub const SYS_STORE: u64 = 11;
pub const SYS_VOLUME_READ: u64 = 12;
pub const SYS_DEV_MAP: u64 = 13;
pub const SYS_DEV_DMA: u64 = 14;
pub const SYS_DEV_IRQ: u64 = 15;
pub const SYS_PKEY: u64 = 16;
pub const SYS_SOUND: u64 = 17;
const EIO: i64 = -5;
const MAX_APP_VALUE: usize = 64 * 1024;

fn is_canonical_user(addr: u64) -> bool {
    addr < USER_TOP
}

/// Validate that [ptr, ptr+len) is entirely user memory mapped with the needed rights.
fn check_user_range(space: Space, ptr: u64, len: u64, write: bool) -> Result<(), i64> {
    if len == 0 {
        return Ok(());
    }
    let end = ptr.checked_add(len).ok_or(EFAULT)?;
    if !is_canonical_user(ptr) || end > USER_TOP {
        return Err(EFAULT);
    }
    let mut page = ptr & !(PAGE - 1);
    while page < end {
        match space.translate(page) {
            Some(m) if m.user && (!write || m.writable) => {}
            // A Linux program's reserved memory it hasn't touched yet: touch it now.
            None if CUR_LINUX.load(Ordering::Relaxed) && linux::fault_in(space, page, write) => {}
            Some(m)
                if m.user
                    && write
                    && !m.writable
                    && CUR_LINUX.load(Ordering::Relaxed)
                    && linux::cow_fault(space, page) => {}
            _ => return Err(EFAULT),
        }
        page += PAGE;
    }
    Ok(())
}

fn copy_from_user(space: Space, ptr: u64, len: u64) -> Result<Vec<u8>, i64> {
    check_user_range(space, ptr, len, false)?;
    let mut v = alloc::vec![0u8; len as usize];
    unsafe {
        arch::stac(); // open the SMAP window only for the copy itself
        core::ptr::copy_nonoverlapping(ptr as *const u8, v.as_mut_ptr(), len as usize);
        arch::clac();
    }
    Ok(v)
}

fn copy_to_user(space: Space, ptr: u64, data: &[u8]) -> Result<(), i64> {
    check_user_range(space, ptr, data.len() as u64, true)?;
    unsafe {
        arch::stac();
        core::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len());
        arch::clac();
    }
    Ok(())
}

fn require(p: &mut Proc, cap: u16, what: &str) -> Result<(), i64> {
    if p.caps & cap != 0 {
        Ok(())
    } else {
        if p.denied.len() < 16 {
            p.denied.push(String::from(what));
        }
        crate::klog!(
            "app '{}': capability '{}' denied (not in signed manifest)",
            p.name,
            what
        );
        Err(EPERM)
    }
}

fn text_arg(space: Space, ptr: u64, len: u64) -> Result<String, i64> {
    if len > MAX_LOG_BYTES {
        return Err(EINVAL);
    }
    let bytes = copy_from_user(space, ptr, len)?;
    Ok(String::from_utf8_lossy(&bytes)
        .chars()
        .filter(|c| !c.is_control())
        .collect())
}

#[no_mangle]
extern "C" fn nova_syscall(f: &mut SyscallFrame) -> i64 {
    // SYSRET to a non-canonical RIP would fault in ring 0 on the user's stack.
    // The CPU set RCX itself, but never let a bad one through.
    if !is_canonical_user(f.rcx) || !is_canonical_user(f.rsp) {
        leave_user(RESULT_FAULT);
    }
    if CUR_LINUX.load(Ordering::Relaxed) {
        let pid = CUR_PID.load(Ordering::Relaxed);
        if f.rax == 15 {
            // rt_sigreturn: back from a signal handler to where the thread was.
            let r = match PROCS.lock().iter_mut().find(|p| p.pid == pid) {
                Some(p) => {
                    p.syscalls += 1;
                    let space = p.space;
                    linux::sigreturn(p, space, f.rsp)
                }
                None => Err(ENOSYS),
            };
            match r {
                Ok((ctx, fx)) => unsafe {
                    SWITCH_CTX = ctx;
                    SWITCH_FX = Some(fx);
                    leave_user(RESULT_RESUME)
                },
                Err(_) => {
                    EXIT_CODE.store(128 + 11, Ordering::Relaxed);
                    leave_user(RESULT_EXIT) // a corrupt signal frame: Linux sends SIGSEGV
                }
            }
        }
        let (r, later, ns, space, unsaved) = {
            let mut procs = PROCS.lock();
            let Some(p) = procs.iter_mut().find(|p| p.pid == pid) else {
                return ENOSYS;
            };
            p.syscalls += 1;
            let space = p.space;
            let r = linux::syscall(p, space, f);
            let later = if r == Err(linux::LATER) {
                linux::take_later(p)
            } else {
                None
            };
            let unsaved = linux::take_unsaved(p);
            (r, later, linux::folder(&p.name), space, unsaved)
        };
        if !unsaved.is_empty() {
            linux::save_unsaved(&ns, unsaved);
        }
        let v = match r {
            Ok(v) => v,
            Err(e) if e == i64::MIN + 2 => leave_user(RESULT_EXIT),
            Err(linux::EXEC) => {
                // The process runs another program: start it, with fresh SIMD state and TLS.
                let ctx = PROCS
                    .lock()
                    .iter_mut()
                    .find(|p| p.pid == pid)
                    .and_then(|p| p.linux.as_mut().and_then(|l| l.exec_ctx.take()));
                let Some(ctx) = ctx else { return ENOSYS };
                unsafe {
                    SWITCH_CTX = ctx;
                    SWITCH_FX = Some(clean_fx().0);
                    arch::wrmsr(MSR_FS_BASE, 0);
                    leave_user(RESULT_RESUME)
                }
            }
            Err(linux::SWITCH) => {
                // This thread waits, sleeps, yields or ended: `activate` runs another. Its
                // result (rax) is set when it is woken.
                unsafe { SWITCH_CTX = frame_ctx(f, 0) };
                leave_user(RESULT_SWITCH)
            }
            Err(linux::LATER) => {
                // The app's private folder lives on the NOVA store: reach it unlocked.
                let Some(l) = later else { return ENOSYS };
                let o = linux::run_later(&ns, &l);
                let v = match PROCS.lock().iter_mut().find(|p| p.pid == pid) {
                    Some(p) => linux::apply(p, space, o),
                    None => ENOSYS,
                };
                if v == linux::SWITCH {
                    // It turned out the thread has to wait (epoll with nothing ready yet).
                    unsafe { SWITCH_CTX = frame_ctx(f, 0) };
                    leave_user(RESULT_SWITCH)
                }
                v
            }
            Err(e) => e,
        };
        // A signal for this thread (raised by this call, or by another thread): its handler
        // runs now, with the call's result saved in the frame.
        let due = PROCS
            .lock()
            .iter()
            .find(|p| p.pid == pid)
            .is_some_and(linux::signal_due);
        if due {
            deliver_now(pid, space, f, v);
        }
        return v;
    }
    let (nr, a, b) = (f.rax, f.rdi, f.rsi);
    if nr == SYS_EXIT {
        EXIT_CODE.store(a, Ordering::Relaxed);
        // Optional reason (rsi, rdx): shown with the exit code. A bad pointer just means no message.
        if f.rdx != 0 && f.rdx <= MAX_EXIT_MESSAGE {
            let pid = CUR_PID.load(Ordering::Relaxed);
            let mut procs = PROCS.lock();
            if let Some(p) = procs.iter_mut().find(|p| p.pid == pid) {
                if let Ok(t) = text_arg(p.space, f.rsi, f.rdx) {
                    p.exit_message = Some(t);
                }
            }
        }
        leave_user(RESULT_EXIT);
    }
    let pid = CUR_PID.load(Ordering::Relaxed);
    let mut procs = PROCS.lock();
    let Some(p) = procs.iter_mut().find(|p| p.pid == pid) else {
        return ENOSYS;
    };
    p.syscalls += 1;
    let space = p.space;
    let mut later: Option<Later> = None;
    let r: Result<i64, i64> = (|| match nr {
        SYS_LOG => {
            require(p, CAP_LOG, "log")?;
            let text = text_arg(space, a, b)?;
            crate::klog!("app[{}]: {}", p.name, text);
            if p.output.len() < MAX_OUTPUT_LINES {
                p.output.push(text);
            }
            Ok(b as i64)
        }
        SYS_UPTIME => {
            require(p, CAP_CLOCK, "clock")?;
            match a {
                0 => Ok(time::now_us() as i64),
                // Wall-clock time (µs since 1970), if the real-time clock was readable at boot.
                1 => match time::unix_now() {
                    Some(t) => Ok(t * 1_000_000 + (time::now_us() % 1_000_000) as i64),
                    None => Err(ENOSYS),
                },
                _ => Err(EINVAL),
            }
        }
        SYS_MAP => {
            // Fresh, zeroed, writable, never executable memory, within a per-app quota.
            // Memory is not authority, so this needs no capability; the quota bounds it.
            // rsi = 0: anywhere. rsi = address: exactly there, inside the grow region and
            // only over unmapped pages (this is how a block grows in place).
            if a == 0 || a > HEAP_QUOTA {
                return Err(EINVAL);
            }
            let bytes = (a + PAGE - 1) & !(PAGE - 1);
            if p.heap_used + bytes > HEAP_QUOTA {
                crate::klog!(
                    "app '{}': memory request refused (quota {} MiB)",
                    p.name,
                    HEAP_QUOTA >> 20
                );
                return Err(ENOMEM);
            }
            let va = if b == 0 {
                let va = p.heap_next;
                p.heap_next += bytes + PAGE; // an unmapped guard page between regions
                va
            } else {
                let in_grow = b >= GROW_REGION.0
                    && b.checked_add(bytes).map_or(false, |e| e <= GROW_REGION.1);
                let in_code = b >= CODE_REGION.0
                    && b.checked_add(bytes).map_or(false, |e| e <= CODE_REGION.1);
                if b % PAGE != 0 || !(in_grow || in_code) {
                    return Err(EINVAL);
                }
                if in_code && !p.wasm {
                    // Only the signed WebAssembly runtime may stage code; native apps never generate it.
                    return Err(EPERM);
                }
                if (0..bytes / PAGE).any(|i| space.translate(b + i * PAGE).is_some()) {
                    return Err(EINVAL); // never over existing memory
                }
                b
            };
            for i in 0..bytes / PAGE {
                if map_fresh(
                    space,
                    va + i * PAGE,
                    USER | WRITABLE | NO_EXECUTE | pkey_bits(p, va + i * PAGE),
                    &[],
                )
                .is_err()
                {
                    p.heap_used += i * PAGE;
                    return Err(ENOMEM);
                }
            }
            p.heap_used += bytes;
            Ok(va as i64)
        }
        SYS_EMIT => {
            // Hand a result back to whoever ran this program (once, at most 1 MiB).
            require(p, CAP_EMIT, "emit")?;
            if b as usize > MAX_EMIT || !p.emitted.is_empty() {
                return Err(EINVAL);
            }
            p.emitted = copy_from_user(space, a, b)?;
            Ok(b as i64)
        }
        SYS_STORE => {
            // a = op | key length << 8 | value length << 16; b = key; c = value buffer.
            // The namespace is the kernel's choice, never the app's: apps can't reach each
            // other's data.
            require(p, CAP_STORE, "store")?;
            let c = f.rdx;
            let op = a & 0xFF;
            let klen = (a >> 8) & 0xFF;
            let vlen = (a >> 16) & 0xFFFF_FFFF;
            if klen == 0 || vlen as usize > MAX_APP_VALUE {
                return Err(EINVAL);
            }
            let key = text_arg(space, b, klen)?;
            let ns = p.store_ns.clone();
            later = Some(match op {
                0 => {
                    check_user_range(space, c, vlen, true)?;
                    Later::Get {
                        ns,
                        key,
                        buf: c,
                        max: vlen,
                    }
                }
                1 => Later::Put {
                    ns,
                    key,
                    val: copy_from_user(space, c, vlen)?,
                },
                2 => Later::Del { ns, key },
                _ => return Err(EINVAL),
            });
            Err(LATER)
        }
        SYS_VOLUME_READ => {
            // a = byte offset within the granted partition, b = buffer, c = length.
            // Read-only by construction: there is no matching write call.
            require(p, CAP_VOLUME, "volume")?;
            let Some(g) = p.volume else {
                crate::klog!(
                    "app '{}': volume read refused (no volume granted to this run)",
                    p.name
                );
                return Err(EPERM);
            };
            let len = f.rdx;
            if len as usize > crate::storage::MAX_VOLUME_READ {
                return Err(EINVAL);
            }
            check_user_range(space, b, len, true)?;
            later = Some(Later::Volume {
                g,
                off: a,
                buf: b,
                len,
            });
            Err(LATER)
        }
        SYS_DEV_MAP => {
            // a = BAR number. Maps the granted device's registers, uncached, never
            // executable, into DEVICE_REGION; returns their address.
            require(p, CAP_DEVICE, "device")?;
            let Some(g) = p.device.as_ref() else {
                crate::klog!(
                    "app '{}': device access refused (no device granted to this run)",
                    p.name
                );
                return Err(EPERM);
            };
            let (phys, len) = crate::devices::bar(g, a as u8).ok_or(EINVAL)?;
            let pages = len.div_ceil(PAGE).min(256); // at most 1 MiB of registers
            let va = DEVICE_REGION.0 + (a % 6) * 0x100_0000;
            if space.translate(va).is_some() {
                return Ok(va as i64); // already mapped
            }
            // The device's interrupt table (MSI-X) stays the kernel's: those pages are
            // left unmapped, so a driver can't aim its device's interrupts anywhere else.
            let withheld = crate::devices::withheld(g, a as u8);
            for i in 0..pages {
                let pa = phys + i * PAGE;
                if withheld.iter().any(|&(s, e)| pa < e && pa + PAGE > s) {
                    continue;
                }
                space
                    .map(
                        va + i * PAGE,
                        pa,
                        USER | WRITABLE | NO_EXECUTE | vmm::UNCACHED,
                    )
                    .map_err(|_| ENOMEM)?;
                p.mmio_pages.push(va + i * PAGE);
            }
            Ok(va as i64)
        }
        SYS_DEV_DMA => {
            // b = 0: a = pages: allocate zeroed DMA memory, mapped for the driver and, through
            //        the IOMMU, for its device only. Returns the driver's address.
            // b = 1: a = driver address of such memory: returns the address the device must
            //        use (an IOVA; a physical address only if there is no IOMMU).
            require(p, CAP_DEVICE, "device")?;
            if p.device.is_none() {
                return Err(EPERM);
            }
            if b == 3 {
                // Register a display surface: a = a page list (driver addresses of its own
                // DMA pages, u64 each), c = how many. The kernel writes pixels there.
                let (list, n) = (a, f.rdx);
                if n == 0 || n > MAX_DMA_PAGES || list % PAGE != 0 {
                    return Err(EINVAL);
                }
                let vas = copy_from_user(space, list, n * 8)?;
                let iovas = DMA_IOVAS.lock();
                let mut phys = Vec::with_capacity(n as usize);
                for k in 0..n as usize {
                    let va = u64::from_le_bytes(vas[k * 8..k * 8 + 8].try_into().unwrap());
                    if va < DMA_REGION || va >= p.dma_next || va % PAGE != 0 {
                        return Err(EINVAL);
                    }
                    let m = space.translate(va).ok_or(EINVAL)?;
                    if !iovas
                        .iter()
                        .any(|(pid, pa, _)| *pid == p.pid && *pa == m.phys)
                    {
                        return Err(EINVAL);
                    }
                    phys.push(m.phys);
                }
                p.surface = phys;
                return Ok(0);
            }
            if b == 2 {
                // Register the mailbox of a driver service: a = request page, c = the first of
                // 16 data pages. Both must be this driver's own DMA memory.
                let c = f.rdx;
                let own = |va: u64| -> Result<u64, i64> {
                    if va < DMA_REGION || va >= p.dma_next || va % PAGE != 0 {
                        return Err(EINVAL);
                    }
                    let m = space.translate(va).ok_or(EINVAL)?;
                    DMA_IOVAS
                        .lock()
                        .iter()
                        .any(|(pid, pa, _)| *pid == p.pid && *pa == m.phys)
                        .then_some(m.phys)
                        .ok_or(EINVAL)
                };
                let mb = own(a)?;
                let mut data = Vec::new();
                for i in 0..MAILBOX_DATA_PAGES {
                    data.push(own(c.checked_add(i * PAGE).ok_or(EINVAL)?)?);
                }
                p.mailbox = Some((mb, data));
                return Ok(0);
            }
            if b == 1 {
                if a < DMA_REGION || a >= p.dma_next {
                    return Err(EINVAL);
                }
                let m = space.translate(a & !(PAGE - 1)).ok_or(EINVAL)?;
                let iova = DMA_IOVAS
                    .lock()
                    .iter()
                    .find(|(pid, pa, _)| *pid == p.pid && *pa == m.phys)
                    .map(|x| x.2)
                    .ok_or(EINVAL)?;
                return Ok((iova + (a & (PAGE - 1))) as i64);
            }
            if a == 0 || a > 16 || (p.dma_next - DMA_REGION) / PAGE + a > MAX_DMA_PAGES {
                return Err(EINVAL);
            }
            let va = p.dma_next;
            for i in 0..a {
                let f = pmm::alloc(1).ok_or(ENOMEM)?;
                unsafe { core::ptr::write_bytes(phys_to_virt(f) as *mut u8, 0, PAGE as usize) };
                if space
                    .map(va + i * PAGE, f, USER | WRITABLE | NO_EXECUTE)
                    .is_err()
                {
                    pmm::free(f, 1);
                    return Err(ENOMEM);
                }
                let g = p.device.as_mut().ok_or(EPERM)?;
                let iova = crate::devices::dma_map(g, f).map_err(|_| ENOMEM)?;
                DMA_IOVAS.lock().push((p.pid, f, iova));
                p.dma_next += PAGE;
            }
            p.dma_next += PAGE; // a guard gap between buffers
            Ok(va as i64)
        }
        SYS_DEV_IRQ => {
            // a = interrupts seen so far, b = timeout (µs, at most 1 s). Sleeps until the
            // granted device interrupts; returns its interrupt count.
            require(p, CAP_DEVICE, "device")?;
            let Some(g) = p.device.as_ref() else {
                return Err(EPERM);
            };
            let slot = crate::devices::irq_slot(g).ok_or(ENODEV)?;
            later = Some(Later::Irq {
                slot,
                seen: a,
                timeout_us: b.min(1_000_000),
            });
            Err(LATER)
        }
        SYS_SOUND => {
            // a = 48 kHz 16-bit stereo samples, b = bytes (at most 1 MiB, ~5 s).
            require(p, CAP_SOUND, "sound")?;
            if b == 0 || b > (1 << 20) {
                return Err(EINVAL);
            }
            later = Some(Later::Sound {
                pcm: copy_from_user(space, a, b)?,
            });
            Err(LATER)
        }
        SYS_PKEY => {
            // Colour [a, a+b) of this process's own memory with protection key c (1..15),
            // now and for pages mapped there later. Restricts only the caller itself, so it
            // needs no capability. The rights for each key are the process's own PKRU.
            if !arch::PKU_ON.load(Ordering::Relaxed) {
                return Err(ENOSYS);
            }
            let c = f.rdx;
            if a == 0 && b == 0 {
                // The program's own read-only image (code and constants): it can't be
                // written whatever its key, so colouring it only lets code under that key
                // read constants.
                if c == 0 || c > 15 {
                    return Err(EINVAL);
                }
                let mut n = 0;
                let mut va = LOAD_MIN;
                while va < LOAD_MIN + 2 * MAX_IMAGE_BYTES {
                    if space.translate(va).is_some_and(|m| m.user && !m.writable)
                        && space.set_pkey(va, c as u8)
                    {
                        n += 1;
                    }
                    va += PAGE;
                }
                return Ok(n);
            }
            let start = a & !(PAGE - 1);
            let end = a
                .checked_add(b)
                .ok_or(EINVAL)?
                .checked_add(PAGE - 1)
                .ok_or(EINVAL)?
                & !(PAGE - 1);
            let in_region = |r: (u64, u64)| start >= r.0 && end <= r.1;
            if c == 0
                || c > 15
                || end <= start
                || !(in_region(GROW_REGION)
                    || in_region(CODE_REGION)
                    || in_region((HEAP_REGION, GROW_REGION.0)))
            {
                return Err(EINVAL);
            }
            if p.pkeys.len() >= 32 {
                return Err(ENOMEM);
            }
            p.pkeys.push((start, end, c as u8));
            let mut n = 0;
            let mut va = start;
            while va < end {
                if space.set_pkey(va, c as u8) {
                    n += 1;
                }
                va += PAGE;
            }
            Ok(n)
        }
        SYS_SEAL => {
            // Writable code pages become executable and never writable again: memory is
            // writable or executable, never both, and the change is one-way.
            if !p.wasm {
                crate::klog!(
                    "app '{}': refused to seal code (not the WebAssembly runtime)",
                    p.name
                );
                return Err(EPERM);
            }
            let bytes = (b + PAGE - 1) & !(PAGE - 1);
            if a % PAGE != 0
                || b == 0
                || a < CODE_REGION.0
                || a.checked_add(bytes).map_or(true, |e| e > CODE_REGION.1)
            {
                return Err(EINVAL);
            }
            if (0..bytes / PAGE).any(|i| space.translate(a + i * PAGE).is_none()) {
                return Err(EINVAL);
            }
            for i in 0..bytes / PAGE {
                let va = a + i * PAGE;
                if let Some(frame) = space.unmap(va) {
                    space
                        .map(va, frame, USER | pkey_bits(p, va))
                        .map_err(|_| ENOMEM)?;
                }
            }
            p.code_bytes += bytes;
            Ok(0)
        }
        SYS_UNMAP => {
            // Return memory obtained with SYS_MAP. Code, stack and the module are not in
            // these regions, so they can never be unmapped.
            let bytes = (b + PAGE - 1) & !(PAGE - 1);
            if a % PAGE != 0
                || b == 0
                || a < HEAP_REGION
                || a.checked_add(bytes).map_or(true, |e| e > GROW_REGION.1)
            {
                return Err(EINVAL);
            }
            let mut freed = 0;
            for i in 0..bytes / PAGE {
                if let Some(frame) = space.unmap(a + i * PAGE) {
                    pmm::free(frame, 1);
                    freed += PAGE;
                }
            }
            p.heap_used -= freed.min(p.heap_used);
            Ok(freed as i64)
        }
        SYS_NOTIFY => {
            require(p, CAP_NOTIFY, "notify")?;
            let text = text_arg(space, a, b)?;
            let mut m = String::new();
            let _ = write!(m, "{}  ·  {}", p.name, text);
            crate::ui::notify(&m, time::now_us() / 1000, 4000);
            Ok(0)
        }
        SYS_RANDOM => {
            require(p, CAP_RANDOM, "random")?;
            if b > 256 {
                return Err(EINVAL);
            }
            let mut buf = alloc::vec![0u8; b as usize];
            random::fill(&mut buf);
            copy_to_user(space, a, &buf)?;
            Ok(b as i64)
        }
        SYS_UI => {
            require(p, CAP_WINDOW, "window")?;
            if b > ui_proto::MAX_BYTES as u64 {
                p.ui_error = Some("description too large");
                return Err(EINVAL);
            }
            let bytes = copy_from_user(space, a, b)?;
            match ui_proto::parse(&bytes) {
                Ok(tree) => {
                    p.ui = Some(tree);
                    p.ui_version += 1;
                    p.ui_error = None;
                    Ok(0)
                }
                Err(e) => {
                    crate::klog!("app '{}': UI description rejected: {}", p.name, e);
                    p.ui_error = Some(e);
                    Err(EINVAL)
                }
            }
        }
        SYS_WAIT => {
            // The event buffer must be writable user memory now; it is checked again
            // when the event is delivered.
            check_user_range(space, a, EVENT_BYTES as u64, true)?;
            if !p.persistent {
                return Err(EINVAL); // one-shot tasks have no event source
            }
            p.wait_buf = a;
            p.ctx = Ctx {
                rax: 0,
                rbx: f.rbx,
                rcx: f.rcx,
                rdx: f.rdx,
                rsi: f.rsi,
                rdi: f.rdi,
                rbp: f.rbp,
                r8: f.r8,
                r9: f.r9,
                r10: f.r10,
                r11: f.r11,
                r12: f.r12,
                r13: f.r13,
                r14: f.r14,
                r15: f.r15,
                rip: f.rcx,
                rsp: f.rsp,
                rflags: f.r11,
            };
            Err(i64::MIN) // sentinel: leave to the kernel (below, after unlocking)
        }
        _ => Err(ENOSYS),
    })();
    drop(procs);
    match r {
        Ok(v) => v,
        Err(i64::MIN) => leave_user(RESULT_WAIT),
        Err(LATER) => match later {
            Some(l) => run_later(space, l).unwrap_or_else(|e| e),
            None => ENOSYS,
        },
        Err(e) => e,
    }
}

/// The second half of a system call, with the process table unlocked: storage requests
/// may run the disk driver (a nested task), device waits halt the CPU.
fn run_later(space: Space, l: Later) -> Result<i64, i64> {
    match l {
        Later::Get { ns, key, buf, max } => {
            let Some(v) = crate::storage::get(&ns, &key) else {
                return Err(ENOENT);
            };
            let n = v.len().min(max as usize);
            copy_to_user(space, buf, &v[..n])?;
            Ok(v.len() as i64)
        }
        Later::Put { ns, key, val } => {
            crate::storage::put(&ns, &key, &val).map_err(|_| ENOSPC)?;
            Ok(val.len() as i64)
        }
        Later::Del { ns, key } => crate::storage::delete(&ns, &key)
            .map(|d| d as i64)
            .map_err(|_| ENOSPC),
        Later::Volume { g, off, buf, len } => {
            let mut data = alloc::vec![0u8; len as usize];
            match crate::storage::read_volume(&g, off, &mut data) {
                Ok(()) => {}
                Err("io") => return Err(EIO),
                Err(_) => return Err(EINVAL),
            }
            copy_to_user(space, buf, &data)?;
            Ok(len as i64)
        }
        Later::Sound { pcm } => crate::devices::sound::play(&pcm)
            .map(|n| n as i64)
            .map_err(|_| EIO),
        Later::Irq {
            slot,
            seen,
            timeout_us,
        } => {
            let n = crate::devices::wait_irq(slot, seen, timeout_us);
            arm_watchdog();
            Ok(n as i64)
        }
    }
}

// ---- loading -------------------------------------------------------------------------------

struct Segment<'a> {
    vaddr: u64,
    memsz: u64,
    data: &'a [u8],
    flags: u64,
    /// Bytes of the first page before the segment starts (Linux binaries; 0 for NOVA's).
    skip: u64,
    offset: u64,
}

fn rd<const N: usize>(b: &[u8], o: usize) -> Result<[u8; N], &'static str> {
    b.get(o..o + N)
        .and_then(|s| s.try_into().ok())
        .ok_or("truncated ELF")
}
fn u16_at(b: &[u8], o: usize) -> Result<u16, &'static str> {
    Ok(u16::from_le_bytes(rd(b, o)?))
}
fn u32_at(b: &[u8], o: usize) -> Result<u32, &'static str> {
    Ok(u32::from_le_bytes(rd(b, o)?))
}
fn u64_at(b: &[u8], o: usize) -> Result<u64, &'static str> {
    Ok(u64::from_le_bytes(rd(b, o)?))
}

/// Parse an ELF64 executable defensively. Returns (entry, segments).
fn parse_elf<'a>(elf: &'a [u8], linux: bool) -> Result<(u64, Vec<Segment<'a>>), &'static str> {
    parse_elf_at(elf, linux, 0)
}

/// Is this a position-independent (ET_DYN) Linux program or loader?
fn elf_is_dyn(elf: &[u8]) -> bool {
    u16_at(elf, 16).is_ok_and(|t| t == 3)
}

/// The dynamic loader a Linux program asks for (PT_INTERP), if any.
fn elf_interp(elf: &[u8]) -> Option<&str> {
    let phoff = u64_at(elf, 32).ok()? as usize;
    let phnum = u16_at(elf, 56).ok()? as usize;
    for i in 0..phnum.min(64) {
        let o = phoff.checked_add(i * 56)?;
        if u32_at(elf, o).ok()? == 3 {
            let off = u64_at(elf, o + 8).ok()? as usize;
            let sz = u64_at(elf, o + 32).ok()? as usize;
            let b = elf.get(off..off.checked_add(sz)?)?;
            let b = b.split(|&c| c == 0).next()?;
            return core::str::from_utf8(b).ok();
        }
    }
    None
}

fn parse_elf_at<'a>(
    elf: &'a [u8],
    linux: bool,
    bias: u64,
) -> Result<(u64, Vec<Segment<'a>>), &'static str> {
    if elf.len() < 64 || &elf[..4] != b"\x7fELF" {
        return Err("not an ELF file");
    }
    let kind = u16_at(elf, 16)?;
    if elf[4] != 2
        || elf[5] != 1
        || !(kind == 2 || (linux && kind == 3))
        || u16_at(elf, 18)? != 0x3E
    {
        return Err("not a 64-bit little-endian x86-64 executable");
    }
    let entry = u64_at(elf, 24)?.checked_add(bias).ok_or("bad entry")?;
    let phoff = u64_at(elf, 32)? as usize;
    let phentsize = u16_at(elf, 54)? as usize;
    let phnum = u16_at(elf, 56)? as usize;
    if phentsize != 56 || phnum > 64 {
        return Err("bad program header table");
    }
    let mut segs = Vec::new();
    let mut total = 0u64;
    for i in 0..phnum {
        let o = phoff.checked_add(i * 56).ok_or("bad offset")?;
        if u32_at(elf, o)? != 1 {
            continue; // only PT_LOAD matters
        }
        let pflags = u32_at(elf, o + 4)?;
        let off = u64_at(elf, o + 8)? as usize;
        let vaddr = u64_at(elf, o + 16)?
            .checked_add(bias)
            .ok_or("bad segment")?;
        let filesz = u64_at(elf, o + 32)?;
        let memsz = u64_at(elf, o + 40)?;
        let (w, x) = (pflags & 2 != 0, pflags & 1 != 0);
        if w && x {
            return Err("segment is both writable and executable (W^X)");
        }
        // Linux linkers start segments mid-page (file offset ≡ address mod page size).
        let skip = vaddr % PAGE;
        if (skip != 0 && (!linux || off as u64 % PAGE != skip)) || memsz < filesz || memsz == 0 {
            return Err("malformed segment");
        }
        let (vaddr, memsz) = (vaddr - skip, memsz + skip);
        let end = vaddr.checked_add(memsz).ok_or("segment overflows")?;
        if vaddr < if linux { LINUX_LOAD_MIN } else { LOAD_MIN } || end > LOAD_MAX {
            return Err("segment outside the user load window");
        }
        let data = elf
            .get(off..off.checked_add(filesz as usize).ok_or("bad segment")?)
            .ok_or("segment beyond file")?;
        let end = (end + PAGE - 1) & !(PAGE - 1); // whole pages: no page is shared (W^X per page)
        if segs.iter().any(|s: &Segment<'_>| {
            vaddr < s.vaddr + ((s.memsz + PAGE - 1) & !(PAGE - 1)) && s.vaddr < end
        }) {
            return Err("overlapping segments");
        }
        total += memsz;
        if segs.len() == MAX_SEGMENTS
            || total
                > if linux {
                    MAX_LINUX_IMAGE_BYTES
                } else {
                    MAX_IMAGE_BYTES
                }
        {
            return Err("image too large");
        }
        let flags = USER | if w { WRITABLE } else { 0 } | if x { 0 } else { NO_EXECUTE };
        segs.push(Segment {
            vaddr,
            memsz,
            data,
            flags,
            skip,
            offset: off as u64,
        });
    }
    if !segs
        .iter()
        .any(|s| s.flags & NO_EXECUTE == 0 && entry >= s.vaddr && entry < s.vaddr + s.memsz)
    {
        return Err("entry point is not in an executable segment");
    }
    Ok((entry, segs))
}

fn new_user_space() -> Result<Space, &'static str> {
    let space = Space::new()?;
    // Share the kernel half (supervisor-only, so ring 3 cannot touch it).
    let k = vmm::kernel_space();
    unsafe {
        let src = phys_to_virt(k.root) as *const u64;
        let dst = phys_to_virt(space.root) as *mut u64;
        for i in 256..512 {
            *dst.add(i) = *src.add(i);
        }
    }
    Ok(space)
}

fn map_fresh(space: Space, va: u64, flags: u64, src: &[u8]) -> Result<(), &'static str> {
    let f = pmm::alloc(1).ok_or("out of memory")?;
    unsafe {
        let p = phys_to_virt(f) as *mut u8;
        core::ptr::write_bytes(p, 0, PAGE as usize);
        core::ptr::copy_nonoverlapping(src.as_ptr(), p, src.len().min(PAGE as usize));
    }
    space.map(va, f, flags).map_err(|e| {
        pmm::free(f, 1);
        e
    })
}

/// Free every page and table in the lower (user) half, then the root.
/// A Linux program image built in a fresh address space (for `execve`).
pub struct LinuxImage {
    pub space: Space,
    pub rip: u64,
    pub rsp: u64,
    pub brk: u64,
    pub code: Vec<(u64, u64)>,
}

/// Load a signed Linux ELF (and its loader from the runtime cell) into a new address space,
/// with the start-up stack holding `argv` and `envp`. The same steps as starting a cell.
pub fn linux_image(
    elf: &[u8],
    argv: &[String],
    envp: &[String],
) -> Result<LinuxImage, &'static str> {
    let bias = if elf_is_dyn(elf) {
        linux::PROGRAM_BIAS
    } else {
        0
    };
    let (entry, segs) = parse_elf_at(elf, true, bias)?;
    let loader = match elf_interp(elf) {
        Some(path) => Some(parse_elf_at(
            linux::runtime_file(path).ok_or("the Linux runtime has no such loader")?,
            true,
            linux::LOADER_BIAS,
        )?),
        None => None,
    };
    let phoff = u64_at(elf, 32)?;
    let phnum = u16_at(elf, 56)? as u64;
    let phdr = segs
        .iter()
        .find(|s| {
            phoff >= s.offset - s.skip && phoff < s.offset - s.skip + s.data.len() as u64 + s.skip
        })
        .map_or(0, |s| s.vaddr + (phoff - (s.offset - s.skip)));
    let brk = segs
        .iter()
        .map(|s| (s.vaddr + s.memsz + PAGE - 1) & !(PAGE - 1))
        .max()
        .unwrap_or(LOAD_MIN);
    let space = new_user_space()?;
    let mut code = Vec::new();
    let built: Result<u64, &'static str> = (|| {
        for s in segs.iter().chain(loader.iter().flat_map(|l| l.1.iter())) {
            let mut off = 0;
            while off < s.memsz {
                let mut page = [0u8; PAGE as usize];
                let (from, to) = (
                    off.max(s.skip),
                    (off + PAGE).min(s.skip + s.data.len() as u64),
                );
                if from < to {
                    page[(from - off) as usize..(to - off) as usize]
                        .copy_from_slice(&s.data[(from - s.skip) as usize..(to - s.skip) as usize]);
                }
                map_fresh(space, s.vaddr + off, s.flags, &page)?;
                off += PAGE;
            }
            if s.flags & NO_EXECUTE == 0 {
                code.push((s.vaddr, s.vaddr + s.memsz));
            }
            linux::note_file_pages(space, s.vaddr, s.vaddr + s.skip + s.data.len() as u64);
        }
        let slide = (random::u64() % (1 << 18)) * PAGE;
        let top = STACK_REGION + slide + (linux::STACK_PAGES_LINUX + 1) * PAGE;
        for i in 1..=linux::STACK_PAGES_LINUX {
            map_fresh(space, top - i * PAGE, USER | WRITABLE | NO_EXECUTE, &[])?;
        }
        let a: Vec<&str> = argv.iter().map(|x| x.as_str()).collect();
        let e: Vec<&str> = envp.iter().map(|x| x.as_str()).collect();
        let base = if loader.is_some() {
            linux::LOADER_BIAS
        } else {
            0
        };
        linux::initial_stack_with(space, top, &a, Some(&e), entry, phdr, phnum, base)
    })();
    match built {
        Ok(sp) => Ok(LinuxImage {
            space,
            rip: loader.as_ref().map_or(entry, |l| l.0),
            rsp: sp,
            brk,
            code,
        }),
        Err(e) => {
            destroy(space);
            Err(e)
        }
    }
}

/// Every present user page of `space`: (virtual address, page-table entry).
pub fn user_pages(space: Space) -> Vec<(u64, u64)> {
    fn walk(table: u64, level: u8, base: u64, out: &mut Vec<(u64, u64)>) {
        let t = phys_to_virt(table) as *const u64;
        for i in 0..512u64 {
            let e = unsafe { *t.add(i as usize) };
            if e & vmm::PRESENT == 0 {
                continue;
            }
            let va = base | (i << (12 + 9 * (level as u64 - 1)));
            if level == 1 {
                out.push((va, e));
            } else {
                walk(e & vmm::ADDR_MASK, level - 1, va, out);
            }
        }
    }
    let mut out = Vec::new();
    let root = phys_to_virt(space.root) as *const u64;
    for i in 0..256u64 {
        let e = unsafe { *root.add(i as usize) };
        if e & vmm::PRESENT != 0 {
            walk(e & vmm::ADDR_MASK, 3, i << 39, &mut out);
        }
    }
    out
}

/// Frames mapped by more than one process (after a Linux fork): how many map each. A frame
/// that isn't here has one owner. Copy-on-write pages live here until one side writes.
static SHARED: SpinLock<alloc::collections::BTreeMap<u64, u32>> =
    SpinLock::new(alloc::collections::BTreeMap::new());

/// One more process maps `frame`.
pub fn share_frame(frame: u64) {
    *SHARED.lock().entry(frame).or_insert(1) += 1;
}

/// How many processes map `frame` (1 if it isn't shared).
pub fn frame_users(frame: u64) -> u32 {
    SHARED.lock().get(&frame).copied().unwrap_or(1)
}

/// A process stops mapping `frame`: freed if it was the last.
pub fn release_frame(frame: u64) {
    let mut t = SHARED.lock();
    match t.get_mut(&frame) {
        Some(n) if *n > 2 => *n -= 1,
        Some(_) => {
            t.remove(&frame); // one owner left
        }
        None => {
            drop(t);
            pmm::free(frame, 1);
        }
    }
}

fn destroy(space: Space) {
    fn free_level(table_phys: u64, level: u8) {
        let t = phys_to_virt(table_phys) as *mut u64;
        for i in 0..512 {
            let e = unsafe { *t.add(i) };
            if e & vmm::PRESENT == 0 {
                continue;
            }
            let child = e & vmm::ADDR_MASK;
            if level > 1 {
                free_level(child, level - 1);
                pmm::free(child, 1);
            } else {
                release_frame(child); // a page another process still maps stays
            }
        }
    }
    let root = phys_to_virt(space.root) as *mut u64;
    for i in 0..256 {
        let e = unsafe { *root.add(i) };
        if e & vmm::PRESENT != 0 {
            free_level(e & vmm::ADDR_MASK, 3);
            pmm::free(e & vmm::ADDR_MASK, 1);
        }
    }
    pmm::free(space.root, 1);
}

// ---- running -------------------------------------------------------------------------------

/// Events delivered to a waiting app (16 bytes: kind, id, key, reserved).
pub const EVENT_BYTES: usize = 16;
pub const EV_BUTTON: u32 = 2;
pub const EV_KEY: u32 = 3;

pub const KEY_ENTER: u32 = 0x1_0001;
pub const KEY_BACKSPACE: u32 = 0x1_0002;
pub const KEY_ESC: u32 = 0x1_0003;
pub const KEY_UP: u32 = 0x1_0004;
pub const KEY_DOWN: u32 = 0x1_0005;
pub const KEY_LEFT: u32 = 0x1_0006;
pub const KEY_RIGHT: u32 = 0x1_0007;
pub const KEY_TAB: u32 = 0x1_0008;
pub const KEY_DELETE: u32 = 0x1_0009;

#[derive(Clone, Copy)]
pub struct Event {
    pub kind: u32,
    pub id: u32,
    pub key: u32,
}

#[derive(Clone)]
pub enum Ending {
    Exited(u64),
    Killed { reason: String, rip: u64, addr: u64 },
    Refused(&'static str),
}

#[derive(Clone)]
pub struct Outcome {
    pub app: String,
    pub arg: u64,
    pub ending: Ending,
    pub output: Vec<String>,
    pub denied: Vec<String>,
    pub capabilities: String,
    pub syscalls: u64,
    pub runtime_us: u64,
    pub stack_top: u64,
    pub frames_leaked: i64,
    /// The reason the program gave when it exited (for example a WebAssembly trap).
    pub message: Option<String>,
    /// "native" or "wasm".
    pub kind: &'static str,
    /// Memory obtained with SYS_MAP, in bytes.
    pub heap_bytes: u64,
    /// Native code the WebAssembly runtime compiled and sealed, in bytes.
    pub code_bytes: u64,
    /// What the program handed back with SYS_EMIT.
    pub emitted: Vec<u8>,
}

/// Where a persistent app stands after an activation.
pub enum State {
    Waiting,
    Ended(Outcome),
}

pub static STATS: SpinLock<(u64, u64, u64)> = SpinLock::new((0, 0, 0)); // (runs, exited, killed)

fn fault_reason(vector: u64, error: u64) -> String {
    let base = crate::interrupts::exception_name(vector);
    if vector == 14 {
        let what = if error & 16 != 0 {
            "execute"
        } else if error & 2 != 0 {
            "write"
        } else {
            "read"
        };
        let why = if error & 32 != 0 {
            "protection-key violation"
        } else if error & 1 != 0 {
            "protection violation"
        } else {
            "unmapped address"
        };
        alloc::format!("{}: {} ({})", base, what, why)
    } else {
        String::from(base)
    }
}

/// The outcome recorded for a driver service that already ended elsewhere.
pub fn gone_outcome() -> Outcome {
    refused("driver", 0, "stopped during a storage request")
}

fn refused(name: &str, arg: u64, why: &'static str) -> Outcome {
    Outcome {
        app: String::from(name),
        arg,
        ending: Ending::Refused(why),
        output: Vec::new(),
        denied: Vec::new(),
        capabilities: String::new(),
        syscalls: 0,
        runtime_us: 0,
        stack_top: 0,
        frames_leaked: 0,
        message: None,
        kind: "native",
        heap_bytes: 0,
        code_bytes: 0,
        emitted: Vec::new(),
    }
}

/// Load the app in cell `name` into a new process (not yet started).
fn create(name: &str, arg: u64, persistent: bool) -> Result<u32, &'static str> {
    create_with(name, arg, persistent, None, None, &Extra::default())
}

/// What a Linux run may get beyond its manifest.
#[derive(Default)]
pub struct Extra<'a> {
    /// The owner's secret (ADR-0025).
    pub secret: Option<&'a str>,
    /// Run as a session (ADR-0028): in turns, this is its standard input, and its standard
    /// output is the result.
    pub session: Option<&'a [u8]>,
    /// The per-run network grant for a `net = "web"` cell: host, port, public only.
    pub web: Option<(&'a str, u16, bool)>,
}

/// `term`: run in a terminal window of (columns, rows) (Linux programs only).
fn create_with(
    name: &str,
    arg: u64,
    persistent: bool,
    input: Option<&[u8]>,
    term: Option<(u16, u16)>,
    extra: &Extra,
) -> Result<u32, &'static str> {
    let secret = extra.secret;
    if extra.web.is_some() && manifest_net(name).as_deref() != Some("web") {
        return Err("this app has no per-run network grant (net = \"web\")");
    }
    if PROCS.lock().len() >= MAX_PROCESSES {
        return Err("too many running apps");
    }
    // A cell holds either native code (app.elf) or a WebAssembly module (app.wasm). A module
    // runs inside the runtime cell's program, in this process, with *this* cell's capabilities.
    // A local app (written on this machine) is a module held in memory.
    let local = local_app(name);
    if is_local(name) && local.is_none() {
        return Err("that local app is gone (only the 8 newest are kept)");
    }
    let module: Option<&[u8]> = match &local {
        Some(l) => Some(&l.wasm[..]),
        None => cells::read(&alloc::format!("{}/app.wasm", name)),
    };
    let elf = match module {
        Some(_) => cells::read("wasm/app.elf").ok_or("the WebAssembly runtime cell is missing")?,
        None => program_elf(name)
            .ok_or("no such app (cell must contain a signed app.elf or app.wasm)")?,
    };
    if module.map(|m| m.len() > MAX_WASM_BYTES).unwrap_or(false) {
        return Err("WebAssembly module too large");
    }
    let (_, caps) = app_manifest(name).ok_or("app has no manifest")?;
    if input.map_or(false, |i| i.len() > MAX_WASM_BYTES) {
        return Err("input too large");
    }
    let fuel = cells::read(&alloc::format!("{}/manifest.toml", name))
        .and_then(|m| manifest_field(&String::from_utf8_lossy(m), "fuel"))
        .and_then(|v| v.parse::<u64>().ok())
        .map(|v| v.clamp(1_000, 10_000_000_000))
        .unwrap_or(DEFAULT_FUEL);
    let interpreter_only = cells::read(&alloc::format!("{}/manifest.toml", name))
        .and_then(|m| manifest_field(&String::from_utf8_lossy(m), "engine"))
        .map(|v| v == "interpreter")
        .unwrap_or(false);
    let free_before = pmm::stats().free_bytes;
    let abi_linux = cells::read(&alloc::format!("{}/manifest.toml", name))
        .and_then(|m| manifest_field(&String::from_utf8_lossy(m), "abi"))
        .is_some_and(|v| v == "linux");
    if term.is_some() && !abi_linux {
        return Err("only Linux programs run in a terminal");
    }
    let bias = if abi_linux && elf_is_dyn(elf) {
        linux::PROGRAM_BIAS
    } else {
        0
    };
    let (entry, segs) = parse_elf_at(elf, abi_linux, bias)?;
    // A dynamically linked Linux program names its loader; it comes from the signed runtime cell.
    let loader = if abi_linux {
        match elf_interp(elf) {
            Some(path) => {
                let bytes =
                    linux::runtime_file(path).ok_or("the Linux runtime has no such loader")?;
                Some(parse_elf_at(bytes, true, linux::LOADER_BIAS)?)
            }
            None => None,
        }
    } else {
        None
    };
    // Linux start-up needs the program headers' address and the end of the image (brk).
    let phdr_info = if abi_linux {
        let phoff = u64_at(elf, 32)?;
        let phnum = u16_at(elf, 56)? as u64;
        let at = segs
            .iter()
            .find(|s| {
                phoff >= s.offset - s.skip
                    && phoff < s.offset - s.skip + s.data.len() as u64 + s.skip
            })
            .map(|s| s.vaddr + (phoff - (s.offset - s.skip)));
        let _ = bias;
        Some((at.unwrap_or(0), phnum))
    } else {
        None
    };
    let linux_brk = abi_linux.then(|| {
        segs.iter()
            .map(|s| (s.vaddr + s.memsz + PAGE - 1) & !(PAGE - 1))
            .max()
            .unwrap_or(LOAD_MIN)
    });
    let space = new_user_space()?;
    let built: Result<(u64, (u64, u64)), &'static str> = (|| {
        for s in segs.iter().chain(loader.iter().flat_map(|l| l.1.iter())) {
            // The segment's bytes start `skip` into its first page.
            let mut off = 0;
            while off < s.memsz {
                let mut page = [0u8; PAGE as usize];
                let (from, to) = (
                    off.max(s.skip),
                    (off + PAGE).min(s.skip + s.data.len() as u64),
                );
                if from < to {
                    page[(from - off) as usize..(to - off) as usize]
                        .copy_from_slice(&s.data[(from - s.skip) as usize..(to - s.skip) as usize]);
                }
                map_fresh(space, s.vaddr + off, s.flags, &page)?;
                off += PAGE;
            }
            if abi_linux {
                linux::note_file_pages(space, s.vaddr, s.vaddr + s.skip + s.data.len() as u64);
            }
        }
        // Stack: randomised top within a 1 GiB window; the page below the stack stays unmapped.
        let slide = (random::u64() % (1 << 18)) * PAGE;
        let pages = if abi_linux {
            linux::STACK_PAGES_LINUX
        } else {
            STACK_PAGES
        };
        let top = STACK_REGION + slide + (pages + 1) * PAGE;
        for i in 1..=pages {
            map_fresh(space, top - i * PAGE, USER | WRITABLE | NO_EXECUTE, &[])?;
        }
        // The module, behind a small header, mapped read-only and never executable.
        let mut module_at = (0, 0);
        if let Some(m) = module {
            let mut blob = Vec::new();
            blob.try_reserve_exact(WASM_HEADER + m.len())
                .map_err(|_| "out of memory")?;
            blob.extend_from_slice(b"NOVAWASM");
            blob.extend_from_slice(&fuel.to_le_bytes());
            let n = name.len().min(48);
            blob.extend_from_slice(&(n as u64).to_le_bytes());
            blob.extend_from_slice(&name.as_bytes()[..n]);
            blob.resize(WASM_HEADER - 8, 0);
            blob.extend_from_slice(&(interpreter_only as u64).to_le_bytes()); // flags
            blob.resize(WASM_HEADER, 0);
            blob.extend_from_slice(m);
            let base = MODULE_REGION + (random::u64() % (1 << 18)) * PAGE;
            let mut off = 0;
            while off < blob.len() {
                map_fresh(
                    space,
                    base + off as u64,
                    USER | NO_EXECUTE,
                    &blob[off..blob.len().min(off + PAGE as usize)],
                )?;
                off += PAGE as usize;
            }
            module_at = (base, blob.len() as u64);
        } else if let Some(data) = input {
            // Input for a filter program (e.g. source for the compiler): read-only, NX.
            let base = MODULE_REGION + (random::u64() % (1 << 18)) * PAGE;
            let mut off = 0;
            while off < data.len() {
                map_fresh(
                    space,
                    base + off as u64,
                    USER | NO_EXECUTE,
                    &data[off..data.len().min(off + PAGE as usize)],
                )?;
                off += PAGE as usize;
            }
            module_at = (base, data.len() as u64);
        }
        if let Some((phdr, phnum)) = phdr_info {
            // Linux: argc, argv, envp and the auxiliary vector on the stack.
            // Arguments from the signed manifest (`args = "a b c"`): never from the caller.
            let args = cells::read(&alloc::format!("{}/manifest.toml", name))
                .and_then(|m| manifest_field_max(&String::from_utf8_lossy(m), "args", 256))
                .unwrap_or_default();
            let args: Vec<&str> = args.split_whitespace().take(15).collect();
            // Environment from the signed manifest (`env = "NAME=value ..."`), checked.
            let env = cells::read(&alloc::format!("{}/manifest.toml", name))
                .and_then(|m| manifest_field_max(&String::from_utf8_lossy(m), "env", 1024))
                .unwrap_or_default();
            let mut env = linux::manifest_env(&env)?;
            // The owner's secret for this cell (ADR-0025), if its manifest asks for one.
            if let (Some(var), Some(v)) = (manifest_secret(name), secret) {
                env.push(alloc::format!("{}={}", var, v));
            }
            let env: Vec<&str> = env.iter().map(|s| s.as_str()).collect();
            let base = if loader.is_some() {
                linux::LOADER_BIAS
            } else {
                0
            };
            let sp = linux::initial_stack(
                space,
                top,
                name,
                &args,
                term.is_some(),
                &env,
                entry,
                phdr,
                phnum,
                base,
            )?;
            return Ok((sp + 8, module_at)); // ctx.rsp = top - 8 below → sp
        }
        Ok((top, module_at))
    })();
    let (stack_top, module_at) = match built {
        Ok(t) => t,
        Err(e) => {
            destroy(space);
            return Err(e);
        }
    };
    let pid = NEXT_PID.fetch_add(1, Ordering::Relaxed);
    let ctx = if abi_linux {
        // With a loader, the loader runs first (and finds the program through AT_ENTRY).
        let rip = loader.as_ref().map_or(entry, |l| l.0);
        Ctx {
            rip,
            rsp: stack_top - 8,
            rflags: 0x202,
            ..Default::default()
        }
    } else {
        Ctx {
            rip: entry,
            rsp: stack_top - 8,
            rdi: arg,
            rsi: module_at.0,
            rdx: module_at.1,
            rflags: 0x202,
            ..Default::default()
        }
    };
    PROCS.lock().push(Proc {
        pid,
        name: String::from(name),
        space,
        caps,
        ctx,
        fx: clean_fx(),
        wait_buf: 0,
        ui: None,
        ui_version: 0,
        ui_error: None,
        output: Vec::new(),
        denied: Vec::new(),
        syscalls: 0,
        stack_top,
        free_before,
        started_us: time::now_us(),
        persistent,
        heap_next: HEAP_REGION + (random::u64() % (1 << 18)) * PAGE,
        heap_used: 0,
        exit_message: None,
        // The runtime program itself (started directly for its self-test) counts too.
        wasm: module.is_some() || name == "wasm",
        code_bytes: 0,
        emitted: Vec::new(),
        store_ns: match &local {
            Some(l) => alloc::format!("local:{}", l.title),
            None => String::from(name),
        },
        volume: None,
        device: None,
        mmio_pages: Vec::new(),
        dma_next: DMA_REGION,
        mailbox: None,
        pkeys: Vec::new(),
        pkru: 0,
        budget_us: cells::read(&alloc::format!("{}/manifest.toml", name))
            .and_then(|m| manifest_field_max(&String::from_utf8_lossy(m), "cpu_ms", 16))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map_or(BUDGET_US, |ms| ms.clamp(100, MAX_BUDGET_MS) * 1000),
        surface: Vec::new(),
        linux: linux_brk.map(|b| {
            let mut l = linux::Linux::new(b);
            // Network hosts from the signed manifest (`net = "host:port ..."`, ADR-0022).
            if let Some(list) = cells::read(&alloc::format!("{}/manifest.toml", name))
                .and_then(|m| manifest_field_max(&String::from_utf8_lossy(m), "net", 512))
            {
                if list.trim() != "web" {
                    l.set_net(&list);
                }
            }
            // `net = "web"`: only the host this run was granted (ADR-0028).
            if let Some((host, port, public)) = extra.web {
                l.grant_web(host, port, public);
            }
            if let Some(input) = extra.session {
                l.make_session(input);
            }
            if let Some(grant) = cells::read(&alloc::format!("{}/manifest.toml", name))
                .and_then(|m| manifest_field_max(&String::from_utf8_lossy(m), "repo", 128))
            {
                l.set_repo(&grant);
            }
            for sg in segs.iter().chain(loader.iter().flat_map(|l| l.1.iter())) {
                if sg.flags & NO_EXECUTE == 0 {
                    l.add_code(sg.vaddr, sg.vaddr + sg.memsz);
                }
            }
            if let Some((cols, rows)) = term {
                linux::attach_terminal(&mut l, cols, rows, pid);
            }
            l
        }),
    });
    if module.is_some() {
        crate::klog!(
            "app '{}' pid {} loaded: WebAssembly module {} bytes, fuel {}, caps [{}]",
            name,
            pid,
            module_at.1 - WASM_HEADER as u64,
            fuel,
            caps_list(caps)
        );
    } else if module_at.1 != 0 {
        crate::klog!(
            "app '{}' pid {} loaded: entry {:#x}, input {} bytes, caps [{}]",
            name,
            pid,
            entry,
            module_at.1,
            caps_list(caps)
        );
    } else {
        crate::klog!(
            "app '{}' pid {} loaded: entry {:#x}, caps [{}]",
            name,
            pid,
            entry,
            caps_list(caps)
        );
    }
    Ok(pid)
}

/// Run `pid` until it waits, exits, faults or exhausts its budget.
///
/// This may be *nested*: the disk driver runs from inside another task's system call
/// (a storage request). Then the outer task's state is set aside: its SIMD registers
/// saved, a fresh trap stack carved below the current one, and afterwards everything
/// restored, its address space reactivated and its CPU budget extended by the time the
/// driver took.
fn activate(pid: u32, event: Option<Event>) -> State {
    let (mut space, mut ctx, fx_ptr, wait_buf, pkru, lx, budget, parked, turn_end) = {
        let mut procs = PROCS.lock();
        let Some(p) = procs.iter_mut().find(|p| p.pid == pid) else {
            return State::Ended(refused("?", 0, "no such process"));
        };
        // A terminal session: a turn of TERM_TURN_US, resuming where it parked.
        let parked = linux::begin_turn(p);
        let turn_end = if p.linux.as_ref().is_some_and(|l| l.terminal())
            && !linux::TURNS_OFF.load(Ordering::Relaxed)
        {
            time::now_us() + linux::TERM_TURN_US
        } else {
            0
        };
        (
            p.space,
            p.ctx,
            &*p.fx as *const Fx as u64,
            p.wait_buf,
            p.pkru,
            p.linux.as_ref().map(|l| l.fs_base()),
            p.budget_us,
            parked,
            turn_end,
        )
    };
    let outer_linux = CUR_LINUX.load(Ordering::Relaxed);
    let outer_fs = arch::rdmsr(MSR_FS_BASE); // a nested driver must not keep a Linux task's TLS
                                             // Protection-key rights are per process (the outer task's are put back afterwards).
    let outer_pkru = arch::rdpkru();
    let outer = CUR_PID.load(Ordering::Relaxed);
    let outer_space = if outer != 0 {
        PROCS
            .lock()
            .iter()
            .find(|p| p.pid == outer)
            .map(|p| p.space)
    } else {
        None
    };
    let saved_running = RUNNING.load(Ordering::Relaxed);
    let saved_rsp = SAVED_RSP.load(Ordering::Relaxed);
    let saved_deadline = DEADLINE_US.load(Ordering::Relaxed);
    let t0 = time::now_us();
    let mut event_ok = true;
    let result = unsafe {
        arch::cli();
        let saved_fx = nova_cur_fx;
        let saved_top = nova_trap_stack_top;
        if outer != 0 {
            fx_save(saved_fx as *mut u8);
            let here: u64;
            core::arch::asm!("mov {}, rsp", out(reg) here, options(nomem, nostack));
            let top = (here - 4096) & !15;
            nova_trap_stack_top = top;
            crate::gdt::set_rsp0(top);
        }
        space.activate();
        if let Some(ev) = event {
            let mut bytes = [0u8; EVENT_BYTES];
            bytes[0..4].copy_from_slice(&ev.kind.to_le_bytes());
            bytes[4..8].copy_from_slice(&ev.id.to_le_bytes());
            bytes[8..12].copy_from_slice(&ev.key.to_le_bytes());
            event_ok = copy_to_user(space, wait_buf, &bytes).is_ok();
            ctx.rax = ev.kind as u64;
        }
        let r = if event_ok {
            CUR_PID.store(pid, Ordering::Relaxed);
            nova_cur_fx = fx_ptr;
            let deadline = time::now_us() + budget;
            DEADLINE_US.store(deadline, Ordering::Relaxed);
            arm_watchdog(); // tickless: a check-in every 250 ms while this task runs
            RUNNING.store(true, Ordering::Relaxed);
            arch::wrpkru(pkru);
            CUR_LINUX.store(lx.is_some(), Ordering::Relaxed);
            let mut fs = lx.unwrap_or(0);
            let mut ctx = ctx;
            // A parked terminal session starts by picking a thread (they are all saved).
            let mut resume_parked = parked && lx.is_some();
            if turn_end != 0 && !parked {
                SLICE_END_US.store(turn_end, Ordering::Relaxed); // its first turn ends too
                arm_watchdog();
            }
            let r = 'run: loop {
                if !resume_parked {
                    arch::wrmsr(MSR_FS_BASE, fs); // TLS base: per process (and thread), never shared
                    let r = nova_resume_user(&ctx, SAVED_RSP.as_ptr());
                    if r == RESULT_RESUME && lx.is_some() {
                        ctx = SWITCH_CTX;
                        fs = arch::rdmsr(MSR_FS_BASE); // the thread's TLS base, as it set it
                        let fx = core::ptr::replace(&raw mut SWITCH_FX, None);
                        if let Some(p) = PROCS.lock().iter_mut().find(|p| p.pid == pid) {
                            if let Some(fx) = fx {
                                p.fx.0.copy_from_slice(&fx);
                            }
                            space = p.space; // execve gave the process a new address space
                        }
                        space.activate();
                        continue 'run;
                    }
                    if r != RESULT_SWITCH || lx.is_none() {
                        break r;
                    }
                }
                // A Linux thread gave up the CPU: pick the next one of this process.
                let mut out = if resume_parked {
                    None
                } else {
                    Some(SWITCH_CTX)
                };
                resume_parked = false;
                // Copies into the program's memory (a signal frame for the next thread) go
                // through its own page tables: the running process's now (a child process
                // that just ended has handed over to its parent).
                if let Some(p) = PROCS.lock().iter().find(|p| p.pid == pid) {
                    space = p.space;
                }
                space.activate();
                loop {
                    if out.is_none() {
                        // Threads wait on sockets: fetch readiness from the network (unlocked).
                        // Time spent on the program's behalf while it waits, not its CPU time.
                        let t0 = time::now_us();
                        linux::refresh_sockets(pid);
                        DEADLINE_US.fetch_add(time::now_us() - t0, Ordering::Relaxed);
                    }
                    let next = match PROCS.lock().iter_mut().find(|p| p.pid == pid) {
                        Some(p) => linux::switch(p, out.take()),
                        None => linux::Next::Deadlock,
                    };
                    match next {
                        linux::Next::Run {
                            ctx: c,
                            fs_base,
                            switch_at,
                            space: sp,
                        } => {
                            ctx = c;
                            fs = fs_base;
                            space = sp; // a thread of another process of the family
                            space.activate(); // leaving user mode switched to the kernel's tables
                            SLICE_END_US.store(switch_at, Ordering::Relaxed);
                            arm_watchdog();
                            continue 'run;
                        }
                        linux::Next::Idle(until) => {
                            // Every thread sleeps or waits with a timeout: idle until the
                            // first wakes. Waiting isn't CPU time, so the budget moves on.
                            let t0 = time::now_us();
                            SLICE_END_US.store(until, Ordering::Relaxed);
                            while time::now_us() < until {
                                arm_watchdog();
                                arch::sti_hlt();
                                arch::cli();
                            }
                            DEADLINE_US.fetch_add(time::now_us() - t0, Ordering::Relaxed);
                        }
                        linux::Next::Deadlock => break 'run RESULT_DEADLOCK,
                        linux::Next::End => break 'run RESULT_EXIT,
                        linux::Next::Park(wake) => {
                            // A terminal session's turn is over: every thread is saved.
                            if let Some(p) = PROCS.lock().iter_mut().find(|p| p.pid == pid) {
                                linux::park(p, wake);
                            }
                            break 'run RESULT_WAIT;
                        }
                    }
                }
            };
            if lx.is_some() {
                SLICE_END_US.store(0, Ordering::Relaxed);
                // Picking threads ran on the program's page tables; it may be about to be
                // torn down: back to the kernel's.
                vmm::kernel_space().activate();
            }
            CUR_LINUX.store(outer_linux, Ordering::Relaxed);
            arch::wrmsr(MSR_FS_BASE, outer_fs);
            let now = arch::rdpkru();
            arch::wrpkru(outer_pkru);
            if let Some(p) = PROCS.lock().iter_mut().find(|p| p.pid == pid) {
                p.pkru = now;
            }
            r
        } else {
            vmm::kernel_space().activate();
            RESULT_FAULT
        };
        RUNNING.store(saved_running, Ordering::Relaxed);
        SAVED_RSP.store(saved_rsp, Ordering::Relaxed);
        CUR_PID.store(outer, Ordering::Relaxed);
        nova_cur_fx = saved_fx;
        if outer != 0 {
            nova_trap_stack_top = saved_top;
            crate::gdt::set_rsp0(saved_top);
            fx_restore(saved_fx as *const u8);
            DEADLINE_US.store(saved_deadline + (time::now_us() - t0), Ordering::Relaxed);
            if let Some(s) = outer_space {
                s.activate();
            }
        }
        r
    };
    let state = if result == RESULT_WAIT {
        State::Waiting
    } else {
        finish(pid, result)
    };
    if outer != 0 {
        arm_watchdog();
    } else {
        arch::sti();
    }
    state
}

/// Start a driver *service*: a persistent driver cell holding one device grant, run until
/// it first waits for a request. May be called from inside another task's system call
/// (restarting a crashed disk driver mid-request). Returns its pid.
pub fn start_driver(
    name: &str,
    input: &[u8],
    grant: crate::devices::DeviceGrant,
) -> Result<u32, String> {
    if NESTED_DRIVER.load(Ordering::Relaxed) {
        crate::devices::release(grant);
        return Err(String::from("a driver can't start another driver"));
    }
    let pid = match create_with(name, 0, true, Some(input), None, &Extra::default()) {
        Ok(p) => p,
        Err(e) => {
            crate::devices::release(grant);
            return Err(String::from(e));
        }
    };
    let mut grant = Some(grant);
    if let Some(p) = PROCS.lock().iter_mut().find(|p| p.pid == pid) {
        p.device = grant.take();
    }
    if let Some(g) = grant {
        crate::devices::release(g);
    }
    match driver_activate(pid, None) {
        State::Waiting => Ok(pid),
        State::Ended(o) => Err(match (&o.ending, &o.message) {
            (_, Some(m)) => m.clone(),
            (Ending::Killed { reason, .. }, _) => reason.clone(),
            (Ending::Refused(r), _) => String::from(*r),
            (Ending::Exited(c), _) => alloc::format!("exited with {}", c),
        }),
    }
}

static NESTED_DRIVER: AtomicBool = AtomicBool::new(false);

fn driver_activate(pid: u32, ev: Option<Event>) -> State {
    NESTED_DRIVER.store(true, Ordering::Relaxed);
    let st = activate(pid, ev);
    NESTED_DRIVER.store(false, Ordering::Relaxed);
    st
}

/// Hand one request to a driver service (its mailbox is already filled in). Works from
/// the desktop, the agent, or nested inside another task's system call.
pub fn call_driver(pid: u32, ev: Event) -> State {
    if NESTED_DRIVER.load(Ordering::Relaxed) {
        return State::Ended(refused("?", 0, "a driver can't call a driver"));
    }
    if !PROCS
        .lock()
        .iter()
        .any(|p| p.pid == pid && p.device.is_some())
    {
        return State::Ended(refused("?", 0, "no such driver"));
    }
    driver_activate(pid, Some(ev))
}

/// Where a driver service's requests and data go (physical pages; kernel use only).
pub fn driver_mailbox(pid: u32) -> Option<(u64, Vec<u64>)> {
    PROCS
        .lock()
        .iter()
        .find(|p| p.pid == pid)
        .and_then(|p| p.mailbox.clone())
}

/// A display driver's surface pages (physical; kernel use only).
pub fn driver_surface(pid: u32) -> Vec<u64> {
    PROCS
        .lock()
        .iter()
        .find(|p| p.pid == pid)
        .map(|p| p.surface.clone())
        .unwrap_or_default()
}

/// The interrupt slot routed to a driver service's device, if any.
pub fn driver_irq(pid: u32) -> Option<usize> {
    PROCS
        .lock()
        .iter()
        .find(|p| p.pid == pid)
        .and_then(|p| p.device.as_ref().and_then(crate::devices::irq_slot))
}

/// Stop a driver service (its device is stopped and fenced by `finish`).
pub fn stop_driver(pid: u32) {
    if PROCS
        .lock()
        .iter()
        .any(|p| p.pid == pid && p.device.is_some())
    {
        finish(pid, RESULT_EXIT);
    }
}

/// Tear a process down and describe how it ended.
fn finish(pid: u32, result: u64) -> State {
    let Some(p) = ({
        let mut procs = PROCS.lock();
        procs
            .iter()
            .position(|p| p.pid == pid)
            .map(|i| procs.remove(i))
    }) else {
        return State::Ended(refused("?", 0, "no such process"));
    };
    let mut p = p;
    let unsaved = linux::finish(&mut p);
    if !unsaved.is_empty() {
        let ns = linux::folder(&p.name);
        for (k, v) in unsaved {
            let _ = crate::storage::put(&ns, &k, &v);
        }
    }
    // A driver's device: unmap its registers (they aren't RAM), stop its DMA and remove its
    // IOMMU domain, and only then let `destroy` free the DMA buffers.
    for va in core::mem::take(&mut p.mmio_pages) {
        let _ = p.space.unmap(va);
    }
    if let Some(g) = p.device.take() {
        crate::devices::release(g);
    }
    {
        let mut d = DMA_IOVAS.lock();
        let mine: Vec<u64> = d.iter().filter(|e| e.0 == p.pid).map(|e| e.1).collect();
        if !mine.is_empty() {
            crate::devices::note_freed(mine);
        }
        d.retain(|e| e.0 != p.pid);
    }
    destroy(p.space);
    let leaked = (p.free_before as i64 - pmm::stats().free_bytes as i64) / PAGE as i64;
    let mut st = STATS.lock();
    st.0 += 1;
    let ending = match result {
        RESULT_EXIT => {
            st.1 += 1;
            Ending::Exited(EXIT_CODE.load(Ordering::Relaxed))
        }
        RESULT_DEADLOCK => {
            st.2 += 1;
            let who = p.exit_message.take().unwrap_or_default();
            Ending::Killed {
                reason: alloc::format!(
                    "deadlock: every thread waits for another, with no timeout ({})",
                    who
                ),
                rip: 0,
                addr: 0,
            }
        }
        RESULT_WATCHDOG => {
            st.2 += 1;
            Ending::Killed {
                reason: alloc::format!("watchdog: exceeded {} ms CPU budget", p.budget_us / 1000),
                rip: 0,
                addr: 0,
            }
        }
        _ => {
            st.2 += 1;
            Ending::Killed {
                reason: fault_reason(
                    KILL_VECTOR.load(Ordering::Relaxed),
                    KILL_ERROR.load(Ordering::Relaxed),
                ),
                rip: KILL_RIP.load(Ordering::Relaxed),
                addr: KILL_ADDR.load(Ordering::Relaxed),
            }
        }
    };
    drop(st);
    if p.linux.as_ref().is_some_and(|l| l.raw_overflow) {
        p.exit_message
            .get_or_insert_with(|| String::from("output too large"));
    }
    let out = Outcome {
        app: p.name.clone(),
        arg: 0,
        ending,
        output: p.output,
        denied: p.denied,
        capabilities: caps_list(p.caps),
        syscalls: p.syscalls,
        runtime_us: time::now_us() - p.started_us,
        stack_top: p.stack_top,
        frames_leaked: if p.persistent { 0 } else { leaked },
        message: p.exit_message,
        kind: if p.wasm { "wasm" } else { "native" },
        heap_bytes: p.heap_used,
        code_bytes: p.code_bytes,
        // A session's result is its raw standard output (ADR-0028).
        emitted: match p.linux.as_mut() {
            Some(l) if !l.raw_out.is_empty() => core::mem::take(&mut l.raw_out),
            _ => p.emitted,
        },
    };
    match &out.ending {
        Ending::Exited(c) => match &out.message {
            Some(m) => crate::klog!("app '{}' pid {} exited with {}: {}", out.app, pid, c, m),
            None => crate::klog!("app '{}' pid {} exited with {}", out.app, pid, c),
        },
        Ending::Killed { reason, rip, addr } => {
            crate::klog!(
                "app '{}' pid {} STOPPED: {} at rip {:#x} addr {:#x}; kernel unaffected",
                out.app,
                pid,
                reason,
                rip,
                addr
            )
        }
        Ending::Refused(r) => crate::klog!("app '{}' refused: {}", out.app, r),
    }
    State::Ended(out)
}

/// Run a one-shot program in cell `name` with argument `arg`. Blocks until it ends.
pub fn run(name: &str, arg: u64) -> Outcome {
    if RUNNING.load(Ordering::Relaxed) {
        return refused(name, arg, "another task is running");
    }
    let pid = match create(name, arg, false) {
        Ok(p) => p,
        Err(e) => return refused(name, arg, e),
    };
    match activate(pid, None) {
        State::Ended(mut o) => {
            o.arg = arg;
            o
        }
        // Unreachable: one-shot tasks cannot wait (SYS_WAIT returns EINVAL).
        State::Waiting => match finish(pid, RESULT_FAULT) {
            State::Ended(o) => o,
            State::Waiting => refused(name, arg, "internal"),
        },
    }
}

/// Run a one-shot program with `input` mapped read-only into it (rsi, rdx).
pub fn run_with_input(name: &str, arg: u64, input: &[u8]) -> Outcome {
    if RUNNING.load(Ordering::Relaxed) {
        return refused(name, arg, "another task is running");
    }
    let pid = match create_with(name, arg, false, Some(input), None, &Extra::default()) {
        Ok(p) => p,
        Err(e) => return refused(name, arg, e),
    };
    match activate(pid, None) {
        State::Ended(o) => o,
        State::Waiting => match finish(pid, RESULT_FAULT) {
            State::Ended(o) => o,
            State::Waiting => refused(name, arg, "internal"),
        },
    }
}

/// Run a one-shot program with `input` and read access to one partition. The size of the
/// partition is its argument (rdi).
pub fn run_with_volume(name: &str, input: &[u8], grant: crate::storage::Grant) -> Outcome {
    if RUNNING.load(Ordering::Relaxed) {
        return refused(name, 0, "another task is running");
    }
    let pid = match create_with(name, grant.bytes(), false, Some(input), None, &Extra::default()) {
        Ok(p) => p,
        Err(e) => return refused(name, 0, e),
    };
    if let Some(p) = PROCS.lock().iter_mut().find(|p| p.pid == pid) {
        p.volume = Some(grant);
    }
    match activate(pid, None) {
        State::Ended(o) => o,
        State::Waiting => match finish(pid, RESULT_FAULT) {
            State::Ended(o) => o,
            State::Waiting => refused(name, 0, "internal"),
        },
    }
}

/// Run a one-shot driver cell with one device granted. The grant is always released.
pub fn run_with_device(name: &str, input: &[u8], grant: crate::devices::DeviceGrant) -> Outcome {
    if RUNNING.load(Ordering::Relaxed) {
        crate::devices::release(grant);
        return refused(name, 0, "another task is running");
    }
    let pid = match create_with(name, 0, false, Some(input), None, &Extra::default()) {
        Ok(p) => p,
        Err(e) => {
            crate::devices::release(grant);
            return refused(name, 0, e);
        }
    };
    let mut grant = Some(grant);
    if let Some(p) = PROCS.lock().iter_mut().find(|p| p.pid == pid) {
        p.device = grant.take();
    }
    if let Some(g) = grant {
        crate::devices::release(g);
    }
    match activate(pid, None) {
        State::Ended(o) => o,
        State::Waiting => match finish(pid, RESULT_FAULT) {
            State::Ended(o) => o,
            State::Waiting => refused(name, 0, "internal"),
        },
    }
}

/// Result of compiling Lumen source on this machine.
pub enum Compiled {
    /// (app name to launch or run, title, capabilities, windowed)
    Ok {
        name: String,
        title: String,
        caps: String,
        windowed: bool,
        wasm_bytes: usize,
        us: u64,
    },
    Err {
        line: u32,
        col: u32,
        msg: String,
    },
}

/// Compile Lumen source with the sandboxed compiler (the `lumenc` cell: no capability except
/// `emit`), then register the result as a local app.
pub fn compile_lumen(source: &str) -> Compiled {
    let r = compile_lumen_quiet(source);
    // Apps written here are kept by *source*: after a restart they are rebuilt by the
    // sandboxed compiler, so their capabilities always come from what the source declares.
    if let Compiled::Ok { title, .. } = &r {
        if crate::storage::available() && crate::storage::list(STUDIO_NS).len() < 32 {
            let _ = crate::storage::put(STUDIO_NS, title, source.as_bytes());
        }
    }
    r
}

/// Where Lumen Studio keeps the source of apps written on this machine.
pub const STUDIO_NS: &str = "nova.studio";

/// Rebuild the saved local apps (at boot, once storage is up). Returns how many.
pub fn restore_local_apps() -> usize {
    let mut n = 0;
    for (title, _) in crate::storage::list(STUDIO_NS)
        .into_iter()
        .take(MAX_LOCAL_APPS)
    {
        let Some(src) = crate::storage::get(STUDIO_NS, &title) else {
            continue;
        };
        if let Ok(text) = core::str::from_utf8(&src) {
            if matches!(compile_lumen_quiet(text), Compiled::Ok { .. }) {
                n += 1;
            }
        }
    }
    n
}

/// Local apps currently registered: (name, title).
pub fn local_apps() -> Vec<(String, String)> {
    LOCAL_APPS
        .lock()
        .iter()
        .map(|a| (a.name.clone(), a.title.clone()))
        .collect()
}

fn compile_lumen_quiet(source: &str) -> Compiled {
    let t0 = time::now_us();
    let o = run_with_input("lumenc", 0, source.as_bytes());
    let us = time::now_us() - t0;
    let bad = |msg: String| Compiled::Err {
        line: 0,
        col: 0,
        msg,
    };
    match &o.ending {
        Ending::Exited(0) => {}
        Ending::Exited(c) => {
            return bad(alloc::format!(
                "the compiler stopped (exit {}): {}",
                c,
                o.message.clone().unwrap_or_default()
            ))
        }
        Ending::Killed { reason, .. } => {
            return bad(alloc::format!("the compiler was stopped: {}", reason))
        }
        Ending::Refused(r) => return bad(alloc::format!("the compiler could not start: {}", r)),
    }
    // Output: "OK\n<title>\n<caps>\n<w|p>\n" + wasm, or "ERR\n<line>\n<col>\n<message>".
    let out = &o.emitted;
    let mut fields = Vec::new();
    let mut at = 0;
    for _ in 0..4 {
        let Some(n) = out[at..].iter().position(|&b| b == b'\n') else {
            break;
        };
        fields.push(String::from_utf8_lossy(&out[at..at + n]).into_owned());
        at += n + 1;
    }
    match fields.first().map(|s| s.as_str()) {
        Some("OK") if fields.len() == 4 => {
            let wasm = out[at..].to_vec();
            let n = wasm.len();
            let name = register_local(&fields[1], &fields[2], wasm);
            Compiled::Ok {
                name,
                title: fields[1].clone(),
                caps: fields[2].clone(),
                windowed: fields[3] == "w",
                wasm_bytes: n,
                us,
            }
        }
        Some("ERR") if fields.len() >= 3 => Compiled::Err {
            line: fields[1].parse().unwrap_or(0),
            col: fields[2].parse().unwrap_or(0),
            msg: String::from_utf8_lossy(&out[at..])
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect(),
        },
        _ => bad(String::from("the compiler returned nothing usable")),
    }
}

/// Start a windowed app: load it and run it until it first waits for an event.
pub fn spawn(name: &str, arg: u64) -> Result<(u32, State), Outcome> {
    if RUNNING.load(Ordering::Relaxed) {
        return Err(refused(name, arg, "another task is running"));
    }
    let pid = create(name, arg, true).map_err(|e| refused(name, arg, e))?;
    Ok((pid, activate(pid, None)))
}

/// Deliver one event to a waiting app.
pub fn deliver(pid: u32, ev: Event) -> State {
    if RUNNING.load(Ordering::Relaxed) {
        return State::Waiting;
    }
    activate(pid, Some(ev))
}

/// End a waiting app (its window was closed).
pub fn kill(pid: u32) {
    if PROCS.lock().iter().any(|p| p.pid == pid) {
        finish(pid, RESULT_EXIT);
    }
}

// ---- terminal sessions (Linux programs in a terminal window) ---------------------------------

pub fn init_terminal() {
    linux::init_terminal();
}

pub fn terminal_turns_off() -> bool {
    linux::TURNS_OFF.load(Ordering::Relaxed)
}

/// Start a Linux program in a terminal of `cols` x `rows`; it runs its first turn.
pub fn spawn_terminal(
    name: &str,
    cols: u16,
    rows: u16,
    secret: Option<&str>,
) -> Result<(u32, State), Outcome> {
    if RUNNING.load(Ordering::Relaxed) {
        return Err(refused(name, 0, "another task is running"));
    }
    seed_home(name);
    let pid = create_with(
        name,
        0,
        false,
        None,
        Some((cols.clamp(2, 400), rows.clamp(2, 200))),
        &Extra {
            secret,
            ..Extra::default()
        },
    )
    .map_err(|e| refused(name, 0, e))?;
    Ok((pid, activate(pid, None)))
}

/// Start a Linux program as a session (ADR-0028): it runs in turns like a terminal program,
/// reads `stdin`, and its raw standard output is the result (`Outcome::emitted`). `web`:
/// the one host and port a `net = "web"` cell may reach this run, and whether only public
/// addresses. Drive it with `term_turn` until it ends.
pub fn spawn_session(
    name: &str,
    stdin: &[u8],
    web: Option<(&str, u16, bool)>,
) -> Result<(u32, State), Outcome> {
    if RUNNING.load(Ordering::Relaxed) {
        return Err(refused(name, 0, "another task is running"));
    }
    if stdin.len() > 1 << 20 {
        return Err(refused(name, 0, "input too large"));
    }
    let pid = create_with(
        name,
        0,
        false,
        None,
        None,
        &Extra {
            session: Some(stdin),
            web,
            ..Extra::default()
        },
    )
    .map_err(|e| refused(name, 0, e))?;
    Ok((pid, activate(pid, None)))
}

/// Give a parked session its next turn if it wants one (keys, output taken, a timer).
/// None: it didn't need one (it uses no CPU while it waits).
pub fn term_turn(pid: u32) -> Option<State> {
    if RUNNING.load(Ordering::Relaxed) {
        return None;
    }
    let now = time::now_us();
    let wants = PROCS
        .lock()
        .iter()
        .find(|p| p.pid == pid)
        .map(|p| linux::wants_turn(p, now));
    match wants {
        None => Some(State::Ended(gone_outcome())),
        Some(false) => None,
        Some(true) => Some(activate(pid, None)),
    }
}

pub fn term_input(pid: u32, bytes: &[u8]) {
    if let Some(p) = PROCS.lock().iter_mut().find(|p| p.pid == pid) {
        linux::tty_input(p, bytes);
    }
}

pub fn term_output(pid: u32, max: usize) -> Vec<u8> {
    PROCS
        .lock()
        .iter_mut()
        .find(|p| p.pid == pid)
        .map(|p| linux::tty_output(p, max))
        .unwrap_or_default()
}

pub fn term_resize(pid: u32, cols: u16, rows: u16) {
    if let Some(p) = PROCS.lock().iter_mut().find(|p| p.pid == pid) {
        linux::tty_resize(p, cols.clamp(2, 400), rows.clamp(2, 200));
    }
}

/// The store namespace of a Linux app's home folder.
pub fn linux_folder(cell: &str) -> String {
    linux::folder(cell)
}

/// A Linux program's threads and their waits (agent `lx-state`).
pub fn linux_state(pid: u32) -> Option<String> {
    PROCS
        .lock()
        .iter()
        .find(|p| p.pid == pid)
        .map(linux::describe_state)
}

/// (foreground process group, raw mode, echo).
pub fn term_info(pid: u32) -> Option<(u32, bool, bool)> {
    PROCS
        .lock()
        .iter()
        .find(|p| p.pid == pid)
        .and_then(linux::tty_info)
}

/// The app's current UI description and its version (bumps on every update).
pub fn ui_of(pid: u32) -> Option<(ui_proto::Tree, u64, Option<&'static str>)> {
    let procs = PROCS.lock();
    let p = procs.iter().find(|p| p.pid == pid)?;
    Some((p.ui.clone().unwrap_or_default(), p.ui_version, p.ui_error))
}

pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub caps: String,
    pub syscalls: u64,
    pub kind: &'static str,
    pub heap_bytes: u64,
    /// A driver service (holds a device grant), not an app.
    pub driver: bool,
}

pub fn list() -> Vec<ProcInfo> {
    PROCS
        .lock()
        .iter()
        .map(|p| ProcInfo {
            pid: p.pid,
            name: p.name.clone(),
            caps: caps_list(p.caps),
            syscalls: p.syscalls,
            kind: if p.wasm { "wasm" } else { "native" },
            heap_bytes: p.heap_used,
            driver: p.device.is_some(),
        })
        .collect()
}

// ---- SMEP / SMAP proof with real user pages ---------------------------------------------------

/// Map a user page holding `ret` into a scratch address space and confirm the kernel
/// can neither read it (SMAP) nor execute it (SMEP), except inside an explicit
/// stac/clac window for reading.
pub fn supervisor_probes() -> Result<[(&'static str, bool, bool); 3], &'static str> {
    let space = new_user_space()?;
    let va = 0x50_0000;
    map_fresh(space, va, USER, &[0xC3; 16])?;
    let (smap_read, smep_exec, window_read);
    unsafe {
        let flags = crate::arch::interrupts_enabled();
        arch::cli();
        space.activate();
        smap_read = crate::probe::read_faults(va);
        smep_exec = crate::probe::exec_faults(va);
        arch::stac();
        window_read = crate::probe::read_faults(va);
        arch::clac();
        vmm::kernel_space().activate();
        if flags {
            arch::sti();
        }
    }
    destroy(space);
    Ok([
        ("kernel reads user memory (SMAP)", true, smap_read),
        ("kernel executes user code (SMEP)", true, smep_exec),
        (
            "kernel reads user memory in stac window (control)",
            false,
            window_read,
        ),
    ])
}

/// Feed the loader hand-crafted malicious executables and confirm each is refused.
pub fn loader_self_test() -> Result<usize, &'static str> {
    fn elf(segments: &[(u32, u64, u64, u64)], entry: u64) -> Vec<u8> {
        // (flags, vaddr, filesz, memsz); file data follows the headers.
        let mut b = alloc::vec![0u8; 64 + 56 * segments.len()];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[16..18].copy_from_slice(&2u16.to_le_bytes());
        b[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        b[24..32].copy_from_slice(&entry.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&(segments.len() as u16).to_le_bytes());
        for (i, &(flags, vaddr, filesz, memsz)) in segments.iter().enumerate() {
            let o = 64 + i * 56;
            b[o..o + 4].copy_from_slice(&1u32.to_le_bytes());
            b[o + 4..o + 8].copy_from_slice(&flags.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&0u64.to_le_bytes());
            b[o + 16..o + 24].copy_from_slice(&vaddr.to_le_bytes());
            b[o + 32..o + 40].copy_from_slice(&filesz.to_le_bytes());
            b[o + 40..o + 48].copy_from_slice(&memsz.to_le_bytes());
        }
        b
    }
    let rx = 5;
    let rw = 6;
    let rwx = 7;
    let k = 0xffff_ffff_8000_0000u64;
    let cases: [(&str, Vec<u8>); 7] = [
        (
            "writable+executable segment",
            elf(&[(rwx, LOAD_MIN, 0, PAGE)], LOAD_MIN),
        ),
        ("segment in kernel space", elf(&[(rx, k, 0, PAGE)], k)),
        ("segment below load window", elf(&[(rx, 0, 0, PAGE)], 0)),
        (
            "entry outside executable code",
            elf(
                &[(rx, LOAD_MIN, 0, PAGE), (rw, LOAD_MIN + PAGE, 0, PAGE)],
                LOAD_MIN + PAGE,
            ),
        ),
        (
            "overlapping segments",
            elf(
                &[(rx, LOAD_MIN, 0, 2 * PAGE), (rw, LOAD_MIN + PAGE, 0, PAGE)],
                LOAD_MIN,
            ),
        ),
        (
            "address-space wrap",
            elf(&[(rx, LOAD_MIN, 0, u64::MAX - PAGE)], LOAD_MIN),
        ),
        (
            "file data beyond end of file",
            elf(&[(rx, LOAD_MIN, 1 << 20, 1 << 20)], LOAD_MIN),
        ),
    ];
    for (_, bytes) in &cases {
        if parse_elf(bytes, false).is_ok() {
            return Err("loader accepted a malicious executable");
        }
    }
    // Control: a minimal well-formed executable is accepted.
    if parse_elf(&elf(&[(rx, LOAD_MIN, 0, PAGE)], LOAD_MIN), false).is_err() {
        return Err("loader rejected a valid executable");
    }
    Ok(cases.len())
}
