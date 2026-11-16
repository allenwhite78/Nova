//! NOVA's baseline WebAssembly compiler: validated instruction lists → x86-64.
//!
//! It works from the interpreter's pre-compiled instruction list (`engine::Op`), which the
//! loader has already validated. So the compiler never sees raw module bytes, and every
//! branch target and stack height it uses was checked by the parser.
//!
//! Design (deliberately simple and auditable):
//! - Wasm values live in a slot array, exactly as in the interpreter. Each function's
//!   locals and operands sit at fixed offsets from RBX, known at compile time, so every
//!   instruction becomes a few loads and stores at constant offsets: no dispatch loop and
//!   no stack-pointer bookkeeping.
//! - Hot instructions are compiled inline: integer arithmetic and comparisons, shifts,
//!   loads and stores (bounds-checked against the current memory length), locals,
//!   globals, branches, calls, and float add/sub/mul/div/sqrt. Everything else calls the
//!   interpreter's own implementation (`num_eval`), so both tiers share one definition of
//!   tricky semantics such as float min/max and trapping conversions.
//! - Registers: RBX = frame base, R12 = context, R13 = linear memory base. Calls between
//!   Wasm functions are native calls; the depth, value-stack room and fuel are checked in
//!   every prologue and on every backward branch.
//! - Traps unwind in one step: the entry trampoline saved RSP, so any trap restores it and
//!   returns a code.
//!
//! The embedder supplies the code pages and must seal them (writable → executable, never
//! both). On NOVA only the signed runtime may seal code (`SYS_SEAL`).
//!
//! **Memory keys (Intel/AMD PKU).** If the embedder can colour memory (`PROTECT`), the
//! compiled code runs in its own hardware protection domain: linear memory, the value
//! slots, the native stack and the context page get key 1; everything else in the process
//! (the runtime's heap, its own stack, its statics, host state) stays key 0, and while
//! compiled code runs the CPU denies key 0 entirely (PKRU). Each helper call switches the
//! rights back for the helper's duration (WRPKRU, tens of cycles) and away again. So a bug
//! in this compiler that lets a store escape linear memory faults instead of corrupting
//! the runtime. The helpers find the instance and host through `SIDE` (key 0), never
//! through memory the compiled code can write, and the trampoline restores the runtime's
//! stack pointer from there too.

use super::asm::*;
use super::engine::{access_size, is_binary_numeric, num_eval, trunc_sat, BrTarget, Host, Instance, Op, Trap};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// The embedder's hook to give [addr, addr+len) the sandbox's protection key (key 1).
/// Returns false if the CPU or kernel can't; then compiled code runs without keys.
pub static mut PROTECT: Option<fn(u64, usize) -> bool> = None;
/// Fault injection (tests only): compile loads and stores without bounds checks, with
/// sign-extended addresses, as a buggy compiler would.
pub static mut BUG_NO_BOUNDS: bool = false;

/// Set by the embedder when its read-only image (code, constants) is in the sandbox's key
/// too: then pure helpers (arithmetic, no runtime state) are called without switching.
pub static mut IMAGE_IN_DOMAIN: bool = false;

/// PKRU while compiled code runs: key 0 (everything of the runtime's) access-disabled.
const PKRU_SANDBOX: u32 = 0b11;

/// What the helpers need, kept where compiled code can't reach it (key 0).
struct Side {
    instance: *mut Instance,
    host: *mut &'static mut dyn Host,
    pending: Option<Trap>,
    saved_rsp: u64,
    keys: bool,
    mem_span: (u64, usize),
}

static mut SIDE: Side = Side {
    instance: core::ptr::null_mut(),
    host: core::ptr::null_mut(),
    pending: None,
    saved_rsp: 0,
    keys: false,
    mem_span: (0, 0),
};

fn side() -> &'static mut Side {
    unsafe { &mut *core::ptr::addr_of_mut!(SIDE) }
}

/// Is compiled code running in its own protection-key domain?
#[allow(dead_code)]
pub fn keys_on() -> bool {
    side().keys
}

// Context layout (offsets used by generated code).
const MEM_BASE: i32 = 0;
const MEM_LEN: i32 = 8;
const GLOBALS: i32 = 16;
const FUEL: i32 = 24;
const DEPTH: i32 = 32;
const STACK_END: i32 = 48;
const TRAP: i32 = 56;

/// Value slots for compiled code (2 MiB): call depth (≤ 8,000 frames) runs out first in practice.
const JIT_SLOTS: usize = 256 * 1024;
/// The context page block: 256 KiB, so it gets pages of its own; globals from word 512.
const ARENA_WORDS: usize = 32 * 1024;
const GLOBALS_AT: usize = 512;

#[repr(C)]
pub struct Ctx {
    mem_base: u64,
    mem_len: u64,
    globals: u64,
    fuel: u64,
    depth: u64,
    max_depth: u64,
    stack_end: u64,
    trap: u64,
    saved_rsp: u64,
}

// Trap codes returned to the trampoline.
const T_UNREACHABLE: u32 = 1;
const T_OOB: u32 = 2;
const T_STACK: u32 = 6;
const T_FUEL: u32 = 10;
const T_PENDING: u32 = 11;

fn trap_code(t: &Trap) -> u32 {
    match t {
        Trap::Unreachable => 1,
        Trap::MemoryOutOfBounds => 2,
        Trap::DivideByZero => 3,
        Trap::IntegerOverflow => 4,
        Trap::InvalidConversion => 5,
        Trap::CallStackExhausted => 6,
        Trap::IndirectCallNull => 7,
        Trap::IndirectCallType => 8,
        Trap::TableOutOfBounds => 9,
        Trap::OutOfFuel => 10,
        _ => T_PENDING,
    }
}

fn code_trap(c: u32, pending: Option<Trap>) -> Trap {
    match c {
        1 => Trap::Unreachable,
        2 => Trap::MemoryOutOfBounds,
        3 => Trap::DivideByZero,
        4 => Trap::IntegerOverflow,
        5 => Trap::InvalidConversion,
        6 => Trap::CallStackExhausted,
        7 => Trap::IndirectCallNull,
        8 => Trap::IndirectCallType,
        9 => Trap::TableOutOfBounds,
        10 => Trap::OutOfFuel,
        _ => pending.unwrap_or(Trap::Host("compiled code trapped".into())),
    }
}

/// Executable memory, supplied by the embedder.
pub trait CodeMemory {
    /// Writable, non-executable pages.
    fn alloc(&mut self, len: usize) -> Option<*mut u8>;
    /// Make them executable and never writable again.
    fn seal(&mut self, ptr: *mut u8, len: usize) -> bool;
}

pub struct JitState {
    funcs: Vec<u64>, // absolute address of each defined function
    enter: u64,
    slots: Vec<u64>,
    native_stack: Vec<u64>,
    /// One page-exclusive block for the context and a copy of the globals (key 1).
    arena: Vec<u64>,
    keys: bool,
    #[allow(dead_code)] // reported by the host checker
    pub code_bytes: usize,
    #[allow(dead_code)]
    pub compile_us: u64,
}

// ---- helpers called from generated code -------------------------------------------------

unsafe extern "C" fn h_num(_ctx: *mut Ctx, op: u32, s: *mut u64) -> u32 {
    let r = if op >= 0x100 {
        Ok(trunc_sat((op - 0x100) as u8, *s))
    } else if is_binary_numeric(op as u8) {
        num_eval(op as u8, *s, *s.add(1))
    } else {
        num_eval(op as u8, *s, 0)
    };
    // Pure: touches only its operands (sandbox memory). Its traps are fully described by
    // their code, so it never writes runtime state and may run inside the key domain.
    match r {
        Ok(v) => {
            *s = v;
            0
        }
        Err(t) => trap_code(&t),
    }
}

unsafe fn sync_memory(ctx: *mut Ctx) {
    let inst = &mut *side().instance;
    (*ctx).mem_base = inst.memory.as_mut_ptr() as u64;
    (*ctx).mem_len = inst.memory.len() as u64;
    // Memory grew (or moved): the new pages join the sandbox's key.
    let span = (inst.memory.as_ptr() as u64, inst.memory.capacity());
    if side().keys && span != side().mem_span {
        if let Some(f) = PROTECT {
            f(span.0, span.1);
        }
        side().mem_span = span;
    }
}

unsafe extern "C" fn h_call(ctx: *mut Ctx, import: u32, args: *mut u64) -> u32 {
    let inst = &mut *side().instance;
    let host: &mut dyn Host = &mut **side().host;
    let ti = inst.module.imports[import as usize].type_idx as usize;
    let np = inst.module.types[ti].params.len();
    let nr = inst.module.types[ti].results.len();
    let a: Vec<u64> = core::slice::from_raw_parts(args, np).to_vec();
    let mut out = Vec::new();
    let r = host.call(import as usize, &a, &mut out, &mut inst.memory, &mut (*ctx).fuel);
    sync_memory(ctx);
    match r {
        Ok(()) if out.len() == nr => {
            for (i, v) in out.iter().enumerate() {
                *args.add(i) = *v;
            }
            0
        }
        Ok(()) => {
            side().pending = Some(Trap::Host("host function returned the wrong number of results".into()));
            T_PENDING
        }
        Err(t) => {
            let c = trap_code(&t);
            side().pending = Some(t);
            c
        }
    }
}

/// Resolve call_indirect. args → the call's arguments, followed by the table index.
/// Returns a code address, 1 if a host import was called here, or 0 on a trap.
unsafe extern "C" fn h_indirect(ctx: *mut Ctx, type_idx: u32, args: *mut u64) -> u64 {
    let inst = &mut *side().instance;
    let t = &inst.module.types[type_idx as usize];
    let np = t.params.len();
    let slot = *args.add(np) as u32 as usize;
    let fail = |ctx: *mut Ctx, tr: Trap| {
        (*ctx).trap = trap_code(&tr) as u64;
        side().pending = Some(tr);
        0u64
    };
    let Some(&f) = inst.table.get(slot) else { return fail(ctx, Trap::TableOutOfBounds) };
    if f == u32::MAX {
        return fail(ctx, Trap::IndirectCallNull);
    }
    if inst.module.func_type(f) != Some(t) {
        return fail(ctx, Trap::IndirectCallType);
    }
    let nimp = inst.module.imports.len() as u32;
    if f < nimp {
        let c = h_call(ctx, f, args);
        if c != 0 {
            (*ctx).trap = c as u64;
            return 0;
        }
        return 1;
    }
    match &inst.jit {
        Some(j) => j.funcs[(f - nimp) as usize],
        None => fail(ctx, Trap::Host("no compiled code".into())),
    }
}

/// Memory instructions that may move or resize memory: 0 grow, 1 copy, 2 fill, 3 init, 4 drop.
unsafe extern "C" fn h_mem(ctx: *mut Ctx, kind: u32, imm: u32, s: *mut u64) -> u32 {
    let inst = &mut *side().instance;
    let r = match kind {
        0 => {
            *s = inst.grow_memory(*s as u32);
            Ok(())
        }
        // Operands in stack order: [dst, src|value, n]
        1 => inst.memory_copy(*s as u32, *s.add(1) as u32, *s.add(2) as u32),
        2 => inst.memory_fill(*s as u32, *s.add(1) as u8, *s.add(2) as u32),
        3 => inst.memory_init(imm, *s as u32, *s.add(1) as u32, *s.add(2) as u32),
        _ => {
            inst.data_drop(imm);
            Ok(())
        }
    };
    sync_memory(ctx);
    match r {
        Ok(()) => 0,
        Err(t) => {
            let c = trap_code(&t);
            side().pending = Some(t);
            c
        }
    }
}

// ---- code generation -------------------------------------------------------------------------

struct Gen {
    keys: bool,
    a: Asm,
    exit: usize,      // trampoline exit: eax = code
    trap_ctx: usize,  // exit with the code stored in ctx.trap
    stubs: [usize; 12],
    call_fixups: Vec<(usize, u32)>, // (rel32 position, defined function index)
}

impl Gen {
    /// WRPKRU with EAX = rights (clobbers EAX, ECX, EDX).
    fn pkru(&mut self, v: u32) {
        self.a.raw(&[0x31, 0xC9, 0x31, 0xD2]); // xor ecx,ecx; xor edx,edx
        self.a.raw(&[0xB8]);
        self.a.raw(&v.to_le_bytes()); // mov eax, v
        self.a.raw(&[0x0F, 0x01, 0xEF]); // wrpkru
    }
    /// A helper that touches only sandbox memory and read-only constants.
    fn pure_helper(&mut self, f: u64) {
        if self.keys && unsafe { IMAGE_IN_DOMAIN } {
            self.a.mov_imm64(RAX, f);
            self.a.call_reg(RAX);
        } else {
            self.helper(f);
        }
    }
    fn helper(&mut self, f: u64) {
        if self.keys {
            // The helper gets the runtime's rights for its duration (RDX and RCX are
            // arguments; WRPKRU needs EAX, ECX and EDX).
            self.a.mov_rr(R10, RCX);
            self.a.mov_rr(R11, RDX);
            self.pkru(0);
            self.a.mov_rr(RCX, R10);
            self.a.mov_rr(RDX, R11);
        }
        self.a.mov_imm64(RAX, f);
        self.a.call_reg(RAX);
        if self.keys {
            self.a.mov_rr(R11, RAX);
            self.pkru(PKRU_SANDBOX);
            self.a.mov_rr(RAX, R11);
        }
    }
    fn jcc_to(&mut self, cc: u8, target: usize) {
        let p = self.a.jcc(cc);
        self.a.patch(p, target);
    }
    fn jmp_to(&mut self, target: usize) {
        let p = self.a.jmp();
        self.a.patch(p, target);
    }
    /// After a helper returning a trap code in eax: leave if non-zero.
    fn check_eax(&mut self) {
        self.a.test_rr(RAX, RAX, false);
        self.jcc_to(CC_NE, self.exit);
    }
    fn reload_mem(&mut self) {
        self.a.load64(R13, R12, MEM_BASE);
    }
}

fn s(nl: u32, k: i64) -> i32 {
    (8 * (nl as i64 + k)) as i32
}

/// Copy `n` slots from operand position `src` to `dst` (same frame).
fn moves(g: &mut Gen, nl: u32, src: i64, dst: i64, n: u32) {
    if src == dst {
        return;
    }
    for j in 0..n as i64 {
        g.a.load64(RAX, RBX, s(nl, src + j));
        g.a.store64(RBX, s(nl, dst + j), RAX);
    }
}

fn charge(g: &mut Gen, amount: u32) {
    g.a.mem_imm(5, R12, FUEL, amount.min(i32::MAX as u32) as i32);
    let t = g.stubs[T_FUEL as usize];
    g.jcc_to(CC_B, t);
}

fn emit_return(g: &mut Gen, nl: u32, h: i64, nres: u32) {
    for j in 0..nres as i64 {
        g.a.load64(RAX, RBX, s(nl, h - nres as i64 + j));
        g.a.store64(RBX, (8 * j) as i32, RAX);
    }
    g.a.mem_imm(5, R12, DEPTH, 1);
    g.a.add_imm(RSP, 8);
    g.a.ret();
}

/// Bounds-check the access at operand `addr_slot` and leave the effective address in RAX.
fn address(g: &mut Gen, nl: u32, addr_slot: i64, offset: u32, size: u32) {
    if unsafe { BUG_NO_BOUNDS } {
        // Fault injection: the classic compiler bug (no check, signed 64-bit address).
        g.a.load32_sx(RAX, RBX, s(nl, addr_slot));
        if offset != 0 {
            g.a.mov_imm64(RDX, offset as u64);
            g.a.alu_rr(Alu::Add, RAX, RDX, true);
        }
        return;
    }
    g.a.load32(RAX, RBX, s(nl, addr_slot));
    if offset != 0 {
        g.a.mov_imm64(RDX, offset as u64);
        g.a.alu_rr(Alu::Add, RAX, RDX, true);
    }
    g.a.lea(RCX, RAX, size as i32);
    g.a.cmp_mem(RCX, R12, MEM_LEN);
    let t = g.stubs[T_OOB as usize];
    g.jcc_to(CC_A, t);
}

fn compile_func(g: &mut Gen, inst: &Instance, fi: usize, tables: &[Vec<BrTarget>], max_depth: u64) -> Result<usize, String> {
    let m = &inst.module;
    let f = &m.funcs[fi];
    let nl = f.nlocals;
    let nimp = m.imports.len() as u32;
    let start = g.a.pos();
    // Prologue: alignment, call depth, value-stack room, fuel, zeroed locals.
    g.a.add_imm(RSP, -8);
    g.a.load64(RAX, R12, DEPTH);
    g.a.add_imm(RAX, 1);
    g.a.store64(R12, DEPTH, RAX);
    g.a.mov_imm64(RCX, max_depth);
    g.a.alu_rr(Alu::Cmp, RAX, RCX, true);
    let ts = g.stubs[T_STACK as usize];
    g.jcc_to(CC_A, ts);
    g.a.lea(RAX, RBX, s(nl, f.max_height as i64 + 4));
    g.a.cmp_mem(RAX, R12, STACK_END);
    g.jcc_to(CC_A, ts);
    charge(g, 8);
    let extra = nl - f.nparams;
    if extra > 0 {
        g.a.xor_eax();
        if extra <= 16 {
            for i in f.nparams..nl {
                g.a.store64(RBX, (8 * i) as i32, RAX);
            }
        } else {
            g.a.lea(RDI, RBX, (8 * f.nparams) as i32);
            g.a.mov_imm64(RCX, extra as u64);
            g.a.rep_stosq();
        }
    }

    let n = f.code.len();
    let mut at = vec![0usize; n + 1];
    let mut fix: Vec<(usize, u32)> = Vec::new(); // (rel32 pos, op index)
    for (i, op) in f.code.iter().enumerate() {
        at[i] = g.a.pos();
        let h = f.heights[i] as i64;
        let sl = |k: i64| s(nl, k);
        match *op {
            Op::Nop | Op::Drop => {}
            Op::Unreachable => {
                let t = g.stubs[T_UNREACHABLE as usize];
                g.jmp_to(t);
            }
            Op::Jump(t) => fix.push((g.a.jmp(), t)),
            Op::IfFalse(t) => {
                g.a.load32(RAX, RBX, sl(h - 1));
                g.a.test_rr(RAX, RAX, false);
                fix.push((g.a.jcc(CC_E), t));
            }
            Op::Br { target, keep, height } => {
                moves(g, nl, h - keep as i64, height as i64, keep);
                if (target as usize) <= i {
                    charge(g, (i - target as usize + 1) as u32);
                }
                fix.push((g.a.jmp(), target));
            }
            Op::BrIf { target, keep, height } => {
                g.a.load32(RAX, RBX, sl(h - 1));
                g.a.test_rr(RAX, RAX, false);
                let skip = g.a.jcc(CC_E);
                moves(g, nl, h - 1 - keep as i64, height as i64, keep);
                if (target as usize) <= i {
                    charge(g, (i - target as usize + 1) as u32);
                }
                fix.push((g.a.jmp(), target));
                let here = g.a.pos();
                g.a.patch(skip, here);
            }
            Op::BrTable(t) => {
                let entries = &tables[t as usize];
                g.a.load32(RDX, RBX, sl(h - 1));
                let last = entries.len() - 1;
                for (k, e) in entries.iter().enumerate() {
                    let mut next = None;
                    if k < last {
                        g.a.mov_imm64(RCX, k as u64);
                        g.a.alu_rr(Alu::Cmp, RDX, RCX, false);
                        next = Some(g.a.jcc(CC_NE));
                    }
                    if e.target == u32::MAX {
                        emit_return(g, nl, h - 1, f.nresults);
                    } else {
                        moves(g, nl, h - 1 - e.keep as i64, e.height as i64, e.keep);
                        if (e.target as usize) <= i {
                            charge(g, (i - e.target as usize + 1) as u32);
                        }
                        fix.push((g.a.jmp(), e.target));
                    }
                    if let Some(p) = next {
                        let here = g.a.pos();
                        g.a.patch(p, here);
                    }
                }
            }
            Op::Return => emit_return(g, nl, h, f.nresults),
            Op::Call(callee) => {
                let ft = m.func_type(callee).ok_or("call to an unknown function")?;
                let np = ft.params.len() as i64;
                if callee < nimp {
                    g.a.lea(RDX, RBX, sl(h - np));
                    g.a.mov_rr(RDI, R12);
                    g.a.mov_imm64(RSI, callee as u64);
                    g.helper(h_call as *const () as usize as u64);
                    g.check_eax();
                } else {
                    let off = sl(h - np);
                    g.a.lea(RBX, RBX, off);
                    let p = g.a.call_rel();
                    g.call_fixups.push((p, callee - nimp));
                    g.a.lea(RBX, RBX, -off);
                }
                g.reload_mem();
            }
            Op::CallIndirect(ti) => {
                let np = m.types[ti as usize].params.len() as i64;
                let off = sl(h - 1 - np);
                g.a.lea(RDX, RBX, off);
                g.a.mov_rr(RDI, R12);
                g.a.mov_imm64(RSI, ti as u64);
                g.helper(h_indirect as *const () as usize as u64);
                g.a.mov_imm64(RCX, 1);
                g.a.alu_rr(Alu::Cmp, RAX, RCX, true);
                let done = g.a.jcc(CC_E);
                g.a.test_rr(RAX, RAX, true);
                let tc = g.trap_ctx;
                g.jcc_to(CC_E, tc);
                g.a.lea(RBX, RBX, off);
                g.a.call_reg(RAX);
                g.a.lea(RBX, RBX, -off);
                let here = g.a.pos();
                g.a.patch(done, here);
                g.reload_mem();
            }
            Op::Select => {
                g.a.load32(RAX, RBX, sl(h - 1));
                g.a.test_rr(RAX, RAX, false);
                let keep_a = g.a.jcc(CC_NE);
                g.a.load64(RAX, RBX, sl(h - 2));
                g.a.store64(RBX, sl(h - 3), RAX);
                let here = g.a.pos();
                g.a.patch(keep_a, here);
            }
            Op::LocalGet(l) => {
                g.a.load64(RAX, RBX, (8 * l) as i32);
                g.a.store64(RBX, sl(h), RAX);
            }
            Op::LocalSet(l) | Op::LocalTee(l) => {
                g.a.load64(RAX, RBX, sl(h - 1));
                g.a.store64(RBX, (8 * l) as i32, RAX);
            }
            Op::GlobalGet(gl) => {
                g.a.load64(RCX, R12, GLOBALS);
                g.a.load64(RAX, RCX, (8 * gl) as i32);
                g.a.store64(RBX, sl(h), RAX);
            }
            Op::GlobalSet(gl) => {
                g.a.load64(RAX, RBX, sl(h - 1));
                g.a.load64(RCX, R12, GLOBALS);
                g.a.store64(RCX, (8 * gl) as i32, RAX);
            }
            Op::Const(v) => {
                g.a.mov_imm64(RAX, v);
                g.a.store64(RBX, sl(h), RAX);
            }
            Op::Load { op, offset } => {
                let size = access_size(op);
                address(g, nl, h - 1, offset, size);
                let (signed, wide) = match op {
                    0x2C | 0x2E => (true, false),
                    0x30 | 0x32 | 0x34 => (true, true),
                    _ => (false, false),
                };
                g.a.load_idx(RCX, R13, RAX, 0, size as u8, signed, wide);
                g.a.store64(RBX, sl(h - 1), RCX);
            }
            Op::Store { op, offset } => {
                let size = access_size(op);
                address(g, nl, h - 2, offset, size);
                g.a.load64(RCX, RBX, sl(h - 1));
                g.a.store_idx(R13, RAX, 0, RCX, size as u8);
            }
            Op::MemorySize => {
                g.a.load64(RAX, R12, MEM_LEN);
                g.a.shift_imm(Shift::Shr, RAX, 16, true);
                g.a.store64(RBX, sl(h), RAX);
            }
            Op::MemoryGrow | Op::MemoryCopy | Op::MemoryFill | Op::MemoryInit(_) | Op::DataDrop(_) => {
                let (kind, imm, base) = match *op {
                    Op::MemoryGrow => (0, 0, h - 1),
                    Op::MemoryCopy => (1, 0, h - 3),
                    Op::MemoryFill => (2, 0, h - 3),
                    Op::MemoryInit(d) => (3, d, h - 3),
                    Op::DataDrop(d) => (4, d, h),
                    _ => unreachable!(),
                };
                g.a.lea(RCX, RBX, sl(base));
                g.a.mov_rr(RDI, R12);
                g.a.mov_imm64(RSI, kind);
                g.a.mov_imm64(RDX, imm as u64);
                g.helper(h_mem as *const () as usize as u64);
                g.check_eax();
                g.reload_mem();
            }
            Op::RefNull | Op::RefFunc(_) => {
                let v = if let Op::RefFunc(fx) = *op { fx as u64 } else { u32::MAX as u64 };
                g.a.mov_imm64(RAX, v);
                g.a.store64(RBX, sl(h), RAX);
            }
            Op::RefIsNull => {
                g.a.load64(RAX, RBX, sl(h - 1));
                g.a.mov_imm64(RCX, u32::MAX as u64);
                g.a.alu_rr(Alu::Cmp, RAX, RCX, true);
                g.a.setcc_eax(CC_E);
                g.a.store64(RBX, sl(h - 1), RAX);
            }
            Op::TruncSat(sub) => num_helper(g, nl, h - 1, 0x100 + sub as u32),
            Op::Num(o) => numeric(g, nl, h, o),
        }
    }
    at[n] = g.a.pos();
    for (p, t) in fix {
        let target = *at.get(t as usize).ok_or("branch target out of range")?;
        g.a.patch(p, target);
    }
    Ok(start)
}

fn num_helper(g: &mut Gen, nl: u32, first: i64, op: u32) {
    g.a.lea(RDX, RBX, s(nl, first));
    g.a.mov_rr(RDI, R12);
    g.a.mov_imm64(RSI, op as u64);
    g.pure_helper(h_num as *const () as usize as u64);
    g.check_eax();
}

fn numeric(g: &mut Gen, nl: u32, h: i64, o: u8) {
    let (a, b) = (s(nl, h - 2), s(nl, h - 1));
    let cmp_cc = |k: u8| [CC_E, CC_NE, CC_L, CC_B, CC_G, CC_A, CC_LE, CC_BE, CC_GE, CC_AE][k as usize];
    match o {
        // i32 and i64 binary operations
        0x6A..=0x6C | 0x71..=0x78 | 0x7C..=0x7E | 0x83..=0x8A | 0x46..=0x4F | 0x51..=0x5A => {
            let wide = matches!(o, 0x7C..=0x8A | 0x51..=0x5A);
            if wide {
                g.a.load64(RAX, RBX, a);
                g.a.load64(RCX, RBX, b);
            } else {
                g.a.load32(RAX, RBX, a);
                g.a.load32(RCX, RBX, b);
            }
            let base = if wide { o.wrapping_sub(0x7C - 0x6A) } else { o };
            match (o, base) {
                (0x46..=0x4F, _) => {
                    g.a.alu_rr(Alu::Cmp, RAX, RCX, false);
                    g.a.setcc_eax(cmp_cc(o - 0x46));
                }
                (0x51..=0x5A, _) => {
                    g.a.alu_rr(Alu::Cmp, RAX, RCX, true);
                    g.a.setcc_eax(cmp_cc(o - 0x51));
                }
                (_, 0x6A) => g.a.alu_rr(Alu::Add, RAX, RCX, wide),
                (_, 0x6B) => g.a.alu_rr(Alu::Sub, RAX, RCX, wide),
                (_, 0x6C) => g.a.imul_rr(RAX, RCX, wide),
                (_, 0x71) => g.a.alu_rr(Alu::And, RAX, RCX, wide),
                (_, 0x72) => g.a.alu_rr(Alu::Or, RAX, RCX, wide),
                (_, 0x73) => g.a.alu_rr(Alu::Xor, RAX, RCX, wide),
                (_, 0x74) => g.a.shift_cl(Shift::Shl, RAX, wide),
                (_, 0x75) => g.a.shift_cl(Shift::Sar, RAX, wide),
                (_, 0x76) => g.a.shift_cl(Shift::Shr, RAX, wide),
                (_, 0x77) => g.a.shift_cl(Shift::Rol, RAX, wide),
                (_, 0x78) => g.a.shift_cl(Shift::Ror, RAX, wide),
                _ => unreachable!(),
            }
            g.a.store64(RBX, a, RAX);
        }
        0x45 | 0x50 => {
            let top = s(nl, h - 1);
            g.a.load64(RAX, RBX, top);
            g.a.test_rr(RAX, RAX, o == 0x50);
            g.a.setcc_eax(CC_E);
            g.a.store64(RBX, top, RAX);
        }
        // float add, sub, mul, div
        0x92..=0x95 | 0xA0..=0xA3 => {
            let double = o >= 0xA0;
            let sse = [0x58, 0x5C, 0x59, 0x5E][(o - if double { 0xA0 } else { 0x92 }) as usize];
            g.a.load_xmm(0, RBX, a, double);
            g.a.sse_mem(sse, 0, RBX, b, double);
            g.a.xmm0_to_rax(double);
            g.a.store64(RBX, a, RAX);
        }
        0x91 | 0x9F => {
            let double = o == 0x9F;
            let top = s(nl, h - 1);
            g.a.sse_mem(0x51, 0, RBX, top, double);
            g.a.xmm0_to_rax(double);
            g.a.store64(RBX, top, RAX);
        }
        0xA7 => {
            let top = s(nl, h - 1);
            g.a.load32(RAX, RBX, top);
            g.a.store64(RBX, top, RAX);
        }
        0xAC => {
            let top = s(nl, h - 1);
            g.a.load32_sx(RAX, RBX, top);
            g.a.store64(RBX, top, RAX);
        }
        0xAD | 0xBC..=0xBF => {} // already zero-extended / same bits
        _ => num_helper(g, nl, if is_binary_numeric(o) { h - 2 } else { h - 1 }, o as u32),
    }
}

/// Compile every function of `inst` and install the code.
pub fn compile(inst: &mut Instance, mem: &mut dyn CodeMemory, now_us: &dyn Fn() -> u64) -> Result<(), String> {
    let t0 = now_us();
    // The sandbox's memory first, so the code can be generated for keys or not.
    let mut slots = Vec::new();
    slots.try_reserve_exact(JIT_SLOTS).map_err(|_| "no memory for the value stack")?;
    slots.resize(JIT_SLOTS, 0);
    let mut native_stack = Vec::new();
    native_stack.try_reserve_exact(64 * 1024).map_err(|_| "no memory for the native stack")?; // 512 KiB
    native_stack.resize(64 * 1024, 0);
    let mut arena: Vec<u64> = Vec::new();
    arena.try_reserve_exact(ARENA_WORDS).map_err(|_| "no memory for the context")?;
    arena.resize(ARENA_WORDS, 0);
    // Linear memory must sit in pages of its own (large blocks do), so it can take the key.
    if inst.memory.capacity() < (256 << 10) {
        let _ = inst.memory.try_reserve_exact((256 << 10) - inst.memory.len());
    }
    let keys = unsafe { PROTECT }.is_some_and(|f| {
        inst.memory.capacity() >= (256 << 10)
            && inst.globals.len() <= ARENA_WORDS - GLOBALS_AT
            && f(slots.as_ptr() as u64, slots.len() * 8)
            && f(native_stack.as_ptr() as u64, native_stack.len() * 8)
            && f(arena.as_ptr() as u64, arena.len() * 8)
            && f(inst.memory.as_ptr() as u64, inst.memory.capacity())
    });
    side().keys = keys;
    side().mem_span = (inst.memory.as_ptr() as u64, inst.memory.capacity());
    let mut g = Gen { keys, a: Asm::new(), exit: 0, trap_ctx: 0, stubs: [0; 12], call_fixups: Vec::new() };

    // Entry trampoline: enter(ctx=rdi, frame=rsi, func=rdx, stack_top=rcx) -> trap code.
    // The runtime's stack pointer is kept in SIDE, where compiled code can't change it.
    for r in [RBX, RBP, R12, R13, R14, R15] {
        g.a.push(r);
    }
    let saved = core::ptr::addr_of_mut!(side().saved_rsp) as u64;
    g.a.mov_imm64(RAX, saved);
    g.a.store64(RAX, 0, RSP);
    g.a.mov_rr(R12, RDI);
    g.a.mov_rr(RBX, RSI);
    g.a.mov_rr(RSP, RCX);
    g.reload_mem();
    if keys {
        g.a.mov_rr(R11, RDX);
        g.pkru(PKRU_SANDBOX);
        g.a.call_reg(R11);
    } else {
        g.a.call_reg(RDX);
    }
    g.a.xor_eax();
    g.exit = g.a.pos();
    if keys {
        g.a.mov_rr(R11, RAX);
        g.pkru(0);
        g.a.mov_rr(RAX, R11);
    }
    g.a.mov_imm64(RCX, saved);
    g.a.load64(RSP, RCX, 0);
    for r in [R15, R14, R13, R12, RBP, RBX] {
        g.a.pop(r);
    }
    g.a.ret();
    g.trap_ctx = g.a.pos();
    g.a.load64(RAX, R12, TRAP);
    let e = g.exit;
    g.jmp_to(e);
    for code in [T_UNREACHABLE, T_OOB, T_STACK, T_FUEL] {
        g.stubs[code as usize] = g.a.pos();
        g.a.mov_imm64(RAX, code as u64);
        g.jmp_to(e);
    }

    let tables = core::mem::take(&mut inst.module.br_tables);
    let max_depth = inst.limits.max_call_depth as u64;
    let mut starts = Vec::with_capacity(inst.module.funcs.len());
    let mut result = Ok(());
    for fi in 0..inst.module.funcs.len() {
        match compile_func(&mut g, inst, fi, &tables, max_depth) {
            Ok(st) => starts.push(st),
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    inst.module.br_tables = tables;
    result?;
    for (p, f) in core::mem::take(&mut g.call_fixups) {
        g.a.patch(p, starts[f as usize]);
    }

    let len = (g.a.code.len() + 4095) & !4095;
    let ptr = mem.alloc(len).ok_or("no memory for compiled code")?;
    unsafe { core::ptr::copy_nonoverlapping(g.a.code.as_ptr(), ptr, g.a.code.len()) };
    if !mem.seal(ptr, len) {
        return Err("could not seal the compiled code".into());
    }
    let base = ptr as u64;
    inst.jit = Some(Box::new(JitState {
        funcs: starts.iter().map(|s| base + *s as u64).collect(),
        enter: base,
        slots,
        native_stack,
        arena,
        keys,
        code_bytes: g.a.code.len(),
        compile_us: now_us() - t0,
    }));
    Ok(())
}

/// Run defined function `fi` (index among defined functions) on compiled code.
pub fn invoke(inst: &mut Instance, host: &mut dyn Host, fi: usize, args: &[u64]) -> Result<Vec<u64>, Trap> {
    let (enter, faddr, slots, stack_top, nres, arena, keys) = {
        let j = inst.jit.as_mut().ok_or(Trap::Host("not compiled".into()))?;
        let f = &inst.module.funcs[fi];
        if args.len() > j.slots.len() {
            return Err(Trap::CallStackExhausted);
        }
        j.slots[..args.len()].copy_from_slice(args);
        let top = (j.native_stack.as_mut_ptr() as u64 + (j.native_stack.len() * 8) as u64) & !15;
        (j.enter, j.funcs[fi], j.slots.as_mut_ptr(), top, f.nresults as usize, j.arena.as_mut_ptr(), j.keys)
    };
    // Globals: compiled code works on a copy inside the sandbox's memory.
    let ng = inst.globals.len();
    let globals = if keys {
        let g = unsafe { arena.add(GLOBALS_AT) };
        unsafe { core::ptr::copy_nonoverlapping(inst.globals.as_ptr(), g, ng) };
        g
    } else {
        inst.globals.as_mut_ptr()
    };
    let stack_end = slots as u64 + (JIT_SLOTS * 8) as u64;
    // Erase the borrow lifetime: the helpers use `host` only while this call runs.
    let mut host_ref: &'static mut dyn Host = unsafe { core::mem::transmute::<&mut dyn Host, &'static mut dyn Host>(host) };
    let ctx = arena as *mut Ctx;
    let c = Ctx {
        mem_base: inst.memory.as_mut_ptr() as u64,
        mem_len: inst.memory.len() as u64,
        globals: globals as u64,
        fuel: inst.fuel,
        depth: 0,
        max_depth: inst.limits.max_call_depth as u64,
        stack_end,
        trap: 0,
        saved_rsp: 0,
    };
    // A nested invoke (a host call re-entering Wasm) keeps the outer call's side state.
    let outer = (side().instance, side().host, side().pending.take(), side().saved_rsp);
    side().instance = inst as *mut Instance;
    side().host = &mut host_ref as *mut &'static mut dyn Host;
    let (old_ctx, start_fuel) = unsafe { (core::ptr::read(ctx), c.fuel) };
    unsafe { core::ptr::write(ctx, c) };
    let enter_fn: unsafe extern "C" fn(*mut Ctx, *mut u64, u64, u64) -> u32 = unsafe { core::mem::transmute(enter as usize) };
    let code = unsafe { enter_fn(ctx, slots, faddr, stack_top) };
    let fuel = unsafe { (*ctx).fuel };
    unsafe { core::ptr::write(ctx, old_ctx) };
    let pending = side().pending.take();
    (side().instance, side().host, side().pending, side().saved_rsp) = outer;
    if keys {
        let g = unsafe { arena.add(GLOBALS_AT) };
        unsafe { core::ptr::copy_nonoverlapping(g, inst.globals.as_mut_ptr(), ng) };
    }
    inst.executed += start_fuel.saturating_sub(fuel);
    inst.fuel = fuel;
    if code != 0 {
        return Err(code_trap(code, pending));
    }
    let out = unsafe { core::slice::from_raw_parts(slots, nres).to_vec() };
    Ok(out)
}
