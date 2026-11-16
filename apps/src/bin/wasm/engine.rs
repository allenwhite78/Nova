//! A WebAssembly interpreter: `no_std` + `alloc`, no dependencies, no unsafe code.
//!
//! It decodes a module, checks its structure (indices, stack heights, control nesting,
//! limits) and pre-compiles each function body into a compact instruction list with
//! branch targets resolved. Everything it reads is treated as hostile: every count is
//! bounded, every memory access is checked, and errors are values, never panics.
//!
//! Supported: WebAssembly 1.0 plus sign-extension, non-trapping float-to-int,
//! multi-value block types, bulk memory (copy, fill, init, data.drop) and the basic
//! reference-type instructions. Not yet: SIMD, threads, exceptions, imported memories,
//! tables or globals, and full value-type validation (see docs/KNOWN_LIMITATIONS.md).
//!
//! Shared by the NOVA runtime (`main.rs`) and the host differential tester
//! (`tools/wasmcheck`), so the code that runs on NOVA is the code tested against wasmtime.

#![allow(dead_code)]

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

pub const PAGE: usize = 65536;

/// Hard limits on what a module may declare.
pub struct Limits {
    pub max_memory_pages: u32,
    pub max_table: u32,
    pub max_stack_values: usize,
    pub max_call_depth: usize,
}

pub const DEFAULT_LIMITS: Limits =
    Limits { max_memory_pages: 512, max_table: 100_000, max_stack_values: 512 * 1024, max_call_depth: 8_000 };

const MAX_TYPES: u32 = 10_000;
const MAX_FUNCS: u32 = 100_000;
const MAX_PARAMS: u32 = 1_000;
const MAX_LOCALS: u32 = 50_000;
const MAX_IMPORTS: u32 = 1_000;
const MAX_EXPORTS: u32 = 10_000;
const MAX_GLOBALS: u32 = 10_000;
const MAX_SEGMENTS: u32 = 10_000;
const MAX_BR_TABLE: u32 = 100_000;
const MAX_NAME: u32 = 1_000;

#[derive(Clone, Debug, PartialEq)]
pub enum Trap {
    Unreachable,
    MemoryOutOfBounds,
    DivideByZero,
    IntegerOverflow,
    InvalidConversion,
    CallStackExhausted,
    IndirectCallNull,
    IndirectCallType,
    TableOutOfBounds,
    OutOfFuel,
    /// The program asked to exit (WASI `proc_exit`).
    Exit(i32),
    Host(String),
}

impl Trap {
    pub fn message(&self) -> String {
        match self {
            Trap::Unreachable => "unreachable executed".into(),
            Trap::MemoryOutOfBounds => "out-of-bounds memory access".into(),
            Trap::DivideByZero => "integer divide by zero".into(),
            Trap::IntegerOverflow => "integer overflow".into(),
            Trap::InvalidConversion => "invalid conversion to integer".into(),
            Trap::CallStackExhausted => "call stack exhausted".into(),
            Trap::IndirectCallNull => "indirect call to a null table entry".into(),
            Trap::IndirectCallType => "indirect call type mismatch".into(),
            Trap::TableOutOfBounds => "out-of-bounds table access".into(),
            Trap::OutOfFuel => "out of fuel (instruction budget exhausted)".into(),
            Trap::Exit(c) => alloc::format!("exit {}", c),
            Trap::Host(s) => s.clone(),
        }
    }
}

// ---- decoding ----------------------------------------------------------------------

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

type R<T> = Result<T, String>;

fn err<T>(m: &str) -> R<T> {
    Err(m.to_string())
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    fn done(&self) -> bool {
        self.p >= self.b.len()
    }
    fn u8(&mut self) -> R<u8> {
        let v = *self.b.get(self.p).ok_or("unexpected end of module")?;
        self.p += 1;
        Ok(v)
    }
    fn bytes(&mut self, n: usize) -> R<&'a [u8]> {
        let end = self.p.checked_add(n).ok_or("length overflow")?;
        if end > self.b.len() {
            return err("unexpected end of module");
        }
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn leb_u(&mut self, bits: u32) -> R<u64> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            if shift >= bits {
                return err("integer representation too long");
            }
            let low = (byte & 0x7F) as u64;
            if shift + 7 > bits && (low >> (bits - shift)) != 0 {
                return err("integer too large");
            }
            result |= low << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
        }
    }
    fn leb_s(&mut self, bits: u32) -> R<i64> {
        let max_bytes = (bits + 6) / 7;
        let mut result: i128 = 0;
        let mut shift = 0u32;
        for _ in 0..max_bytes {
            let byte = self.u8()?;
            result |= ((byte & 0x7F) as i128) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if byte & 0x40 != 0 {
                    result |= -1i128 << shift;
                }
                let lo = -(1i128 << (bits - 1));
                let hi = (1i128 << (bits - 1)) - 1;
                if result < lo || result > hi {
                    return err("integer too large");
                }
                return Ok(result as i64);
            }
        }
        err("integer representation too long")
    }
    fn u32(&mut self) -> R<u32> {
        Ok(self.leb_u(32)? as u32)
    }
    fn count(&mut self, max: u32, what: &str) -> R<u32> {
        let n = self.u32()?;
        if n > max {
            return Err(alloc::format!("too many {} ({} > {})", what, n, max));
        }
        Ok(n)
    }
    fn name(&mut self) -> R<String> {
        let n = self.count(MAX_NAME, "name bytes")? as usize;
        let b = self.bytes(n)?;
        core::str::from_utf8(b).map(|s| s.to_string()).map_err(|_| "name is not UTF-8".to_string())
    }
    fn valtype(&mut self) -> R<u8> {
        let t = self.u8()?;
        match t {
            0x7F | 0x7E | 0x7D | 0x7C | 0x70 | 0x6F => Ok(t),
            0x7B => err("SIMD (v128) is not supported"),
            _ => err("unknown value type"),
        }
    }
    fn limits(&mut self, max_allowed: u32, what: &str) -> R<(u32, Option<u32>)> {
        let flag = self.u8()?;
        let (min, max) = match flag {
            0 => (self.u32()?, None),
            1 => {
                let a = self.u32()?;
                let b = self.u32()?;
                if b < a {
                    return err("limits: maximum below minimum");
                }
                (a, Some(b))
            }
            2 | 3 => return err("shared memories (threads) are not supported"),
            4..=7 => return err("64-bit memories are not supported"),
            _ => return err("bad limits flag"),
        };
        if min > max_allowed {
            return Err(alloc::format!("{} of {} exceeds the limit of {}", what, min, max_allowed));
        }
        Ok((min, max))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FuncType {
    pub params: Vec<u8>,
    pub results: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub enum Op {
    Unreachable,
    Nop,
    /// Jump unconditionally (end of an `if` arm).
    Jump(u32),
    /// Pop a condition; if zero, jump to the target (the `else` arm or the end).
    IfFalse(u32),
    Br { target: u32, keep: u32, height: u32 },
    BrIf { target: u32, keep: u32, height: u32 },
    BrTable(u32),
    Return,
    Call(u32),
    CallIndirect(u32),
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    Load { op: u8, offset: u32 },
    Store { op: u8, offset: u32 },
    MemorySize,
    MemoryGrow,
    MemoryCopy,
    MemoryFill,
    MemoryInit(u32),
    DataDrop(u32),
    Const(u64),
    /// Numeric instructions 0x45..=0xC4, by opcode.
    Num(u8),
    /// Saturating float-to-int conversions (0xFC 0..=7).
    TruncSat(u8),
    RefNull,
    RefIsNull,
    RefFunc(u32),
}

#[derive(Clone, Copy, Debug)]
pub struct BrTarget {
    pub target: u32, // u32::MAX = return
    pub keep: u32,
    pub height: u32,
}

pub struct Func {
    pub type_idx: u32,
    pub nparams: u32,
    pub nresults: u32,
    pub nlocals: u32, // params + declared locals
    pub code: Vec<Op>,
    /// Operand-stack height before each instruction (used by the compiler).
    pub heights: Vec<u32>,
    /// The highest the operand stack gets in this function.
    pub max_height: u32,
}

pub struct Import {
    pub module: String,
    pub name: String,
    pub type_idx: u32,
}

pub struct Export {
    pub name: String,
    pub kind: u8,
    pub index: u32,
}

pub struct Global {
    pub mutable: bool,
    pub init: u64,
}

enum ElemMode {
    Active { offset: u32 },
    Passive,
    Declarative,
}

struct Elem {
    mode: ElemMode,
    funcs: Vec<u32>, // u32::MAX = null
}

struct Data {
    offset: Option<u32>,
    bytes: Vec<u8>,
}

pub struct Module {
    pub types: Vec<FuncType>,
    pub imports: Vec<Import>,
    pub funcs: Vec<Func>, // defined functions; index = func index - imports.len()
    pub table: Option<(u32, Option<u32>)>,
    pub memory: Option<(u32, Option<u32>)>,
    pub globals: Vec<Global>,
    pub exports: Vec<Export>,
    pub start: Option<u32>,
    elems: Vec<Elem>,
    datas: Vec<Data>,
    pub br_tables: Vec<Vec<BrTarget>>,
}

impl Module {
    pub fn func_type(&self, f: u32) -> Option<&FuncType> {
        let n = self.imports.len() as u32;
        let t = if f < n { self.imports[f as usize].type_idx } else { self.funcs.get((f - n) as usize)?.type_idx };
        self.types.get(t as usize)
    }
    pub fn export_func(&self, name: &str) -> Option<u32> {
        self.exports.iter().find(|e| e.kind == 0 && e.name == name).map(|e| e.index)
    }
    pub fn instruction_count(&self) -> usize {
        self.funcs.iter().map(|f| f.code.len()).sum()
    }
}

fn const_expr(r: &mut Reader, nglobals: usize, globals: &[Global], nfuncs: u32) -> R<u64> {
    let op = r.u8()?;
    let v = match op {
        0x41 => r.leb_s(32)? as i32 as u32 as u64,
        0x42 => r.leb_s(64)? as u64,
        0x43 => u32::from_le_bytes(r.bytes(4)?.try_into().unwrap()) as u64,
        0x44 => u64::from_le_bytes(r.bytes(8)?.try_into().unwrap()),
        0x23 => {
            let g = r.u32()? as usize;
            if g >= nglobals {
                return err("constant expression: unknown global");
            }
            globals[g].init
        }
        0xD0 => {
            r.u8()?;
            u32::MAX as u64
        }
        0xD2 => {
            let f = r.u32()?;
            if f >= nfuncs {
                return err("constant expression: unknown function");
            }
            f as u64
        }
        _ => return err("unsupported constant expression"),
    };
    if r.u8()? != 0x0B {
        return err("constant expression too long");
    }
    Ok(v)
}

fn blocktype(r: &mut Reader, types: &[FuncType]) -> R<(u32, u32)> {
    let b = *r.b.get(r.p).ok_or("unexpected end of module")?;
    if b == 0x40 {
        r.p += 1;
        return Ok((0, 0));
    }
    if matches!(b, 0x7F | 0x7E | 0x7D | 0x7C | 0x70 | 0x6F) {
        r.p += 1;
        return Ok((0, 1));
    }
    let idx = r.leb_s(33)?;
    let t = types.get(usize::try_from(idx).map_err(|_| "bad block type")?).ok_or("unknown block type")?;
    Ok((t.params.len() as u32, t.results.len() as u32))
}

pub fn is_binary_numeric(op: u8) -> bool {
    matches!(op, 0x46..=0x4F | 0x51..=0x66 | 0x6A..=0x78 | 0x7C..=0x8A | 0x92..=0x98 | 0xA0..=0xA6)
}

pub fn access_size(op: u8) -> u32 {
    match op {
        0x28 | 0x2A | 0x34 | 0x35 | 0x36 | 0x38 | 0x3E => 4,
        0x29 | 0x2B | 0x37 | 0x39 => 8,
        0x2C | 0x2D | 0x30 | 0x31 | 0x3A | 0x3C => 1,
        _ => 2,
    }
}

enum Fixup {
    Op(usize),
    Table(usize, usize),
}

struct Ctl {
    is_loop: bool,
    is_func: bool,
    height: u32,
    nparams: u32,
    nresults: u32,
    loop_ip: u32,
    fixups: Vec<Fixup>,
    else_fix: Option<usize>,
    is_if: bool,
    unreachable: bool,
}

struct Ctx<'m> {
    types: &'m [FuncType],
    func_types: &'m [u32], // type index of every function (imports first)
    nglobals: u32,
    mutable_globals: &'m [bool],
    has_memory: bool,
    has_table: bool,
    ndatas: Option<u32>,
}

fn compile(r: &mut Reader, cx: &Ctx, nlocals: u32, nresults: u32, tables: &mut Vec<Vec<BrTarget>>) -> R<(Vec<Op>, Vec<u32>, u32)> {
    let mut code: Vec<Op> = Vec::new();
    let mut heights: Vec<u32> = Vec::new();
    let mut max_h: u32 = 0;
    let mut prev_h0: u32 = 0;
    let mut ctl: Vec<Ctl> = vec![Ctl {
        is_loop: false,
        is_func: true,
        height: 0,
        nparams: 0,
        nresults,
        loop_ip: 0,
        fixups: Vec::new(),
        else_fix: None,
        is_if: false,
        unreachable: false,
    }];
    let mut h: u32 = 0;

    // Stack-height bookkeeping. In unreachable code the stack is polymorphic.
    fn pop(h: &mut u32, c: &Ctl, n: u32) -> R<()> {
        if *h < c.height + n {
            if c.unreachable {
                *h = c.height;
                return Ok(());
            }
            return err("operand stack underflow");
        }
        *h -= n;
        Ok(())
    }
    macro_rules! top {
        () => {
            ctl.last().unwrap()
        };
    }
    macro_rules! popn {
        ($n:expr) => {
            pop(&mut h, ctl.last().unwrap(), $n)?
        };
    }
    macro_rules! label {
        ($depth:expr) => {{
            let d = $depth as usize;
            if d >= ctl.len() {
                return err("branch to an unknown label");
            }
            ctl.len() - 1 - d
        }};
    }
    macro_rules! mem {
        () => {
            if !cx.has_memory {
                return err("memory instruction without a memory");
            }
        };
    }

    loop {
        if code.len() > 4_000_000 {
            return err("function too large");
        }
        // Every instruction emitted for an opcode starts at that opcode's height.
        heights.resize(code.len(), prev_h0);
        let h0 = h;
        prev_h0 = h0;
        max_h = max_h.max(h);
        let op = r.u8()?;
        match op {
            0x00 => {
                code.push(Op::Unreachable);
                let c = ctl.last_mut().unwrap();
                h = c.height;
                c.unreachable = true;
            }
            0x01 => {}
            0x02 | 0x03 | 0x04 => {
                let (p, res) = blocktype(r, cx.types)?;
                if op == 0x04 {
                    popn!(1);
                }
                popn!(p);
                let mut c = Ctl {
                    is_loop: op == 0x03,
                    is_func: false,
                    height: h,
                    nparams: p,
                    nresults: res,
                    loop_ip: code.len() as u32,
                    fixups: Vec::new(),
                    else_fix: None,
                    is_if: op == 0x04,
                    unreachable: false,
                };
                if op == 0x04 {
                    c.else_fix = Some(code.len());
                    code.push(Op::IfFalse(0));
                }
                if ctl.len() > 10_000 {
                    return err("blocks nested too deeply");
                }
                ctl.push(c);
                h += p;
            }
            0x05 => {
                let c = ctl.last_mut().unwrap();
                if !c.is_if || c.else_fix.is_none() {
                    return err("else without if");
                }
                if !c.unreachable && h != c.height + c.nresults {
                    return err("type mismatch at else");
                }
                c.fixups.push(Fixup::Op(code.len()));
                code.push(Op::Jump(0));
                let at = c.else_fix.take().unwrap();
                code[at] = Op::IfFalse(code.len() as u32);
                h = c.height + c.nparams;
                c.unreachable = false;
            }
            0x0B => {
                let c = ctl.pop().unwrap();
                if !c.unreachable && h != c.height + c.nresults {
                    return err("type mismatch at end of block");
                }
                let here = code.len() as u32;
                if let Some(at) = c.else_fix {
                    if c.nparams != c.nresults {
                        return err("if without else must not change the stack");
                    }
                    code[at] = Op::IfFalse(here);
                }
                for f in c.fixups {
                    match f {
                        Fixup::Op(i) => match &mut code[i] {
                            Op::Jump(t) => *t = here,
                            Op::Br { target, .. } | Op::BrIf { target, .. } => *target = here,
                            _ => {}
                        },
                        Fixup::Table(t, i) => tables[t][i].target = here,
                    }
                }
                h = c.height + c.nresults;
                if c.is_func {
                    code.push(Op::Return);
                    heights.resize(code.len(), h0);
                    return Ok((code, heights, max_h + 1));
                }
            }
            0x0C | 0x0D => {
                let d = r.u32()?;
                if op == 0x0D {
                    popn!(1);
                }
                let li = label!(d);
                let l = &ctl[li];
                let keep = if l.is_loop { l.nparams } else { l.nresults };
                if !top!().unreachable && h < top!().height + keep {
                    return err("operand stack underflow at branch");
                }
                let (target, is_ret) = if l.is_func { (0, true) } else if l.is_loop { (l.loop_ip, false) } else { (0, false) };
                let height = l.height;
                let at = code.len();
                if is_ret && op == 0x0C {
                    code.push(Op::Return);
                } else if is_ret {
                    // Conditional return: branch to a trailing Return at the function end.
                    code.push(Op::BrIf { target: 0, keep, height });
                    ctl[0].fixups.push(Fixup::Op(at));
                } else {
                    let o = if op == 0x0C { Op::Br { target, keep, height } } else { Op::BrIf { target, keep, height } };
                    code.push(o);
                    if !ctl[li].is_loop {
                        ctl[li].fixups.push(Fixup::Op(at));
                    }
                }
                if op == 0x0C {
                    let c = ctl.last_mut().unwrap();
                    h = c.height;
                    c.unreachable = true;
                }
            }
            0x0E => {
                let n = r.count(MAX_BR_TABLE, "br_table entries")?;
                popn!(1);
                let ti = tables.len();
                let mut entries = Vec::with_capacity(n as usize + 1);
                for i in 0..=n {
                    let d = r.u32()?;
                    let li = label!(d);
                    let l = &ctl[li];
                    let keep = if l.is_loop { l.nparams } else { l.nresults };
                    if !top!().unreachable && h < top!().height + keep {
                        return err("operand stack underflow at br_table");
                    }
                    let target = if l.is_func {
                        u32::MAX
                    } else if l.is_loop {
                        l.loop_ip
                    } else {
                        ctl[li].fixups.push(Fixup::Table(ti, i as usize));
                        0
                    };
                    entries.push(BrTarget { target, keep, height: ctl[li].height });
                }
                tables.push(entries);
                code.push(Op::BrTable(ti as u32));
                let c = ctl.last_mut().unwrap();
                h = c.height;
                c.unreachable = true;
            }
            0x0F => {
                if !top!().unreachable && h < nresults {
                    return err("operand stack underflow at return");
                }
                code.push(Op::Return);
                let c = ctl.last_mut().unwrap();
                h = c.height;
                c.unreachable = true;
            }
            0x10 => {
                let f = r.u32()?;
                let ti = *cx.func_types.get(f as usize).ok_or("call to an unknown function")?;
                let t = &cx.types[ti as usize];
                popn!(t.params.len() as u32);
                h += t.results.len() as u32;
                code.push(Op::Call(f));
            }
            0x11 => {
                let ti = r.u32()?;
                let table = r.u32()?;
                if table != 0 || !cx.has_table {
                    return err("call_indirect without a table");
                }
                let t = cx.types.get(ti as usize).ok_or("call_indirect: unknown type")?;
                popn!(1);
                popn!(t.params.len() as u32);
                h += t.results.len() as u32;
                code.push(Op::CallIndirect(ti));
            }
            0x1A => {
                popn!(1);
                code.push(Op::Drop);
            }
            0x1B | 0x1C => {
                if op == 0x1C {
                    if r.u32()? != 1 {
                        return err("typed select needs exactly one type");
                    }
                    r.valtype()?;
                }
                popn!(3);
                h += 1;
                code.push(Op::Select);
            }
            0x20..=0x22 => {
                let i = r.u32()?;
                if i >= nlocals {
                    return err("unknown local");
                }
                match op {
                    0x20 => {
                        h += 1;
                        code.push(Op::LocalGet(i))
                    }
                    0x21 => {
                        popn!(1);
                        code.push(Op::LocalSet(i))
                    }
                    _ => {
                        popn!(1);
                        h += 1;
                        code.push(Op::LocalTee(i))
                    }
                }
            }
            0x23 | 0x24 => {
                let g = r.u32()?;
                if g >= cx.nglobals {
                    return err("unknown global");
                }
                if op == 0x23 {
                    h += 1;
                    code.push(Op::GlobalGet(g));
                } else {
                    if !cx.mutable_globals[g as usize] {
                        return err("global.set on an immutable global");
                    }
                    popn!(1);
                    code.push(Op::GlobalSet(g));
                }
            }
            0x28..=0x3E => {
                mem!();
                let align = r.u32()?;
                if align >= 64 {
                    return err("multiple memories are not supported");
                }
                if 1u32 << align > access_size(op) {
                    return err("alignment larger than the access");
                }
                let offset = r.u32()?;
                if op <= 0x35 {
                    popn!(1);
                    h += 1;
                    code.push(Op::Load { op, offset });
                } else {
                    popn!(2);
                    code.push(Op::Store { op, offset });
                }
            }
            0x3F | 0x40 => {
                mem!();
                if r.u8()? != 0 {
                    return err("multiple memories are not supported");
                }
                if op == 0x3F {
                    h += 1;
                    code.push(Op::MemorySize);
                } else {
                    popn!(1);
                    h += 1;
                    code.push(Op::MemoryGrow);
                }
            }
            0x41 => {
                h += 1;
                code.push(Op::Const(r.leb_s(32)? as i32 as u32 as u64));
            }
            0x42 => {
                h += 1;
                code.push(Op::Const(r.leb_s(64)? as u64));
            }
            0x43 => {
                h += 1;
                code.push(Op::Const(u32::from_le_bytes(r.bytes(4)?.try_into().unwrap()) as u64));
            }
            0x44 => {
                h += 1;
                code.push(Op::Const(u64::from_le_bytes(r.bytes(8)?.try_into().unwrap())));
            }
            0x45..=0xC4 => {
                if is_binary_numeric(op) {
                    popn!(2);
                } else {
                    popn!(1);
                }
                h += 1;
                code.push(Op::Num(op));
            }
            0xD0 => {
                r.u8()?;
                h += 1;
                code.push(Op::RefNull);
            }
            0xD1 => {
                popn!(1);
                h += 1;
                code.push(Op::RefIsNull);
            }
            0xD2 => {
                let f = r.u32()?;
                if f as usize >= cx.func_types.len() {
                    return err("ref.func: unknown function");
                }
                h += 1;
                code.push(Op::RefFunc(f));
            }
            0xFC => {
                let sub = r.u32()?;
                match sub {
                    0..=7 => {
                        popn!(1);
                        h += 1;
                        code.push(Op::TruncSat(sub as u8));
                    }
                    8 => {
                        mem!();
                        let d = r.u32()?;
                        if r.u8()? != 0 {
                            return err("multiple memories are not supported");
                        }
                        match cx.ndatas {
                            Some(n) if d < n => {}
                            _ => return err("memory.init: unknown data segment"),
                        }
                        popn!(3);
                        code.push(Op::MemoryInit(d));
                    }
                    9 => {
                        let d = r.u32()?;
                        match cx.ndatas {
                            Some(n) if d < n => {}
                            _ => return err("data.drop: unknown data segment"),
                        }
                        code.push(Op::DataDrop(d));
                    }
                    10 => {
                        mem!();
                        if r.u8()? != 0 || r.u8()? != 0 {
                            return err("multiple memories are not supported");
                        }
                        popn!(3);
                        code.push(Op::MemoryCopy);
                    }
                    11 => {
                        mem!();
                        if r.u8()? != 0 {
                            return err("multiple memories are not supported");
                        }
                        popn!(3);
                        code.push(Op::MemoryFill);
                    }
                    _ => return err("unsupported 0xFC instruction (table operations)"),
                }
            }
            0xFD => return err("SIMD instructions are not supported"),
            0xFE => return err("atomic instructions are not supported"),
            _ => return Err(alloc::format!("unknown opcode {:#04x}", op)),
        }
    }
}

/// Decode and check a module. Nothing is executed.
pub fn parse(bytes: &[u8], limits: &Limits) -> R<Module> {
    let mut r = Reader::new(bytes);
    if r.bytes(4).map_err(|_| "not a WebAssembly module")? != b"\0asm" {
        return err("not a WebAssembly module (bad magic)");
    }
    if r.bytes(4)? != [1, 0, 0, 0] {
        return err("unsupported WebAssembly version (components are not supported)");
    }
    let mut m = Module {
        types: Vec::new(),
        imports: Vec::new(),
        funcs: Vec::new(),
        table: None,
        memory: None,
        globals: Vec::new(),
        exports: Vec::new(),
        start: None,
        elems: Vec::new(),
        datas: Vec::new(),
        br_tables: Vec::new(),
    };
    let mut func_type_idx: Vec<u32> = Vec::new(); // defined functions' type indices
    let mut data_count: Option<u32> = None;
    let mut last_id = 0u8;
    let mut code_seen = false;
    while !r.done() {
        let id = r.u8()?;
        let size = r.u32()? as usize;
        let body = r.bytes(size)?;
        let mut s = Reader::new(body);
        if id != 0 {
            // Sections appear at most once, in order (data count sits between element and code).
            let rank = |i: u8| match i {
                12 => 19,
                10 => 20,
                11 => 22,
                13.. => 255,
                _ => i * 2,
            };
            if rank(id) <= rank(last_id) && last_id != 0 {
                return err("section out of order or repeated");
            }
            last_id = id;
        }
        match id {
            0 => continue, // custom section: names, debug info
            1 => {
                let n = s.count(MAX_TYPES, "types")?;
                for _ in 0..n {
                    if s.u8()? != 0x60 {
                        return err("bad function type");
                    }
                    let np = s.count(MAX_PARAMS, "parameters")?;
                    let params = (0..np).map(|_| s.valtype()).collect::<R<Vec<u8>>>()?;
                    let nr = s.count(MAX_PARAMS, "results")?;
                    let results = (0..nr).map(|_| s.valtype()).collect::<R<Vec<u8>>>()?;
                    m.types.push(FuncType { params, results });
                }
            }
            2 => {
                let n = s.count(MAX_IMPORTS, "imports")?;
                for _ in 0..n {
                    let module = s.name()?;
                    let name = s.name()?;
                    match s.u8()? {
                        0 => {
                            let t = s.u32()?;
                            if t as usize >= m.types.len() {
                                return err("import: unknown type");
                            }
                            m.imports.push(Import { module, name, type_idx: t });
                        }
                        1 => return Err(alloc::format!("imported tables are not supported ({}.{})", module, name)),
                        2 => return Err(alloc::format!("imported memories are not supported ({}.{})", module, name)),
                        3 => return Err(alloc::format!("imported globals are not supported ({}.{})", module, name)),
                        _ => return err("bad import kind"),
                    }
                }
            }
            3 => {
                let n = s.count(MAX_FUNCS, "functions")?;
                for _ in 0..n {
                    let t = s.u32()?;
                    if t as usize >= m.types.len() {
                        return err("function: unknown type");
                    }
                    func_type_idx.push(t);
                }
            }
            4 => {
                let n = s.u32()?;
                if n > 1 {
                    return err("multiple tables are not supported");
                }
                if n == 1 {
                    let t = s.u8()?;
                    if t != 0x70 {
                        return err("only funcref tables are supported");
                    }
                    m.table = Some(s.limits(limits.max_table, "table size")?);
                }
            }
            5 => {
                let n = s.u32()?;
                if n > 1 {
                    return err("multiple memories are not supported");
                }
                if n == 1 {
                    m.memory = Some(s.limits(limits.max_memory_pages, "initial memory (pages)")?);
                }
            }
            6 => {
                let n = s.count(MAX_GLOBALS, "globals")?;
                let nfuncs = (m.imports.len() + func_type_idx.len()) as u32;
                for _ in 0..n {
                    s.valtype()?;
                    let mutable = match s.u8()? {
                        0 => false,
                        1 => true,
                        _ => return err("bad global mutability"),
                    };
                    let ng = m.globals.len();
                    let init = const_expr(&mut s, ng, &m.globals, nfuncs)?;
                    m.globals.push(Global { mutable, init });
                }
            }
            7 => {
                let n = s.count(MAX_EXPORTS, "exports")?;
                for _ in 0..n {
                    let name = s.name()?;
                    let kind = s.u8()?;
                    let index = s.u32()?;
                    let ok = match kind {
                        0 => (index as usize) < m.imports.len() + func_type_idx.len(),
                        1 => index == 0 && m.table.is_some(),
                        2 => index == 0 && m.memory.is_some(),
                        3 => (index as usize) < m.globals.len(),
                        _ => false,
                    };
                    if !ok {
                        return err("export of an unknown item");
                    }
                    if m.exports.iter().any(|e| e.name == name) {
                        return err("duplicate export name");
                    }
                    m.exports.push(Export { name, kind, index });
                }
            }
            8 => {
                let f = s.u32()?;
                if f as usize >= m.imports.len() + func_type_idx.len() {
                    return err("start: unknown function");
                }
                m.start = Some(f);
            }
            9 => {
                let n = s.count(MAX_SEGMENTS, "element segments")?;
                let nfuncs = (m.imports.len() + func_type_idx.len()) as u32;
                for _ in 0..n {
                    let flags = s.u32()?;
                    if flags > 7 {
                        return err("bad element segment flags");
                    }
                    let mode = if flags & 1 == 0 {
                        if flags & 2 != 0 && s.u32()? != 0 {
                            return err("multiple tables are not supported");
                        }
                        let off = const_expr(&mut s, m.globals.len(), &m.globals, nfuncs)? as u32;
                        ElemMode::Active { offset: off }
                    } else if flags & 2 == 0 {
                        ElemMode::Passive
                    } else {
                        ElemMode::Declarative
                    };
                    let uses_exprs = flags & 4 != 0;
                    if flags & 3 != 0 {
                        let kind = s.u8()?; // elemkind (0x00) or reftype (0x70)
                        if kind != 0 && kind != 0x70 {
                            return err("only funcref element segments are supported");
                        }
                    }
                    let count = s.count(limits.max_table, "element entries")?;
                    let mut funcs = Vec::with_capacity(count as usize);
                    for _ in 0..count {
                        let f = if uses_exprs {
                            const_expr(&mut s, m.globals.len(), &m.globals, nfuncs)? as u32
                        } else {
                            let f = s.u32()?;
                            if f >= nfuncs {
                                return err("element: unknown function");
                            }
                            f
                        };
                        funcs.push(f);
                    }
                    if matches!(mode, ElemMode::Active { .. }) && m.table.is_none() {
                        return err("element segment without a table");
                    }
                    m.elems.push(Elem { mode, funcs });
                }
            }
            12 => {
                data_count = Some(s.count(MAX_SEGMENTS, "data segments")?);
            }
            10 => {
                code_seen = true;
                let n = s.u32()?;
                if n as usize != func_type_idx.len() {
                    return err("function and code section counts differ");
                }
                let mut all_types: Vec<u32> = m.imports.iter().map(|i| i.type_idx).collect();
                all_types.extend_from_slice(&func_type_idx);
                let mutable: Vec<bool> = m.globals.iter().map(|g| g.mutable).collect();
                let cx = Ctx {
                    types: &m.types,
                    func_types: &all_types,
                    nglobals: m.globals.len() as u32,
                    mutable_globals: &mutable,
                    has_memory: m.memory.is_some(),
                    has_table: m.table.is_some(),
                    ndatas: data_count,
                };
                let mut funcs = Vec::with_capacity(n as usize);
                for fi in 0..n as usize {
                    let size = s.u32()? as usize;
                    let body = s.bytes(size)?;
                    let mut b = Reader::new(body);
                    let t = &m.types[func_type_idx[fi] as usize];
                    let mut nlocals = t.params.len() as u32;
                    let groups = b.count(MAX_LOCALS, "local groups")?;
                    for _ in 0..groups {
                        let c = b.u32()?;
                        b.valtype()?;
                        nlocals = nlocals.checked_add(c).filter(|&x| x <= MAX_LOCALS).ok_or("too many locals")?;
                    }
                    let (code, heights, max_height) = compile(&mut b, &cx, nlocals, t.results.len() as u32, &mut m.br_tables)
                        .map_err(|e| alloc::format!("function {}: {}", fi + m.imports.len(), e))?;
                    if !b.done() {
                        return Err(alloc::format!("function {}: code after the end of the body", fi + m.imports.len()));
                    }
                    funcs.push(Func {
                        type_idx: func_type_idx[fi],
                        nparams: t.params.len() as u32,
                        nresults: t.results.len() as u32,
                        nlocals,
                        code,
                        heights,
                        max_height,
                    });
                }
                m.funcs = funcs;
            }
            11 => {
                let n = s.count(MAX_SEGMENTS, "data segments")?;
                if let Some(c) = data_count {
                    if c != n {
                        return err("data count does not match the data section");
                    }
                }
                for _ in 0..n {
                    let flags = s.u32()?;
                    let offset = match flags {
                        0 => {
                            if m.memory.is_none() {
                                return err("data segment without a memory");
                            }
                            Some(const_expr(&mut s, m.globals.len(), &m.globals, 0)? as u32)
                        }
                        1 => None,
                        2 => {
                            if s.u32()? != 0 {
                                return err("multiple memories are not supported");
                            }
                            Some(const_expr(&mut s, m.globals.len(), &m.globals, 0)? as u32)
                        }
                        _ => return err("bad data segment flags"),
                    };
                    let len = s.u32()? as usize;
                    let bytes = s.bytes(len)?.to_vec();
                    m.datas.push(Data { offset, bytes });
                }
            }
            _ => return err("unknown section"),
        }
        if !s.done() {
            return err("section size mismatch");
        }
    }
    if !func_type_idx.is_empty() && !code_seen {
        return err("functions declared without code");
    }
    if let Some(c) = data_count {
        if m.datas.len() as u32 != c {
            return err("data count does not match the data section");
        }
    }
    Ok(m)
}

// ---- execution ---------------------------------------------------------------------

/// The embedder: provides imported functions.
pub trait Host {
    /// Call import number `idx` with `args`; push its results onto `results`.
    /// `fuel` is the remaining instruction budget; a host may refill it (for example
    /// after blocking for a new event).
    fn call(&mut self, idx: usize, args: &[u64], results: &mut Vec<u64>, memory: &mut Vec<u8>, fuel: &mut u64)
        -> Result<(), Trap>;
}

pub struct Instance {
    pub module: Module,
    pub memory: Vec<u8>,
    pub max_pages: u32,
    pub globals: Vec<u64>,
    pub table: Vec<u32>,
    dropped: Vec<bool>,
    stack: Vec<u64>,
    frames: Vec<(u32, u32, u32)>, // (defined func index, resume ip, locals base)
    pub fuel: u64,
    pub executed: u64,
    pub limits: Limits,
    /// Compiled code, once `jit::compile` has run; calls then use it.
    pub jit: Option<alloc::boxed::Box<super::jit::JitState>>,
}

fn f32v(x: u64) -> f32 {
    f32::from_bits(x as u32)
}
fn f64v(x: u64) -> f64 {
    f64::from_bits(x)
}
fn f32b(x: f32) -> u64 {
    x.to_bits() as u64
}
fn f64b(x: f64) -> u64 {
    x.to_bits()
}

fn trunc64(x: f64) -> f64 {
    if !x.is_finite() || x.abs() >= 4503599627370496.0 {
        return x;
    }
    let r = (x as i64) as f64;
    if r == 0.0 && x.is_sign_negative() {
        -0.0
    } else {
        r
    }
}
fn floor64(x: f64) -> f64 {
    let t = trunc64(x);
    if t > x {
        t - 1.0
    } else {
        t
    }
}
fn ceil64(x: f64) -> f64 {
    let t = trunc64(x);
    if t < x {
        let r = t + 1.0;
        r
    } else {
        t
    }
}
fn nearest64(x: f64) -> f64 {
    if !x.is_finite() || x.abs() >= 4503599627370496.0 || x == 0.0 {
        return x;
    }
    let t = trunc64(x);
    let d = (x - t).abs();
    let away = if x < 0.0 { t - 1.0 } else { t + 1.0 };
    let r = if d > 0.5 {
        away
    } else if d < 0.5 {
        t
    } else if (t * 0.5) == trunc64(t * 0.5) {
        t
    } else {
        away
    };
    if r == 0.0 && x < 0.0 {
        -0.0
    } else {
        r
    }
}
fn trunc32(x: f32) -> f32 {
    if !x.is_finite() || x.abs() >= 8388608.0 {
        return x;
    }
    let r = (x as i32) as f32;
    if r == 0.0 && x.is_sign_negative() {
        -0.0
    } else {
        r
    }
}
fn floor32(x: f32) -> f32 {
    let t = trunc32(x);
    if t > x {
        t - 1.0
    } else {
        t
    }
}
fn ceil32(x: f32) -> f32 {
    let t = trunc32(x);
    if t < x {
        t + 1.0
    } else {
        t
    }
}
fn nearest32(x: f32) -> f32 {
    if !x.is_finite() || x.abs() >= 8388608.0 || x == 0.0 {
        return x;
    }
    let t = trunc32(x);
    let d = (x - t).abs();
    let away = if x < 0.0 { t - 1.0 } else { t + 1.0 };
    let r = if d > 0.5 {
        away
    } else if d < 0.5 {
        t
    } else if (t * 0.5) == trunc32(t * 0.5) {
        t
    } else {
        away
    };
    if r == 0.0 && x < 0.0 {
        -0.0
    } else {
        r
    }
}
fn sqrt64(x: f64) -> f64 {
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::*;
        // SSE2 is part of the x86_64 baseline.
        unsafe { _mm_cvtsd_f64(_mm_sqrt_sd(_mm_set_sd(x), _mm_set_sd(x))) }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        // Newton iteration fallback (not used on NOVA).
        if x < 0.0 || x.is_nan() {
            return f64::NAN;
        }
        if x == 0.0 || x.is_infinite() {
            return x;
        }
        let mut g = x;
        for _ in 0..100 {
            g = 0.5 * (g + x / g);
        }
        g
    }
}
fn sqrt32(x: f32) -> f32 {
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::*;
        unsafe { _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(x))) }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        sqrt64(x as f64) as f32
    }
}
fn min64(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a == b {
        f64::from_bits(a.to_bits() | b.to_bits())
    } else if a < b {
        a
    } else {
        b
    }
}
fn max64(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a == b {
        f64::from_bits(a.to_bits() & b.to_bits())
    } else if a > b {
        a
    } else {
        b
    }
}
fn min32(a: f32, b: f32) -> f32 {
    if a.is_nan() || b.is_nan() {
        f32::NAN
    } else if a == b {
        f32::from_bits(a.to_bits() | b.to_bits())
    } else if a < b {
        a
    } else {
        b
    }
}
fn max32(a: f32, b: f32) -> f32 {
    if a.is_nan() || b.is_nan() {
        f32::NAN
    } else if a == b {
        f32::from_bits(a.to_bits() & b.to_bits())
    } else if a > b {
        a
    } else {
        b
    }
}

/// Trapping float→int conversion. `x` is the source as f64 (exact for f32 sources).
fn trunc_checked(x: f64, signed: bool, bits64: bool) -> Result<u64, Trap> {
    if x.is_nan() {
        return Err(Trap::InvalidConversion);
    }
    let ok = match (signed, bits64) {
        (true, false) => x > -2147483649.0 && x < 2147483648.0,
        (false, false) => x > -1.0 && x < 4294967296.0,
        (true, true) => x >= -9223372036854775808.0 && x < 9223372036854775808.0,
        (false, true) => x > -1.0 && x < 18446744073709551616.0,
    };
    if !ok {
        return Err(Trap::IntegerOverflow);
    }
    Ok(match (signed, bits64) {
        (true, false) => x as i32 as u32 as u64,
        (false, false) => x as u32 as u64,
        (true, true) => x as i64 as u64,
        (false, true) => x as u64,
    })
}

/// Evaluate numeric instruction `op` (0x45..=0xC4). Unary instructions ignore `b`.
pub fn num_eval(op: u8, a: u64, b: u64) -> Result<u64, Trap> {
    if is_binary_numeric(op) {
        let (a32, b32) = (a as u32, b as u32);
        let (ai, bi) = (a32 as i32, b32 as i32);
        let (al, bl) = (a as i64, b as i64);
        let bo = |c: bool| c as u64;
        let r: u64 = match op {
            0x46 => bo(a32 == b32),
            0x47 => bo(a32 != b32),
            0x48 => bo(ai < bi),
            0x49 => bo(a32 < b32),
            0x4A => bo(ai > bi),
            0x4B => bo(a32 > b32),
            0x4C => bo(ai <= bi),
            0x4D => bo(a32 <= b32),
            0x4E => bo(ai >= bi),
            0x4F => bo(a32 >= b32),
            0x51 => bo(a == b),
            0x52 => bo(a != b),
            0x53 => bo(al < bl),
            0x54 => bo(a < b),
            0x55 => bo(al > bl),
            0x56 => bo(a > b),
            0x57 => bo(al <= bl),
            0x58 => bo(a <= b),
            0x59 => bo(al >= bl),
            0x5A => bo(a >= b),
            0x5B => bo(f32v(a) == f32v(b)),
            0x5C => bo(f32v(a) != f32v(b)),
            0x5D => bo(f32v(a) < f32v(b)),
            0x5E => bo(f32v(a) > f32v(b)),
            0x5F => bo(f32v(a) <= f32v(b)),
            0x60 => bo(f32v(a) >= f32v(b)),
            0x61 => bo(f64v(a) == f64v(b)),
            0x62 => bo(f64v(a) != f64v(b)),
            0x63 => bo(f64v(a) < f64v(b)),
            0x64 => bo(f64v(a) > f64v(b)),
            0x65 => bo(f64v(a) <= f64v(b)),
            0x66 => bo(f64v(a) >= f64v(b)),
            0x6A => a32.wrapping_add(b32) as u64,
            0x6B => a32.wrapping_sub(b32) as u64,
            0x6C => a32.wrapping_mul(b32) as u64,
            0x6D => {
                if bi == 0 {
                    return Err(Trap::DivideByZero);
                }
                if ai == i32::MIN && bi == -1 {
                    return Err(Trap::IntegerOverflow);
                }
                (ai / bi) as u32 as u64
            }
            0x6E => {
                if b32 == 0 {
                    return Err(Trap::DivideByZero);
                }
                (a32 / b32) as u64
            }
            0x6F => {
                if bi == 0 {
                    return Err(Trap::DivideByZero);
                }
                ai.wrapping_rem(bi) as u32 as u64
            }
            0x70 => {
                if b32 == 0 {
                    return Err(Trap::DivideByZero);
                }
                (a32 % b32) as u64
            }
            0x71 => (a32 & b32) as u64,
            0x72 => (a32 | b32) as u64,
            0x73 => (a32 ^ b32) as u64,
            0x74 => a32.wrapping_shl(b32) as u64,
            0x75 => ai.wrapping_shr(b32) as u32 as u64,
            0x76 => a32.wrapping_shr(b32) as u64,
            0x77 => a32.rotate_left(b32 % 32) as u64,
            0x78 => a32.rotate_right(b32 % 32) as u64,
            0x7C => a.wrapping_add(b),
            0x7D => a.wrapping_sub(b),
            0x7E => a.wrapping_mul(b),
            0x7F => {
                if bl == 0 {
                    return Err(Trap::DivideByZero);
                }
                if al == i64::MIN && bl == -1 {
                    return Err(Trap::IntegerOverflow);
                }
                (al / bl) as u64
            }
            0x80 => {
                if b == 0 {
                    return Err(Trap::DivideByZero);
                }
                a / b
            }
            0x81 => {
                if bl == 0 {
                    return Err(Trap::DivideByZero);
                }
                al.wrapping_rem(bl) as u64
            }
            0x82 => {
                if b == 0 {
                    return Err(Trap::DivideByZero);
                }
                a % b
            }
            0x83 => a & b,
            0x84 => a | b,
            0x85 => a ^ b,
            0x86 => a.wrapping_shl(b as u32),
            0x87 => al.wrapping_shr(b as u32) as u64,
            0x88 => a.wrapping_shr(b as u32),
            0x89 => a.rotate_left((b % 64) as u32),
            0x8A => a.rotate_right((b % 64) as u32),
            0x92 => f32b(f32v(a) + f32v(b)),
            0x93 => f32b(f32v(a) - f32v(b)),
            0x94 => f32b(f32v(a) * f32v(b)),
            0x95 => f32b(f32v(a) / f32v(b)),
            0x96 => f32b(min32(f32v(a), f32v(b))),
            0x97 => f32b(max32(f32v(a), f32v(b))),
            0x98 => ((a32 & 0x7FFF_FFFF) | (b32 & 0x8000_0000)) as u64,
            0xA0 => f64b(f64v(a) + f64v(b)),
            0xA1 => f64b(f64v(a) - f64v(b)),
            0xA2 => f64b(f64v(a) * f64v(b)),
            0xA3 => f64b(f64v(a) / f64v(b)),
            0xA4 => f64b(min64(f64v(a), f64v(b))),
            0xA5 => f64b(max64(f64v(a), f64v(b))),
            0xA6 => (a & 0x7FFF_FFFF_FFFF_FFFF) | (b & 0x8000_0000_0000_0000),
            _ => return Err(Trap::Host("internal: bad binary opcode".into())),
        };
        return Ok(r);
    }
    let a32 = a as u32;
    let r: u64 = match op {
        0x45 => (a32 == 0) as u64,
        0x50 => (a == 0) as u64,
        0x67 => a32.leading_zeros() as u64,
        0x68 => a32.trailing_zeros() as u64,
        0x69 => a32.count_ones() as u64,
        0x79 => a.leading_zeros() as u64,
        0x7A => a.trailing_zeros() as u64,
        0x7B => a.count_ones() as u64,
        0x8B => (a32 & 0x7FFF_FFFF) as u64,
        0x8C => (a32 ^ 0x8000_0000) as u64,
        0x8D => f32b(ceil32(f32v(a))),
        0x8E => f32b(floor32(f32v(a))),
        0x8F => f32b(trunc32(f32v(a))),
        0x90 => f32b(nearest32(f32v(a))),
        0x91 => f32b(sqrt32(f32v(a))),
        0x99 => a & 0x7FFF_FFFF_FFFF_FFFF,
        0x9A => a ^ 0x8000_0000_0000_0000,
        0x9B => f64b(ceil64(f64v(a))),
        0x9C => f64b(floor64(f64v(a))),
        0x9D => f64b(trunc64(f64v(a))),
        0x9E => f64b(nearest64(f64v(a))),
        0x9F => f64b(sqrt64(f64v(a))),
        0xA7 => a32 as u64,
        0xA8 => trunc_checked(f32v(a) as f64, true, false)?,
        0xA9 => trunc_checked(f32v(a) as f64, false, false)?,
        0xAA => trunc_checked(f64v(a), true, false)?,
        0xAB => trunc_checked(f64v(a), false, false)?,
        0xAC => a32 as i32 as i64 as u64,
        0xAD => a32 as u64,
        0xAE => trunc_checked(f32v(a) as f64, true, true)?,
        0xAF => trunc_checked(f32v(a) as f64, false, true)?,
        0xB0 => trunc_checked(f64v(a), true, true)?,
        0xB1 => trunc_checked(f64v(a), false, true)?,
        0xB2 => f32b(a32 as i32 as f32),
        0xB3 => f32b(a32 as f32),
        0xB4 => f32b(a as i64 as f32),
        0xB5 => f32b(a as f32),
        0xB6 => f32b(f64v(a) as f32),
        0xB7 => f64b(a32 as i32 as f64),
        0xB8 => f64b(a32 as f64),
        0xB9 => f64b(a as i64 as f64),
        0xBA => f64b(a as f64),
        0xBB => f64b(f32v(a) as f64),
        0xBC | 0xBE => a32 as u64, // reinterpret: same bits
        0xBD | 0xBF => a,
        0xC0 => a32 as u8 as i8 as i32 as u32 as u64,
        0xC1 => a32 as u16 as i16 as i32 as u32 as u64,
        0xC2 => a as u8 as i8 as i64 as u64,
        0xC3 => a as u16 as i16 as i64 as u64,
        0xC4 => a as u32 as i32 as i64 as u64,
        _ => return Err(Trap::Host("internal: bad unary opcode".into())),
    };
    Ok(r)
}

fn numeric(op: u8, s: &mut Vec<u64>) -> Result<(), Trap> {
    let r = if is_binary_numeric(op) {
        let b = s.pop().unwrap_or(0);
        let a = s.pop().unwrap_or(0);
        num_eval(op, a, b)?
    } else {
        let a = s.pop().unwrap_or(0);
        num_eval(op, a, 0)?
    };
    s.push(r);
    Ok(())
}

pub fn trunc_sat(sub: u8, a: u64) -> u64 {
    // Rust's `as` from float to int saturates and maps NaN to 0: exactly these semantics.
    match sub {
        0 => f32v(a) as i32 as u32 as u64,
        1 => f32v(a) as u32 as u64,
        2 => f64v(a) as i32 as u32 as u64,
        3 => f64v(a) as u32 as u64,
        4 => f32v(a) as i64 as u64,
        5 => f32v(a) as u64,
        6 => f64v(a) as i64 as u64,
        _ => f64v(a) as u64,
    }
}

#[inline]
fn ea(mem: &[u8], addr: u64, offset: u32, size: usize) -> Result<usize, Trap> {
    let start = (addr as u32 as u64) + offset as u64;
    let end = start + size as u64;
    if end > mem.len() as u64 {
        return Err(Trap::MemoryOutOfBounds);
    }
    Ok(start as usize)
}

impl Instance {
    /// Resolve nothing, run nothing: allocate memory, globals and table, then apply
    /// element and data segments. Imports are resolved by the embedder beforehand.
    pub fn new(module: Module, limits: Limits, fuel: u64) -> Result<Self, String> {
        let (min, max) = module.memory.unwrap_or((0, Some(0)));
        let max_pages = max.unwrap_or(limits.max_memory_pages).min(limits.max_memory_pages);
        let mut memory = Vec::new();
        memory.try_reserve_exact(min as usize * PAGE).map_err(|_| "not enough memory for the module")?;
        memory.resize(min as usize * PAGE, 0);
        let (tmin, _) = module.table.unwrap_or((0, None));
        let mut table = vec![u32::MAX; tmin as usize];
        let globals = module.globals.iter().map(|g| g.init).collect();
        let nfuncs = (module.imports.len() + module.funcs.len()) as u32;
        let mut dropped = vec![false; module.datas.len()];
        for e in &module.elems {
            if let ElemMode::Active { offset } = e.mode {
                let end = offset as usize + e.funcs.len();
                if end > table.len() {
                    return Err("element segment does not fit the table".into());
                }
                for (i, f) in e.funcs.iter().enumerate() {
                    if *f != u32::MAX && *f >= nfuncs {
                        return Err("element segment: unknown function".into());
                    }
                    table[offset as usize + i] = *f;
                }
            }
        }
        for (i, d) in module.datas.iter().enumerate() {
            if let Some(off) = d.offset {
                let end = off as usize + d.bytes.len();
                if end > memory.len() {
                    return Err("data segment does not fit memory".into());
                }
                memory[off as usize..end].copy_from_slice(&d.bytes);
                dropped[i] = true; // active segments are dropped after instantiation
            }
        }
        Ok(Instance {
            module,
            memory,
            max_pages,
            globals,
            table,
            dropped,
            stack: Vec::new(),
            frames: Vec::new(),
            fuel,
            executed: 0,
            limits,
            jit: None,
        })
    }

    // Memory instructions shared by the compiled tier (the interpreter inlines the same rules).
    pub fn grow_memory(&mut self, delta: u32) -> u64 {
        let old = (self.memory.len() / PAGE) as u64;
        let new = old + delta as u64;
        if new > self.max_pages as u64 || self.memory.try_reserve_exact(delta as usize * PAGE).is_err() {
            return u32::MAX as u64;
        }
        self.memory.resize(new as usize * PAGE, 0);
        old
    }
    pub fn memory_copy(&mut self, dst: u32, src: u32, n: u32) -> Result<(), Trap> {
        let (d, s, n, len) = (dst as u64, src as u64, n as u64, self.memory.len() as u64);
        if s + n > len || d + n > len {
            return Err(Trap::MemoryOutOfBounds);
        }
        self.memory.copy_within(s as usize..(s + n) as usize, d as usize);
        Ok(())
    }
    pub fn memory_fill(&mut self, dst: u32, val: u8, n: u32) -> Result<(), Trap> {
        let (d, n) = (dst as u64, n as u64);
        if d + n > self.memory.len() as u64 {
            return Err(Trap::MemoryOutOfBounds);
        }
        self.memory[d as usize..(d + n) as usize].fill(val);
        Ok(())
    }
    pub fn memory_init(&mut self, seg: u32, dst: u32, src: u32, n: u32) -> Result<(), Trap> {
        let data: &[u8] = if self.dropped[seg as usize] { &[] } else { &self.module.datas[seg as usize].bytes };
        let (d, s, n) = (dst as u64, src as u64, n as u64);
        if s + n > data.len() as u64 || d + n > self.memory.len() as u64 {
            return Err(Trap::MemoryOutOfBounds);
        }
        let chunk = data[s as usize..(s + n) as usize].to_vec();
        self.memory[d as usize..(d + n) as usize].copy_from_slice(&chunk);
        Ok(())
    }
    pub fn data_drop(&mut self, seg: u32) {
        self.dropped[seg as usize] = true;
    }

    /// Call function `func` with `args`. Returns its results.
    pub fn invoke(&mut self, host: &mut dyn Host, func: u32, args: &[u64]) -> Result<Vec<u64>, Trap> {
        let nimports = self.module.imports.len() as u32;
        if func < nimports {
            let mut out = Vec::new();
            host.call(func as usize, args, &mut out, &mut self.memory, &mut self.fuel)?;
            return Ok(out);
        }
        if self.jit.is_some() {
            return super::jit::invoke(self, host, (func - nimports) as usize, args);
        }
        let entry_depth = self.frames.len();
        let stack_base = self.stack.len();
        self.stack.extend_from_slice(args);
        let r = self.run(host, func - nimports, entry_depth);
        if r.is_err() {
            self.frames.truncate(entry_depth);
        }
        let out = if r.is_ok() { self.stack.split_off(stack_base) } else { Vec::new() };
        self.stack.truncate(stack_base);
        r.map(|_| out)
    }

    fn run(&mut self, host: &mut dyn Host, first: u32, entry_depth: usize) -> Result<(), Trap> {
        let Instance { module, memory, max_pages, globals, table, dropped, stack, frames, fuel, executed, limits, .. } = self;
        let nimports = module.imports.len() as u32;
        let max_pages = *max_pages;

        // Enter `first`: its arguments are already on the stack.
        let mut fi = first as usize;
        let f = &module.funcs[fi];
        let mut base = stack.len() - f.nparams as usize;
        stack.resize(base + f.nlocals as usize, 0);
        let mut ob = base + f.nlocals as usize; // operand stack base
        let mut code: &[Op] = &f.code;
        let mut ip = 0usize;
        frames.push((fi as u32, 0, base as u32));
        let mut budget = *fuel;
        let mut seg_start = budget;

        macro_rules! pop {
            () => {
                stack.pop().unwrap_or(0)
            };
        }
        macro_rules! branch {
            ($target:expr, $keep:expr, $height:expr) => {{
                let dst = ob + $height as usize;
                let keep = $keep as usize;
                let src = stack.len() - keep;
                if src != dst {
                    stack.copy_within(src.., dst);
                }
                stack.truncate(dst + keep);
                ip = $target as usize;
            }};
        }
        let result = loop {
            if budget == 0 {
                break Err(Trap::OutOfFuel);
            }
            budget -= 1;
            let op = code[ip];
            ip += 1;
            match op {
                Op::Nop => {}
                Op::Unreachable => break Err(Trap::Unreachable),
                Op::Jump(t) => ip = t as usize,
                Op::IfFalse(t) => {
                    if pop!() as u32 == 0 {
                        ip = t as usize;
                    }
                }
                Op::Br { target, keep, height } => branch!(target, keep, height),
                Op::BrIf { target, keep, height } => {
                    if pop!() as u32 != 0 {
                        branch!(target, keep, height);
                    }
                }
                Op::BrTable(t) => {
                    let entries = &module.br_tables[t as usize];
                    let i = (pop!() as u32 as usize).min(entries.len() - 1);
                    let e = entries[i];
                    if e.target == u32::MAX {
                        ip = code.len() - 1; // the function's final Return
                    } else {
                        branch!(e.target, e.keep, e.height);
                    }
                }
                Op::Return => {
                    let nres = module.funcs[fi].nresults as usize;
                    let src = stack.len() - nres;
                    if src != base {
                        stack.copy_within(src.., base);
                    }
                    stack.truncate(base + nres);
                    frames.pop();
                    if frames.len() == entry_depth {
                        break Ok(());
                    }
                    let (pf, pip, pbase) = *frames.last().unwrap();
                    fi = pf as usize;
                    let f = &module.funcs[fi];
                    code = &f.code;
                    ip = pip as usize;
                    base = pbase as usize;
                    ob = base + f.nlocals as usize;
                }
                Op::Call(callee) | Op::CallIndirect(callee) => {
                    let callee = if let Op::CallIndirect(ti) = op {
                        let slot = pop!() as u32 as usize;
                        let Some(&f) = table.get(slot) else { break Err(Trap::TableOutOfBounds) };
                        if f == u32::MAX {
                            break Err(Trap::IndirectCallNull);
                        }
                        if module.func_type(f) != module.types.get(ti as usize) {
                            break Err(Trap::IndirectCallType);
                        }
                        f
                    } else {
                        callee
                    };
                    if callee < nimports {
                        let t = &module.types[module.imports[callee as usize].type_idx as usize];
                        let n = t.params.len();
                        let args: Vec<u64> = stack.split_off(stack.len() - n);
                        let mut out = Vec::new();
                        *executed += seg_start - budget;
                        let r = host.call(callee as usize, &args, &mut out, memory, &mut budget);
                        seg_start = budget;
                        if let Err(e) = r {
                            break Err(e);
                        }
                        if out.len() != t.results.len() {
                            break Err(Trap::Host("host function returned the wrong number of results".into()));
                        }
                        stack.extend_from_slice(&out);
                        continue;
                    }
                    if frames.len() >= limits.max_call_depth {
                        break Err(Trap::CallStackExhausted);
                    }
                    frames.last_mut().unwrap().1 = ip as u32;
                    fi = (callee - nimports) as usize;
                    let f = &module.funcs[fi];
                    base = stack.len() - f.nparams as usize;
                    if base + f.nlocals as usize + 1024 > limits.max_stack_values {
                        break Err(Trap::CallStackExhausted);
                    }
                    stack.resize(base + f.nlocals as usize, 0);
                    ob = base + f.nlocals as usize;
                    code = &f.code;
                    ip = 0;
                    frames.push((fi as u32, 0, base as u32));
                }
                Op::Drop => {
                    stack.pop();
                }
                Op::Select => {
                    let c = pop!() as u32;
                    let b = pop!();
                    if c == 0 {
                        *stack.last_mut().unwrap() = b;
                    }
                }
                Op::LocalGet(i) => stack.push(stack[base + i as usize]),
                Op::LocalSet(i) => {
                    let v = pop!();
                    stack[base + i as usize] = v;
                }
                Op::LocalTee(i) => {
                    stack[base + i as usize] = *stack.last().unwrap();
                }
                Op::GlobalGet(g) => stack.push(globals[g as usize]),
                Op::GlobalSet(g) => globals[g as usize] = pop!(),
                Op::Const(v) => stack.push(v),
                Op::Num(o) => {
                    if let Err(e) = numeric(o, stack) {
                        break Err(e);
                    }
                }
                Op::TruncSat(s) => {
                    let a = pop!();
                    stack.push(trunc_sat(s, a));
                }
                Op::Load { op, offset } => {
                    let addr = pop!();
                    let size = access_size(op) as usize;
                    let at = match ea(memory, addr, offset, size) {
                        Ok(a) => a,
                        Err(e) => break Err(e),
                    };
                    let mut buf = [0u8; 8];
                    buf[..size].copy_from_slice(&memory[at..at + size]);
                    let raw = u64::from_le_bytes(buf);
                    let v = match op {
                        0x2C => raw as u8 as i8 as i32 as u32 as u64,
                        0x2E => raw as u16 as i16 as i32 as u32 as u64,
                        0x30 => raw as u8 as i8 as i64 as u64,
                        0x32 => raw as u16 as i16 as i64 as u64,
                        0x34 => raw as u32 as i32 as i64 as u64,
                        _ => raw,
                    };
                    stack.push(v);
                }
                Op::Store { op, offset } => {
                    let v = pop!();
                    let addr = pop!();
                    let size = access_size(op) as usize;
                    let at = match ea(memory, addr, offset, size) {
                        Ok(a) => a,
                        Err(e) => break Err(e),
                    };
                    memory[at..at + size].copy_from_slice(&v.to_le_bytes()[..size]);
                }
                Op::MemorySize => stack.push((memory.len() / PAGE) as u64),
                Op::MemoryGrow => {
                    let delta = pop!() as u32 as u64;
                    let old = (memory.len() / PAGE) as u64;
                    let new = old + delta;
                    // Exact: on NOVA the allocator grows the block in place without copying.
                    let room = new <= max_pages as u64 && memory.try_reserve_exact(delta as usize * PAGE).is_ok();
                    if new > max_pages as u64 || !room {
                        stack.push(u32::MAX as u64);
                    } else {
                        memory.resize(new as usize * PAGE, 0);
                        stack.push(old);
                    }
                }
                Op::MemoryCopy => {
                    let n = pop!() as u32 as u64;
                    let src = pop!() as u32 as u64;
                    let dst = pop!() as u32 as u64;
                    let len = memory.len() as u64;
                    if src + n > len || dst + n > len {
                        break Err(Trap::MemoryOutOfBounds);
                    }
                    memory.copy_within(src as usize..(src + n) as usize, dst as usize);
                }
                Op::MemoryFill => {
                    let n = pop!() as u32 as u64;
                    let val = pop!() as u8;
                    let dst = pop!() as u32 as u64;
                    if dst + n > memory.len() as u64 {
                        break Err(Trap::MemoryOutOfBounds);
                    }
                    memory[dst as usize..(dst + n) as usize].fill(val);
                }
                Op::MemoryInit(d) => {
                    let n = pop!() as u32 as u64;
                    let src = pop!() as u32 as u64;
                    let dst = pop!() as u32 as u64;
                    let data: &[u8] = if dropped[d as usize] { &[] } else { &module.datas[d as usize].bytes };
                    if src + n > data.len() as u64 || dst + n > memory.len() as u64 {
                        break Err(Trap::MemoryOutOfBounds);
                    }
                    memory[dst as usize..(dst + n) as usize].copy_from_slice(&data[src as usize..(src + n) as usize]);
                }
                Op::DataDrop(d) => dropped[d as usize] = true,
                Op::RefNull => stack.push(u32::MAX as u64),
                Op::RefIsNull => {
                    let v = pop!();
                    stack.push((v == u32::MAX as u64) as u64);
                }
                Op::RefFunc(f) => stack.push(f as u64),
            }
            if stack.len() > limits.max_stack_values {
                break Err(Trap::CallStackExhausted);
            }
        };
        *executed += seg_start - budget;
        *fuel = budget;
        result
    }
}

/// Read and write helpers for embedders (bounds-checked).
pub fn mem_slice(mem: &[u8], ptr: u32, len: u32) -> Option<&[u8]> {
    let end = (ptr as usize).checked_add(len as usize)?;
    mem.get(ptr as usize..end)
}
pub fn mem_slice_mut(mem: &mut [u8], ptr: u32, len: u32) -> Option<&mut [u8]> {
    let end = (ptr as usize).checked_add(len as usize)?;
    mem.get_mut(ptr as usize..end)
}
pub fn read_u32(mem: &[u8], ptr: u32) -> Option<u32> {
    Some(u32::from_le_bytes(mem_slice(mem, ptr, 4)?.try_into().ok()?))
}
pub fn write_u32(mem: &mut [u8], ptr: u32, v: u32) -> bool {
    match mem_slice_mut(mem, ptr, 4) {
        Some(s) => {
            s.copy_from_slice(&v.to_le_bytes());
            true
        }
        None => false,
    }
}
pub fn write_u64(mem: &mut [u8], ptr: u32, v: u64) -> bool {
    match mem_slice_mut(mem, ptr, 8) {
        Some(s) => {
            s.copy_from_slice(&v.to_le_bytes());
            true
        }
        None => false,
    }
}

/// Unused helper retained for embedders that box modules.
pub fn boxed(m: Module) -> Box<Module> {
    Box::new(m)
}
