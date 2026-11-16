//! A small x86-64 assembler: exactly the instructions NOVA's Wasm compiler emits.
//! Memory operands are always [base + disp32] or [base + index + disp32].

use alloc::vec::Vec;

pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;
pub const R10: u8 = 10;
pub const R11: u8 = 11;
pub const R12: u8 = 12;
pub const R13: u8 = 13;
pub const R14: u8 = 14;
pub const R15: u8 = 15;

// Condition codes (low nibble of Jcc/SETcc).
pub const CC_B: u8 = 2;
pub const CC_AE: u8 = 3;
pub const CC_E: u8 = 4;
pub const CC_NE: u8 = 5;
pub const CC_BE: u8 = 6;
pub const CC_A: u8 = 7;
pub const CC_L: u8 = 12;
pub const CC_GE: u8 = 13;
pub const CC_LE: u8 = 14;
pub const CC_G: u8 = 15;

#[derive(Clone, Copy, PartialEq)]
pub enum Alu {
    Add = 0x01,
    Or = 0x09,
    And = 0x21,
    Sub = 0x29,
    Xor = 0x31,
    Cmp = 0x39,
}

#[derive(Clone, Copy)]
pub enum Shift {
    Rol = 0,
    Ror = 1,
    Shl = 4,
    Shr = 5,
    Sar = 7,
}

pub struct Asm {
    pub code: Vec<u8>,
}

impl Asm {
    pub fn new() -> Self {
        Asm { code: Vec::new() }
    }
    /// Raw instruction bytes (for the few instructions without a helper, e.g. WRPKRU).
    pub fn raw(&mut self, b: &[u8]) {
        self.code.extend_from_slice(b);
    }
    pub fn pos(&self) -> usize {
        self.code.len()
    }
    fn b(&mut self, x: u8) {
        self.code.push(x);
    }
    fn d32(&mut self, x: i32) {
        self.code.extend_from_slice(&x.to_le_bytes());
    }
    fn rex(&mut self, w: bool, r: u8, x: u8, b: u8, force: bool) {
        let v = 0x40 | (w as u8) << 3 | ((r >> 3) & 1) << 2 | ((x >> 3) & 1) << 1 | ((b >> 3) & 1);
        if v != 0x40 || force {
            self.b(v);
        }
    }
    /// ModRM (+SIB) for [base + disp32] with `reg` in the reg field.
    fn mem(&mut self, reg: u8, base: u8, disp: i32) {
        self.b(0x80 | (reg & 7) << 3 | (base & 7));
        if base & 7 == 4 {
            self.b(0x24); // SIB: base only (rsp / r12)
        }
        self.d32(disp);
    }
    /// ModRM + SIB for [base + index + disp32].
    fn mem_idx(&mut self, reg: u8, base: u8, index: u8, disp: i32) {
        self.b(0x84 | (reg & 7) << 3);
        self.b((index & 7) << 3 | (base & 7));
        self.d32(disp);
    }
    fn rr(&mut self, reg: u8, rm: u8) {
        self.b(0xC0 | (reg & 7) << 3 | (rm & 7));
    }

    // ---- moves ----
    pub fn load64(&mut self, dst: u8, base: u8, disp: i32) {
        self.rex(true, dst, 0, base, false);
        self.b(0x8B);
        self.mem(dst, base, disp);
    }
    pub fn load32(&mut self, dst: u8, base: u8, disp: i32) {
        self.rex(false, dst, 0, base, false);
        self.b(0x8B);
        self.mem(dst, base, disp);
    }
    pub fn store64(&mut self, base: u8, disp: i32, src: u8) {
        self.rex(true, src, 0, base, false);
        self.b(0x89);
        self.mem(src, base, disp);
    }
    /// movsxd dst, dword [base + disp]
    pub fn load32_sx(&mut self, dst: u8, base: u8, disp: i32) {
        self.rex(true, dst, 0, base, false);
        self.b(0x63);
        self.mem(dst, base, disp);
    }
    pub fn mov_rr(&mut self, dst: u8, src: u8) {
        self.rex(true, src, 0, dst, false);
        self.b(0x89);
        self.rr(src, dst);
    }
    pub fn mov_imm64(&mut self, dst: u8, imm: u64) {
        if imm <= u32::MAX as u64 {
            self.rex(false, 0, 0, dst, false);
            self.b(0xB8 | (dst & 7));
            self.d32(imm as u32 as i32);
        } else {
            self.rex(true, 0, 0, dst, false);
            self.b(0xB8 | (dst & 7));
            self.code.extend_from_slice(&imm.to_le_bytes());
        }
    }
    pub fn lea(&mut self, dst: u8, base: u8, disp: i32) {
        self.rex(true, dst, 0, base, false);
        self.b(0x8D);
        self.mem(dst, base, disp);
    }

    /// Load `size` bytes from [base + index + disp] into dst, zero- or sign-extended to
    /// 32 (`wide` false) or 64 bits.
    pub fn load_idx(&mut self, dst: u8, base: u8, index: u8, disp: i32, size: u8, signed: bool, wide: bool) {
        match (size, signed) {
            (8, _) => {
                self.rex(true, dst, index, base, false);
                self.b(0x8B);
            }
            (4, false) => {
                self.rex(false, dst, index, base, false);
                self.b(0x8B);
            }
            (4, true) => {
                self.rex(true, dst, index, base, false);
                self.b(0x63);
            }
            (1, s) | (2, s) => {
                self.rex(wide && s, dst, index, base, false);
                self.b(0x0F);
                self.b(match (size, s) {
                    (1, false) => 0xB6,
                    (1, true) => 0xBE,
                    (2, false) => 0xB7,
                    _ => 0xBF,
                });
            }
            _ => unreachable!(),
        }
        self.mem_idx(dst, base, index, disp);
    }
    /// Store the low `size` bytes of src (RAX or RCX) to [base + index + disp].
    pub fn store_idx(&mut self, base: u8, index: u8, disp: i32, src: u8, size: u8) {
        if size == 2 {
            self.b(0x66);
        }
        self.rex(size == 8, src, index, base, false);
        self.b(if size == 1 { 0x88 } else { 0x89 });
        self.mem_idx(src, base, index, disp);
    }

    // ---- arithmetic ----
    pub fn alu_rr(&mut self, op: Alu, dst: u8, src: u8, wide: bool) {
        self.rex(wide, src, 0, dst, false);
        self.b(op as u8);
        self.rr(src, dst);
    }
    /// cmp reg, [base + disp] (64-bit)
    pub fn cmp_mem(&mut self, reg: u8, base: u8, disp: i32) {
        self.rex(true, reg, 0, base, false);
        self.b(0x3B);
        self.mem(reg, base, disp);
    }
    /// op qword [base + disp], imm32 (sign-extended); /ext: 0 add, 5 sub, 7 cmp
    pub fn mem_imm(&mut self, ext: u8, base: u8, disp: i32, imm: i32) {
        self.rex(true, 0, 0, base, false);
        self.b(0x81);
        self.mem(ext, base, disp);
        self.d32(imm);
    }
    pub fn add_imm(&mut self, dst: u8, imm: i32) {
        self.rex(true, 0, 0, dst, false);
        self.b(0x81);
        self.rr(0, dst);
        self.d32(imm);
    }
    pub fn imul_rr(&mut self, dst: u8, src: u8, wide: bool) {
        self.rex(wide, dst, 0, src, false);
        self.b(0x0F);
        self.b(0xAF);
        self.rr(dst, src);
    }
    pub fn shift_cl(&mut self, kind: Shift, dst: u8, wide: bool) {
        self.rex(wide, 0, 0, dst, false);
        self.b(0xD3);
        self.rr(kind as u8, dst);
    }
    pub fn shift_imm(&mut self, kind: Shift, dst: u8, n: u8, wide: bool) {
        self.rex(wide, 0, 0, dst, false);
        self.b(0xC1);
        self.rr(kind as u8, dst);
        self.b(n);
    }
    pub fn test_rr(&mut self, a: u8, b: u8, wide: bool) {
        self.rex(wide, b, 0, a, false);
        self.b(0x85);
        self.rr(b, a);
    }
    /// setcc al; movzx eax, al
    pub fn setcc_eax(&mut self, cc: u8) {
        self.b(0x0F);
        self.b(0x90 | cc);
        self.b(0xC0);
        self.b(0x0F);
        self.b(0xB6);
        self.b(0xC0);
    }
    pub fn xor_eax(&mut self) {
        self.b(0x31);
        self.b(0xC0);
    }
    pub fn rep_stosq(&mut self) {
        self.b(0xF3);
        self.b(0x48);
        self.b(0xAB);
    }

    // ---- SSE (xmm0 / xmm1 only) ----
    /// movq xmm, qword [base + disp]  /  movd xmm, dword [...]
    pub fn load_xmm(&mut self, xmm: u8, base: u8, disp: i32, double: bool) {
        if double {
            self.b(0xF3);
            self.rex(false, xmm, 0, base, false);
            self.b(0x0F);
            self.b(0x7E);
        } else {
            self.b(0x66);
            self.rex(false, xmm, 0, base, false);
            self.b(0x0F);
            self.b(0x6E);
        }
        self.mem(xmm, base, disp);
    }
    /// addsd/subsd/mulsd/divsd/sqrtsd xmm, [base+disp] (ss when !double). op: 0x58 add,
    /// 0x59 mul, 0x5C sub, 0x5E div, 0x51 sqrt
    pub fn sse_mem(&mut self, op: u8, xmm: u8, base: u8, disp: i32, double: bool) {
        self.b(if double { 0xF2 } else { 0xF3 });
        self.rex(false, xmm, 0, base, false);
        self.b(0x0F);
        self.b(op);
        self.mem(xmm, base, disp);
    }
    /// movq rax, xmm0 (double) / movd eax, xmm0 (single, zero-extends)
    pub fn xmm0_to_rax(&mut self, double: bool) {
        self.b(0x66);
        if double {
            self.b(0x48);
        }
        self.b(0x0F);
        self.b(0x7E);
        self.b(0xC0);
    }

    // ---- control ----
    pub fn push(&mut self, r: u8) {
        self.rex(false, 0, 0, r, false);
        self.b(0x50 | (r & 7));
    }
    pub fn pop(&mut self, r: u8) {
        self.rex(false, 0, 0, r, false);
        self.b(0x58 | (r & 7));
    }
    pub fn ret(&mut self) {
        self.b(0xC3);
    }
    pub fn call_reg(&mut self, r: u8) {
        self.rex(false, 0, 0, r, false);
        self.b(0xFF);
        self.rr(2, r);
    }
    /// jmp rel32; returns the position of the displacement to patch.
    pub fn jmp(&mut self) -> usize {
        self.b(0xE9);
        self.d32(0);
        self.pos() - 4
    }
    pub fn jcc(&mut self, cc: u8) -> usize {
        self.b(0x0F);
        self.b(0x80 | cc);
        self.d32(0);
        self.pos() - 4
    }
    pub fn call_rel(&mut self) -> usize {
        self.b(0xE8);
        self.d32(0);
        self.pos() - 4
    }
    /// Point the rel32 at `at` to `target` (both buffer offsets).
    pub fn patch(&mut self, at: usize, target: usize) {
        let rel = target as i64 - (at as i64 + 4);
        self.code[at..at + 4].copy_from_slice(&(rel as i32).to_le_bytes());
    }
}
