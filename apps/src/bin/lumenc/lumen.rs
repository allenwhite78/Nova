//! Lumen: NOVA's own language for apps. Source → WebAssembly, in one pass, no dependencies.
//!
//! ```text
//! app "Counter" needs window
//!
//! state count = 0
//!
//! view {
//!   title "Counter"
//!   display "{count}"
//!   row {
//!     button "-" { count = count - 1 }
//!     button "+" { count = count + 1 }
//!   }
//!   status if count == 0 { "Ready" } else { "Count is {count}" }
//! }
//! ```
//!
//! Ideas (see docs/LUMEN.md):
//! - **Capabilities are part of the language.** `needs` lists what the app may use. Using
//!   anything undeclared is a compile error, and so is declaring something never used:
//!   least privilege is checked before the app ever runs, and the list becomes its manifest.
//! - **UI is part of the language.** A `view` describes the window in NOVA's described-UI
//!   protocol; buttons carry their handlers inline; the view re-renders after every event
//!   and NOVA's damage tracking repaints only what changed.
//! - **Small and safe.** Three types (int, bool, str), static checking, no pointers. The
//!   output runs in NOVA's sandboxed, compiled Wasm runtime like any other module.
//!
//! The compiler is `no_std` + `alloc` and treats source as hostile: bounded sizes, depth
//! and counts, and every error is a message with a line and column, never a panic.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

pub const MAX_SOURCE: usize = 64 * 1024;
const MAX_DEPTH: u32 = 64;
const CAPS: [&str; 6] = ["window", "random", "clock", "notify", "log", "store"];

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Pos {
    pub line: u32,
    pub col: u32,
}

#[derive(Debug)]
pub struct Error {
    pub pos: Pos,
    pub msg: String,
}

type R<T> = Result<T, Error>;

fn fail<T>(pos: Pos, msg: impl Into<String>) -> R<T> {
    Err(Error { pos, msg: msg.into() })
}

// ---- lexer ------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Int(i64),
    Str(Vec<SPart>),
    Sym(&'static str),
    Eof,
}

#[derive(Clone, Debug, PartialEq)]
enum SPart {
    Lit(String),
    Code(Vec<(Tok, Pos)>),
}

const SYMS: [&str; 22] =
    ["..", "==", "!=", "<=", ">=", "->", "{", "}", "(", ")", ",", "=", "<", ">", "+", "-", "*", "/", "%", ":", "[", "]"];

fn lex(src: &str, start: Pos, depth: u32) -> R<Vec<(Tok, Pos)>> {
    if depth > 4 {
        return fail(start, "strings nested too deeply");
    }
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let (mut line, mut col) = (start.line, start.col);
    macro_rules! adv {
        () => {{
            if b[i] == b'\n' {
                line += 1;
                col = 1;
            } else if b[i] & 0xC0 != 0x80 {
                col += 1;
            }
            i += 1;
        }};
    }
    while i < b.len() {
        if out.len() > 100_000 {
            return fail(Pos { line, col }, "program too long");
        }
        let c = b[i];
        let pos = Pos { line, col };
        if c == b' ' || c == b'\t' || c == b'\r' || c == b'\n' {
            adv!();
        } else if c == b'#' {
            while i < b.len() && b[i] != b'\n' {
                adv!();
            }
        } else if c.is_ascii_digit() {
            let s = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
                adv!();
            }
            let text: String = src[s..i].chars().filter(|&c| c != '_').collect();
            let v = text.parse::<i64>().map_err(|_| Error { pos, msg: "number too large".into() })?;
            out.push((Tok::Int(v), pos));
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                adv!();
            }
            out.push((Tok::Ident(src[s..i].to_string()), pos));
        } else if c == b'"' {
            adv!();
            let mut parts = Vec::new();
            let mut lit = String::new();
            loop {
                if i >= b.len() {
                    return fail(pos, "this string is never closed");
                }
                let c = b[i];
                if c == b'"' {
                    adv!();
                    break;
                }
                if c == b'\n' {
                    return fail(pos, "this string is never closed (strings stay on one line; use \\n)");
                }
                if c == b'\\' && i + 1 < b.len() {
                    adv!();
                    let e = b[i];
                    lit.push(match e {
                        b'n' => '\n',
                        b't' => ' ',
                        b'"' => '"',
                        b'\\' => '\\',
                        b'{' => '{',
                        b'}' => '}',
                        _ => return fail(Pos { line, col }, "unknown escape (use \\n \\\" \\\\ \\{ \\})"),
                    });
                    adv!();
                } else if c == b'{' {
                    adv!();
                    let inner_pos = Pos { line, col };
                    let s = i;
                    let mut nest = 1;
                    while i < b.len() && b[i] != b'\n' {
                        if b[i] == b'{' {
                            nest += 1;
                        } else if b[i] == b'}' {
                            nest -= 1;
                            if nest == 0 {
                                break;
                            }
                        }
                        adv!();
                    }
                    if i >= b.len() || b[i] != b'}' {
                        return fail(inner_pos, "'{' in a string needs a closing '}' (use \\{ for a brace)");
                    }
                    let code = lex(&src[s..i], inner_pos, depth + 1)?;
                    adv!();
                    if !lit.is_empty() {
                        parts.push(SPart::Lit(core::mem::take(&mut lit)));
                    }
                    parts.push(SPart::Code(code));
                } else {
                    let ch_len = match c {
                        0xF0..=0xFF => 4,
                        0xE0..=0xEF => 3,
                        0xC0..=0xDF => 2,
                        _ => 1,
                    };
                    let end = (i + ch_len).min(b.len());
                    lit.push_str(core::str::from_utf8(&b[i..end]).unwrap_or("?"));
                    for _ in 0..ch_len {
                        if i < b.len() {
                            adv!();
                        }
                    }
                }
            }
            if !lit.is_empty() || parts.is_empty() {
                parts.push(SPart::Lit(lit));
            }
            out.push((Tok::Str(parts), pos));
        } else {
            let rest = &src[i..];
            let Some(sym) = SYMS.iter().find(|s| rest.starts_with(**s)) else {
                return fail(pos, format!("unexpected character '{}'", rest.chars().next().unwrap_or('?')));
            };
            for _ in 0..sym.len() {
                adv!();
            }
            out.push((Tok::Sym(sym), pos));
        }
    }
    out.push((Tok::Eof, Pos { line, col }));
    Ok(out)
}

// ---- syntax -------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Ty {
    Int,
    Bool,
    Str,
}

impl Ty {
    fn name(self) -> &'static str {
        match self {
            Ty::Int => "int",
            Ty::Bool => "bool",
            Ty::Str => "str",
        }
    }
}

#[derive(Clone, Debug)]
enum Expr {
    Int(i64),
    Bool(bool),
    Str(Vec<Part>),
    Var(String, Pos),
    Call(String, Vec<Expr>, Pos),
    Bin(&'static str, Box<Expr>, Box<Expr>, Pos),
    Neg(Box<Expr>, Pos),
    Not(Box<Expr>, Pos),
    If(Box<Expr>, Box<Expr>, Box<Expr>, Pos),
}

#[derive(Clone, Debug)]
enum Part {
    Lit(String),
    E(Expr),
}

#[derive(Clone, Debug)]
#[allow(dead_code)] // some positions are kept for future diagnostics
enum Stmt {
    Let(String, Expr, Pos),
    Set(String, Expr, Pos),
    If(Expr, Vec<Stmt>, Vec<Stmt>, Pos),
    While(Expr, Vec<Stmt>, Pos),
    For(String, Expr, Expr, Vec<Stmt>, Pos),
    Return(Option<Expr>, Pos),
    Print(Expr, Pos),
    Notify(Expr, Pos),
    Exit(Option<Expr>, Pos),
    Expr(Expr, Pos),
    // Only inside `view`:
    Ui(&'static str, Expr, Pos),
    Button(&'static str, Expr, Vec<Stmt>, Pos),
    Row(Vec<Stmt>, Pos),
    Spacer,
}

struct Func {
    name: String,
    params: Vec<(String, Ty)>,
    ret: Ty,
    body: Vec<Stmt>,
    pos: Pos,
}

enum Key {
    Code(u32),
    Char(String), // binds the typed character to this name
}

struct Program {
    name: String,
    needs: Vec<(String, Pos)>,
    states: Vec<(String, Expr, Pos, bool)>, // (name, initial value, position, kept across restarts)
    funcs: Vec<Func>,
    view: Option<(Vec<Stmt>, Pos)>,
    main: Option<Vec<Stmt>>,
    keys: Vec<(Key, Vec<Stmt>, Pos)>,
}

struct Parser {
    t: Vec<(Tok, Pos)>,
    p: usize,
    depth: u32,
}

const KEYWORDS: [&str; 27] = [
    "app", "needs", "state", "keep", "fn", "view", "main", "on", "key", "char", "let", "if", "else", "while", "for", "in",
    "return", "print", "notify", "exit", "true", "false", "and", "or", "not", "row", "spacer",
];

impl Parser {
    fn peek(&self) -> &Tok {
        &self.t[self.p].0
    }
    fn pos(&self) -> Pos {
        self.t[self.p].1
    }
    fn next(&mut self) -> (Tok, Pos) {
        let x = self.t[self.p].clone();
        if self.p + 1 < self.t.len() {
            self.p += 1;
        }
        x
    }
    fn is_sym(&self, s: &str) -> bool {
        matches!(self.peek(), Tok::Sym(x) if *x == s)
    }
    fn is_word(&self, w: &str) -> bool {
        matches!(self.peek(), Tok::Ident(x) if x == w)
    }
    fn sym(&mut self, s: &str) -> R<()> {
        if self.is_sym(s) {
            self.next();
            Ok(())
        } else {
            fail(self.pos(), format!("expected '{}' here", s))
        }
    }
    fn word(&mut self, w: &str) -> R<()> {
        if self.is_word(w) {
            self.next();
            Ok(())
        } else {
            fail(self.pos(), format!("expected '{}' here", w))
        }
    }
    fn name(&mut self, what: &str) -> R<(String, Pos)> {
        match self.next() {
            (Tok::Ident(n), p) if !KEYWORDS.contains(&n.as_str()) => Ok((n, p)),
            (Tok::Ident(n), p) => fail(p, format!("'{}' is a keyword; it can't be used as {}", n, what)),
            (_, p) => fail(p, format!("expected {} here", what)),
        }
    }
    fn deeper(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return fail(self.pos(), "nested too deeply");
        }
        Ok(())
    }

    fn program(&mut self) -> R<Program> {
        self.word("app")?;
        let name = match self.next() {
            (Tok::Str(parts), p) => match parts.as_slice() {
                [SPart::Lit(s)] if !s.is_empty() && s.len() <= 40 => s.clone(),
                _ => return fail(p, "the app name must be plain text of 1 to 40 characters"),
            },
            (_, p) => return fail(p, "expected the app's name in quotes, e.g. app \"Counter\""),
        };
        let mut needs = Vec::new();
        if self.is_word("needs") {
            self.next();
            loop {
                let (n, p) = match self.next() {
                    (Tok::Ident(n), p) => (n, p),
                    (_, p) => return fail(p, "expected a capability name"),
                };
                if !CAPS.contains(&n.as_str()) {
                    return fail(p, format!("unknown capability '{}' (choose from: {})", n, CAPS.join(", ")));
                }
                if needs.iter().any(|(x, _)| *x == n) {
                    return fail(p, format!("'{}' is listed twice", n));
                }
                needs.push((n, p));
                if !self.is_sym(",") {
                    break;
                }
                self.next();
            }
        }
        let mut prog = Program { name, needs, states: Vec::new(), funcs: Vec::new(), view: None, main: None, keys: Vec::new() };
        loop {
            let pos = self.pos();
            match self.peek().clone() {
                Tok::Eof => break,
                Tok::Ident(w) => match w.as_str() {
                    "state" | "keep" => {
                        self.next();
                        let (n, p) = self.name("a state name")?;
                        self.sym("=")?;
                        let e = self.expr()?;
                        prog.states.push((n, e, p, w == "keep"));
                    }
                    "fn" => {
                        self.next();
                        let (n, p) = self.name("a function name")?;
                        self.sym("(")?;
                        let mut params = Vec::new();
                        while !self.is_sym(")") {
                            let (pn, _) = self.name("a parameter name")?;
                            let ty = if self.is_sym(":") {
                                self.next();
                                self.ty()?
                            } else {
                                Ty::Int
                            };
                            params.push((pn, ty));
                            if params.len() > 8 {
                                return fail(p, "at most 8 parameters");
                            }
                            if !self.is_sym(",") {
                                break;
                            }
                            self.next();
                        }
                        self.sym(")")?;
                        let ret = if self.is_sym("->") {
                            self.next();
                            self.ty()?
                        } else {
                            Ty::Int
                        };
                        let body = self.block(false)?;
                        prog.funcs.push(Func { name: n, params, ret, body, pos: p });
                    }
                    "view" => {
                        self.next();
                        if prog.view.is_some() {
                            return fail(pos, "an app has one view");
                        }
                        let b = self.block(true)?;
                        prog.view = Some((b, pos));
                    }
                    "main" => {
                        self.next();
                        if prog.main.is_some() {
                            return fail(pos, "an app has one main block");
                        }
                        prog.main = Some(self.block(false)?);
                    }
                    "on" => {
                        self.next();
                        let key = if self.is_word("key") {
                            self.next();
                            match self.next() {
                                (Tok::Str(parts), p) => {
                                    let name = match parts.as_slice() {
                                        [SPart::Lit(s)] => s.clone(),
                                        _ => String::new(),
                                    };
                                    Key::Code(key_code(&name).ok_or(Error {
                                        pos: p,
                                        msg: "unknown key (use \"up\", \"down\", \"left\", \"right\", \"enter\", \"backspace\", \"escape\", \"tab\", \"space\" or one character)".into(),
                                    })?)
                                }
                                (_, p) => return fail(p, "expected a key name in quotes"),
                            }
                        } else if self.is_word("char") {
                            self.next();
                            Key::Char(self.name("a name for the typed character")?.0)
                        } else {
                            return fail(self.pos(), "expected 'key' or 'char' after 'on'");
                        };
                        let b = self.block(false)?;
                        prog.keys.push((key, b, pos));
                    }
                    _ => return fail(pos, format!("expected state, keep, fn, view, main or on (not '{}')", w)),
                },
                _ => return fail(pos, "expected state, fn, view, main or on"),
            }
        }
        Ok(prog)
    }

    fn ty(&mut self) -> R<Ty> {
        let (n, p) = match self.next() {
            (Tok::Ident(n), p) => (n, p),
            (_, p) => return fail(p, "expected a type: int, bool or str"),
        };
        match n.as_str() {
            "int" => Ok(Ty::Int),
            "bool" => Ok(Ty::Bool),
            "str" => Ok(Ty::Str),
            _ => fail(p, "expected a type: int, bool or str"),
        }
    }

    fn block(&mut self, view: bool) -> R<Vec<Stmt>> {
        self.deeper()?;
        self.sym("{")?;
        let mut v = Vec::new();
        while !self.is_sym("}") {
            if matches!(self.peek(), Tok::Eof) {
                return fail(self.pos(), "missing '}'");
            }
            v.push(self.stmt(view)?);
        }
        self.next();
        self.depth -= 1;
        Ok(v)
    }

    fn stmt(&mut self, view: bool) -> R<Stmt> {
        let pos = self.pos();
        if let Tok::Ident(w) = self.peek().clone() {
            match w.as_str() {
                "let" => {
                    self.next();
                    let (n, _) = self.name("a variable name")?;
                    self.sym("=")?;
                    return Ok(Stmt::Let(n, self.expr()?, pos));
                }
                "if" => {
                    self.next();
                    let c = self.expr()?;
                    let a = self.block(view)?;
                    let b = if self.is_word("else") {
                        self.next();
                        if self.is_word("if") {
                            vec![self.stmt(view)?]
                        } else {
                            self.block(view)?
                        }
                    } else {
                        Vec::new()
                    };
                    return Ok(Stmt::If(c, a, b, pos));
                }
                "while" => {
                    self.next();
                    let c = self.expr()?;
                    return Ok(Stmt::While(c, self.block(view)?, pos));
                }
                "for" => {
                    self.next();
                    let (n, _) = self.name("a loop variable")?;
                    self.word("in")?;
                    let a = self.expr()?;
                    self.sym("..")?;
                    let b = self.expr()?;
                    return Ok(Stmt::For(n, a, b, self.block(view)?, pos));
                }
                "return" | "print" | "notify" | "exit" if !view => {
                    self.next();
                    let has_value = !self.is_sym("}");
                    return Ok(match w.as_str() {
                        "return" => Stmt::Return(if has_value { Some(self.expr()?) } else { None }, pos),
                        "exit" => Stmt::Exit(if has_value { Some(self.expr()?) } else { None }, pos),
                        "print" => Stmt::Print(self.expr()?, pos),
                        _ => Stmt::Notify(self.expr()?, pos),
                    });
                }
                "title" | "text" | "display" | "status" | "field" | "area" if view => {
                    self.next();
                    let kind = match w.as_str() {
                        "title" => "title",
                        "text" => "text",
                        "display" => "display",
                        "status" => "status",
                        "field" => "field",
                        _ => "area",
                    };
                    return Ok(Stmt::Ui(kind, self.expr()?, pos));
                }
                "button" | "wide" | "accent" if view => {
                    self.next();
                    let style = match w.as_str() {
                        "button" => "button",
                        "wide" => "wide",
                        _ => "accent",
                    };
                    let label = self.expr()?;
                    let handler = self.block(false)?;
                    return Ok(Stmt::Button(style, label, handler, pos));
                }
                "row" if view => {
                    self.next();
                    return Ok(Stmt::Row(self.block(true)?, pos));
                }
                "spacer" if view => {
                    self.next();
                    return Ok(Stmt::Spacer);
                }
                _ => {}
            }
            if view {
                return fail(pos, format!("'{}' can't go in a view: use title, text, display, field, area, status, row, button, wide, accent, spacer, let, if or for", w));
            }
            if self.t.get(self.p + 1).map_or(false, |t| t.0 == Tok::Sym("=")) {
                let (n, _) = self.name("a variable")?;
                self.next();
                return Ok(Stmt::Set(n, self.expr()?, pos));
            }
        }
        if view {
            return fail(pos, "expected a view element (title, text, display, button, row …)");
        }
        Ok(Stmt::Expr(self.expr()?, pos))
    }

    fn expr(&mut self) -> R<Expr> {
        self.deeper()?;
        let e = self.binary(0)?;
        self.depth -= 1;
        Ok(e)
    }

    fn binary(&mut self, level: usize) -> R<Expr> {
        const LEVELS: [&[&str]; 5] = [&["or"], &["and"], &["==", "!=", "<", "<=", ">", ">="], &["+", "-"], &["*", "/", "%"]];
        if level == LEVELS.len() {
            return self.unary();
        }
        let mut l = self.binary(level + 1)?;
        loop {
            let pos = self.pos();
            let op = match self.peek() {
                Tok::Sym(s) => LEVELS[level].iter().find(|x| **x == *s).copied(),
                Tok::Ident(w) => LEVELS[level].iter().find(|x| **x == w.as_str()).copied(),
                _ => None,
            };
            let Some(op) = op else { break };
            self.next();
            let r = self.binary(level + 1)?;
            l = Expr::Bin(op, Box::new(l), Box::new(r), pos);
            if level == 2 {
                break; // comparisons don't chain: a < b < c is an error below
            }
        }
        Ok(l)
    }

    fn unary(&mut self) -> R<Expr> {
        let pos = self.pos();
        if self.is_sym("-") {
            self.next();
            self.deeper()?;
            let e = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Neg(Box::new(e), pos));
        }
        if self.is_word("not") {
            self.next();
            self.deeper()?;
            let e = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(e), pos));
        }
        self.primary()
    }

    fn primary(&mut self) -> R<Expr> {
        let (t, pos) = self.next();
        match t {
            Tok::Int(v) => Ok(Expr::Int(v)),
            Tok::Str(parts) => {
                let mut out = Vec::new();
                for p in parts {
                    match p {
                        SPart::Lit(s) => out.push(Part::Lit(s)),
                        SPart::Code(toks) => {
                            let mut sub = Parser { t: toks, p: 0, depth: self.depth };
                            let e = sub.expr()?;
                            if !matches!(sub.peek(), Tok::Eof) {
                                return fail(sub.pos(), "unexpected text inside {…}");
                            }
                            out.push(Part::E(e));
                        }
                    }
                }
                Ok(Expr::Str(out))
            }
            Tok::Sym("(") => {
                let e = self.expr()?;
                self.sym(")")?;
                Ok(e)
            }
            Tok::Ident(w) => match w.as_str() {
                "true" => Ok(Expr::Bool(true)),
                "false" => Ok(Expr::Bool(false)),
                "if" => {
                    let c = self.expr()?;
                    self.sym("{")?;
                    let a = self.expr()?;
                    self.sym("}")?;
                    self.word("else")?;
                    let b = if self.is_word("if") {
                        self.primary()?
                    } else {
                        self.sym("{")?;
                        let b = self.expr()?;
                        self.sym("}")?;
                        b
                    };
                    Ok(Expr::If(Box::new(c), Box::new(a), Box::new(b), pos))
                }
                _ if KEYWORDS.contains(&w.as_str()) => fail(pos, format!("'{}' can't start an expression", w)),
                _ => {
                    if self.is_sym("(") {
                        self.next();
                        let mut args = Vec::new();
                        while !self.is_sym(")") {
                            args.push(self.expr()?);
                            if args.len() > 8 {
                                return fail(pos, "at most 8 arguments");
                            }
                            if !self.is_sym(",") {
                                break;
                            }
                            self.next();
                        }
                        self.sym(")")?;
                        Ok(Expr::Call(w, args, pos))
                    } else {
                        Ok(Expr::Var(w, pos))
                    }
                }
            },
            _ => fail(pos, "expected a value: a number, \"text\", a name, true/false, ( … ) or if"),
        }
    }
}

fn key_code(name: &str) -> Option<u32> {
    Some(match name {
        "enter" => 0x1_0001,
        "backspace" => 0x1_0002,
        "escape" => 0x1_0003,
        "up" => 0x1_0004,
        "down" => 0x1_0005,
        "left" => 0x1_0006,
        "right" => 0x1_0007,
        "tab" => 0x1_0008,
        "delete" => 0x1_0009,
        "space" => 0x20,
        _ => {
            let mut c = name.chars();
            let ch = c.next()?;
            if c.next().is_some() {
                return None;
            }
            ch as u32
        }
    })
}

// ---- WebAssembly encoding ----------------------------------------------------------------------

fn leb_u(mut v: u64, o: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            o.push(b);
            return;
        }
        o.push(b | 0x80);
    }
}
fn leb_s(mut v: i64, o: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
        o.push(if done { b } else { b | 0x80 });
        if done {
            return;
        }
    }
}

/// A function body under construction.
#[derive(Default)]
struct Code {
    b: Vec<u8>,
    nlocals: u32, // beyond params
    nparams: u32,
}

impl Code {
    fn op(&mut self, x: u8) -> &mut Self {
        self.b.push(x);
        self
    }
    fn u(&mut self, v: u64) -> &mut Self {
        leb_u(v, &mut self.b);
        self
    }
    fn get(&mut self, l: u32) -> &mut Self {
        self.op(0x20).u(l as u64)
    }
    fn set(&mut self, l: u32) -> &mut Self {
        self.op(0x21).u(l as u64)
    }
    fn gget(&mut self, g: u32) -> &mut Self {
        self.op(0x23).u(g as u64)
    }
    fn gset(&mut self, g: u32) -> &mut Self {
        self.op(0x24).u(g as u64)
    }
    fn i64(&mut self, v: i64) -> &mut Self {
        self.b.push(0x42);
        leb_s(v, &mut self.b);
        self
    }
    fn i32(&mut self, v: i32) -> &mut Self {
        self.b.push(0x41);
        leb_s(v as i64, &mut self.b);
        self
    }
    fn call(&mut self, f: u32) -> &mut Self {
        self.op(0x10).u(f as u64)
    }
    fn local(&mut self) -> u32 {
        self.nlocals += 1;
        self.nparams + self.nlocals - 1
    }
    /// i64 str → i32 pointer
    fn ptr(&mut self) -> &mut Self {
        self.i64(32).op(0x88).op(0xA7)
    }
    /// i64 str → i32 length
    fn len32(&mut self) -> &mut Self {
        self.op(0xA7)
    }
    fn wrap(&mut self) -> &mut Self {
        self.op(0xA7)
    }
    fn ext(&mut self) -> &mut Self {
        self.op(0xAD)
    }
    fn load8(&mut self) -> &mut Self {
        self.op(0x2D).u(0).u(0)
    }
    fn store8(&mut self) -> &mut Self {
        self.op(0x3A).u(0).u(0)
    }
    fn load64(&mut self, off: u32) -> &mut Self {
        self.op(0x29).u(3).u(off as u64)
    }
    fn store64(&mut self, off: u32) -> &mut Self {
        self.op(0x37).u(3).u(off as u64)
    }
    fn load32(&mut self, off: u32) -> &mut Self {
        self.op(0x28).u(2).u(off as u64)
    }
}

// Memory layout of a Lumen app.
const EVBUF: i32 = 16;
const SCRATCH: i32 = 32;
const DATA: u32 = 1024;
const PERM_BASE: i64 = 64 * 1024;
const PERM_END: i64 = 512 * 1024;
const UIB: i64 = 512 * 1024;
const UI_MAX: i64 = 16 * 1024 - 8;
const BTAB: i64 = 528 * 1024;
const MAX_BUTTONS: i64 = 200;
const BTAB_ENTRY: i64 = 40;
const TEMP_BASE: i64 = 576 * 1024;
const INIT_PAGES: u64 = 16;
const MAX_PAGES: u64 = 256;
const MAX_CAPTURES: usize = 4;

// Globals.
const G_TP: u32 = 0; // temporary arena (reset every event)
const G_PP: u32 = 1; // persistent arena (strings stored in state)
const G_UI: u32 = 2; // write position in the UI buffer
const G_BID: u32 = 3; // buttons rendered so far
const G_STATE: u32 = 4;

// Imports (function indices 0..).
const F_LOG: u32 = 0;
const F_NOTIFY: u32 = 1;
const F_UI: u32 = 2;
const F_WAIT: u32 = 3;
const F_RANDOM: u32 = 4;
const F_UPTIME: u32 = 5;
const F_EXIT: u32 = 6;
const F_STORE_GET: u32 = 7;
const F_STORE_PUT: u32 = 8;
const NIMPORTS: u32 = 9;
// Built-in helpers, generated below.
const H_ALLOC: u32 = 9;
const H_PALLOC: u32 = 10;
const H_CONCAT: u32 = 11;
const H_ITOA: u32 = 12;
const H_STREQ: u32 = 13;
const H_UIPUT: u32 = 14;
const H_PERSIST: u32 = 15;
const H_CHR: u32 = 16;
const H_RANDOM: u32 = 17;
const H_LOAD: u32 = 18;
const H_SAVE: u32 = 19;
const NHELPERS: u32 = 11;
const KEEP_MAX: i64 = 16 * 1024; // longest text a `keep` holds

fn helpers() -> Vec<(Vec<u8>, Vec<u8>, Code)> {
    // (param types, result types, body). All values are i64.
    let mut v = Vec::new();
    const L: u8 = 0x7E;
    // alloc(n) -> ptr: bump the temporary arena, growing memory when needed.
    let mut c = Code { nparams: 1, ..Default::default() };
    let p = c.local();
    c.gget(G_TP).set(p);
    c.gget(G_TP).get(0).op(0x7C).gset(G_TP);
    c.gget(G_TP).op(0x3F).u(0).ext().i64(16).op(0x86).op(0x55); // tp > memory.size << 16
    c.op(0x04).op(0x40);
    c.gget(G_TP).op(0x3F).u(0).ext().i64(16).op(0x86).op(0x7D).i64(16).op(0x88).i64(1).op(0x7C).wrap();
    c.op(0x40).u(0).i32(-1).op(0x46); // memory.grow(...) == -1
    c.op(0x04).op(0x40).op(0x00).op(0x0B); // out of memory: trap
    c.op(0x0B);
    c.get(p);
    v.push((vec![L], vec![L], c));
    // palloc(n) -> ptr: the persistent arena (bounded).
    let mut c = Code { nparams: 1, ..Default::default() };
    let p = c.local();
    c.gget(G_PP).set(p);
    c.gget(G_PP).get(0).op(0x7C).gset(G_PP);
    c.gget(G_PP).i64(PERM_END).op(0x55).op(0x04).op(0x40).op(0x00).op(0x0B);
    c.get(p);
    v.push((vec![L], vec![L], c));
    // concat(a, b) -> str
    let mut c = Code { nparams: 2, ..Default::default() };
    let (la, lb, p) = (c.local(), c.local(), c.local());
    c.get(0).i64(0xFFFF_FFFF).op(0x83).set(la);
    c.get(1).i64(0xFFFF_FFFF).op(0x83).set(lb);
    c.get(la).get(lb).op(0x7C).call(H_ALLOC).set(p);
    c.get(p).wrap().get(0).ptr().get(la).wrap().op(0xFC).u(10).u(0).u(0);
    c.get(p).get(la).op(0x7C).wrap().get(1).ptr().get(lb).wrap().op(0xFC).u(10).u(0).u(0);
    c.get(p).i64(32).op(0x86).get(la).get(lb).op(0x7C).op(0x84);
    v.push((vec![L, L], vec![L], c));
    // itoa(n) -> str
    let mut c = Code { nparams: 1, ..Default::default() };
    let (buf, i, val, neg) = (c.local(), c.local(), c.local(), c.local());
    c.i64(24).call(H_ALLOC).set(buf);
    c.get(buf).i64(24).op(0x7C).set(i);
    c.get(0).i64(0).op(0x53).ext().set(neg);
    c.get(neg).wrap().op(0x04).op(0x7E).i64(0).get(0).op(0x7D).op(0x05).get(0).op(0x0B).set(val);
    c.op(0x03).op(0x40); // loop
    c.get(i).i64(1).op(0x7D).set(i);
    c.get(i).wrap().get(val).i64(10).op(0x82).i64(48).op(0x7C).wrap().store8();
    c.get(val).i64(10).op(0x80).set(val);
    c.get(val).i64(0).op(0x52).op(0x0D).u(0);
    c.op(0x0B);
    c.get(neg).wrap().op(0x04).op(0x40);
    c.get(i).i64(1).op(0x7D).set(i);
    c.get(i).wrap().i32(45).store8();
    c.op(0x0B);
    c.get(i).i64(32).op(0x86).get(buf).i64(24).op(0x7C).get(i).op(0x7D).op(0x84);
    v.push((vec![L], vec![L], c));
    // streq(a, b) -> bool
    let mut c = Code { nparams: 2, ..Default::default() };
    let (n, k) = (c.local(), c.local());
    c.get(0).i64(0xFFFF_FFFF).op(0x83).set(n);
    c.get(n).get(1).i64(0xFFFF_FFFF).op(0x83).op(0x52).op(0x04).op(0x40).i64(0).op(0x0F).op(0x0B);
    c.i64(0).set(k);
    c.op(0x02).op(0x40).op(0x03).op(0x40);
    c.get(k).get(n).op(0x59).op(0x0D).u(1);
    c.get(0).ptr().get(k).wrap().op(0x6A).load8();
    c.get(1).ptr().get(k).wrap().op(0x6A).load8();
    c.op(0x47).op(0x04).op(0x40).i64(0).op(0x0F).op(0x0B);
    c.get(k).i64(1).op(0x7C).set(k).op(0x0C).u(0);
    c.op(0x0B).op(0x0B);
    c.i64(1);
    v.push((vec![L, L], vec![L], c));
    // uiput(s, max, newlines): append s to the UI buffer, cleaned for the protocol:
    // control characters dropped, newlines as "\n" (or spaces), cut at a character boundary.
    let mut c = Code { nparams: 3, ..Default::default() };
    let (n, k, b, w) = (c.local(), c.local(), c.local(), c.local());
    c.get(0).i64(0xFFFF_FFFF).op(0x83).set(n);
    c.i64(0).set(k).i64(0).set(w);
    c.op(0x02).op(0x40).op(0x03).op(0x40);
    c.get(k).get(n).op(0x59).op(0x0D).u(1);
    c.gget(G_UI).i64(UIB + UI_MAX).op(0x59).op(0x0D).u(1); // buffer full
    c.get(0).ptr().get(k).wrap().op(0x6A).load8().ext().set(b);
    // a character starts here and the budget is spent: stop
    c.get(b).i64(0xC0).op(0x83).i64(0x80).op(0x52).get(w).i64(4).op(0x7C).get(1).op(0x55).op(0x71);
    c.op(0x0D).u(1);
    c.get(b).i64(10).op(0x51).op(0x04).op(0x40);
    c.get(2).wrap().op(0x04).op(0x40);
    c.gget(G_UI).wrap().i32(92).store8();
    c.gget(G_UI).wrap().i32(110).op(0x3A).u(0).u(1); // store8 offset 1
    c.gget(G_UI).i64(2).op(0x7C).gset(G_UI).get(w).i64(2).op(0x7C).set(w);
    c.op(0x05);
    c.gget(G_UI).wrap().i32(32).store8();
    c.gget(G_UI).i64(1).op(0x7C).gset(G_UI).get(w).i64(1).op(0x7C).set(w);
    c.op(0x0B);
    c.op(0x05);
    c.get(b).i64(32).op(0x5A).op(0x04).op(0x40); // b >= 32 (control characters skipped)
    c.gget(G_UI).wrap().get(b).wrap().store8();
    c.gget(G_UI).i64(1).op(0x7C).gset(G_UI).get(w).i64(1).op(0x7C).set(w);
    c.op(0x0B);
    c.op(0x0B);
    c.get(k).i64(1).op(0x7C).set(k).op(0x0C).u(0);
    c.op(0x0B).op(0x0B);
    c.i64(0);
    v.push((vec![L, L, L], vec![L], c));
    // persist(s) -> str: copy into the persistent arena (state outlives each event).
    let mut c = Code { nparams: 1, ..Default::default() };
    let (n, p) = (c.local(), c.local());
    c.get(0).i64(0xFFFF_FFFF).op(0x83).set(n);
    c.get(n).call(H_PALLOC).set(p);
    c.get(p).wrap().get(0).ptr().get(n).wrap().op(0xFC).u(10).u(0).u(0);
    c.get(p).i64(32).op(0x86).get(n).op(0x84);
    v.push((vec![L], vec![L], c));
    // chr(codepoint) -> str (UTF-8)
    let mut c = Code { nparams: 1, ..Default::default() };
    let p = c.local();
    c.i64(4).call(H_ALLOC).set(p);
    c.get(0).i64(0x80).op(0x54).op(0x04).op(0x7E);
    c.get(p).wrap().get(0).wrap().store8();
    c.get(p).i64(32).op(0x86).i64(1).op(0x84);
    c.op(0x05);
    c.get(0).i64(0x800).op(0x54).op(0x04).op(0x7E);
    c.get(p).wrap().get(0).i64(6).op(0x88).i64(0xC0).op(0x84).wrap().store8();
    c.get(p).wrap().get(0).i64(0x3F).op(0x83).i64(0x80).op(0x84).wrap().op(0x3A).u(0).u(1);
    c.get(p).i64(32).op(0x86).i64(2).op(0x84);
    c.op(0x05);
    c.get(p).wrap().get(0).i64(12).op(0x88).i64(0xE0).op(0x84).wrap().store8();
    c.get(p).wrap().get(0).i64(6).op(0x88).i64(0x3F).op(0x83).i64(0x80).op(0x84).wrap().op(0x3A).u(0).u(1);
    c.get(p).wrap().get(0).i64(0x3F).op(0x83).i64(0x80).op(0x84).wrap().op(0x3A).u(0).u(2);
    c.get(p).i64(32).op(0x86).i64(3).op(0x84);
    c.op(0x0B).op(0x0B);
    v.push((vec![L], vec![L], c));
    // random(n) -> 0..n-1 (0 if n <= 0 or the capability is missing)
    let mut c = Code { nparams: 1, ..Default::default() };
    c.get(0).i64(0).op(0x57).op(0x04).op(0x40).i64(0).op(0x0F).op(0x0B);
    c.i32(SCRATCH).i32(8).call(F_RANDOM).i32(8).op(0x47).op(0x04).op(0x40).i64(0).op(0x0F).op(0x0B);
    c.i32(SCRATCH).load64(0).i64(1).op(0x88).get(0).op(0x81);
    v.push((vec![L], vec![L], c));
    // load(key, default, is_str) -> the kept value, or the default if nothing is stored.
    let mut c = Code { nparams: 3, ..Default::default() };
    let (buf, n) = (c.local(), c.local());
    c.get(2).wrap().op(0x04).op(0x7E);
    c.i64(KEEP_MAX).call(H_ALLOC).set(buf);
    c.get(0).ptr().get(0).len32().get(buf).wrap().i32(KEEP_MAX as i32).call(F_STORE_GET).op(0xAC).set(n);
    c.get(n).i64(0).op(0x53).get(n).i64(KEEP_MAX).op(0x55).op(0x72).op(0x04).op(0x7E);
    c.get(1);
    c.op(0x05);
    c.get(buf).i64(32).op(0x86).get(n).op(0x84).call(H_PERSIST);
    c.op(0x0B);
    c.op(0x05);
    c.get(0).ptr().get(0).len32().i32(SCRATCH).i32(8).call(F_STORE_GET).i32(8).op(0x46).op(0x04).op(0x7E);
    c.i32(SCRATCH).load64(0);
    c.op(0x05);
    c.get(1);
    c.op(0x0B);
    c.op(0x0B);
    v.push((vec![L, L, L], vec![L], c));
    // save(key, value, is_str)
    let mut c = Code { nparams: 3, ..Default::default() };
    c.get(2).wrap().op(0x04).op(0x40);
    c.get(0).ptr().get(0).len32().get(1).ptr().get(1).len32().call(F_STORE_PUT).op(0x1A);
    c.op(0x05);
    c.i32(SCRATCH).get(1).store64(0);
    c.get(0).ptr().get(0).len32().i32(SCRATCH).i32(8).call(F_STORE_PUT).op(0x1A);
    c.op(0x0B);
    c.i64(0);
    v.push((vec![L, L, L], vec![L], c));
    v
}

/// End a UI line (the buffer keeps 8 bytes of slack past the limit uiput enforces).
fn newline(c: &mut Code) {
    c.gget(G_UI).wrap().i32(10).store8();
    c.gget(G_UI).i64(1).op(0x7C).gset(G_UI);
}

// ---- checking and code generation ---------------------------------------------------------------

struct FnSig {
    params: Vec<Ty>,
    ret: Ty,
    index: u32,
}

struct Gen<'a> {
    prog: &'a Program,
    data: Vec<u8>,
    strings: Vec<(String, u32)>,
    sigs: Vec<(String, FnSig)>,
    states: Vec<(String, Ty, bool)>,
    used: Vec<&'static str>,
    handlers: Vec<(Vec<(String, Ty)>, Vec<Stmt>, Pos)>, // button handlers: captures, body
    extra_funcs: Vec<(Vec<u8>, Code)>,                     // compiled handlers: (param types, body)
    next_func: u32,
}

/// What a scope can see while compiling one function.
struct Scope {
    vars: Vec<(String, u32, Ty)>,
    marks: Vec<usize>,
    ret: Ty,
    can_return: bool,
    in_view: bool,
    view_locals: Vec<(String, u32, Ty)>, // capturable by buttons
}

impl Scope {
    fn find(&self, n: &str) -> Option<(u32, Ty)> {
        self.vars.iter().rev().find(|v| v.0 == n).map(|v| (v.1, v.2))
    }
}

impl<'a> Gen<'a> {
    fn need(&mut self, cap: &'static str, pos: Pos, what: &str) -> R<()> {
        if !self.prog.needs.iter().any(|(n, _)| n == cap) {
            return fail(pos, format!("{} needs the '{}' capability: add it to the app line (app \"…\" needs {})", what, cap, cap));
        }
        if !self.used.contains(&cap) {
            self.used.push(cap);
        }
        Ok(())
    }

    fn lit(&mut self, s: &str) -> R<i64> {
        if let Some((_, at)) = self.strings.iter().find(|x| x.0 == s) {
            return Ok(((*at as i64) << 32) | s.len() as i64);
        }
        let at = DATA + self.data.len() as u32;
        if at as i64 + s.len() as i64 >= PERM_BASE {
            return fail(Pos { line: 1, col: 1 }, "too much text in this program (60 KiB of strings at most)");
        }
        self.data.extend_from_slice(s.as_bytes());
        self.strings.push((s.to_string(), at));
        Ok(((at as i64) << 32) | s.len() as i64)
    }

    fn state(&self, n: &str) -> Option<(u32, Ty)> {
        self.states.iter().position(|s| s.0 == n).map(|i| (G_STATE + i as u32, self.states[i].1))
    }

    fn kept(&self, n: &str) -> bool {
        self.states.iter().any(|s| s.0 == n && s.2)
    }

    /// Emit `e`, converting it to str.
    fn to_str(&mut self, c: &mut Code, sc: &mut Scope, e: &Expr) -> R<()> {
        let t = self.expr(c, sc, e)?;
        match t {
            Ty::Str => {}
            Ty::Int => {
                c.call(H_ITOA);
            }
            Ty::Bool => {
                let (yes, no) = (self.lit("true")?, self.lit("false")?);
                let tmp = c.local();
                c.set(tmp).i64(yes).i64(no).get(tmp).wrap().op(0x1B);
            }
        }
        Ok(())
    }

    fn expect(&mut self, c: &mut Code, sc: &mut Scope, e: &Expr, want: Ty, pos: Pos, what: &str) -> R<()> {
        let t = self.expr(c, sc, e)?;
        if t != want {
            return fail(pos, format!("{} must be {}, but this is {}", what, want.name(), t.name()));
        }
        Ok(())
    }

    fn expr(&mut self, c: &mut Code, sc: &mut Scope, e: &Expr) -> R<Ty> {
        Ok(match e {
            Expr::Int(v) => {
                c.i64(*v);
                Ty::Int
            }
            Expr::Bool(b) => {
                c.i64(*b as i64);
                Ty::Bool
            }
            Expr::Str(parts) => {
                let mut first = true;
                if parts.is_empty() {
                    let l = self.lit("")?;
                    c.i64(l);
                }
                for p in parts {
                    match p {
                        Part::Lit(s) => {
                            let l = self.lit(s)?;
                            c.i64(l);
                        }
                        Part::E(x) => self.to_str(c, sc, x)?,
                    }
                    if !first {
                        c.call(H_CONCAT);
                    }
                    first = false;
                }
                Ty::Str
            }
            Expr::Var(n, pos) => {
                if let Some((l, t)) = sc.find(n) {
                    c.get(l);
                    t
                } else if let Some((g, t)) = self.state(n) {
                    c.gget(g);
                    t
                } else {
                    return fail(*pos, format!("'{}' is not defined (use let, state, or a parameter)", n));
                }
            }
            Expr::Neg(x, pos) => {
                c.i64(0);
                self.expect(c, sc, x, Ty::Int, *pos, "'-' applies to numbers; this")?;
                c.op(0x7D);
                Ty::Int
            }
            Expr::Not(x, pos) => {
                self.expect(c, sc, x, Ty::Bool, *pos, "'not' applies to true/false; this")?;
                c.op(0x50).ext();
                Ty::Bool
            }
            Expr::If(cond, a, b, pos) => {
                self.expect(c, sc, cond, Ty::Bool, *pos, "the condition")?;
                c.wrap().op(0x04).op(0x7E);
                let ta = self.expr(c, sc, a)?;
                c.op(0x05);
                let tb = self.expr(c, sc, b)?;
                c.op(0x0B);
                if ta != tb {
                    return fail(*pos, format!("both branches must have the same type ({} vs {})", ta.name(), tb.name()));
                }
                ta
            }
            Expr::Bin(op, l, r, pos) => self.binary(c, sc, op, l, r, *pos)?,
            Expr::Call(name, args, pos) => self.call(c, sc, name, args, *pos)?,
        })
    }

    /// The type of an expression, without generating code.
    fn type_of(&self, sc: &Scope, e: &Expr) -> Ty {
        match e {
            Expr::Int(_) | Expr::Neg(..) => Ty::Int,
            Expr::Bool(_) | Expr::Not(..) => Ty::Bool,
            Expr::Str(_) => Ty::Str,
            Expr::Var(n, _) => sc.find(n).map(|v| v.1).or_else(|| self.state(n).map(|v| v.1)).unwrap_or(Ty::Int),
            Expr::If(_, a, _, _) => self.type_of(sc, a),
            Expr::Bin(op, l, r, _) => match *op {
                "+" if self.type_of(sc, l) == Ty::Int && self.type_of(sc, r) == Ty::Int => Ty::Int,
                "+" => Ty::Str,
                "-" | "*" | "/" | "%" => Ty::Int,
                _ => Ty::Bool,
            },
            Expr::Call(n, _, _) => match n.as_str() {
                "str" => Ty::Str,
                "random" | "now" | "len" | "abs" | "min" | "max" => Ty::Int,
                _ => self.sigs.iter().find(|s| s.0 == *n).map(|s| s.1.ret).unwrap_or(Ty::Int),
            },
        }
    }

    fn binary(&mut self, c: &mut Code, sc: &mut Scope, op: &str, l: &Expr, r: &Expr, pos: Pos) -> R<Ty> {
        match op {
            "and" | "or" => {
                self.expect(c, sc, l, Ty::Bool, pos, "the left side")?;
                c.wrap().op(0x04).op(0x7E);
                if op == "and" {
                    self.expect(c, sc, r, Ty::Bool, pos, "the right side")?;
                    c.op(0x05).i64(0);
                } else {
                    c.i64(1).op(0x05);
                    self.expect(c, sc, r, Ty::Bool, pos, "the right side")?;
                }
                c.op(0x0B);
                return Ok(Ty::Bool);
            }
            "+" => {
                // Numbers add; if either side is text, both are joined as text.
                if self.type_of(sc, l) == Ty::Int && self.type_of(sc, r) == Ty::Int {
                    self.expr(c, sc, l)?;
                    self.expr(c, sc, r)?;
                    c.op(0x7C);
                    return Ok(Ty::Int);
                }
                self.to_str(c, sc, l)?;
                self.to_str(c, sc, r)?;
                c.call(H_CONCAT);
                return Ok(Ty::Str);
            }
            _ => {}
        }
        let tl = self.expr(c, sc, l)?;
        let tr = self.expr(c, sc, r)?;
        if matches!(op, "==" | "!=") {
            if tl != tr {
                return fail(pos, format!("can't compare {} with {}", tl.name(), tr.name()));
            }
            if tl == Ty::Str {
                c.call(H_STREQ);
                if op == "!=" {
                    c.op(0x50).ext();
                }
            } else {
                c.op(if op == "==" { 0x51 } else { 0x52 }).ext();
            }
            return Ok(Ty::Bool);
        }
        if tl != Ty::Int || tr != Ty::Int {
            return fail(pos, format!("'{}' works on numbers, not {} and {}", op, tl.name(), tr.name()));
        }
        let (code, ty) = match op {
            "-" => (0x7D, Ty::Int),
            "*" => (0x7E, Ty::Int),
            "/" => (0x7F, Ty::Int),
            "%" => (0x81, Ty::Int),
            "<" => (0x53, Ty::Bool),
            ">" => (0x55, Ty::Bool),
            "<=" => (0x57, Ty::Bool),
            ">=" => (0x59, Ty::Bool),
            _ => return fail(pos, "unknown operator"),
        };
        c.op(code);
        if ty == Ty::Bool {
            c.ext();
        }
        Ok(ty)
    }

    fn call(&mut self, c: &mut Code, sc: &mut Scope, name: &str, args: &[Expr], pos: Pos) -> R<Ty> {
        let argc = |n: usize| -> R<()> {
            if args.len() != n {
                return fail(pos, format!("{}() takes {} argument{}", name, n, if n == 1 { "" } else { "s" }));
            }
            Ok(())
        };
        match name {
            "random" => {
                argc(1)?;
                self.need("random", pos, "random()")?;
                self.expect(c, sc, &args[0], Ty::Int, pos, "random's argument")?;
                c.call(H_RANDOM);
                return Ok(Ty::Int);
            }
            "now" => {
                argc(0)?;
                self.need("clock", pos, "now()")?;
                c.call(F_UPTIME).i64(1000).op(0x7F);
                return Ok(Ty::Int);
            }
            "len" => {
                argc(1)?;
                self.expect(c, sc, &args[0], Ty::Str, pos, "len's argument")?;
                c.i64(0xFFFF_FFFF).op(0x83);
                return Ok(Ty::Int);
            }
            "str" => {
                argc(1)?;
                self.to_str(c, sc, &args[0])?;
                return Ok(Ty::Str);
            }
            "abs" => {
                argc(1)?;
                self.expect(c, sc, &args[0], Ty::Int, pos, "abs's argument")?;
                let t = c.local();
                c.set(t).i64(0).get(t).op(0x7D).get(t).get(t).i64(0).op(0x53).op(0x1B);
                return Ok(Ty::Int);
            }
            "min" | "max" => {
                argc(2)?;
                let (a, b) = (c.local(), c.local());
                self.expect(c, sc, &args[0], Ty::Int, pos, "the first argument")?;
                c.set(a);
                self.expect(c, sc, &args[1], Ty::Int, pos, "the second argument")?;
                c.set(b);
                c.get(a).get(b).get(a).get(b).op(if name == "min" { 0x53 } else { 0x55 }).op(0x1B);
                return Ok(Ty::Int);
            }
            _ => {}
        }
        let Some(i) = self.sigs.iter().position(|s| s.0 == name) else {
            return fail(pos, format!("there is no function called '{}'", name));
        };
        let (params, ret, index) = {
            let s = &self.sigs[i].1;
            (s.params.clone(), s.ret, s.index)
        };
        if params.len() != args.len() {
            return fail(pos, format!("{}() takes {} arguments, but {} were given", name, params.len(), args.len()));
        }
        for (a, t) in args.iter().zip(params.iter()) {
            self.expect(c, sc, a, *t, pos, "this argument")?;
        }
        c.call(index);
        Ok(ret)
    }

    fn block(&mut self, c: &mut Code, sc: &mut Scope, body: &[Stmt]) -> R<()> {
        sc.marks.push(sc.vars.len());
        let vmark = sc.view_locals.len();
        for s in body {
            self.stmt(c, sc, s)?;
        }
        let m = sc.marks.pop().unwrap();
        sc.vars.truncate(m);
        sc.view_locals.truncate(vmark);
        Ok(())
    }

    fn cond(&mut self, c: &mut Code, sc: &mut Scope, e: &Expr, pos: Pos) -> R<()> {
        self.expect(c, sc, e, Ty::Bool, pos, "a condition")?;
        c.wrap();
        Ok(())
    }

    fn ui_text(&mut self, c: &mut Code, sc: &mut Scope, kw: &str, e: Option<&Expr>, max: i64, nl: bool) -> R<()> {
        let k = self.lit(kw)?;
        c.i64(k).i64(1000).i64(0).call(H_UIPUT).op(0x1A);
        if let Some(e) = e {
            self.to_str(c, sc, e)?;
            c.i64(max).i64(nl as i64).call(H_UIPUT).op(0x1A);
        }
        newline(c);
        Ok(())
    }

    fn stmt(&mut self, c: &mut Code, sc: &mut Scope, s: &Stmt) -> R<()> {
        match s {
            Stmt::Let(n, e, _) => {
                let t = self.expr(c, sc, e)?;
                let l = c.local();
                c.set(l);
                sc.vars.push((n.clone(), l, t));
                if sc.in_view {
                    sc.view_locals.push((n.clone(), l, t));
                }
            }
            Stmt::Set(n, e, pos) => {
                if let Some((l, t)) = sc.find(n) {
                    self.expect(c, sc, e, t, *pos, &format!("'{}'", n))?;
                    c.set(l);
                } else if let Some((g, t)) = self.state(n) {
                    self.expect(c, sc, e, t, *pos, &format!("'{}'", n))?;
                    if t == Ty::Str {
                        c.call(H_PERSIST);
                    }
                    if self.kept(n) {
                        // `keep`: every change is written to the NOVA store.
                        let tmp = c.local();
                        let key = self.lit(n)?;
                        c.op(0x22).u(tmp as u64).gset(g);
                        c.i64(key).get(tmp).i64((t == Ty::Str) as i64).call(H_SAVE).op(0x1A);
                    } else {
                        c.gset(g);
                    }
                } else {
                    return fail(*pos, format!("'{}' is not defined (use let to make a new variable)", n));
                }
            }
            Stmt::If(e, a, b, pos) => {
                self.cond(c, sc, e, *pos)?;
                c.op(0x04).op(0x40);
                self.block(c, sc, a)?;
                if !b.is_empty() {
                    c.op(0x05);
                    self.block(c, sc, b)?;
                }
                c.op(0x0B);
            }
            Stmt::While(e, body, pos) => {
                c.op(0x02).op(0x40).op(0x03).op(0x40);
                self.cond(c, sc, e, *pos)?;
                c.op(0x45).op(0x0D).u(1);
                self.block(c, sc, body)?;
                c.op(0x0C).u(0).op(0x0B).op(0x0B);
            }
            Stmt::For(n, a, b, body, pos) => {
                let (i, end) = (c.local(), c.local());
                self.expect(c, sc, a, Ty::Int, *pos, "the start of the range")?;
                c.set(i);
                self.expect(c, sc, b, Ty::Int, *pos, "the end of the range")?;
                c.set(end);
                c.op(0x02).op(0x40).op(0x03).op(0x40);
                c.get(i).get(end).op(0x59).op(0x0D).u(1);
                sc.vars.push((n.clone(), i, Ty::Int));
                let vm = sc.view_locals.len();
                if sc.in_view {
                    sc.view_locals.push((n.clone(), i, Ty::Int));
                }
                self.block(c, sc, body)?;
                sc.view_locals.truncate(vm);
                sc.vars.pop();
                c.get(i).i64(1).op(0x7C).set(i).op(0x0C).u(0).op(0x0B).op(0x0B);
            }
            Stmt::Return(e, pos) => {
                if !sc.can_return {
                    return fail(*pos, "'return' only works inside a function (use 'exit' to end the program)");
                }
                match e {
                    Some(e) => {
                        let want = sc.ret;
                        self.expect(c, sc, e, want, *pos, "the returned value")?;
                    }
                    None => {
                        c.i64(0);
                    }
                }
                c.op(0x0F);
            }
            Stmt::Print(e, pos) => {
                self.need("log", *pos, "print")?;
                self.to_str(c, sc, e)?;
                let t = c.local();
                c.set(t).get(t).ptr().get(t).len32().call(F_LOG).op(0x1A);
            }
            Stmt::Notify(e, pos) => {
                self.need("notify", *pos, "notify")?;
                self.to_str(c, sc, e)?;
                let t = c.local();
                c.set(t).get(t).ptr().get(t).len32().call(F_NOTIFY).op(0x1A);
            }
            Stmt::Exit(e, pos) => {
                match e {
                    Some(e) => self.expect(c, sc, e, Ty::Int, *pos, "the exit code")?,
                    None => {
                        c.i64(0);
                    }
                }
                c.wrap().call(F_EXIT);
            }
            Stmt::Expr(e, _) => {
                self.expr(c, sc, e)?;
                c.op(0x1A);
            }
            Stmt::Ui(kind, e, _) => {
                let (max, nl) = match *kind {
                    "title" => (80, false),
                    "text" | "area" => (4000, true),
                    "display" => (32, false),
                    "field" => (256, false),
                    _ => (120, false),
                };
                self.ui_text(c, sc, &format!("{} ", kind), Some(e), max, nl)?;
            }
            Stmt::Spacer => self.ui_text(c, sc, "spacer", None, 0, false)?,
            Stmt::Row(body, _) => {
                self.ui_text(c, sc, "row", None, 0, false)?;
                self.block(c, sc, body)?;
            }
            Stmt::Button(style, label, body, pos) => {
                if sc.view_locals.len() > MAX_CAPTURES {
                    return fail(*pos, format!("a button can see at most {} view variables (let/for) around it", MAX_CAPTURES));
                }
                let captures: Vec<(String, Ty)> = sc.view_locals.iter().map(|v| (v.0.clone(), v.2)).collect();
                let hidx = self.handlers.len() as i64;
                self.handlers.push((captures, body.clone(), *pos));
                // id = ++bid; skipped silently past the limit
                c.gget(G_BID).i64(1).op(0x7C).gset(G_BID);
                c.gget(G_BID).i64(MAX_BUTTONS).op(0x57).op(0x04).op(0x40);
                let kw = self.lit(&format!("{} ", style))?;
                c.i64(kw).i64(1000).i64(0).call(H_UIPUT).op(0x1A);
                c.gget(G_BID).call(H_ITOA).i64(1000).i64(0).call(H_UIPUT).op(0x1A);
                let sp = self.lit(" ")?;
                c.i64(sp).i64(1000).i64(0).call(H_UIPUT).op(0x1A);
                self.to_str(c, sc, label)?;
                c.i64(24).i64(0).call(H_UIPUT).op(0x1A);
                newline(c);
                // Remember which handler this id runs, with the view variables it can see.
                let at = c.local();
                c.gget(G_BID).i64(BTAB_ENTRY).op(0x7E).i64(BTAB).op(0x7C).set(at);
                c.get(at).wrap().i64(hidx).store64(0);
                for (k, v) in sc.view_locals.clone().iter().enumerate() {
                    c.get(at).wrap().get(v.1).store64(8 + 8 * k as u32);
                }
                c.op(0x0B);
            }
        }
        Ok(())
    }

    /// Compile one function body. Returns its code.
    fn function(&mut self, params: &[(String, Ty)], ret: Ty, body: &[Stmt], in_view: bool) -> R<Code> {
        let mut c = Code { nparams: params.len() as u32, ..Default::default() };
        let mut sc = Scope { vars: Vec::new(), marks: Vec::new(), ret, can_return: true, in_view, view_locals: Vec::new() };
        for (i, (n, t)) in params.iter().enumerate() {
            sc.vars.push((n.clone(), i as u32, *t));
        }
        self.block(&mut c, &mut sc, body)?;
        c.i64(0);
        Ok(c)
    }
}

/// The result of compiling a Lumen program.
pub struct Output {
    pub name: String,
    pub wasm: Vec<u8>,
    /// The capabilities it declared (all of them used: the compiler checks).
    pub caps: Vec<String>,
    pub windowed: bool,
}

/// Compile Lumen source to a WebAssembly module.
pub fn compile(src: &str) -> Result<Output, Error> {
    let origin = Pos { line: 1, col: 1 };
    if src.len() > MAX_SOURCE {
        return fail(origin, "program too long (64 KiB at most)");
    }
    let toks = lex(src, origin, 0)?;
    let mut p = Parser { t: toks, p: 0, depth: 0 };
    let prog = p.program()?;

    let mut g = Gen {
        prog: &prog,
        data: Vec::new(),
        strings: Vec::new(),
        sigs: Vec::new(),
        states: Vec::new(),
        used: Vec::new(),
        handlers: Vec::new(),
        extra_funcs: Vec::new(),
        next_func: NIMPORTS + NHELPERS,
    };
    if prog.view.is_some() {
        let pos = prog.view.as_ref().unwrap().1;
        g.need("window", pos, "a view")?;
    } else if prog.main.is_none() {
        return fail(origin, "an app needs a view (a window) or a main block (a program that runs once)");
    }
    if !prog.keys.is_empty() && prog.view.is_none() {
        return fail(prog.keys[0].2, "key handlers need a view (only windows receive keys)");
    }
    for f in &prog.funcs {
        if g.sigs.iter().any(|s| s.0 == f.name) || ["random", "now", "len", "str", "abs", "min", "max"].contains(&f.name.as_str()) {
            return fail(f.pos, format!("'{}' is already defined", f.name));
        }
        let index = g.next_func;
        g.next_func += 1;
        g.sigs.push((f.name.clone(), FnSig { params: f.params.iter().map(|p| p.1).collect(), ret: f.ret, index }));
    }
    if g.sigs.len() > 1000 || prog.states.len() > 1000 {
        return fail(origin, "too many functions or states");
    }

    // States are known (with their types) before any function body is compiled.
    {
        let empty = Scope { vars: Vec::new(), marks: Vec::new(), ret: Ty::Int, can_return: false, in_view: false, view_locals: Vec::new() };
        for (n, e, pos, keep) in &prog.states {
            if g.states.iter().any(|s| s.0 == *n) {
                return fail(*pos, format!("state '{}' is defined twice", n));
            }
            if *keep {
                g.need("store", *pos, "keep")?;
            }
            let t = g.type_of(&empty, e);
            g.states.push((n.clone(), t, *keep));
        }
    }

    // User functions.
    let mut user_code = Vec::new();
    for f in &prog.funcs {
        user_code.push(g.function(&f.params, f.ret, &f.body, false)?);
    }

    // _start: initialise state, run main, then (for a window) render → wait → dispatch.
    let mut start = Code::default();
    let mut sc = Scope { vars: Vec::new(), marks: Vec::new(), ret: Ty::Int, can_return: false, in_view: false, view_locals: Vec::new() };
    start.i64(PERM_BASE).gset(G_PP);
    start.i64(TEMP_BASE).gset(G_TP);
    for (i, (n, e, _, keep)) in prog.states.iter().enumerate() {
        let t = g.expr(&mut start, &mut sc, e)?;
        if t == Ty::Str {
            start.call(H_PERSIST);
        }
        if *keep {
            // Start from the stored value if there is one.
            let tmp = start.local();
            let key = g.lit(n)?;
            start.set(tmp).i64(key).get(tmp).i64((t == Ty::Str) as i64).call(H_LOAD);
        }
        start.gset(G_STATE + i as u32);
    }
    if let Some(m) = &prog.main {
        g.block(&mut start, &mut sc, m)?;
    }
    let render_index;
    let mut render = Code::default();
    let mut key_funcs: Vec<(Vec<u8>, Code)> = Vec::new();
    if let Some((view, _)) = &prog.view {
        let mut vs = Scope { vars: Vec::new(), marks: Vec::new(), ret: Ty::Int, can_return: false, in_view: true, view_locals: Vec::new() };
        render.i64(UIB).gset(G_UI).i64(0).gset(G_BID);
        g.block(&mut render, &mut vs, view)?;
        render.i32(UIB as i32).gget(G_UI).i64(UIB).op(0x7D).wrap().call(F_UI).op(0x1A);
        render.i64(0);
        render_index = g.next_func;
        g.next_func += 1;
        // Key handlers become functions taking the typed character (for `on char`).
        for (k, body, _) in &prog.keys {
            let params = match k {
                Key::Char(n) => vec![(n.clone(), Ty::Str)],
                Key::Code(_) => vec![("__unused".to_string(), Ty::Int)],
            };
            let code = g.function(&params, Ty::Int, body, false)?;
            key_funcs.push((vec![0x7E], code));
        }
        // Button handlers (more may be discovered while compiling handlers: loop until done).
        let mut done = 0;
        while done < g.handlers.len() {
            let (caps, body, _) = g.handlers[done].clone();
            let code = g.function(&caps, Ty::Int, &body, false)?;
            g.extra_funcs.push((vec![0x7E; caps.len()], code));
            done += 1;
        }
        let key_base = g.next_func;
        g.next_func += key_funcs.len() as u32;
        let handler_base = g.next_func;
        g.next_func += g.extra_funcs.len() as u32;

        // The event loop.
        let (kind, id, at, key) = (start.local(), start.local(), start.local(), start.local());
        start.op(0x02).op(0x40).op(0x03).op(0x40);
        start.i64(TEMP_BASE).gset(G_TP);
        start.call(render_index).op(0x1A);
        start.i32(EVBUF).call(F_WAIT).op(0xAC).set(kind);
        // No more events (or no window): the program ends.
        start.get(kind).i64(0).op(0x53).op(0x0D).u(1);
        // button
        start.get(kind).i64(2).op(0x51).op(0x04).op(0x40);
        start.i32(EVBUF).load32(4).op(0xAD).set(id);
        start.get(id).i64(1).op(0x59).get(id).gget(G_BID).op(0x57).op(0x71).get(id).i64(MAX_BUTTONS).op(0x57).op(0x71);
        start.op(0x04).op(0x40);
        start.get(id).i64(BTAB_ENTRY).op(0x7E).i64(BTAB).op(0x7C).set(at);
        for (h, (params, _)) in g.extra_funcs.iter().enumerate() {
            start.get(at).wrap().load64(0).i64(h as i64).op(0x51).op(0x04).op(0x40);
            for k in 0..params.len() {
                start.get(at).wrap().load64(8 + 8 * k as u32);
            }
            start.call(handler_base + h as u32).op(0x1A);
            start.op(0x0B);
        }
        start.op(0x0B);
        start.op(0x0B);
        // key
        start.get(kind).i64(3).op(0x51).op(0x04).op(0x40);
        start.i32(EVBUF).load32(8).op(0xAD).set(key);
        for (i, (k, _, _)) in prog.keys.iter().enumerate() {
            match k {
                Key::Code(code) => {
                    start.get(key).i64(*code as i64).op(0x51).op(0x04).op(0x40);
                    start.i64(0).call(key_base + i as u32).op(0x1A);
                    start.op(0x0B);
                }
                Key::Char(_) => {
                    // printable: 32..0x10000, not a special key
                    start.get(key).i64(32).op(0x59).get(key).i64(0x1_0000).op(0x53).op(0x71);
                    start.op(0x04).op(0x40);
                    start.get(key).call(H_CHR).call(key_base + i as u32).op(0x1A);
                    start.op(0x0B);
                }
            }
        }
        start.op(0x0B);
        start.op(0x0C).u(0).op(0x0B).op(0x0B);
    } else {
        render_index = 0;
    }
    let _ = render_index;

    // Least privilege: every declared capability must be used.
    for (n, pos) in &prog.needs {
        if !g.used.iter().any(|u| u == n) {
            return fail(*pos, format!("'{}' is declared but never used: remove it (apps get only what they use)", n));
        }
    }

    // ---- assemble the module ----
    const L: u8 = 0x7E;
    const I: u8 = 0x7F;
    let mut types: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut ty = |p: Vec<u8>, r: Vec<u8>| -> u32 {
        if let Some(i) = types.iter().position(|t| t.0 == p && t.1 == r) {
            return i as u32;
        }
        types.push((p, r));
        types.len() as u32 - 1
    };
    let imports: [(&str, Vec<u8>, Vec<u8>); 9] = [
        ("log", vec![I, I], vec![I]),
        ("notify", vec![I, I], vec![I]),
        ("ui", vec![I, I], vec![I]),
        ("wait", vec![I], vec![I]),
        ("random", vec![I, I], vec![I]),
        ("uptime_us", vec![], vec![L]),
        ("exit", vec![I], vec![]),
        ("store_get", vec![I, I, I, I], vec![I]),
        ("store_put", vec![I, I, I, I], vec![I]),
    ];
    let import_types: Vec<u32> = imports.iter().map(|(_, p, r)| ty(p.clone(), r.clone())).collect();
    let mut bodies: Vec<(u32, Code)> = Vec::new();
    for (p, r, c) in helpers() {
        let t = ty(p, r);
        bodies.push((t, c));
    }
    for (f, c) in prog.funcs.iter().zip(user_code) {
        let t = ty(vec![L; f.params.len()], vec![L]);
        bodies.push((t, c));
    }
    if prog.view.is_some() {
        let t = ty(vec![], vec![L]);
        bodies.push((t, render));
        for (p, c) in key_funcs {
            let t = ty(p, vec![L]);
            bodies.push((t, c));
        }
        for (p, c) in core::mem::take(&mut g.extra_funcs) {
            let t = ty(p, vec![L]);
            bodies.push((t, c));
        }
    }
    let start_type = ty(vec![], vec![]);
    let start_index = NIMPORTS + bodies.len() as u32;
    bodies.push((start_type, start));

    let mut m = b"\0asm\x01\0\0\0".to_vec();
    let section = |m: &mut Vec<u8>, id: u8, body: Vec<u8>| {
        m.push(id);
        leb_u(body.len() as u64, m);
        m.extend_from_slice(&body);
    };
    let mut s = Vec::new();
    leb_u(types.len() as u64, &mut s);
    for (p, r) in &types {
        s.push(0x60);
        leb_u(p.len() as u64, &mut s);
        s.extend_from_slice(p);
        leb_u(r.len() as u64, &mut s);
        s.extend_from_slice(r);
    }
    section(&mut m, 1, s);
    let mut s = Vec::new();
    leb_u(imports.len() as u64, &mut s);
    for ((n, _, _), t) in imports.iter().zip(import_types) {
        leb_u(4, &mut s);
        s.extend_from_slice(b"nova");
        leb_u(n.len() as u64, &mut s);
        s.extend_from_slice(n.as_bytes());
        s.push(0);
        leb_u(t as u64, &mut s);
    }
    section(&mut m, 2, s);
    let mut s = Vec::new();
    leb_u(bodies.len() as u64, &mut s);
    for (t, _) in &bodies {
        leb_u(*t as u64, &mut s);
    }
    section(&mut m, 3, s);
    let mut s = vec![1, 1];
    leb_u(INIT_PAGES, &mut s);
    leb_u(MAX_PAGES, &mut s);
    section(&mut m, 5, s);
    let mut s = Vec::new();
    let nglobals = 4 + g.states.len();
    leb_u(nglobals as u64, &mut s);
    for _ in 0..nglobals {
        s.extend_from_slice(&[0x7E, 1, 0x42, 0, 0x0B]);
    }
    section(&mut m, 6, s);
    let mut s = Vec::new();
    leb_u(1, &mut s);
    leb_u(6, &mut s);
    s.extend_from_slice(b"_start");
    s.push(0);
    leb_u(start_index as u64, &mut s);
    section(&mut m, 7, s);
    let mut s = Vec::new();
    leb_u(bodies.len() as u64, &mut s);
    for (_, c) in &bodies {
        let mut f = Vec::new();
        if c.nlocals > 0 {
            f.push(1);
            leb_u(c.nlocals as u64, &mut f);
            f.push(0x7E);
        } else {
            f.push(0);
        }
        f.extend_from_slice(&c.b);
        f.push(0x0B);
        leb_u(f.len() as u64, &mut s);
        s.extend_from_slice(&f);
    }
    section(&mut m, 10, s);
    let mut s = Vec::new();
    leb_u(1, &mut s);
    s.push(0);
    s.extend_from_slice(&[0x41]);
    leb_s(DATA as i64, &mut s);
    s.push(0x0B);
    leb_u(g.data.len() as u64, &mut s);
    s.extend_from_slice(&g.data);
    section(&mut m, 11, s);

    let mut caps: Vec<String> = prog.needs.iter().map(|n| n.0.clone()).collect();
    caps.sort();
    Ok(Output { name: prog.name.clone(), wasm: m, caps, windowed: prog.view.is_some() })
}
