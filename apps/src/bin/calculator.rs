//! Calculator: a user-space NOVA app. It never draws pixels: it describes its
//! interface and NOVA renders it. Arithmetic is fixed-point (6 decimals) so it
//! needs no floating point.

#![no_std]
#![no_main]

use core::fmt::Write;
use nova_app::*;

const SCALE: i128 = 1_000_000;

struct Calc {
    entry: Buf<24>,
    acc: i128,
    op: u8,
    fresh: bool,
    error: bool,
    show_acc: bool,
}

impl Calc {
    fn entry_value(&self) -> i128 {
        let s = self.entry.as_str();
        let (neg, s) = match s.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, s),
        };
        let (int, frac) = match s.split_once('.') {
            Some((i, f)) => (i, f),
            None => (s, ""),
        };
        let mut v: i128 = 0;
        for d in int.bytes() {
            v = v * 10 + (d - b'0') as i128;
        }
        v *= SCALE;
        let mut place = SCALE / 10;
        for d in frac.bytes().take(6) {
            v += (d - b'0') as i128 * place;
            place /= 10;
        }
        if neg { -v } else { v }
    }

    fn apply(&mut self) {
        let b = self.entry_value();
        let r = match self.op {
            b'+' => self.acc.checked_add(b),
            b'-' => self.acc.checked_sub(b),
            b'*' => self.acc.checked_mul(b).map(|x| x / SCALE),
            b'/' => {
                if b == 0 {
                    None
                } else {
                    self.acc.checked_mul(SCALE).map(|x| x / b)
                }
            }
            _ => Some(b),
        };
        match r {
            Some(v) if v.abs() < 1_000_000_000_000 * SCALE => self.acc = v,
            _ => self.error = true,
        }
    }

    fn set_entry_from(&mut self, v: i128) {
        self.entry.clear();
        let neg = v < 0;
        let a = v.abs();
        let int = a / SCALE;
        let mut frac = a % SCALE;
        if neg {
            self.entry.push("-");
        }
        let _ = write!(self.entry, "{}", int);
        if frac != 0 {
            let mut digits = 6;
            while frac % 10 == 0 {
                frac /= 10;
                digits -= 1;
            }
            let _ = write!(self.entry, ".{:0width$}", frac, width = digits);
        }
    }

    fn key(&mut self, k: u8) {
        if self.error && k != b'C' {
            return;
        }
        match k {
            b'0'..=b'9' => {
                if self.fresh {
                    self.entry.clear();
                    self.fresh = false;
                }
                if self.entry.as_str() == "0" {
                    self.entry.clear();
                }
                if self.entry.len() < 15 {
                    let _ = write!(self.entry, "{}", k as char);
                }
                self.show_acc = false;
            }
            b'.' => {
                if self.fresh {
                    self.entry.clear();
                    self.entry.push("0");
                    self.fresh = false;
                }
                if !self.entry.as_str().contains('.') {
                    self.entry.push(".");
                }
                self.show_acc = false;
            }
            b'+' | b'-' | b'*' | b'/' => {
                if !self.fresh || self.op == 0 {
                    self.apply();
                }
                self.op = k;
                self.fresh = true;
                self.show_acc = true;
            }
            b'=' => {
                self.apply();
                let a = self.acc;
                self.set_entry_from(a);
                self.op = 0;
                self.fresh = true;
                self.show_acc = false;
            }
            b'C' => {
                *self = Calc::new();
            }
            b'n' => {
                let v = -self.entry_value();
                self.set_entry_from(v);
            }
            b'%' => {
                let v = self.entry_value() / 100;
                self.set_entry_from(v);
            }
            b'<' => {
                if !self.fresh {
                    self.entry.pop();
                    if self.entry.len() == 0 || self.entry.as_str() == "-" {
                        self.entry.clear();
                        self.entry.push("0");
                    }
                }
            }
            _ => {}
        }
    }

    fn new() -> Self {
        let mut c = Calc { entry: Buf::new(), acc: 0, op: 0, fresh: true, error: false, show_acc: false };
        c.entry.push("0");
        c
    }

    fn render(&self) {
        let mut d: Buf<1024> = Buf::new();
        if self.error {
            d.push("display Error\n");
        } else if self.show_acc {
            let mut t = Calc::new();
            t.set_entry_from(self.acc);
            let _ = write!(d, "display {}\n", t.entry.as_str());
        } else {
            let _ = write!(d, "display {}\n", self.entry.as_str());
        }
        d.push("row\nbutton 100 C\nbutton 101 ±\nbutton 102 %\naccent 103 ÷\n");
        d.push("row\nbutton 7 7\nbutton 8 8\nbutton 9 9\naccent 104 ×\n");
        d.push("row\nbutton 4 4\nbutton 5 5\nbutton 6 6\naccent 105 −\n");
        d.push("row\nbutton 1 1\nbutton 2 2\nbutton 3 3\naccent 106 +\n");
        d.push("row\nwide 0 0\nbutton 10 .\naccent 107 =\n");
        let op = match self.op {
            b'+' => " · pending +",
            b'-' => " · pending −",
            b'*' => " · pending ×",
            b'/' => " · pending ÷",
            _ => "",
        };
        let _ = write!(d, "status Ring-3 app · keyboard works too{}\n", op);
        ui(d.as_str());
    }
}

#[no_mangle]
pub extern "C" fn _start(_arg: u64) -> ! {
    let mut c = Calc::new();
    c.render();
    loop {
        let ev = wait();
        let k = match ev.kind {
            EV_BUTTON => match ev.id {
                0..=9 => b'0' + ev.id as u8,
                10 => b'.',
                100 => b'C',
                101 => b'n',
                102 => b'%',
                103 => b'/',
                104 => b'*',
                105 => b'-',
                106 => b'+',
                107 => b'=',
                _ => 0,
            },
            EV_KEY => match ev.key {
                KEY_ENTER => b'=',
                KEY_BACKSPACE => b'<',
                KEY_ESC => b'C',
                k if k < 128 => match k as u8 {
                    b'x' | b'X' => b'*',
                    b'c' => b'C',
                    b => b,
                },
                _ => 0,
            },
            _ => 0,
        };
        if k != 0 {
            c.key(k);
            c.render();
        }
    }
}
