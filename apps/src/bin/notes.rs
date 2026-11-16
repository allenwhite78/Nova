//! Notes: a user-space NOVA app for quick notes kept in RAM.

#![no_std]
#![no_main]

use core::fmt::Write;
use nova_app::*;

const MAX: usize = 3000;

fn render(text: &Buf<MAX>) {
    let mut d: Buf<8192> = Buf::new();
    d.push("area ");
    d.push_escaped(text.as_str());
    d.push("\nrow\nbutton 1 Clear\nbutton 2 Insert uptime\nbutton 3 Word count\n");
    let s = text.as_str();
    let words = s.split_whitespace().count();
    let lines = if s.is_empty() { 0 } else { s.split('\n').count() };
    let pl = |n: usize| if n == 1 { "" } else { "s" };
    let _ = write!(
        d,
        "status {} word{} · {} character{} · {} line{} · kept in RAM only\n",
        words,
        pl(words),
        s.len(),
        pl(s.len()),
        lines,
        pl(lines)
    );
    ui(d.as_str());
}

#[no_mangle]
pub extern "C" fn _start(_arg: u64) -> ! {
    let mut text: Buf<MAX> = Buf::new();
    text.push("Welcome to Notes. Start typing.");
    let mut first = true;
    render(&text);
    loop {
        let ev = wait();
        match ev.kind {
            EV_KEY => {
                if first {
                    text.clear();
                    first = false;
                }
                match ev.key {
                    KEY_ENTER => text.push("\n"),
                    KEY_BACKSPACE => {
                        text.pop();
                    }
                    k if (0x20..0x7f).contains(&k) => {
                        let mut t = [0u8; 4];
                        text.push((k as u8 as char).encode_utf8(&mut t));
                    }
                    _ => continue,
                }
            }
            EV_BUTTON => match ev.id {
                1 => {
                    text.clear();
                    first = false;
                }
                2 => {
                    let t = uptime_us();
                    let _ = write!(text, "[uptime {} s] ", t / 1_000_000);
                    first = false;
                }
                3 => {
                    let n = text.as_str().split_whitespace().count();
                    let mut m: Buf<64> = Buf::new();
                    let _ = write!(m, "{} words", n);
                    notify(m.as_str());
                }
                _ => continue,
            },
            _ => continue,
        }
        render(&text);
    }
}
