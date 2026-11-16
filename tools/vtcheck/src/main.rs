//! Runs NOVA's terminal emulator on the host (the same source file as the kernel's).
//!
//!   vtcheck <file> <cols> <rows>     feed the file, print the screen: one line per row
//!                                    ("|" + text + "|"), "cursor X Y", then one line per
//!                                    styled non-blank cell ("attr X Y fg bg bits"),
//!                                    then "replies <hex>"
//!   vtcheck --selftest               the kernel's known-answer checks
//!   vtcheck --fuzz <seed> <n>        n random streams (biased towards control sequences)
//!                                    with random resizes: never panic, cursor always on
//!                                    screen, replies and title bounded, time linear

extern crate alloc;

#[path = "../../../kernel/src/ui/vt.rs"]
#[allow(dead_code)]
mod vt;

#[path = "../../../kernel/src/tty.rs"]
#[allow(dead_code)]
mod tty;

use std::time::Instant;
use vt::{Color, Term};

fn color(c: Color) -> String {
    match c {
        Color::Default => "d".into(),
        Color::Idx(i) => format!("i{}", i),
        Color::Rgb(r, g, b) => format!("#{:02x}{:02x}{:02x}", r, g, b),
    }
}

fn dump(t: &Term) {
    for y in 0..t.rows {
        println!("|{}|", t.row_text(y));
    }
    println!("cursor {} {}", t.cursor_col(), t.y);
    for y in 0..t.rows {
        for x in 0..t.cols {
            let c = t.cell(x, y);
            if c.ch != ' ' && (c.fg != Color::Default || c.bg != Color::Default || c.attr != 0) {
                println!("attr {} {} {} {} {}", x, y, color(c.fg), color(c.bg), c.attr);
            }
        }
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn fuzz(seed: u64, n: u64) {
    let mut r = Rng(seed | 1);
    let pieces: &[&[u8]] = &[
        b"\x1b[", b"\x1b]", b"\x1bP", b"\x1b", b";", b"?", b"\x07", b"\x1b\\", b"\r\n", b"\n", b"\x08", b"\t",
        b"\x1b[?1049h", b"\x1b[?1049l", b"\x1b[?47h", b"\x1b[?6h", b"\x1b[?7l", b"\x1b[4h", b"\x1b(0", b"\x0e", b"\x0f",
        b"\xe2\x94\x80", b"\xf0\x9f\x98\x80", b"\xc3", b"\xff", b"\x1b#8", b"\x1bc", b"\x1b7", b"\x1b8", b"\x1bM", b"\x1bD",
    ];
    let finals = b"@ABCDEFGHIJKLMPSTXZ`abcdeghlmnqrstu";
    let mut total = 0usize;
    let start = Instant::now();
    for _ in 0..n {
        let mut t = Term::new(2 + r.below(150) as usize, 2 + r.below(60) as usize);
        let mut stream = Vec::new();
        for _ in 0..r.below(4000) {
            match r.below(6) {
                0 => stream.extend_from_slice(pieces[r.below(pieces.len() as u64) as usize]),
                1 => {
                    stream.extend_from_slice(b"\x1b[");
                    if r.below(4) == 0 {
                        stream.push(b'?');
                    }
                    for k in 0..r.below(5) {
                        if k > 0 {
                            stream.push(b';');
                        }
                        let v = match r.below(4) { 0 => r.below(10), 1 => r.below(300), 2 => r.below(100000), _ => u64::MAX / 3 };
                        stream.extend_from_slice(v.to_string().as_bytes());
                    }
                    stream.push(finals[r.below(finals.len() as u64) as usize]);
                }
                2 => stream.push(r.below(256) as u8),
                _ => stream.extend_from_slice(b"text "),
            }
        }
        total += stream.len();
        let mut i = 0;
        while i < stream.len() {
            let k = (1 + r.below(64) as usize).min(stream.len() - i);
            t.feed(&stream[i..i + k]);
            i += k;
            if r.below(200) == 0 {
                t.resize(1 + r.below(500) as usize, 1 + r.below(300) as usize);
            }
            assert!(t.x < t.cols && t.y < t.rows, "cursor off screen");
            assert!(t.title.chars().count() <= 96);
            assert!(t.scrollback_len() <= vt::SCROLLBACK);
        }
        assert!(t.take_replies().len() <= 1024);
    }
    let secs = start.elapsed().as_secs_f64();
    println!("fuzz: {} streams, {} bytes, 0 panics, {:.1} MB/s", n, total, total as f64 / secs / 1e6);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("--selftest") => match vt::self_test().and_then(|a| tty::self_test().map(|b| (a, b))) {
            Ok((a, b)) => println!("selftest: {} terminal checks, {} line-discipline checks passed", a, b),
            Err(e) => {
                println!("selftest FAILED: {}", e);
                std::process::exit(1);
            }
        },
        Some("--fuzz") => fuzz(a[2].parse().unwrap(), a[3].parse().unwrap()),
        Some(f) => {
            let data = std::fs::read(f).expect("read");
            let mut t = Term::new(a[2].parse().unwrap(), a[3].parse().unwrap());
            t.feed(&data);
            dump(&t);
            let r = t.take_replies();
            println!("replies {}", r.iter().map(|b| format!("{:02x}", b)).collect::<String>());
        }
        None => eprintln!("usage: vtcheck <file> <cols> <rows> | --selftest | --fuzz <seed> <n>"),
    }
}
