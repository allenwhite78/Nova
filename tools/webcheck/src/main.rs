//! Runs Darwood's page engine on the host (the same source files as the `darwood-engine`
//! cell, ADR-0028).
//!
//!   webcheck <file> [url]          the page for an HTML file (served as text/html) or, if the
//!                                  file starts with "HTTP/1.", for that raw response
//!   webcheck --raw <file>          the engine's exact output for a whole input
//!                                  ("<mode> <url>\n" + response)
//!   webcheck --fuzz <file> [n]     n corrupted copies: never panic, never hang

extern crate alloc;

#[path = "../../../apps/src/bin/darwood/engine.rs"]
mod engine;
#[path = "../../../apps/src/bin/darwood/html.rs"]
mod html;
#[path = "../../../apps/src/bin/darwood/http.rs"]
mod http;
#[allow(dead_code)]
#[path = "../../../apps/src/bin/fview/inflate.rs"]
mod inflate;
#[allow(dead_code)]
#[path = "../../../kernel/src/weburl.rs"]
mod weburl;

use std::io::Write;

fn wrap(file: &[u8], url: &str) -> Vec<u8> {
    let mut input = format!("page {}\n", url).into_bytes();
    if file.starts_with(b"HTTP/1.") {
        input.extend_from_slice(file);
    } else {
        input.extend_from_slice(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n", file.len()).as_bytes());
        input.extend_from_slice(file);
    }
    input
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: webcheck <file> [url] | --raw <file> | --fuzz <file> [n]");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "--resolve" => {
            // webcheck --resolve <base> <reference>: how the engine resolves an address
            match weburl::parse(&args[2]) {
                Ok(b) => println!("{:?}", weburl::resolve(&b, &args[3]).map(|u| u.to_string())),
                Err(e) => println!("base: {}", e),
            }
        }
        "--raw" => {
            let d = std::fs::read(&args[2]).expect("read");
            std::io::stdout().write_all(&engine::run(&d)).unwrap();
        }
        "--fuzz" => {
            let d = std::fs::read(&args[2]).expect("read");
            let n: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(500);
            let base = wrap(&d, "https://fuzz.example/dir/page.html");
            let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ d.len() as u64);
            let mut panics = 0;
            let mut slowest = 0u128;
            for i in 0..n {
                let mut m = base.clone();
                let head = m.iter().position(|&b| b == b'\n').unwrap_or(0) + 1;
                let k = 1 + (rng.next() % 16) as usize;
                for _ in 0..k {
                    if m.len() <= head {
                        break;
                    }
                    let at = head + (rng.next() as usize) % (m.len() - head);
                    match rng.next() % 6 {
                        0 => m[at] = rng.next() as u8,
                        1 => m[at] = b"<>&;\"'=/!-#x"[(rng.next() % 12) as usize],
                        2 => {
                            m.truncate(at);
                        }
                        3 => {
                            let s = b"<table><tr><td><ol start=-9999999999><li><a href=\"javascript:x\"><select><option><textarea><title><style>.a{display:none}</style><b><i><code>&#x110000;&#0;&#xD800;";
                            let a = (rng.next() as usize) % s.len();
                            let b = a + (rng.next() as usize) % (s.len() - a);
                            for (j, c) in s[a..b].iter().enumerate() {
                                m.insert(at + j, *c);
                            }
                        }
                        4 => {
                            let len = (rng.next() % 64) as usize;
                            let end = (at + len).min(m.len());
                            let chunk: Vec<u8> = m[at..end].to_vec();
                            for _ in 0..(rng.next() % 50) {
                                m.splice(at..at, chunk.iter().copied());
                            }
                        }
                        _ => {
                            m.remove(at);
                        }
                    }
                }
                let t = std::time::Instant::now();
                let r = std::panic::catch_unwind(|| engine::run(&m));
                let us = t.elapsed().as_micros();
                slowest = slowest.max(us);
                if r.is_err() {
                    panics += 1;
                    let name = format!("/tmp/webcheck-crash-{}.bin", i);
                    std::fs::write(&name, &m).ok();
                    eprintln!("panic on case {} (saved {})", i, name);
                }
            }
            println!("fuzz {}: {} cases, {} panics, slowest {} ms", args[2], n, panics, slowest / 1000);
            if panics > 0 {
                std::process::exit(1);
            }
        }
        f => {
            let d = std::fs::read(f).expect("read");
            let url = args.get(2).map(|s| s.as_str()).unwrap_or("https://example.test/");
            std::io::stdout().write_all(&engine::run(&wrap(&d, url))).unwrap();
        }
    }
}
