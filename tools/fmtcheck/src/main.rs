//! Runs NOVA's file viewer decoders on the host (the same source files as the `fview` cell).
//!
//!   fmtcheck <file> [max_w max_h sheet]   the viewer's exact output; images are printed as a
//!                                         header line plus the SHA-256 of the RGBA pixels
//!   fmtcheck --raw <file> [...]           the exact output bytes
//!   fmtcheck --fuzz <file> [n]            n corrupted copies: never panic, never hang

extern crate alloc;

#[path = "../../../apps/src/bin/fview/fmath.rs"]
mod fmath;
#[path = "../../../apps/src/bin/fview/gif.rs"]
mod gif;
#[path = "../../../apps/src/bin/fview/inflate.rs"]
mod inflate;
#[path = "../../../apps/src/bin/fview/jpeg.rs"]
mod jpeg;
#[path = "../../../apps/src/bin/fview/numfmt.rs"]
mod numfmt;
#[path = "../../../apps/src/bin/fview/office.rs"]
mod office;
#[path = "../../../apps/src/bin/fview/pdf.rs"]
mod pdf;
#[path = "../../../apps/src/bin/fview/png.rs"]
mod png;
#[path = "../../../apps/src/bin/fview/rtf.rs"]
mod rtf;
#[path = "../../../apps/src/bin/fview/text.rs"]
mod text;
#[path = "../../../apps/src/bin/fview/view.rs"]
mod view;
#[path = "../../../apps/src/bin/fview/xml.rs"]
mod xml;
#[path = "../../../apps/src/bin/fview/zip.rs"]
mod zip;

#[path = "../../fscheck/src/sha256.rs"]
mod sha256;

use std::io::Write;

const MAX_PIXELS: u64 = 8 << 20;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.get(1).map(|s| s.as_str()) == Some("--fuzz") {
        let data = std::fs::read(&a[2]).expect("read");
        let name = a[2].clone();
        let n: u64 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(500);
        let mut seed = 0x2545_F491_4F6C_DD1Du64 ^ data.len() as u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let (mut ok, mut err) = (0, 0);
        for i in 0..n {
            let mut d = data.clone();
            for _ in 0..1 + rnd() % 12 {
                if d.is_empty() {
                    break;
                }
                // Mostly early bytes (headers, tables), sometimes anywhere; sometimes truncate.
                let span = if rnd() % 3 == 0 { d.len() } else { d.len().min(4096) };
                let at = (rnd() % span as u64) as usize;
                match rnd() % 6 {
                    0 => d[at] = 0,
                    1 => d[at] = 0xFF,
                    2 => d.truncate(at.max(1)),
                    _ => d[at] ^= 1 << (rnd() % 8),
                }
            }
            let t = std::time::Instant::now();
            if std::env::var("FUZZ_TRACE").is_ok() {
                eprintln!("case {}", i);
                std::fs::write("/tmp/fmtcheck-current.bin", &d).ok();
            }
            let r = std::panic::catch_unwind(|| view::view(&name, &d, 512, 512, 0, MAX_PIXELS));
            if t.elapsed().as_secs() > 5 {
                println!("case {}: took {:?}", i, t.elapsed());
                std::process::exit(1);
            }
            match r {
                Err(_) => {
                    std::fs::write("/tmp/fmtcheck-crash.bin", &d).ok();
                    println!("case {}: PANIC (input saved to /tmp/fmtcheck-crash.bin)", i);
                    std::process::exit(1);
                }
                Ok(o) if o.starts_with(b"OK") => ok += 1,
                Ok(_) => err += 1,
            }
        }
        println!("{{\"cases\": {}, \"shown\": {}, \"refused\": {}, \"panics\": 0}}", n, ok, err);
        return;
    }
    if a.get(1).map(|s| s.as_str()) == Some("--rgba") {
        // Full-size pixels before any orientation or scaling: "w h sha256".
        let data = std::fs::read(&a[2]).expect("read");
        let r: Result<(u32, u32, Vec<u8>), &str> = if data.starts_with(b"\xFF\xD8") {
            jpeg::decode(&data).map(|j| {
                let mut px = Vec::with_capacity(j.w as usize * j.h as usize * 4);
                j.rows(|_, row| px.extend_from_slice(row));
                (j.w, j.h, px)
            })
        } else if data.starts_with(b"GIF") {
            gif::decode(&data, 64 << 20).map(|g| (g.image.w, g.image.h, g.image.rgba))
        } else {
            png::decode(&data, 64 << 20).map(|i| (i.w, i.h, i.rgba))
        };
        match r {
            Ok((w, h, px)) => {
                if let Some(out) = a.get(3) {
                    std::fs::write(out, &px).unwrap();
                }
                println!("{}\t{}\t{}", w, h, sha256::hex(&px))
            }
            Err(e) => println!("ERR {}", e),
        }
        return;
    }
    let raw = a.get(1).map(|s| s.as_str()) == Some("--raw");
    let f = if raw { &a[2] } else { &a[1] };
    let rest: Vec<u32> = a.iter().skip(if raw { 3 } else { 2 }).filter_map(|s| s.parse().ok()).collect();
    let data = std::fs::read(f).expect("read");
    let out = view::view(f, &data, *rest.first().unwrap_or(&4096), *rest.get(1).unwrap_or(&4096), *rest.get(2).unwrap_or(&0) as usize, 64 << 20);
    if raw {
        std::io::stdout().write_all(&out).unwrap();
        return;
    }
    if out.starts_with(b"OK\timage") {
        let nl = out.iter().position(|&b| b == b'\n').unwrap();
        println!("{}\t{}", String::from_utf8_lossy(&out[..nl]), sha256::hex(&out[nl + 1..]));
    } else {
        std::io::stdout().write_all(&out).unwrap();
    }
}
