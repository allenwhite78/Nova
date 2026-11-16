//! Runs NOVA's file-system readers on the host (the same source files the `fsread` cell is
//! built from).
//!
//!   fscheck <image> [offset]        every regular file as JSON {path: {size, sha256}}
//!   fscheck --fuzz <image> [n]      n corrupted copies; the readers must never panic or hang

extern crate alloc;

#[path = "../../../apps/src/bin/fsread/apfs.rs"]
mod apfs;
#[path = "../../../apps/src/bin/fsread/exfat.rs"]
mod exfat;
#[path = "../../../apps/src/bin/fsread/ext.rs"]
mod ext;
#[path = "../../../apps/src/bin/fsread/fat.rs"]
mod fat;
#[path = "../../../apps/src/bin/fsread/hfsplus.rs"]
mod hfsplus;
#[path = "../../../apps/src/bin/fsread/ntfs.rs"]
mod ntfs;
#[allow(dead_code)]
#[path = "../../../apps/src/bin/fsread/vfs.rs"]
mod vfs;

mod sha256;
use sha256::hex as sha256;
use std::collections::BTreeMap;
use vfs::*;

struct Mem {
    data: Vec<u8>,
    base: u64,
    reads: u64,
    trace: Option<Vec<(u64, u64)>>,
}

impl Volume for Mem {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> R<()> {
        self.reads += 1;
        if self.reads > 2_000_000 {
            return Err("read budget exhausted");
        }
        let s = self.base.checked_add(off).ok_or("overflow")? as usize;
        let e = s.checked_add(buf.len()).ok_or("overflow")?;
        if e > self.data.len() {
            return Err("read past the end of the volume");
        }
        buf.copy_from_slice(&self.data[s..e]);
        if let Some(t) = &mut self.trace {
            t.push((s as u64, e as u64));
        }
        Ok(())
    }
    fn len(&self) -> u64 {
        self.data.len() as u64 - self.base
    }
}

fn walk(fs: &mut dyn Fs, v: &mut dyn Volume, dir: &Entry, prefix: &str, anc: &mut Vec<u64>, out: &mut BTreeMap<String, (u64, String)>) -> R<()> {
    if anc.len() > 64 || out.len() > 500 {
        return Ok(());
    }
    anc.push(dir.id);
    for e in fs.list(v, dir)? {
        let p = format!("{}/{}", prefix, e.name);
        match e.kind {
            Kind::Dir if anc.contains(&e.id) => {}
            Kind::Dir => walk(fs, v, &e, &p, anc, out)?,
            Kind::File => {
                if e.size > 64 << 20 {
                    continue;
                }
                let mut buf = vec![0u8; e.size as usize];
                let n = fs.read(v, &e, 0, &mut buf)?;
                buf.truncate(n);
                out.insert(p, (e.size, sha256(&buf)));
            }
            _ => {}
        }
    }
    anc.pop();
    Ok(())
}

type Walk = (String, String, BTreeMap<String, (u64, String)>);

fn run(data: Vec<u8>, base: u64) -> R<Walk> {
    run_traced(data, base, &mut None)
}

fn run_traced(data: Vec<u8>, base: u64, trace: &mut Option<Vec<(u64, u64)>>) -> R<Walk> {
    let mut v = Mem { data, base, reads: 0, trace: trace.take() };
    let r = run_on(&mut v);
    *trace = v.trace.take();
    r
}

fn run_on(v: &mut Mem) -> R<Walk> {
    let v: &mut Mem = v;
    let mut fs = open(v)?;
    let root = fs.root();
    let mut out = BTreeMap::new();
    walk(&mut *fs, v, &root, "", &mut Vec::new(), &mut out)?;
    Ok((fs.kind().into(), fs.label(), out))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("--fuzz") {
        let data = std::fs::read(&args[2]).expect("read image");
        let n: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(500);
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        // Corrupt the bytes a clean walk actually reads (metadata, mostly), found by tracing;
        // random flips across the whole image would almost always land in unused space.
        let mut trace = Some(Vec::new());
        let clean = run_traced(data.clone(), 0, &mut trace).expect("clean image must walk");
        let mut hot: Vec<u64> = Vec::new();
        for (s, e) in trace.unwrap() {
            if e - s <= 65536 {
                hot.extend(s..e);
            }
        }
        hot.sort();
        hot.dedup();
        let (mut ok, mut err, mut same) = (0, 0, 0);
        for i in 0..n {
            let mut d = data.clone();
            let flips = 1 + rnd() % 16;
            for _ in 0..flips {
                let at = hot[(rnd() % hot.len() as u64) as usize] as usize;
                d[at] = match rnd() % 4 {
                    0 => 0,
                    1 => 0xFF,
                    _ => d[at] ^ (1 << (rnd() % 8)),
                };
            }
            let t = std::time::Instant::now();
            let r = std::panic::catch_unwind(|| run(d, 0));
            if t.elapsed().as_secs() > 5 {
                println!("case {}: took {:?}", i, t.elapsed());
                std::process::exit(1);
            }
            match r {
                Err(_) => {
                    println!("case {}: PANIC", i);
                    std::process::exit(1);
                }
                Ok(Ok(w)) => {
                    ok += 1;
                    if w.2 == clean.2 {
                        same += 1;
                    }
                }
                Ok(Err(_)) => err += 1,
            }
        }
        println!("{{\"cases\": {}, \"metadata_bytes\": {}, \"walked\": {}, \"unchanged\": {}, \"refused\": {}, \"panics\": 0}}", n, hot.len(), ok, same, err);
        return;
    }
    let data = std::fs::read(&args[1]).expect("read image");
    let base = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    match run(data, base) {
        Ok((kind, label, files)) => {
            eprintln!("{} \"{}\"", kind, label);
            println!("{{");
            let n = files.len();
            for (i, (p, (size, h))) in files.iter().enumerate() {
                println!(" \"{}\": {{\n  \"sha256\": \"{}\",\n  \"size\": {}\n }}{}", p, h, size, if i + 1 < n { "," } else { "" });
            }
            println!("}}");
        }
        Err(e) => {
            eprintln!("error: {}", e);
            std::process::exit(2);
        }
    }
}
