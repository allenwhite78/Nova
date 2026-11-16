//! Reads other operating systems' file systems (FAT, exFAT, NTFS, ext2/3/4, HFS+, APFS) for
//! the rest of NOVA. It runs in ring 3 with two capabilities:
//!   * `volume`: read bytes of the ONE partition the kernel granted for this run
//!     (SYS_VOLUME_READ, bounded to that partition; there is no write call at all), and
//!   * `emit`: hand back one result.
//! Disk contents are attacker-controlled (a USB stick found in a car park), so the parsers
//! live here, not in the kernel: a bug in them can at worst make this program fail.
//!
//! Request (read-only input): one line.
//!   info                       -> "OK\t<fs>\t<label>"
//!   ls <path>                  -> "OK\t<fs>\t<label>\n" + "<d|f|l|o>\t<size>\t<name>\n"…
//!   cat <path> <offset> <max>  -> "OK\t<size>\n" + bytes
//!   walk <max files>           -> "OK\t<loops skipped>\t<folders>\n" + "<size>\t<path>\n"…
//! Errors: "ERR\t<message>".

#![no_std]
#![no_main]

extern crate alloc;

mod apfs;
mod exfat;
mod ext;
mod fat;
mod hfsplus;
mod ntfs;
mod vfs;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use nova_app::*;
use vfs::*;

#[global_allocator]
static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();

const SYS_EMIT: u64 = 10;
const SYS_VOLUME_READ: u64 = 12;

fn emit(bytes: &[u8]) {
    unsafe { syscall3(SYS_EMIT, bytes.as_ptr() as u64, bytes.len() as u64, 0) };
}

/// The granted partition, read through the kernel. Small reads are served from a 64 KiB
/// window so that walking metadata doesn't cost one system call per record.
struct Granted {
    len: u64,
    win: Vec<u8>,
    win_at: u64,
    win_len: usize,
}

const WINDOW: usize = 64 * 1024;

impl Granted {
    fn raw(&self, off: u64, buf: &mut [u8]) -> R<()> {
        let r = unsafe { syscall3(SYS_VOLUME_READ, off, buf.as_mut_ptr() as u64, buf.len() as u64) };
        if r < 0 {
            return Err(match r {
                -1 => "not allowed to read this volume",
                -5 => "the disk reported a read error",
                -22 => "read outside the volume",
                _ => "volume read failed",
            });
        }
        Ok(())
    }
}

impl Volume for Granted {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> R<()> {
        let end = off.checked_add(buf.len() as u64).ok_or("offset overflow")?;
        if end > self.len {
            return Err("read past the end of the volume");
        }
        if buf.len() >= WINDOW / 2 {
            // Big reads (file data) go straight through, at most 1 MiB per call.
            for (i, chunk) in buf.chunks_mut(1 << 20).enumerate() {
                self.raw(off + (i << 20) as u64, chunk)?;
            }
            return Ok(());
        }
        if off < self.win_at || end > self.win_at + self.win_len as u64 {
            let at = off & !4095;
            let n = (self.len - at).min(WINDOW as u64) as usize;
            let mut w = core::mem::take(&mut self.win);
            let r = self.raw(at, &mut w[..n]);
            self.win = w;
            r?;
            self.win_at = at;
            self.win_len = n;
            if end > at + n as u64 {
                return self.raw(off, buf);
            }
        }
        let s = (off - self.win_at) as usize;
        buf.copy_from_slice(&self.win[s..s + buf.len()]);
        Ok(())
    }
    fn len(&self) -> u64 {
        self.len
    }
}

fn kind_char(k: Kind) -> char {
    match k {
        Kind::Dir => 'd',
        Kind::File => 'f',
        Kind::Link => 'l',
        Kind::Other => 'o',
    }
}

fn clean(s: &str) -> String {
    s.chars().map(|c| if c == '\t' || c == '\n' || c.is_control() { ' ' } else { c }).collect()
}

/// Every regular file under `dir`. Folders that are their own ancestors (a loop made by a
/// corrupt or hostile disk) are skipped, and the whole walk has a budget of folder listings.
struct WalkState {
    max: usize,
    files: usize,
    listings: usize,
    ancestors: Vec<u64>,
    loops: usize,
}

const MAX_LISTINGS: usize = 20_000;

fn walk(fs: &mut dyn Fs, v: &mut dyn Volume, dir: &Entry, prefix: &str, out: &mut Vec<u8>, w: &mut WalkState) -> R<()> {
    if w.ancestors.len() > MAX_DEPTH {
        return Err("folders nested too deeply");
    }
    w.listings += 1;
    if w.listings > MAX_LISTINGS {
        return Err("too many folders");
    }
    w.ancestors.push(dir.id);
    for e in fs.list(v, dir)? {
        if w.files >= w.max || out.len() > (1 << 20) - 4096 {
            break;
        }
        let p = format!("{}/{}", prefix, clean(&e.name));
        match e.kind {
            Kind::Dir if w.ancestors.contains(&e.id) => w.loops += 1,
            Kind::Dir => walk(fs, v, &e, &p, out, w)?,
            Kind::File => {
                out.extend_from_slice(format!("{}\t{}\n", e.size, p).as_bytes());
                w.files += 1;
            }
            _ => {}
        }
    }
    w.ancestors.pop();
    Ok(())
}

fn serve(req: &str, v: &mut Granted) -> R<Vec<u8>> {
    if req == "probe" {
        return Ok(probe(v));
    }
    let mut fs = open(v)?;
    let (cmd, rest) = req.split_once(' ').unwrap_or((req, ""));
    match cmd {
        "info" => Ok(format!("OK\t{}\t{}", fs.kind(), clean(&fs.label())).into_bytes()),
        "ls" => {
            let dir = lookup(&mut *fs, v, rest.trim())?;
            if dir.kind != Kind::Dir {
                return Err("not a folder");
            }
            let mut list = fs.list(v, &dir)?;
            list.sort_by(|a, b| (a.kind != Kind::Dir, a.name.to_lowercase()).cmp(&(b.kind != Kind::Dir, b.name.to_lowercase())));
            let mut out = format!("OK\t{}\t{}\n", fs.kind(), clean(&fs.label())).into_bytes();
            for e in list {
                out.extend_from_slice(format!("{}\t{}\t{}\n", kind_char(e.kind), e.size, clean(&e.name)).as_bytes());
                if out.len() > (1 << 20) - 512 {
                    break;
                }
            }
            Ok(out)
        }
        "cat" => {
            // cat <path> <offset> <max>: the path may contain spaces, so parse from the end.
            let mut it = rest.rsplitn(3, ' ');
            let max: usize = it.next().and_then(|s| s.parse().ok()).ok_or("cat needs <path> <offset> <max>")?;
            let off: u64 = it.next().and_then(|s| s.parse().ok()).ok_or("cat needs <path> <offset> <max>")?;
            let path = it.next().ok_or("cat needs a path")?;
            let f = lookup(&mut *fs, v, path)?;
            if f.kind != Kind::File {
                return Err("not a file");
            }
            let max = max.min((1 << 20) - 64);
            let mut buf = vec![0u8; max.min(f.size.saturating_sub(off) as usize)];
            let n = fs.read(v, &f, off, &mut buf)?;
            let mut out = format!("OK\t{}\n", f.size).into_bytes();
            out.extend_from_slice(&buf[..n]);
            Ok(out)
        }
        "walk" => {
            let max: usize = rest.trim().parse().unwrap_or(2000);
            let mut body = Vec::new();
            let root = fs.root();
            let mut w = WalkState { max, files: 0, listings: 0, ancestors: Vec::new(), loops: 0 };
            walk(&mut *fs, v, &root, "", &mut body, &mut w)?;
            let mut out = format!("OK\t{}\t{}\n", w.loops, w.listings).into_bytes();
            out.extend_from_slice(&body);
            Ok(out)
        }
        "probe" => Ok(probe(v)),
        _ => Err("unknown request"),
    }
}

/// Attack this run's own grant (agent `vol-probe`, debug): each line is what the kernel
/// returned. A correct kernel refuses all but the first.
fn probe(v: &mut Granted) -> Vec<u8> {
    let len = v.len;
    let mut b = vec![0u8; 4096];
    let p = b.as_mut_ptr() as u64;
    let call = |off: u64, ptr: u64, n: u64| unsafe { syscall3(SYS_VOLUME_READ, off, ptr, n) };
    let cases: [(&str, i64); 8] = [
        ("first sector", call(0, p, 512)),
        ("at the end", call(len, p, 1)),
        ("across the end", call(len - 1, p, 2)),
        ("offset wraps", call(u64::MAX - 1, p, 4)),
        ("over 1 MiB", call(0, p, (1 << 20) + 1)),
        ("into kernel memory", call(0, 0xFFFF_8000_0000_0000, 512)),
        ("into unmapped memory", call(0, 0x10, 512)),
        ("wrapping buffer", call(0, u64::MAX - 100, 512)),
    ];
    let mut out = String::from("OK\n");
    for (name, r) in cases {
        out.push_str(&format!("{}\t{}\n", name, r));
    }
    out.into_bytes()
}

/// Parsers recurse (B-trees, folders), so they get a 1 MiB stack of their own.
#[no_mangle]
pub extern "C" fn _start(volume_len: u64, req: u64, len: u64) -> ! {
    const STACK: usize = 1 << 20;
    let base = map(STACK);
    if base < 0 {
        emit(b"ERR\tnot enough memory");
        exit(0);
    }
    let top = (base as usize + STACK) & !15;
    unsafe {
        core::arch::asm!("mov rsp, {top}", "call {f}", top = in(reg) top, f = sym main,
            in("rdi") volume_len, in("rsi") req, in("rdx") len, options(noreturn));
    }
}

extern "C" fn main(volume_len: u64, req: u64, len: u64) -> ! {
    if req == 0 || len > 4096 {
        // Started without a request (e.g. a plain `run fsread`): then there is no grant
        // either. Try to read anyway and report what the kernel said: exit 1 = refused.
        let mut b = [0u8; 512];
        let r = unsafe { syscall3(SYS_VOLUME_READ, 0, b.as_mut_ptr() as u64, 512) };
        emit(b"ERR\tno request");
        exit(if r == -1 { 1 } else { 2 });
    }
    let bytes = unsafe { core::slice::from_raw_parts(req as *const u8, len as usize) };
    let text = core::str::from_utf8(bytes).unwrap_or("");
    let mut v = Granted { len: volume_len, win: vec![0u8; WINDOW], win_at: 0, win_len: 0 };
    let out = match serve(text.trim_end(), &mut v) {
        Ok(o) => o,
        Err(e) => format!("ERR\t{}", e).into_bytes(),
    };
    emit(&out);
    exit(0);
}
