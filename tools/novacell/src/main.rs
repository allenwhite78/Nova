//! novacell: build-time tool for NOVA RAM cells.
//!
//!   novacell keygen  <key-dir>                         create an Ed25519 signing key pair
//!   novacell pack    <src-dir> <out.cell> <secret-key> pack a directory and sign it
//!   novacell verify  <cell> <public-key>               verify signature and structure
//!   novacell inspect <cell>                            list contents and measurement
//!
//! The format is specified in kernel/src/cells.rs; this tool must stay in step with it.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::exit;

use ed25519_compact::sha512::Hash as Sha512;
use ed25519_compact::{KeyPair, PublicKey, Seed, Signature};

const MAGIC: &[u8; 8] = b"NOVACELL";
const VERSION: u32 = 2;
const TRAILER: usize = 4 + 8 + 64;

fn die(msg: impl AsRef<str>) -> ! {
    eprintln!("novacell: {}", msg.as_ref());
    exit(1)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn key_id(pk: &[u8]) -> [u8; 8] {
    let mut id = [0u8; 8];
    id.copy_from_slice(&Sha512::hash(pk)[..8]);
    id
}

fn keygen(dir: &Path) {
    let sk_path = dir.join("cell-signing.key");
    let pk_path = dir.join("cell-signing.pub");
    if sk_path.exists() {
        die(format!("{} already exists; refusing to overwrite a signing key", sk_path.display()));
    }
    fs::create_dir_all(dir).unwrap_or_else(|e| die(format!("create {}: {e}", dir.display())));
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).unwrap_or_else(|e| die(format!("entropy: {e}")));
    let kp = KeyPair::from_seed(Seed::new(seed));
    write_secret(&sk_path, &seed);
    fs::write(&pk_path, kp.pk.as_ref()).unwrap_or_else(|e| die(e.to_string()));
    println!("created signing key {} (key id {})", sk_path.display(), hex(&key_id(kp.pk.as_ref())));
}

#[cfg(unix)]
fn write_secret(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap_or_else(|e| die(e.to_string()));
    f.write_all(bytes).unwrap_or_else(|e| die(e.to_string()));
}

#[cfg(not(unix))]
fn write_secret(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|e| die(e.to_string()));
}

fn collect(src: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let mut items: Vec<_> = fs::read_dir(dir).unwrap_or_else(|e| die(format!("{}: {e}", dir.display()))).map(|e| e.unwrap().path()).collect();
    items.sort();
    for p in items {
        if p.is_dir() {
            collect(src, &p, out);
        } else {
            let name = p.strip_prefix(src).unwrap().to_string_lossy().replace('\\', "/");
            if name.len() > 255 || !name.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c)) {
                die(format!("unsupported file name in cell: {name}"));
            }
            out.push((name, p));
        }
    }
}

fn pack(src: &Path, out: &Path, sk_path: &Path) {
    let seed: [u8; 32] = fs::read(sk_path)
        .unwrap_or_else(|e| die(format!("signing key {}: {e}", sk_path.display())))
        .try_into()
        .unwrap_or_else(|_| die("signing key must be a 32-byte seed"));
    let kp = KeyPair::from_seed(Seed::new(seed));
    let mut files = Vec::new();
    collect(src, src, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut body = Vec::new();
    body.extend_from_slice(MAGIC);
    body.extend_from_slice(&VERSION.to_le_bytes());
    body.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for (name, path) in &files {
        let data = fs::read(path).unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
        body.extend_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(&data);
    }
    body.extend_from_slice(b"SIG1");
    body.extend_from_slice(&key_id(kp.pk.as_ref()));
    // Deterministic signature (no noise) so identical inputs give identical cells.
    let sig = kp.sk.sign(&body, None);
    body.extend_from_slice(sig.as_ref());
    fs::write(out, &body).unwrap_or_else(|e| die(format!("{}: {e}", out.display())));
    println!(
        "{}: {} files, {} bytes, signer {}, sha512 {}…",
        out.display(),
        files.len(),
        body.len(),
        hex(&key_id(kp.pk.as_ref())),
        &hex(&Sha512::hash(&body))[..16]
    );
}

fn verify(cell: &Path, pk_path: &Path) {
    let bytes = fs::read(cell).unwrap_or_else(|e| die(format!("{}: {e}", cell.display())));
    let pk = PublicKey::from_slice(&fs::read(pk_path).unwrap_or_else(|e| die(e.to_string()))).unwrap_or_else(|_| die("bad public key"));
    if bytes.len() < 16 + TRAILER || &bytes[..8] != MAGIC || bytes[8..12] != VERSION.to_le_bytes() {
        die("not a signed v2 NOVA cell");
    }
    let t = bytes.len() - TRAILER;
    if &bytes[t..t + 4] != b"SIG1" || bytes[t + 4..t + 12] != key_id(pk.as_ref()) {
        die("not signed by this key");
    }
    let sig = Signature::from_slice(&bytes[t + 12..]).unwrap_or_else(|_| die("malformed signature"));
    pk.verify(&bytes[..t + 12], &sig).unwrap_or_else(|_| die("SIGNATURE INVALID"));
    println!("{}: signature valid (signer {})", cell.display(), hex(&key_id(pk.as_ref())));
}

fn inspect(cell: &Path) {
    let b = fs::read(cell).unwrap_or_else(|e| die(e.to_string()));
    if b.len() < 16 + TRAILER || &b[..8] != MAGIC {
        die("not a NOVA cell");
    }
    let count = u32::from_le_bytes(b[12..16].try_into().unwrap()) as usize;
    let t = b.len() - TRAILER;
    println!("cell      {}", cell.display());
    println!("format    v{}", u32::from_le_bytes(b[8..12].try_into().unwrap()));
    println!("size      {} bytes", b.len());
    println!("signer    {}", hex(&b[t + 4..t + 12]));
    println!("sha512    {}", hex(&Sha512::hash(&b)));
    let mut off = 16;
    for _ in 0..count {
        let nlen = u16::from_le_bytes(b[off..off + 2].try_into().unwrap()) as usize;
        let dlen = u32::from_le_bytes(b[off + 2..off + 6].try_into().unwrap()) as usize;
        println!("  {:>8}  {}", dlen, String::from_utf8_lossy(&b[off + 6..off + 6 + nlen]));
        off += 6 + nlen + dlen;
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("keygen") if a.len() == 3 => keygen(Path::new(&a[2])),
        Some("pack") if a.len() == 5 => pack(Path::new(&a[2]), Path::new(&a[3]), Path::new(&a[4])),
        Some("verify") if a.len() == 4 => verify(Path::new(&a[2]), Path::new(&a[3])),
        Some("inspect") if a.len() == 3 => inspect(Path::new(&a[2])),
        _ => die("usage: novacell keygen <dir> | pack <src> <out> <secret-key> | verify <cell> <public-key> | inspect <cell>"),
    }
}
