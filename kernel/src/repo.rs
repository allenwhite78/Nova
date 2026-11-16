//! The NOVA repository (ADR-0023): git-compatible version control on the NOVA store.
//!
//! Objects are git's own, in its SHA-256 object format: `blob`, `tree` and `commit`, each
//! `"<type> <len>\0<content>"`, named by the SHA-256 of those bytes. So an exported
//! repository is a real git repository (`git fsck` agrees; see the acceptance test).
//!
//! Rules:
//! * **Append-only.** A branch only moves forward: every commit's parent is the branch's
//!   current head, and nothing deletes or rewrites history. There is no force-push.
//! * **Who may push where** is in the signed manifest: `repo = "nova claude/"` lets a cell
//!   push to repository `nova`, only to branches starting `claude/`.
//! * **Disk contents are hostile**: every object read is re-hashed and must match its name;
//!   a tampered object is reported, never served.
//!
//! Store layout, namespace `repo:<name>`: `o/<hex>` an object, `r/<branch>` a branch head.

use crate::storage;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use sha2::{Digest, Sha256};

pub const MAX_FILES: usize = 2000;
pub const MAX_FILE: usize = (4 << 20) - 64; // the store's largest value, less the object header
const MAX_DEPTH: usize = 16;

/// `opt/nova/repoverify=off`: the negative control (objects served without re-hashing).
pub static VERIFY_OFF: AtomicBool = AtomicBool::new(false);

pub fn init() {
    let mut b = [0u8; 8];
    let off = crate::fwcfg::read_file("opt/nova/repoverify", &mut b).is_some_and(|n| &b[..n] == b"off");
    VERIFY_OFF.store(off, Ordering::Relaxed);
}

pub type Id = [u8; 32];

pub fn hex(id: &Id) -> String {
    crate::crypto::hex(id)
}

fn unhex(s: &str) -> Option<Id> {
    let mut id = [0u8; 32];
    (s.len() == 64 && crate::crypto::unhex(s, &mut id)).then_some(id)
}

fn ns(repo: &str) -> String {
    format!("repo:{}", repo)
}

/// A repository name: lowercase letters, digits and '-', 1–32 long.
pub fn valid_repo(name: &str) -> bool {
    !name.is_empty() && name.len() <= 32 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A branch name: parts of [A-Za-z0-9._-] separated by '/', no empty, '.' or '..' parts.
pub fn valid_branch(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name.split('/').all(|p| !p.is_empty() && p != "." && p != ".." && !p.starts_with('.') && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-'))
}

/// A file path inside a commit: like a branch name, but any byte except '/', NUL and '\n'.
pub fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 200
        && path.split('/').count() <= MAX_DEPTH
        && path.split('/').all(|p| !p.is_empty() && p != "." && p != ".." && p != ".git" && !p.bytes().any(|b| b == 0 || b == b'\n'))
}

fn object(kind: &str, content: &[u8]) -> (Id, Vec<u8>) {
    let mut raw = format!("{} {}\0", kind, content.len()).into_bytes();
    raw.extend_from_slice(content);
    let id: Id = Sha256::digest(&raw).into();
    (id, raw)
}

fn put_object(repo: &str, kind: &str, content: &[u8]) -> Result<Id, String> {
    let (id, raw) = object(kind, content);
    let key = format!("o/{}", hex(&id));
    if storage::get(&ns(repo), &key).is_none() {
        storage::put(&ns(repo), &key, &raw).map_err(String::from)?;
    }
    Ok(id)
}

/// An object, checked: its bytes must hash to its name, and its header must be well formed.
fn get_object(repo: &str, id: &Id) -> Result<(String, Vec<u8>), String> {
    let raw = storage::get(&ns(repo), &format!("o/{}", hex(id))).ok_or_else(|| format!("object {} is missing", &hex(id)[..12]))?;
    if !VERIFY_OFF.load(Ordering::Relaxed) {
        let h: Id = Sha256::digest(&raw).into();
        if &h != id {
            return Err(format!("object {} is corrupt (its contents don't match its name): refusing to use it", &hex(id)[..12]));
        }
    }
    let nul = raw.iter().take(32).position(|&b| b == 0).ok_or("malformed object header")?;
    let head = core::str::from_utf8(&raw[..nul]).map_err(|_| "malformed object header")?;
    let (kind, len) = head.split_once(' ').ok_or("malformed object header")?;
    let len: usize = len.parse().map_err(|_| "malformed object header")?;
    if len != raw.len() - nul - 1 || !matches!(kind, "blob" | "tree" | "commit") {
        return Err(String::from("malformed object"));
    }
    Ok((kind.to_string(), raw[nul + 1..].to_vec()))
}

/// Tree entries: (name, is_folder, id). Hostile input: every field is bounds-checked.
fn parse_tree(content: &[u8]) -> Result<Vec<(String, bool, Id)>, String> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < content.len() {
        let sp = content[at..].iter().position(|&b| b == b' ').ok_or("malformed tree")? + at;
        let nul = content[sp..].iter().position(|&b| b == 0).ok_or("malformed tree")? + sp;
        if nul + 33 > content.len() || out.len() >= MAX_FILES {
            return Err(String::from("malformed tree"));
        }
        let mode = &content[at..sp];
        let name = String::from_utf8(content[sp + 1..nul].to_vec()).map_err(|_| "malformed tree")?;
        let mut id = [0u8; 32];
        id.copy_from_slice(&content[nul + 1..nul + 33]);
        out.push((name, mode == b"40000", id));
        at = nul + 33;
    }
    Ok(out)
}

struct Commit {
    tree: Id,
    parent: Option<Id>,
    author: String,
    time: u64,
    message: String,
}

fn parse_commit(content: &[u8]) -> Result<Commit, String> {
    let text = core::str::from_utf8(content).map_err(|_| "malformed commit")?;
    let (head, message) = text.split_once("\n\n").ok_or("malformed commit")?;
    let mut tree = None;
    let mut parent = None;
    let mut author = String::new();
    let mut time = 0;
    for line in head.lines() {
        if let Some(t) = line.strip_prefix("tree ") {
            tree = unhex(t);
        } else if let Some(p) = line.strip_prefix("parent ") {
            parent = Some(unhex(p).ok_or("malformed commit")?);
        } else if let Some(a) = line.strip_prefix("author ") {
            // "Name <email> 1700000000 +0000"
            let mut parts = a.rsplitn(3, ' ');
            let _tz = parts.next();
            time = parts.next().and_then(|t| t.parse().ok()).unwrap_or(0);
            author = parts.next().unwrap_or("").to_string();
        }
    }
    Ok(Commit { tree: tree.ok_or("malformed commit")?, parent, author, time, message: message.trim_end().to_string() })
}

/// Build the tree for `files` (path, contents); returns its id. Paths must be valid.
fn write_tree(repo: &str, files: &[(String, Vec<u8>)], depth: usize) -> Result<Id, String> {
    if depth > MAX_DEPTH {
        return Err(String::from("folders nested too deep"));
    }
    // Group by first path component.
    let mut names: Vec<(String, bool)> = Vec::new();
    for (p, _) in files {
        let (first, deeper) = match p.split_once('/') {
            Some((f, _)) => (f, true),
            None => (p.as_str(), false),
        };
        if let Some(e) = names.iter().find(|(n, _)| n == first) {
            if e.1 != deeper {
                return Err(format!("'{}' is both a file and a folder", first));
            }
        } else {
            names.push((first.to_string(), deeper));
        }
    }
    // git's order: names compared as bytes, with a folder's name followed by '/'.
    names.sort_by(|a, b| {
        let ka = if a.1 { format!("{}/", a.0) } else { a.0.clone() };
        let kb = if b.1 { format!("{}/", b.0) } else { b.0.clone() };
        ka.as_bytes().cmp(kb.as_bytes())
    });
    let mut content = Vec::new();
    for (name, folder) in &names {
        let id = if *folder {
            let pre = format!("{}/", name);
            let inner: Vec<(String, Vec<u8>)> = files.iter().filter_map(|(p, d)| p.strip_prefix(&pre).map(|r| (r.to_string(), d.clone()))).collect();
            write_tree(repo, &inner, depth + 1)?
        } else {
            let data = &files.iter().find(|(p, _)| p == name).unwrap().1;
            put_object(repo, "blob", data)?
        };
        content.extend_from_slice(if *folder { b"40000 " } else { b"100644 " });
        content.extend_from_slice(name.as_bytes());
        content.push(0);
        content.extend_from_slice(&id);
    }
    put_object(repo, "tree", &content)
}

/// Every file of a tree: (path, blob id).
fn walk(repo: &str, tree: &Id, prefix: &str, depth: usize, out: &mut Vec<(String, Id)>) -> Result<(), String> {
    if depth > MAX_DEPTH || out.len() > MAX_FILES {
        return Err(String::from("tree too deep or too large"));
    }
    let (kind, content) = get_object(repo, tree)?;
    if kind != "tree" {
        return Err(String::from("expected a tree"));
    }
    for (name, folder, id) in parse_tree(&content)? {
        let path = if prefix.is_empty() { name } else { format!("{}/{}", prefix, name) };
        if folder {
            walk(repo, &id, &path, depth + 1, out)?;
        } else {
            out.push((path, id));
        }
    }
    Ok(())
}

pub fn head(repo: &str, branch: &str) -> Option<Id> {
    storage::get(&ns(repo), &format!("r/{}", branch)).and_then(|v| unhex(core::str::from_utf8(&v).ok()?.trim()))
}

pub fn branches(repo: &str) -> Vec<(String, Id)> {
    let mut v: Vec<(String, Id)> = storage::list(&ns(repo)).into_iter().filter_map(|(k, _)| k.strip_prefix("r/").map(String::from)).filter_map(|b| head(repo, &b).map(|h| (b, h))).collect();
    v.sort();
    v
}

/// Record `files` as a new commit on `branch`, on top of its current head (append-only).
/// Returns the commit id, or an error ("nothing changed" if the tree is the same).
pub fn commit(repo: &str, branch: &str, files: &[(String, Vec<u8>)], author: &str, message: &str) -> Result<Id, String> {
    if !valid_repo(repo) || !valid_branch(branch) {
        return Err(String::from("bad repository or branch name"));
    }
    if files.len() > MAX_FILES {
        return Err(format!("too many files (at most {})", MAX_FILES));
    }
    for (p, d) in files {
        if !valid_path(p) {
            return Err(format!("bad file name '{}'", p));
        }
        if d.len() > MAX_FILE {
            return Err(format!("'{}' is too large", p));
        }
    }
    let message = message.trim();
    if message.is_empty() || message.len() > 4000 || author.bytes().any(|b| b == b'<' || b == b'>' || b == b'\n') || author.is_empty() || author.len() > 64 {
        return Err(String::from("a commit needs a message (up to 4000 bytes) and a plain author name"));
    }
    let tree = write_tree(repo, files, 0)?;
    let parent = head(repo, branch);
    if let Some(p) = parent {
        let (_, c) = get_object(repo, &p)?;
        if parse_commit(&c)?.tree == tree {
            return Err(String::from("nothing changed since the last commit"));
        }
    }
    let t = crate::time::unix_now().unwrap_or(0);
    let mut text = format!("tree {}\n", hex(&tree));
    if let Some(p) = parent {
        text.push_str(&format!("parent {}\n", hex(&p)));
    }
    let who = format!("{} <{}@nova.local> {} +0000", author, author.to_ascii_lowercase().replace(' ', "."), t);
    text.push_str(&format!("author {}\ncommitter {}\n\n{}\n", who, who, message));
    let id = put_object(repo, "commit", text.as_bytes())?;
    // Move the branch: only ever from the head we built on (nothing else writes refs).
    if head(repo, branch) != parent {
        return Err(String::from("the branch moved meanwhile; try again"));
    }
    storage::put(&ns(repo), &format!("r/{}", branch), hex(&id).as_bytes()).map_err(String::from)?;
    Ok(id)
}

pub struct LogEntry {
    pub id: Id,
    pub author: String,
    pub time: u64,
    pub message: String,
    pub files: usize,
}

/// History of `branch`, newest first (at most `max`).
pub fn log(repo: &str, branch: &str, max: usize) -> Result<Vec<LogEntry>, String> {
    let mut out = Vec::new();
    let mut at = head(repo, branch);
    while let Some(id) = at {
        if out.len() >= max {
            break;
        }
        let (kind, c) = get_object(repo, &id)?;
        if kind != "commit" {
            return Err(String::from("a branch points at something that isn't a commit"));
        }
        let cm = parse_commit(&c)?;
        let mut files = Vec::new();
        walk(repo, &cm.tree, "", 0, &mut files)?;
        out.push(LogEntry { id, author: cm.author, time: cm.time, message: cm.message, files: files.len() });
        at = cm.parent;
    }
    Ok(out)
}

fn resolve(repo: &str, what: &str) -> Result<Id, String> {
    if let Some(h) = head(repo, what) {
        return Ok(h);
    }
    if what.len() >= 8 && what.len() <= 64 && what.bytes().all(|b| b.is_ascii_hexdigit()) {
        let hits: Vec<Id> = storage::list(&ns(repo)).into_iter().filter_map(|(k, _)| k.strip_prefix("o/").filter(|h| h.starts_with(what)).and_then(unhex)).collect();
        if hits.len() == 1 {
            return Ok(hits[0]);
        }
    }
    Err(format!("no branch or commit '{}'", what))
}

/// The files of a commit (or branch): (path, size).
pub fn files(repo: &str, what: &str) -> Result<Vec<(String, Id)>, String> {
    let id = resolve(repo, what)?;
    let (kind, c) = get_object(repo, &id)?;
    if kind != "commit" {
        return Err(String::from("not a commit"));
    }
    let mut out = Vec::new();
    walk(repo, &parse_commit(&c)?.tree, "", 0, &mut out)?;
    Ok(out)
}

/// One file's contents at a commit (or branch).
pub fn show(repo: &str, what: &str, path: &str) -> Result<Vec<u8>, String> {
    let f = files(repo, what)?;
    let (_, id) = f.iter().find(|(p, _)| p == path).ok_or_else(|| format!("no file '{}' there", path))?;
    let (kind, data) = get_object(repo, id)?;
    if kind != "blob" {
        return Err(String::from("not a file"));
    }
    Ok(data)
}

/// What changed between two commits: (path, "added" | "removed" | "changed").
pub fn diff(repo: &str, a: &str, b: &str) -> Result<Vec<(String, &'static str)>, String> {
    let fa = files(repo, a)?;
    let fb = files(repo, b)?;
    let mut out = Vec::new();
    for (p, id) in &fb {
        match fa.iter().find(|(q, _)| q == p) {
            None => out.push((p.clone(), "added")),
            Some((_, j)) if j != id => out.push((p.clone(), "changed")),
            _ => {}
        }
    }
    for (p, _) in &fa {
        if !fb.iter().any(|(q, _)| q == p) {
            out.push((p.clone(), "removed"));
        }
    }
    out.sort();
    Ok(out)
}

/// Every object (id, raw bytes) and branch, for export to a real git repository.
pub fn export(repo: &str) -> (Vec<(String, Vec<u8>)>, Vec<(String, Id)>) {
    let objs = storage::list(&ns(repo)).into_iter().filter_map(|(k, _)| k.strip_prefix("o/").map(String::from)).filter_map(|h| storage::get(&ns(repo), &format!("o/{}", h)).map(|v| (h, v))).collect();
    (objs, branches(repo))
}

/// Fault injection for the tamper test: flip one byte of a stored object.
pub fn tamper(repo: &str, prefix: &str) -> Result<String, String> {
    let id = resolve(repo, prefix)?;
    let key = format!("o/{}", hex(&id));
    let mut raw = storage::get(&ns(repo), &key).ok_or("missing")?;
    let last = raw.len() - 1;
    raw[last] ^= 0x20;
    storage::put(&ns(repo), &key, &raw).map_err(String::from)?;
    Ok(hex(&id))
}

/// Known-answer self-test: git's sha256 id of the blob "hello\n" and of the empty tree.
pub fn self_test() -> Result<(), &'static str> {
    let (blob, _) = object("blob", b"hello\n");
    if hex(&blob) != "2cf8d83d9ee29543b34a87727421fdecb7e3f3a183d337639025de576db9ebb4" {
        return Err("blob id");
    }
    let (tree, _) = object("tree", b"");
    if hex(&tree) != "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321" {
        return Err("empty tree id");
    }
    Ok(())
}
