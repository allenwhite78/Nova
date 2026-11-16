//! Showing what is inside a file. The decoding is done by the sandboxed `fview` cell
//! (apps/src/bin/fview), whose only capability is to hand back its result: file formats are
//! hostile input and never parsed here. This module just runs it and reads the answer.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub enum Viewed {
    Text { what: String, text: String },
    Table { what: String, rows: Vec<Vec<String>> },
    Image { what: String, w: u32, h: u32, shown_w: u32, shown_h: u32, rgba: Vec<u8> },
    Binary { what: String },
}

/// Largest file the viewer accepts (it arrives in the viewer's memory in one piece).
pub const MAX_FILE: usize = (8 << 20) - 1024;

/// The viewer's raw answer for `bytes` (named `name`, pictures fitted into max_w x max_h).
pub fn raw(name: &str, bytes: &[u8], max_w: u32, max_h: u32, sheet: usize) -> Result<Vec<u8>, String> {
    if bytes.len() > MAX_FILE {
        return Err(format!("file too large to preview ({} MB; the limit is 8 MB for now)", bytes.len() >> 20));
    }
    let clean: String = name.chars().filter(|c| !c.is_control()).take(200).collect();
    let mut input = format!("{} {} {} {}\n", max_w, max_h, sheet, clean).into_bytes();
    input.extend_from_slice(bytes);
    let o = crate::task::run_with_input("fview", 0, &input);
    match &o.ending {
        crate::task::Ending::Exited(0) => Ok(o.emitted),
        crate::task::Ending::Exited(c) => Err(format!("the viewer stopped (exit {})", c)),
        crate::task::Ending::Killed { reason, .. } => Err(format!("the viewer was stopped: {}", reason)),
        crate::task::Ending::Refused(r) => Err(format!("the viewer could not start: {}", r)),
    }
}

pub fn parse(out: &[u8]) -> Result<Viewed, String> {
    if let Some(m) = out.strip_prefix(b"ERR\t") {
        return Err(String::from_utf8_lossy(m).into_owned());
    }
    let nl = out.iter().position(|&b| b == b'\n').ok_or("the viewer returned nothing usable")?;
    let head = String::from_utf8_lossy(&out[..nl]).into_owned();
    let body = &out[nl + 1..];
    let f: Vec<&str> = head.split('\t').collect();
    let what = f.get(2).unwrap_or(&"").to_string();
    match f.get(1).copied() {
        Some("text") => Ok(Viewed::Text { what, text: String::from_utf8_lossy(body).into_owned() }),
        Some("table") => Ok(Viewed::Table {
            what,
            rows: String::from_utf8_lossy(body).lines().map(|l| l.split('\t').map(|c| c.to_string()).collect()).collect(),
        }),
        Some("image") => {
            let n = |i: usize| f.get(i).and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
            let (sw, sh) = (n(5), n(6));
            if (sw as usize) * (sh as usize) * 4 != body.len() {
                return Err("the viewer returned a malformed picture".into());
            }
            Ok(Viewed::Image { what, w: n(3), h: n(4), shown_w: sw, shown_h: sh, rgba: body.to_vec() })
        }
        Some("binary") => Ok(Viewed::Binary { what }),
        _ => Err("the viewer returned nothing usable".into()),
    }
}

/// Read a whole file from another system's volume (up to the preview limit).
pub fn read_volume_file(vol: &str, path: &str) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    loop {
        let (size, chunk) = crate::storage::vol_read(vol, path, data.len() as u64, 1 << 20)?;
        if size as usize > MAX_FILE {
            return Err(format!("file too large to preview ({} MB; the limit is 8 MB for now)", size >> 20));
        }
        if chunk.is_empty() {
            break;
        }
        data.extend_from_slice(&chunk);
        if data.len() as u64 >= size {
            break;
        }
    }
    Ok(data)
}
