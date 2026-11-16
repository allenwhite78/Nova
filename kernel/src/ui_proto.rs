//! The NOVA UI protocol: apps *describe* their interface; NOVA draws it.
//!
//! An app never touches pixels. It sends a short text description through the
//! `ui` system call and NOVA renders it in the system design language. Why:
//!
//! * **No spoofing.** An app cannot draw a fake system dialog, a fake window
//!   title, or anything outside its own window. The title bar comes from the
//!   app's *signed manifest*, with an APP badge the app cannot remove.
//! * **Agent-readable.** Every window's content is semantic (buttons with ids,
//!   text, a display), so an AI agent can read it and press a button by id
//!   instead of guessing at pixels.
//! * **Consistent and cheap.** One renderer, one look, no per-app graphics stack.
//!
//! Format: UTF-8, one element per line, `kind [args]`:
//!   title <text>              heading
//!   text <text>               paragraph (wraps; "\n" for a line break)
//!   display <text>            large right-aligned value (calculators, counters)
//!   field <text>              single-line input box showing <text> and a caret
//!   area <text>               multi-line editor box ("\n" for line breaks)
//!   row                       start a row of buttons
//!   button <id> <label>       a button in the current row (id 0..=65535)
//!   wide <id> <label>         a button two cells wide
//!   accent <id> <label>       an accent-coloured button
//!   spacer                    vertical gap
//!   status <text>             small footer line
//! The input is hostile until proven otherwise: strict grammar, size limits, no
//! control characters, and anything unknown is rejected (the app gets EINVAL).

use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_BYTES: usize = 16 * 1024;
pub const MAX_NODES: usize = 128;
pub const MAX_TEXT: usize = 4096;
const MAX_LABEL: usize = 24;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Style {
    Normal,
    Wide,
    Accent,
}

#[derive(Clone, Debug)]
pub enum Node {
    Title(String),
    Text(String),
    Display(String),
    Field(String),
    Area(String),
    Row,
    Button { id: u16, label: String, style: Style },
    Spacer,
    Status(String),
}

#[derive(Clone, Debug, Default)]
pub struct Tree {
    pub nodes: Vec<Node>,
}

fn clean(s: &str, max: usize, multiline: bool) -> Result<String, &'static str> {
    let mut out = String::new();
    let mut chars = s.chars();
    let mut n = 0;
    while let Some(c) = chars.next() {
        let c = if c == '\\' {
            match chars.next() {
                Some('n') if multiline => '\n',
                Some('\\') => '\\',
                _ => return Err("bad escape"),
            }
        } else {
            c
        };
        if c.is_control() && c != '\n' {
            return Err("control character");
        }
        n += 1;
        if n > max {
            return Err("text too long");
        }
        out.push(c);
    }
    Ok(out)
}

pub fn parse(bytes: &[u8]) -> Result<Tree, &'static str> {
    if bytes.len() > MAX_BYTES {
        return Err("description too large");
    }
    let text = core::str::from_utf8(bytes).map_err(|_| "not UTF-8")?;
    let mut nodes = Vec::new();
    let mut in_row = false;
    for line in text.split('\n') {
        if line.is_empty() {
            continue;
        }
        if nodes.len() == MAX_NODES {
            return Err("too many elements");
        }
        let (kind, rest) = match line.split_once(' ') {
            Some((k, r)) => (k, r),
            None => (line, ""),
        };
        let node = match kind {
            "title" => Node::Title(clean(rest, 80, false)?),
            "text" => Node::Text(clean(rest, MAX_TEXT, true)?),
            "display" => Node::Display(clean(rest, 32, false)?),
            "field" => Node::Field(clean(rest, 256, false)?),
            "area" => Node::Area(clean(rest, MAX_TEXT, true)?),
            "spacer" => Node::Spacer,
            "status" => Node::Status(clean(rest, 120, false)?),
            "row" => {
                in_row = true;
                Node::Row
            }
            "button" | "wide" | "accent" => {
                if !in_row {
                    return Err("button outside a row");
                }
                let (id, label) = rest.split_once(' ').ok_or("button needs an id and a label")?;
                let id: u16 = id.parse().map_err(|_| "bad button id")?;
                let label = clean(label, MAX_LABEL, false)?;
                if label.is_empty() {
                    return Err("empty label");
                }
                let style = match kind {
                    "wide" => Style::Wide,
                    "accent" => Style::Accent,
                    _ => Style::Normal,
                };
                Node::Button { id, label, style }
            }
            _ => return Err("unknown element"),
        };
        if !matches!(node, Node::Row | Node::Button { .. }) {
            in_row = false;
        }
        nodes.push(node);
    }
    Ok(Tree { nodes })
}

impl Tree {
    /// Plain-text rendering for agents and tests.
    pub fn describe(&self) -> String {
        let mut s = String::new();
        for n in &self.nodes {
            let line = match n {
                Node::Title(t) => alloc::format!("# {}", t),
                Node::Text(t) => t.clone(),
                Node::Display(t) => alloc::format!("[display] {}", t),
                Node::Field(t) => alloc::format!("[field] {}", t),
                Node::Area(t) => alloc::format!("[area]\n{}", t),
                Node::Row => continue,
                Node::Button { id, label, .. } => alloc::format!("[button {}] {}", id, label),
                Node::Spacer => continue,
                Node::Status(t) => alloc::format!("[status] {}", t),
            };
            s.push_str(&line);
            s.push('\n');
        }
        s
    }
}

/// Grammar checks at boot: valid descriptions parse, hostile ones are refused.
pub fn self_test() -> Result<(), &'static str> {
    let good = b"title Hi\ntext a\\nb\ndisplay 42\nrow\nbutton 1 One\nwide 2 Two\naccent 3 =\nstatus ok";
    if parse(good).map(|t| t.nodes.len()) != Ok(8) {
        return Err("valid description rejected");
    }
    let bad: [&[u8]; 8] = [
        b"\xff\xfe",
        b"script alert(1)",
        b"button 1 outside",
        b"row\nbutton 70000 big",
        b"row\nbutton x label",
        b"text \x1b[2Jclear-screen",
        b"title \\q",
        b"row\nbutton 1 a-label-that-is-far-too-long-for-a-button",
    ];
    for b in bad {
        if parse(b).is_ok() {
            return Err("hostile description accepted");
        }
    }
    let mut many = Vec::new();
    for _ in 0..=MAX_NODES {
        many.extend_from_slice(b"spacer\n");
    }
    if parse(&many).is_ok() {
        return Err("element limit not enforced");
    }
    Ok(())
}
