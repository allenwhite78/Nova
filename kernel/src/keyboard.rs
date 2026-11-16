//! PS/2 keyboard, scancode set 1 (US layout), with modifier tracking.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Backspace,
    Tab,
    Esc,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Delete,
    PageUp,
    PageDown,
    Super,
    F(u8),
}

#[derive(Clone, Copy, Debug)]
pub struct KeyEvent {
    pub key: Key,
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
}

pub struct Keyboard {
    shift: bool,
    ctrl: bool,
    alt: bool,
    caps: bool,
    extended: bool,
}

const PLAIN: &[u8; 58] = b"\0\x1b1234567890-=\x08\tqwertyuiop[]\n\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
const SHIFT: &[u8; 58] = b"\0\x1b!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";

impl Keyboard {
    pub const fn new() -> Self {
        Self { shift: false, ctrl: false, alt: false, caps: false, extended: false }
    }

    /// Feed one scancode; returns a key event on presses.
    pub fn feed(&mut self, sc: u8) -> Option<KeyEvent> {
        if sc == 0xE0 {
            self.extended = true;
            return None;
        }
        let ext = core::mem::replace(&mut self.extended, false);
        let release = sc & 0x80 != 0;
        let code = sc & 0x7F;
        match (ext, code) {
            (false, 0x2A) | (false, 0x36) => {
                self.shift = !release;
                return None;
            }
            (_, 0x1D) => {
                self.ctrl = !release;
                return None;
            }
            (_, 0x38) => {
                self.alt = !release;
                return None;
            }
            _ => {}
        }
        if release {
            return None;
        }
        let key = if ext {
            match code {
                0x48 => Key::Up,
                0x50 => Key::Down,
                0x4B => Key::Left,
                0x4D => Key::Right,
                0x47 => Key::Home,
                0x4F => Key::End,
                0x53 => Key::Delete,
                0x49 => Key::PageUp,
                0x51 => Key::PageDown,
                0x1C => Key::Enter,
                0x5B | 0x5C => Key::Super,
                _ => return None,
            }
        } else {
            match code {
                0x01 => Key::Esc,
                0x0E => Key::Backspace,
                0x0F => Key::Tab,
                0x1C => Key::Enter,
                0x3A => {
                    self.caps = !self.caps;
                    return None;
                }
                0x3B..=0x44 => Key::F(code - 0x3A),
                0x57 => Key::F(11),
                0x58 => Key::F(12),
                c if (c as usize) < PLAIN.len() => {
                    let table = if self.shift { SHIFT } else { PLAIN };
                    let mut b = table[c as usize];
                    if b == 0 || b < 0x20 {
                        return None;
                    }
                    if self.caps && b.is_ascii_alphabetic() {
                        b ^= 0x20;
                    }
                    Key::Char(b as char)
                }
                _ => return None,
            }
        };
        Some(KeyEvent { key, ctrl: self.ctrl, alt: self.alt, shift: self.shift })
    }
}
