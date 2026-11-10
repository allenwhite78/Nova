//! PS/2 keyboard, scancode set 1. Enough for Milestone 1: key names and a shift state.

pub struct Keyboard {
    shift: bool,
    extended: bool,
}

#[derive(Clone, Copy)]
pub enum Key {
    Char(char),
    Named(&'static str),
}

const PLAIN: &[u8; 58] = b"\0\x1b1234567890-=\x08\tqwertyuiop[]\n\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
const SHIFT: &[u8; 58] = b"\0\x1b!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";

impl Keyboard {
    pub const fn new() -> Self {
        Self { shift: false, extended: false }
    }

    /// Feed one scancode; returns a key on press events.
    pub fn feed(&mut self, sc: u8) -> Option<Key> {
        if sc == 0xE0 {
            self.extended = true;
            return None;
        }
        let ext = core::mem::replace(&mut self.extended, false);
        let release = sc & 0x80 != 0;
        let code = sc & 0x7F;
        if code == 0x2A || code == 0x36 {
            self.shift = !release;
            return None;
        }
        if release {
            return None;
        }
        if ext {
            return Some(Key::Named(match code {
                0x48 => "Up",
                0x50 => "Down",
                0x4B => "Left",
                0x4D => "Right",
                0x1C => "Enter",
                0x1D => "Ctrl",
                0x38 => "AltGr",
                0x5B | 0x5C => "Super",
                _ => return None,
            }));
        }
        Some(match code {
            0x01 => Key::Named("Esc"),
            0x0E => Key::Named("Backspace"),
            0x0F => Key::Named("Tab"),
            0x1C => Key::Named("Enter"),
            0x1D => Key::Named("Ctrl"),
            0x38 => Key::Named("Alt"),
            0x39 => Key::Named("Space"),
            0x3A => Key::Named("CapsLock"),
            0x3B..=0x44 => Key::Named(["F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10"][(code - 0x3B) as usize]),
            c if (c as usize) < PLAIN.len() => {
                let table = if self.shift { SHIFT } else { PLAIN };
                let b = table[c as usize];
                if b == 0 {
                    return None;
                }
                Key::Char(b as char)
            }
            _ => return None,
        })
    }
}
