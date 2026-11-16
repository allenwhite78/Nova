//! Fifteen: slide the tiles into order. A windowed NOVA app shipped as a WebAssembly
//! module. Like native NOVA apps it never draws: it describes its window, NOVA renders it,
//! and NOVA tells it which button was pressed.

#![no_std]

use core::fmt::Write;

#[link(wasm_import_module = "nova")]
extern "C" {
    fn ui(ptr: *const u8, len: usize) -> i32;
    fn wait(event: *mut u32) -> i32;
    fn random(ptr: *mut u8, len: usize) -> i32;
    fn exit(code: i32) -> !;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { exit(101) }
}

const EV_BUTTON: u32 = 2;
const EV_KEY: u32 = 3;
const KEY_UP: u32 = 0x1_0004;
const KEY_DOWN: u32 = 0x1_0005;
const KEY_LEFT: u32 = 0x1_0006;
const KEY_RIGHT: u32 = 0x1_0007;
const NEW_GAME: u32 = 100;

struct Text {
    b: [u8; 2048],
    n: usize,
}
impl Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &c in s.as_bytes() {
            if self.n < self.b.len() {
                self.b[self.n] = c;
                self.n += 1;
            }
        }
        Ok(())
    }
}

struct Game {
    tiles: [u8; 16], // 0 is the gap
    moves: u32,
    best: u32,
    seed: u64,
}

impl Game {
    fn gap(&self) -> usize {
        self.tiles.iter().position(|&t| t == 0).unwrap_or(15)
    }
    fn solved(&self) -> bool {
        (0..15).all(|i| self.tiles[i] as usize == i + 1)
    }
    /// Slide the tile at `pos` into the gap, if they are neighbours.
    fn slide(&mut self, pos: usize) -> bool {
        let g = self.gap();
        let (gr, gc, r, c) = (g / 4, g % 4, pos / 4, pos % 4);
        if (gr == r && gc.abs_diff(c) == 1) || (gc == c && gr.abs_diff(r) == 1) {
            self.tiles.swap(g, pos);
            true
        } else {
            false
        }
    }
    fn rand(&mut self) -> u64 {
        // xorshift, seeded from NOVA's CSPRNG
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed
    }
    fn shuffle(&mut self) {
        self.tiles = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0];
        // Random legal moves from the solved position keep the puzzle solvable.
        let mut last = 99;
        let mut done = 0;
        while done < 160 || self.solved() {
            let g = self.gap();
            let cand = [g.wrapping_sub(4), g + 4, if g % 4 > 0 { g - 1 } else { 99 }, if g % 4 < 3 { g + 1 } else { 99 }];
            let pick = cand[(self.rand() % 4) as usize];
            if pick < 16 && pick != last && self.slide(pick) {
                last = g;
                done += 1;
            }
        }
        self.moves = 0;
    }
    fn render(&self) {
        let mut t = Text { b: [0; 2048], n: 0 };
        let _ = writeln!(t, "title Fifteen");
        let _ = writeln!(t, "display {} moves", self.moves);
        for r in 0..4 {
            let _ = writeln!(t, "row");
            for c in 0..4 {
                let i = r * 4 + c;
                let v = self.tiles[i];
                if v == 0 {
                    let _ = writeln!(t, "button {} ·", i + 1);
                } else if v as usize == i + 1 {
                    let _ = writeln!(t, "accent {} {}", i + 1, v);
                } else {
                    let _ = writeln!(t, "button {} {}", i + 1, v);
                }
            }
        }
        let _ = writeln!(t, "row");
        let _ = writeln!(t, "wide {} New game", NEW_GAME);
        let _ = if self.solved() && self.moves > 0 {
            if self.best == self.moves {
                writeln!(t, "status Solved in {} moves - a new best!", self.moves)
            } else {
                writeln!(t, "status Solved in {} moves (best {}).", self.moves, self.best)
            }
        } else {
            writeln!(t, "status Click a tile next to the gap, or use the arrow keys. WebAssembly app.")
        };
        unsafe { ui(t.b.as_ptr(), t.n) };
    }
}

#[no_mangle]
pub extern "C" fn _start() {
    let mut seed = [0u8; 8];
    let ok = unsafe { random(seed.as_mut_ptr(), 8) } == 8;
    let mut g = Game { tiles: [0; 16], moves: 0, best: 0, seed: if ok { u64::from_le_bytes(seed) | 1 } else { 0x9E37_79B9_7F4A_7C15 } };
    g.shuffle();
    loop {
        g.render();
        let mut ev = [0u32; 4];
        let kind = unsafe { wait(ev.as_mut_ptr()) } as u32;
        let was_solved = g.solved();
        let moved = match kind {
            EV_BUTTON if ev[1] == NEW_GAME => {
                g.shuffle();
                false
            }
            EV_BUTTON if (1..=16).contains(&ev[1]) && !was_solved => g.slide(ev[1] as usize - 1),
            EV_KEY if !was_solved => {
                let gap = g.gap();
                // The arrow says which way a tile moves into the gap.
                let from = match ev[2] {
                    KEY_UP if gap < 12 => gap + 4,
                    KEY_DOWN if gap >= 4 => gap - 4,
                    KEY_LEFT if gap % 4 < 3 => gap + 1,
                    KEY_RIGHT if gap % 4 > 0 => gap - 1,
                    _ => 99,
                };
                from < 16 && g.slide(from)
            }
            _ => false,
        };
        if moved {
            g.moves += 1;
            if g.solved() && (g.best == 0 || g.moves < g.best) {
                g.best = g.moves;
            }
        }
    }
}
