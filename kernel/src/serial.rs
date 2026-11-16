//! 16550 UART driver. COM1 carries the human-readable kernel log; COM2 is the
//! agent port, a structured control channel (see `agent.rs`).

use crate::arch::{inb, outb};

pub struct Uart {
    base: u16,
}

pub const COM1: Uart = Uart { base: 0x3F8 };
pub const COM2: Uart = Uart { base: 0x2F8 };

impl Uart {
    /// 115200 baud, 8N1, FIFOs on. Returns false if no UART answers the loopback test.
    pub fn init(&self) -> bool {
        let b = self.base;
        unsafe {
            outb(b + 1, 0x00); // no UART interrupts (we poll)
            outb(b + 3, 0x80); // DLAB on
            outb(b, 0x01); // divisor 1 -> 115200
            outb(b + 1, 0x00);
            outb(b + 3, 0x03); // 8N1
            outb(b + 2, 0xC7); // FIFO on, cleared, 14-byte threshold
            outb(b + 4, 0x1E); // loopback
            outb(b, 0xAE);
            if inb(b) != 0xAE {
                return false;
            }
            outb(b + 4, 0x0F); // normal operation
        }
        true
    }

    /// Raise an interrupt when a byte arrives, so the CPU can sleep instead of polling.
    pub fn enable_rx_interrupt(&self) {
        unsafe { outb(self.base + 1, 0x01) };
    }

    pub fn write_byte(&self, byte: u8) {
        unsafe {
            let mut spins = 0u32;
            while inb(self.base + 5) & 0x20 == 0 {
                spins += 1;
                if spins > 1_000_000 {
                    return; // never hang the kernel on a missing console
                }
            }
            outb(self.base, byte);
        }
    }

    pub fn has_data(&self) -> bool {
        unsafe { inb(self.base + 5) & 1 != 0 }
    }

    pub fn read_byte(&self) -> Option<u8> {
        unsafe {
            if inb(self.base + 5) & 1 != 0 {
                Some(inb(self.base))
            } else {
                None
            }
        }
    }

    pub fn write_str(&self, s: &str) {
        for b in s.bytes() {
            if b == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(b);
        }
    }
}

impl core::fmt::Write for Uart {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        Uart::write_str(self, s);
        Ok(())
    }
}
