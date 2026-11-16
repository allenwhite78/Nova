//! hello: a well-behaved NOVA app. It runs in ring 3 with its own address space
//! and can only do what its signed manifest grants (log, clock, random, notify).

#![no_std]
#![no_main]

use core::fmt::Write;
use nova_app::*;

#[no_mangle]
pub extern "C" fn _start(_arg: u64) -> ! {
    log("Hello from user space: ring 3, own address space, capabilities from a signed manifest.");
    let t = uptime_us();
    let mut r = [0u8; 8];
    random(&mut r);
    let mut b: Buf<128> = Buf::new();
    let _ = write!(b, "uptime {} us, random {:02x}{:02x}{:02x}{:02x}", t, r[0], r[1], r[2], r[3]);
    log(b.as_str());
    notify("Hello from a NOVA app running in user space");
    exit(0)
}
