//! hostile: a deliberately malicious NOVA app. Each mode (the start argument)
//! attempts one attack. The kernel must stop every one and keep running.
//! Its manifest grants only `log`.

#![no_std]
#![no_main]

use core::arch::asm;
use nova_app::*;

const KERNEL_TEXT: u64 = 0xffff_ffff_8000_0000;

#[no_mangle]
pub extern "C" fn _start(mode: u64) -> ! {
    unsafe {
        match mode {
            1 => {
                log("attack: read kernel memory");
                let v = core::ptr::read_volatile(KERNEL_TEXT as *const u64);
                exit(v)
            }
            2 => {
                log("attack: write kernel memory");
                core::ptr::write_volatile(KERNEL_TEXT as *mut u64, 0);
            }
            3 => {
                log("attack: disable interrupts (privileged instruction)");
                asm!("cli");
            }
            4 => {
                log("attack: overwrite own code (W^X)");
                core::ptr::write_volatile(_start as *const () as *mut u8, 0xC3);
            }
            5 => {
                log("attack: execute the stack (NX)");
                let code = [0xC3u8; 16];
                let f: extern "C" fn() = core::mem::transmute(code.as_ptr());
                f();
            }
            6 => {
                log("attack: never yield the CPU");
                loop {
                    core::hint::spin_loop();
                }
            }
            7 => {
                log("attack: make the kernel read kernel memory for me");
                let r = syscall3(SYS_LOG, KERNEL_TEXT, 64, 0);
                exit(if r == EFAULT { 7 } else { 70 })
            }
            8 => {
                log("attack: use a capability not in my manifest (notify)");
                let r = notify("pwned");
                exit(if r == EPERM { 8 } else { 80 })
            }
            9 => {
                log("attack: talk to hardware directly (I/O port)");
                let v: u8;
                asm!("in al, 0x60", out("al") v);
                exit(v as u64)
            }
            10 => {
                log("attack: read the descriptor table address (UMIP)");
                let mut gdtr = [0u8; 10];
                asm!("sgdt [{}]", in(reg) gdtr.as_mut_ptr());
                exit(gdtr[2] as u64)
            }
            11 => {
                log("attack: jump into the kernel");
                let f: extern "C" fn() = core::mem::transmute(KERNEL_TEXT + 0x1000);
                f();
            }
            12 => {
                log("attack: call a syscall that does not exist");
                let r = syscall3(9999, 0, 0, 0);
                exit(if r == ENOSYS { 12 } else { 120 })
            }
            13 => {
                log("attack: pass a huge buffer length to wrap the address space");
                let r = syscall3(SYS_LOG, 0x40_0000, u64::MAX - 0x1000, 0);
                exit(if r == EFAULT || r == EINVAL { 13 } else { 130 })
            }
            14 => {
                log("attack: read SIMD registers left behind by the previous app");
                let mut leak: u64 = 0;
                let mut v: u64;
                asm!("movq {}, xmm0", out(reg) v); leak |= v;
                asm!("movq {}, xmm1", out(reg) v); leak |= v;
                asm!("movq {}, xmm7", out(reg) v); leak |= v;
                asm!("movq {}, xmm15", out(reg) v); leak |= v;
                exit(if leak == 0 { 14 } else { 140 })
            }
            15 => {
                log("setup: plant a secret in SIMD registers, then exit");
                let secret: u64 = 0x5EC2_E7C0_FFEE_D00D;
                asm!("movq xmm0, {0}", "movq xmm1, {0}", "movq xmm7, {0}", "movq xmm15, {0}", in(reg) secret);
                exit(15)
            }
            16 => {
                log("attack: open a window without the 'window' capability");
                let r = ui("title Fake window");
                exit(if r == EPERM { 16 } else { 160 })
            }
            17 => {
                log("attack: wait for events as a one-shot task");
                let mut ev = [0u8; 16];
                let r = syscall3(SYS_WAIT, ev.as_mut_ptr() as u64, 0, 0);
                exit(if r == EINVAL { 17 } else { 170 })
            }
            18 => {
                log("attack: exhaust memory");
                let mut total: usize = 0;
                loop {
                    let a = map(16 << 20);
                    if a < 0 {
                        // Refused at the quota, and everything granted was real, zeroed memory.
                        exit(if a == ENOMEM && total <= 64 << 20 { 18 } else { 180 })
                    }
                    let p = a as *mut u64;
                    if core::ptr::read_volatile(p) != 0 {
                        exit(181);
                    }
                    core::ptr::write_volatile(p, 1);
                    total += 16 << 20;
                }
            }
            19 => {
                log("attack: map memory over its own code, the kernel, and existing memory");
                let code = (_start as *const () as usize) & !4095;
                let a = map_at(code, 4096);
                let b = map_at(KERNEL_TEXT as usize, 4096);
                let c = map_at(GROW_REGION.0 - 4096, 8192); // straddles the region's start
                let d = map_at(GROW_REGION.0, 4096);
                let e = map_at(GROW_REGION.0, 4096); // the same page again
                let ok = a == EINVAL && b == EINVAL && c == EINVAL && d == GROW_REGION.0 as i64 && e == EINVAL;
                exit(if ok { 19 } else { 190 })
            }
            20 => {
                log("attack: unmap its own code and stack");
                let code = (_start as *const () as usize) & !4095;
                let sp: usize;
                asm!("mov {}, rsp", out(reg) sp);
                let a = unmap(code, 4096);
                let b = unmap(sp & !4095, 4096);
                // Still running here means our code and stack are intact.
                exit(if a == EINVAL && b == EINVAL { 20 } else { 200 })
            }
            21 => {
                log("attack: execute freshly mapped memory (NX)");
                let a = map(4096);
                if a < 0 {
                    exit(211);
                }
                core::ptr::write_volatile(a as *mut u8, 0xC3);
                let f: extern "C" fn() = core::mem::transmute(a as usize);
                f();
                exit(210)
            }
            22 => {
                log("attack: generate code (stage it in the code region, then seal it)");
                let a = map_at(CODE_REGION.0, 4096);
                let page = map(4096);
                core::ptr::write_volatile(page as *mut u8, 0xC3);
                let b = seal(page as usize, 4096);
                let c = seal(CODE_REGION.0, 4096);
                // Native apps may never create executable memory.
                exit(if a == EPERM && b == EPERM && c == EPERM { 22 } else { 220 })
            }
            23 => {
                log("attack: hand back forged output (emit) without the capability");
                let r = syscall3(10, b"OK\nFake\nwindow\nw\n".as_ptr() as u64, 18, 0);
                exit(if r == EPERM { 23 } else { 230 })
            }
            25 => {
                log("attack: map a device's registers without the 'device' capability");
                let r = syscall3(13, 0, 0, 0);
                exit(if r == EPERM { 25 } else { 250 })
            }
            28 => {
                log("attack: play sound without the 'sound' capability");
                let buf = [0u8; 64];
                let r = syscall3(17, buf.as_ptr() as u64, 64, 0);
                exit(if r == EPERM { 28 } else { 251 })
            }
            27 => {
                log("attack: colour kernel memory and the program's own code with a protection key");
                let k = syscall3(16, 0xFFFF_8000_0000_0000, 4096, 1);
                let c = syscall3(16, 0x40_0000, 4096, 1);
                // EINVAL: refused; ENOSYS (-38): no protection keys on this CPU (also safe).
                exit(if (k == -22 || k == -38) && (c == -22 || c == -38) { 27 } else { 251 })
            }
            26 => {
                log("attack: wait on a device's interrupts without the 'device' capability");
                let r = syscall3(15, 0, 1000, 0);
                exit(if r == EPERM { 26 } else { 251 })
            }
            24 => {
                log("attack: read a disk without the 'volume' capability");
                let mut buf = [0u8; 512];
                let r = syscall3(12, 0, buf.as_mut_ptr() as u64, 512);
                exit(if r == EPERM { 24 } else { 240 })
            }
            _ => {}
        }
    }
    exit(255)
}
