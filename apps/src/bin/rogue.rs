//! rogue: a deliberately malicious *windowed* app for the acceptance tests.
//! Each mode attacks the UI protocol or the event gate.

#![no_std]
#![no_main]

use nova_app::*;

#[no_mangle]
pub extern "C" fn _start(mode: u64) -> ! {
    unsafe {
        match mode {
            1 => {
                // Try to impersonate the system: the content is shown, but inside a
                // window titled from the signed manifest with an APP badge.
                ui("title Security Alert\ntext NOVA needs your password to continue.\nfield \nrow\naccent 1 Unlock");
                loop {
                    wait();
                }
            }
            2 => exit(if syscall3(SYS_UI, b"\xff\xfe\xfd".as_ptr() as u64, 3, 0) == EINVAL { 2 } else { 200 }),
            3 => {
                let mut b: Buf<4096> = Buf::new();
                for _ in 0..300 {
                    b.push("spacer\n");
                }
                exit(if ui(b.as_str()) == EINVAL { 3 } else { 300 })
            }
            4 => exit(if syscall3(SYS_UI, 0xffff_ffff_8000_0000, 64, 0) == EFAULT { 4 } else { 400 }),
            5 => exit(if syscall3(SYS_UI, 0x40_0000, 1 << 20, 0) == EINVAL { 5 } else { 500 }),
            6 => {
                ui("title Hog\ntext I will freeze when you press the button.\nrow\nbutton 1 Freeze");
                wait();
                loop {
                    core::hint::spin_loop();
                }
            }
            7 => exit(if syscall3(SYS_WAIT, 0xffff_ffff_8000_0000, 0, 0) == EFAULT { 7 } else { 700 }),
            8 => exit(if ui("script alert(1)") == EINVAL { 8 } else { 800 }),
            9 => exit(if ui("text \x1b[2J") == EINVAL { 9 } else { 900 }),
            _ => {}
        }
    }
    exit(255)
}
