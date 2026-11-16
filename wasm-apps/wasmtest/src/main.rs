//! NOVA WebAssembly runtime probe.
//!   no argument: print the results of edge-case integer, float and memory operations.
//!                The output must match wasmtime byte for byte (differential test).
//!   1..=9:       misbehave in one specific way; NOVA must contain it.

use std::hint::black_box as bb;

#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn random_get(buf: *mut u8, len: usize) -> u16;
}
#[link(wasm_import_module = "nova")]
extern "C" {
    fn ui(ptr: *const u8, len: usize) -> i32;
}

fn f64s(x: f64) -> String {
    if x.is_nan() { "nan".into() } else { format!("{:?}/{:016x}", x, x.to_bits()) }
}
fn f32s(x: f32) -> String {
    if x.is_nan() { "nan".into() } else { format!("{:?}/{:08x}", x, x.to_bits()) }
}

fn conformance() {
    let i32s = [0i32, 1, -1, 7, -7, i32::MIN, i32::MAX, 0x1234_5678, -0x1234_5678];
    let mut h: u64 = 0xcbf29ce484222325;
    let mut mix = |v: u64| {
        h ^= v;
        h = h.wrapping_mul(0x100000001b3);
    };
    for &a in &i32s {
        for &b in &i32s {
            let (a, b) = (bb(a), bb(b));
            mix(a.wrapping_add(b) as u64);
            mix(a.wrapping_mul(b) as u64);
            mix(a.checked_div(b).map(|v| v as u64).unwrap_or(1 << 40));
            mix(a.checked_rem(b).map(|v| v as u64).unwrap_or(1 << 41));
            mix((a as u32).checked_div(b as u32).map(|v| v as u64).unwrap_or(1 << 42));
            mix(a.wrapping_shl(b as u32) as u64);
            mix(a.wrapping_shr(b as u32) as u64);
            mix((a as u32).wrapping_shr(b as u32) as u64);
            mix((a as u32).rotate_left(b as u32) as u64);
            mix((a < b) as u64 | ((a as u32) < (b as u32)) as u64 * 2);
        }
        mix(bb(a).leading_zeros() as u64);
        mix(bb(a).trailing_zeros() as u64);
        mix(bb(a).count_ones() as u64);
        mix(bb(a) as i8 as i32 as u64);
        mix(bb(a) as i16 as i64 as u64);
    }
    println!("i32 ops hash: {:016x}", h);

    let i64s = [0i64, 1, -1, 13, i64::MIN, i64::MAX, 0x0123_4567_89ab_cdef, -0x0123_4567_89ab_cdef];
    let mut h2: u64 = 0;
    for &a in &i64s {
        for &b in &i64s {
            let (a, b) = (bb(a), bb(b));
            h2 = h2.rotate_left(5) ^ a.wrapping_mul(b) as u64;
            h2 = h2.rotate_left(5) ^ a.checked_div(b).unwrap_or(77) as u64;
            h2 = h2.rotate_left(5) ^ a.checked_rem(b).unwrap_or(78) as u64;
            h2 = h2.rotate_left(5) ^ (a as u64).checked_rem(b as u64).unwrap_or(79);
            h2 = h2.rotate_left(5) ^ a.rotate_right(b as u32) as u64;
            h2 = h2.rotate_left(5) ^ (a >> (b & 63)) as u64;
        }
    }
    let big = bb(0xffff_ffff_ffff_ffff_ffff_ffff_ffffu128) * bb(0x1234_5678_9abc_def0u128);
    println!("i64 ops hash: {:016x}; u128 product: {:x}", h2, big);

    let f64s_in = [0.0f64, -0.0, 0.5, -0.5, 1.5, 2.5, -2.5, 3.7, -3.7, 1e300, -1e-300,
        4503599627370497.0, f64::INFINITY, f64::NEG_INFINITY, f64::NAN, 2147483647.9, -2147483648.9, 1.8446744073709552e19];
    for &x in &f64s_in {
        let x = bb(x);
        println!(
            "f64 {}: floor {} ceil {} trunc {} nearest {} sqrt {} abs {} neg {} as_i32 {} as_u32 {} as_i64 {} as_u64 {} as_f32 {}",
            f64s(x), f64s(x.floor()), f64s(x.ceil()), f64s(x.trunc()), f64s(x.round_ties_even()),
            f64s(x.sqrt()), f64s(x.abs()), f64s(-x), x as i32, x as u32, x as i64, x as u64, f32s(x as f32)
        );
    }
    let f32s_in = [0.0f32, -0.0, 0.5, -1.5, 2.5, 16777217.0, 1e30, -3.3, f32::MIN_POSITIVE, f32::NAN];
    for &x in &f32s_in {
        let x = bb(x);
        println!(
            "f32 {}: floor {} ceil {} trunc {} nearest {} sqrt {} as_i32 {} as_u64 {} as_f64 {}",
            f32s(x), f32s(x.floor()), f32s(x.ceil()), f32s(x.trunc()), f32s(x.round_ties_even()),
            f32s(x.sqrt()), x as i32, x as u64, f64s(x as f64)
        );
    }
    let pairs = [(0.0f64, -0.0f64), (-0.0, 0.0), (1.0, f64::NAN), (-5.0, 3.0), (f64::INFINITY, 1.0)];
    for &(a, b) in &pairs {
        let (a, b) = (bb(a), bb(b));
        println!("minmax({}, {}): {} {} copysign {} div {}", f64s(a), f64s(b), f64s(a.min(b)), f64s(a.max(b)),
            f64s(a.copysign(b)), f64s(a / b));
    }
    for &v in &[u64::MAX, 9007199254740993u64, 1 << 63, 12345] {
        let v = bb(v);
        println!("int->float {}: f64 {} f32 {} i64->f64 {}", v, f64s(v as f64), f32s(v as f32), f64s(v as i64 as f64));
    }

    // Memory: overlapping copies, fills, and growing the heap.
    let mut buf: Vec<u8> = (0..=255).collect();
    buf.copy_within(10..200, 20);
    buf.copy_within(50..150, 40);
    buf[100..130].fill(0xAB);
    let sum: u64 = buf.iter().enumerate().map(|(i, &b)| (i as u64 + 1) * b as u64).sum();
    println!("memory copy/fill checksum: {}", sum);
    let mut big: Vec<u64> = Vec::new();
    for i in 0..40_000u64 {
        big.push(i.wrapping_mul(2654435761));
    }
    big.sort_unstable();
    println!("grew to {} KiB; median {}", big.capacity() * 8 / 1024, big[big.len() / 2]);
    println!("conformance done");
}

/// A compute workload: integer sieve, float iteration, sorting and hashing. The checksum
/// must be the same under every engine.
fn bench() {
    let n = 100_000usize;
    let mut sieve = vec![true; n];
    let mut primes = 0u64;
    for i in 2..n {
        if sieve[i] {
            primes += i as u64;
            let mut j = i * i;
            while j < n {
                sieve[j] = false;
                j += i;
            }
        }
    }
    let mut inside = 0u32;
    for y in 0..20 {
        for x in 0..80 {
            let (cr, ci) = (-2.0 + x as f64 * 0.0375, -1.0 + y as f64 * 0.05);
            let (mut zr, mut zi, mut k) = (0.0f64, 0.0f64, 0);
            while k < 50 && zr * zr + zi * zi < 4.0 {
                let t = zr * zr - zi * zi + cr;
                zi = 2.0 * zr * zi + ci;
                zr = t;
                k += 1;
            }
            if k == 50 {
                inside += 1;
            }
        }
    }
    let mut v: Vec<u32> = (0..12_000u32).map(|i| i.wrapping_mul(2_654_435_761) >> 7).collect();
    v.sort_unstable();
    let mut h = 0xcbf29ce484222325u64;
    for x in &v {
        h = (h ^ *x as u64).wrapping_mul(0x100000001b3);
    }
    println!("bench: primes {} mandelbrot {} hash {:016x}", primes, inside, h);
}

#[inline(never)]
#[allow(unconditional_recursion)]
fn recurse(n: u64, pad: &mut [u8; 64]) -> u64 {
    pad[(n % 64) as usize] = n as u8;
    let mut p = *pad;
    recurse(bb(n + 1), &mut p) + p[3] as u64
}

fn main() {
    let mode: u32 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    match mode {
        0 => conformance(),
        1 => {
            println!("spinning forever");
            let mut x = 0u64;
            loop {
                x = bb(x.wrapping_add(1));
            }
        }
        2 => {
            println!("reading far outside linear memory");
            let p = bb(0xFFFF_FFF0usize) as *const u64;
            println!("{}", unsafe { p.read_volatile() });
        }
        3 => {
            println!("recursing without end");
            let mut pad = [0u8; 64];
            println!("{}", recurse(0, &mut pad));
        }
        4 => {
            println!("allocating without end");
            let mut hog: Vec<Vec<u8>> = Vec::new();
            loop {
                hog.push(vec![1u8; 1 << 20]);
                if hog.len() % 4 == 0 {
                    println!("holding {} MiB", hog.len());
                }
            }
        }
        5 => {
            let mut b = [0u8; 16];
            let e = unsafe { random_get(b.as_mut_ptr(), b.len()) };
            println!("random_get without the random capability: errno {}", e);
            let r = unsafe { ui(b"title pwned".as_ptr(), 11) };
            println!("nova.ui without the window capability: {}", r);
            std::process::exit(if e == 76 && r == -1 { 0 } else { 1 });
        }
        6 => {
            println!("dividing by zero");
            println!("{}", bb(1i32) / bb(0i32));
        }
        7 => {
            println!("calling through a corrupted function pointer");
            let f: fn() -> u32 = unsafe { std::mem::transmute(bb(9999usize)) };
            println!("{}", f());
        }
        8 => {
            println!("writing over our own code? There is none in linear memory:");
            let p = bb(16usize) as *mut u64;
            unsafe { p.write_volatile(0xdead_beef) };
            println!("wrote data address 16; code lives outside linear memory, so nothing else changed");
        }
        10 => bench(),
        _ => {
            println!("exiting with code 42");
            std::process::exit(42);
        }
    }
}
