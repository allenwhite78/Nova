//! An ordinary Rust program using the standard library. Nothing in it knows about NOVA:
//! it is compiled for WASI and runs on NOVA's WebAssembly runtime as-is.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;

trait Shape {
    fn area(&self) -> f64;
    fn name(&self) -> String;
}
struct Circle(f64);
struct Rect(f64, f64);
impl Shape for Circle {
    fn area(&self) -> f64 {
        std::f64::consts::PI * self.0 * self.0
    }
    fn name(&self) -> String {
        format!("circle r={}", self.0)
    }
}
impl Shape for Rect {
    fn area(&self) -> f64 {
        self.0 * self.1
    }
    fn name(&self) -> String {
        format!("rect {}x{}", self.0, self.1)
    }
}

fn main() {
    println!("Hello from Rust std on NOVA (WebAssembly + WASI)");
    let args: Vec<String> = std::env::args().collect();
    println!("argv: {:?}", args);

    // Collections: a sieve, a HashMap, a BTreeMap, a HashSet.
    let n = 20_000;
    let mut sieve = vec![true; n + 1];
    sieve[0] = false;
    sieve[1] = false;
    let mut i = 2;
    while i * i <= n {
        if sieve[i] {
            let mut j = i * i;
            while j <= n {
                sieve[j] = false;
                j += i;
            }
        }
        i += 1;
    }
    let primes: Vec<usize> = (0..=n).filter(|&k| sieve[k]).collect();
    println!("primes below {}: {} (largest {:?})", n, primes.len(), &primes[primes.len() - 3..]);

    let text = "it was the best of times it was the worst of times it was the age of wisdom \
                it was the age of foolishness it was the epoch of belief";
    let mut freq: HashMap<&str, usize> = HashMap::new();
    for w in text.split_whitespace() {
        *freq.entry(w).or_default() += 1;
    }
    let mut top: Vec<(&str, usize)> = freq.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    println!("top words: {:?}", &top[..5]);

    let mut by_len: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
    let unique: HashSet<&str> = text.split_whitespace().collect();
    let mut unique: Vec<&str> = unique.into_iter().collect();
    unique.sort();
    for w in unique {
        by_len.entry(w.len()).or_default().push(w);
    }
    println!("words by length: {:?}", by_len);

    // Floating point and the maths library.
    let shapes: Vec<Box<dyn Shape>> = vec![Box::new(Circle(1.5)), Box::new(Rect(2.0, 3.25)), Box::new(Circle(0.1))];
    for s in &shapes {
        println!("{:>14}: area {:.6}", s.name(), s.area());
    }
    let x = 0.75f64;
    println!(
        "sqrt(2) = {:.12}, sin(0.75) = {:.12}, exp(1) = {:.12}, ln(10) = {:.12}, atan2 = {:.12}",
        2f64.sqrt(),
        x.sin(),
        1f64.exp(),
        10f64.ln(),
        (1.0f64).atan2(-1.0)
    );

    // Big integers, iterators, closures, strings.
    let fib = (0..150).fold((0u128, 1u128), |(a, b), _| (b, a.wrapping_add(b))).0;
    println!("fib(150) mod 2^128 = {}", fib);
    let collatz = (1..3000u64)
        .map(|s| {
            let (mut k, mut steps) = (s, 0);
            while k != 1 {
                k = if k % 2 == 0 { k / 2 } else { 3 * k + 1 };
                steps += 1;
            }
            (steps, s)
        })
        .max()
        .unwrap();
    println!("longest Collatz chain below 3000: {} steps from {}", collatz.0, collatz.1);
    let greeting = "NOVA läuft — 新しい OS ✓";
    let reversed: String = greeting.chars().rev().collect();
    println!("unicode: {} | upper: {} | reversed: {} | {} chars, {} bytes",
        greeting, greeting.to_uppercase(), reversed, greeting.chars().count(), greeting.len());

    let mut report = String::new();
    for (i, w) in ["alpha", "beta", "gamma"].iter().enumerate() {
        let _ = write!(report, "{}{}={}", if i > 0 { ", " } else { "" }, w, w.len());
    }
    println!("formatted: [{}]", report);

    // A panic that is caught would need unwinding; with panic=abort we just finish.
    let result: Result<u32, String> = "12345".parse::<u32>().map_err(|e| e.to_string());
    let bad: Result<u32, String> = "12x45".parse::<u32>().map_err(|e| e.to_string());
    println!("parse: {:?} and {:?}", result, bad);
    println!("done.");
}
