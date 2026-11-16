//! Cryptographic building blocks.
//!
//! Policy (ADR-0006): NOVA does not invent cryptography. Primitives come from a
//! vetted, vendored implementation (`ed25519-compact`: Ed25519 + SHA-512). This
//! module only *composes* them using standard constructions (HMAC, RFC 2104) and
//! checks every one against published test vectors at boot.

pub use ed25519_compact::sha512::Hash as Sha512;

pub const HMAC_LEN: usize = 64;
const BLOCK: usize = 128;

pub fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::hash(data)
}

/// HMAC-SHA-512 over the concatenation of `parts`.
pub fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; HMAC_LEN] {
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..64].copy_from_slice(&sha512(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha512::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let ih = inner.finalize();
    let mut outer = Sha512::new();
    outer.update(opad);
    outer.update(ih);
    outer.finalize()
}

/// Constant-time equality: run time does not depend on where the inputs differ.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    core::hint::black_box(d) == 0
}

pub fn hex(bytes: &[u8]) -> alloc::string::String {
    let mut s = alloc::string::String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 15) as u32, 16).unwrap());
    }
    s
}

pub fn unhex(s: &str, out: &mut [u8]) -> bool {
    let b = s.as_bytes();
    if b.len() != out.len() * 2 {
        return false;
    }
    for (i, o) in out.iter_mut().enumerate() {
        let hi = (b[2 * i] as char).to_digit(16);
        let lo = (b[2 * i + 1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => *o = (h * 16 + l) as u8,
            _ => return false,
        }
    }
    true
}

/// Known-answer tests: FIPS 180-4 ("abc") and RFC 4231 test cases 1 and 2.
pub fn self_test() -> Result<(), &'static str> {
    let abc = sha512(b"abc");
    let mut want = [0u8; 64];
    unhex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", &mut want);
    if !ct_eq(&abc, &want) {
        return Err("SHA-512 known answer");
    }
    let tc1 = hmac_sha512(&[0x0b; 20], &[b"Hi There"]);
    unhex("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854", &mut want);
    if !ct_eq(&tc1, &want) {
        return Err("HMAC-SHA-512 RFC 4231 #1");
    }
    let tc2 = hmac_sha512(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
    unhex("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737", &mut want);
    if !ct_eq(&tc2, &want) {
        return Err("HMAC-SHA-512 RFC 4231 #2");
    }
    if ct_eq(b"nova", b"novb") || !ct_eq(b"nova", b"nova") {
        return Err("constant-time compare");
    }
    Ok(())
}
