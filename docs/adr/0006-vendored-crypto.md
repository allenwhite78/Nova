# ADR-0006: One vetted, vendored crypto dependency

**Status:** accepted (iteration 1, security hardening)
**Amends:** the "kernel has no dependencies" rule in ADR-0001

## Context
Signed cells need Ed25519 and SHA-512. The agent port needs HMAC. The CSPRNG needs a hash. NOVA's rule is to own every line of its core, but "don't roll your own crypto" outranks it: a hand-written Ed25519 is exactly the kind of code that fails silently.

## Decision
- Allow **one** cryptographic crate: `ed25519-compact` 2.6.1, with `default-features = false`. It is pure Rust, `no_std`, and has **zero transitive dependencies**. It provides Ed25519 verification (kernel), signing (host tool) and SHA-512. *(Amended by ADR-0023: RustCrypto's `sha2` 0.10.8 is the second crate, for SHA-256 in git's object format, built `force-soft`.)*
- NOVA composes only standard constructions on top of it: HMAC (RFC 2104) and HMAC_DRBG (SP 800-90A). Each is verified against published test vectors at every boot.
- **Supply chain:** the crate is vendored in `vendor/crates/` and pinned by checksum in `Cargo.lock`. Normal builds run with `--locked --offline` against the vendored copy (`.cargo/vendored.toml`). The `-Zbuild-std` fallback still uses `--locked`.
- The host signing tool (`tools/novacell`) uses the *same* vendored crate, so signing and verification cannot drift apart.

## Consequences
- Ed25519 verification costs about 6 ms per signature under TCG emulation (well under 1 ms on hardware). Boot runs a 7-case tamper test; the 35-case test runs on demand.
- Any further dependency requires its own ADR, a vendored copy and a reason.
