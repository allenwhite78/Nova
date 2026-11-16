use std::{env, fs, path::Path};

fn main() {
    let dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-arg=-T{dir}/linker.ld");
    println!("cargo:rustc-link-arg=-no-pie");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=assets");

    // The one key NOVA trusts to sign cells. Only the public half is ever read here.
    let key = env::var("NOVA_TRUST_KEY").unwrap_or_else(|_| format!("{dir}/../build/keys/cell-signing.pub"));
    println!("cargo:rerun-if-env-changed=NOVA_TRUST_KEY");
    println!("cargo:rerun-if-changed={key}");
    let bytes = fs::read(&key)
        .unwrap_or_else(|_| panic!("trusted cell-signing public key not found at {key}; run `make keys`"));
    assert!(bytes.len() == 32, "{key} is not a 32-byte Ed25519 public key");
    let out = env::var("OUT_DIR").unwrap();
    fs::write(Path::new(&out).join("trusted_key.bin"), bytes).unwrap();
}
