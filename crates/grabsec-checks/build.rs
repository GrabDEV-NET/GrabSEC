//! Embeds the built-in rule files from `rules/` in obfuscated form.
//!
//! Signature rules stored as plain text inside the binary would make every
//! copy of GrabSEC match its own rules (and those of other scanners). The
//! bytes are XOR-masked here and unmasked once at runtime (`resources.rs`).
//! This is not protection against analysis, only against self-detection.

use std::env;
use std::fs;
use std::path::PathBuf;

/// Must match `resources::KEY`.
const KEY: &[u8] = b"GrabSEC/rules-mask/v1";

const FILES: &[(&str, &str)] = &[
    ("hashes.bin", "rules/hashes/builtin-test.txt"),
    ("yara.bin", "rules/yara/grabsec-default.yar"),
    ("ports.bin", "rules/ioc/suspicious_ports.txt"),
    ("artifacts.bin", "rules/ioc/linux_rootkit_artifacts.txt"),
];

fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    for (name, rel) in FILES {
        let src = root.join(rel);
        println!("cargo::rerun-if-changed={}", src.display());
        let data = fs::read(&src).unwrap_or_else(|e| panic!("cannot read {}: {e}", src.display()));
        let masked: Vec<u8> = data.iter().enumerate().map(|(i, b)| b ^ KEY[i % KEY.len()] ^ (i as u8)).collect();
        fs::write(out.join(name), masked).unwrap();
    }
}
