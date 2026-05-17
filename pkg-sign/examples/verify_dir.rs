//! Verify every `<n>-<v>-<r>.<arch>.manifest` + matching `.tar.zst`
//! pair in a directory. Reports signature mismatches, payload-sha
//! mismatches, missing payloads, duplicate identity tuples, and
//! a final tally.
//!
//! Usage: cargo run --example verify_dir -p pkg-sign -- <dir> <pubkey.pem>
//!
//! The pubkey is the signer's PEM-encoded Ed25519 SubjectPublicKeyInfo
//! (`-----BEGIN PUBLIC KEY-----` ...). The last 32 bytes of the DER
//! encoding are the raw key; that's how the example pulls it out
//! without a full ASN.1 parser.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;

use pkg_sign::{PublicKey, Signature};
use sha2::{Digest, Sha256};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let dir = args.next().expect("usage: verify_dir <dir> <pubkey.pem>");
    let pubkey_path = args.next().expect("usage: verify_dir <dir> <pubkey.pem>");

    let pubkey = read_pubkey(Path::new(&pubkey_path));

    let dir = Path::new(&dir);
    let mut manifests: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let e = e.ok()?;
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("manifest") {
                Some(p)
            } else {
                None
            }
        })
        .collect();
    manifests.sort();

    let n_total = manifests.len();
    let mut sig_failures: Vec<String> = Vec::new();
    let mut payload_missing: Vec<String> = Vec::new();
    let mut payload_sha_mismatches: Vec<String> = Vec::new();
    let mut payload_size_mismatches: Vec<String> = Vec::new();
    let mut pubkey_mismatches: Vec<String> = Vec::new();
    let mut seen_tuples: BTreeSet<(String, String, String, u32, String)> = BTreeSet::new();
    let mut duplicates: Vec<String> = Vec::new();

    for path in &manifests {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                sig_failures.push(format!("{name}: read failed: {e}"));
                continue;
            }
        };
        let manifest = match pkg_format::parse(&bytes) {
            Ok(m) => m,
            Err(e) => {
                sig_failures.push(format!("{name}: parse failed: {e}"));
                continue;
            }
        };

        // Cross-check the manifest's embedded pubkey matches the
        // signer pubkey we were handed.
        let manifest_pk_hex = &manifest.signature.public_key;
        let expected_pk_hex = hex::encode(pubkey.as_bytes());
        if manifest_pk_hex != &expected_pk_hex {
            pubkey_mismatches.push(format!(
                "{name}: manifest signer {manifest_pk_hex} != supplied {expected_pk_hex}"
            ));
            continue;
        }

        // Identity tuple uniqueness.
        let key = (
            manifest.package.name.clone(),
            manifest.package.subpkg.clone(),
            manifest.package.version.clone(),
            manifest.package.release,
            manifest.package.arch.clone(),
        );
        if !seen_tuples.insert(key) {
            duplicates.push(format!(
                "{name}: duplicate identity ({}, {}, {}, {}, {})",
                manifest.package.name,
                manifest.package.subpkg,
                manifest.package.version,
                manifest.package.release,
                manifest.package.arch,
            ));
        }

        // Signature verify.
        let sig = match Signature::from_hex(&manifest.signature.value) {
            Ok(s) => s,
            Err(e) => {
                sig_failures.push(format!("{name}: bad sig hex: {e}"));
                continue;
            }
        };
        if let Err(e) = pkg_sign::verify(&pubkey, &manifest, &sig) {
            sig_failures.push(format!("{name}: signature verify failed: {e}"));
            continue;
        }

        // Payload sha + size check.
        let stem = path.file_stem().unwrap().to_string_lossy().to_string();
        let payload_path = path.with_file_name(format!("{stem}.tar.zst"));
        let payload_bytes = match std::fs::read(&payload_path) {
            Ok(b) => b,
            Err(_) => {
                payload_missing.push(name);
                continue;
            }
        };
        let mut h = Sha256::new();
        h.update(&payload_bytes);
        let actual_sha = hex::encode(h.finalize());
        if actual_sha != manifest.payload.sha256 {
            payload_sha_mismatches.push(format!(
                "{name}: payload sha {actual_sha} != manifest {}",
                manifest.payload.sha256
            ));
        }
        if payload_bytes.len() as u64 != manifest.payload.size {
            payload_size_mismatches.push(format!(
                "{name}: payload size {} != manifest {}",
                payload_bytes.len(),
                manifest.payload.size,
            ));
        }
    }

    let mut bad = 0;
    print_section("signature verify failures", &sig_failures, &mut bad);
    print_section("pubkey-in-manifest mismatches", &pubkey_mismatches, &mut bad);
    print_section("payload missing", &payload_missing, &mut bad);
    print_section("payload sha mismatches", &payload_sha_mismatches, &mut bad);
    print_section("payload size mismatches", &payload_size_mismatches, &mut bad);
    print_section("duplicate identity tuples", &duplicates, &mut bad);

    println!("\n=== summary ===");
    println!("manifests scanned:    {n_total}");
    println!("signature failures:   {}", sig_failures.len());
    println!("pubkey mismatches:    {}", pubkey_mismatches.len());
    println!("payload missing:      {}", payload_missing.len());
    println!("payload sha drift:    {}", payload_sha_mismatches.len());
    println!("payload size drift:   {}", payload_size_mismatches.len());
    println!("duplicate tuples:     {}", duplicates.len());

    if bad == 0 {
        println!("\nresult: OK ({n_total} manifests, all clean)");
        ExitCode::SUCCESS
    } else {
        println!("\nresult: FAILED ({bad} issues across {n_total} manifests)");
        ExitCode::FAILURE
    }
}

fn print_section(title: &str, items: &[String], bad: &mut usize) {
    if items.is_empty() {
        return;
    }
    *bad += items.len();
    println!("\n=== {title} ({}) ===", items.len());
    for s in items.iter().take(10) {
        println!("  {s}");
    }
    if items.len() > 10 {
        println!("  ... ({} more not shown)", items.len() - 10);
    }
}

/// Pull the raw 32-byte Ed25519 public key out of a PEM
/// SubjectPublicKeyInfo. Same trick as the dispatcher's
/// auth-key extraction: Ed25519's DER prefix is fixed by RFC 8410
/// at 12 bytes, so the last 32 bytes of the DER encoding are the
/// raw key.
fn read_pubkey(path: &Path) -> PublicKey {
    let pem = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
    // Strip header/footer/whitespace.
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    let der = base64_decode(&body);
    assert!(der.len() >= 32, "DER too short for Ed25519 SPKI");
    let raw = &der[der.len() - 32..];
    let mut arr = [0u8; 32];
    arr.copy_from_slice(raw);
    pkg_sign::decode_pubkey(&hex::encode(arr)).expect("decode pubkey")
}

/// Minimal base64 decode (no base64 crate dep). Handles standard
/// alphabet + `=` padding. Sufficient for PEM bodies.
fn base64_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0;
    for c in s.chars() {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            '=' => break,
            _ => continue,
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    out
}
