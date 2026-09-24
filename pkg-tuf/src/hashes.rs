//! Shared hash helpers for chain meta-binding and target-blob verification.
//!
//! The set of supported algorithms is intentionally small: today only SHA-256.
//! New algorithms get added here, not duplicated across call sites.

use std::collections::BTreeMap;

use sha2::Digest;

use crate::Error;

fn compute(alg: &str, bytes: &[u8]) -> Result<String, Error> {
    match alg {
        "sha256" => {
            let h = sha2::Sha256::digest(bytes);
            Ok(hex::encode(h))
        }
        other => Err(Error::UnsupportedHashAlgorithm(other.to_string())),
    }
}

/// Constant-time byte equality. Lengths must match; differing lengths return
/// false without timing leak between matching-prefix-different-tail vs
/// matching-everything-but-last-byte cases.
fn eq_constant_time(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// The first algorithm in `expected` whose digest of `bytes` does not match.
pub(crate) fn first_mismatch<'a>(
    expected: &'a BTreeMap<String, String>,
    bytes: &[u8],
) -> Result<Option<&'a str>, Error> {
    for (alg, expected_hex) in expected {
        let actual_hex = compute(alg, bytes)?;
        if !eq_constant_time(actual_hex.as_bytes(), expected_hex.as_bytes()) {
            return Ok(Some(alg));
        }
    }
    Ok(None)
}
