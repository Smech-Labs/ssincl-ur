//! The deterministic crate ABI token -- our analogue of rustc's metadata hash.
//!
//! rustc's own strict-version-hash is an internal, path-and-host-sensitive
//! value we do not control. Instead the engine computes its own token over the
//! canonical, reproducible inputs and passes it to rustc as `-C metadata`, so
//! the token IS the crate's ABI identity (the value that rides in
//! `rustlib:<crate> (abi=<token>)`). Because the token folds in each
//! dependency's token, it is a Merkle hash: a leaf change ripples up to every
//! dependent, exactly the drift signal `rustlib:` needs.

use sha2::{Digest, Sha256};

/// Bumped whenever the token's inputs change meaning (2: build-dep tokens,
/// cargo's implicit `x/sub` feature, rustc's full cfg facts).
pub const TOKEN_FORMAT: &str = "2";

/// Compute a crate's ABI token from its canonical inputs. `dep_tokens` are the
/// already-computed tokens of the crate's direct dependencies, build-deps
/// tagged `build:<token>`; any order -- they are sorted here for determinism. Returns 16
/// lowercase hex chars, matching rustc's on-disk metadata-hash width.
pub fn compute_token(
    rustc_version: &str,
    name: &str,
    version: &str,
    source_checksum: Option<&str>,
    features: &[String],
    dep_tokens: &[String],
) -> String {
    let mut h = Sha256::new();
    // Length-prefixed, domain-separated framing so no two distinct input sets
    // can serialize to the same byte stream.
    field(&mut h, b"format", TOKEN_FORMAT.as_bytes());
    field(&mut h, b"rustc", rustc_version.as_bytes());
    // opt-level changes the SVH, so it must change the rlib filename too.
    field(&mut h, b"optlevel", crate::plan::OPT_LEVEL.as_bytes());
    field(&mut h, b"name", name.as_bytes());
    field(&mut h, b"version", version.as_bytes());
    field(&mut h, b"checksum", source_checksum.unwrap_or("").as_bytes());

    let mut feats: Vec<&String> = features.iter().collect();
    feats.sort();
    count(&mut h, b"features", feats.len());
    for f in feats {
        field(&mut h, b"feature", f.as_bytes());
    }

    let mut deps: Vec<&String> = dep_tokens.iter().collect();
    deps.sort();
    count(&mut h, b"deps", deps.len());
    for d in deps {
        field(&mut h, b"dep", d.as_bytes());
    }

    hex::encode(&h.finalize()[..8])
}

fn field(h: &mut Sha256, key: &[u8], val: &[u8]) {
    h.update((key.len() as u64).to_le_bytes());
    h.update(key);
    h.update((val.len() as u64).to_le_bytes());
    h.update(val);
}

fn count(h: &mut Sha256, key: &[u8], n: usize) {
    h.update((key.len() as u64).to_le_bytes());
    h.update(key);
    h.update((n as u64).to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_deterministic_and_16_hex() {
        let a = compute_token("1.90.0", "serde", "1.0.200", Some("cafe"), &[], &[]);
        let b = compute_token("1.90.0", "serde", "1.0.200", Some("cafe"), &[], &[]);
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn feature_order_does_not_change_the_token() {
        let x = compute_token("1.90.0", "s", "1", None, &["a".into(), "b".into()], &[]);
        let y = compute_token("1.90.0", "s", "1", None, &["b".into(), "a".into()], &[]);
        assert_eq!(x, y);
    }

    #[test]
    fn different_features_change_the_token() {
        let none = compute_token("1.90.0", "s", "1", None, &[], &[]);
        let derive = compute_token("1.90.0", "s", "1", None, &["derive".into()], &[]);
        assert_ne!(none, derive);
    }

    #[test]
    fn rustc_version_change_flips_the_token() {
        let old = compute_token("1.90.0", "s", "1", Some("c"), &[], &[]);
        let new = compute_token("1.91.0", "s", "1", Some("c"), &[], &[]);
        assert_ne!(old, new, "a rustc epoch must change every token");
    }

    #[test]
    fn dependency_token_ripples_up() {
        let with_dep_a = compute_token("1.90.0", "top", "1", None, &[], &["aaaa".into()]);
        let with_dep_b = compute_token("1.90.0", "top", "1", None, &[], &["bbbb".into()]);
        assert_ne!(with_dep_a, with_dep_b, "a dep-token change must ripple into the dependent");
    }

    #[test]
    fn framing_prevents_field_boundary_collisions() {
        // "ab"+"c" must not equal "a"+"bc" -- length prefixes separate them.
        let ab_c = compute_token("1.90.0", "ab", "c", None, &[], &[]);
        let a_bc = compute_token("1.90.0", "a", "bc", None, &[], &[]);
        assert_ne!(ab_c, a_bc);
    }

    #[test]
    fn token_format_is_part_of_the_token() {
        let seen = compute_token("1.90.0", "serde", "1.0.200", Some("cafe"), &[], &[]);
        let mut h = sha2::Sha256::new();
        field(&mut h, b"rustc", b"1.90.0");
        field(&mut h, b"optlevel", crate::plan::OPT_LEVEL.as_bytes());
        field(&mut h, b"name", b"serde");
        field(&mut h, b"version", b"1.0.200");
        field(&mut h, b"checksum", b"cafe");
        count(&mut h, b"features", 0);
        count(&mut h, b"deps", 0);
        assert_ne!(seen, hex::encode(&h.finalize()[..8]), "format 1 framing must not reproduce a format 2 token");
    }

    /// The optimization level is a codegen input, so it must be part of the
    /// ABI token: otherwise a rebuild at a different level reuses the same
    /// `lib<ident>-<token>.rlib` filename with different content and a
    /// different rustc SVH, and already-built consumers link a mismatch.
    #[test]
    fn opt_level_is_part_of_the_token() {
        let seen = compute_token("1.90.0", "serde", "1.0.200", Some("cafe"), &[], &[]);
        // Recomputed with the same policy: stable.
        assert_eq!(
            seen,
            compute_token("1.90.0", "serde", "1.0.200", Some("cafe"), &[], &[])
        );
        // And the policy really is folded in -- hashing without it differs.
        let mut h = sha2::Sha256::new();
        field(&mut h, b"format", TOKEN_FORMAT.as_bytes());
        field(&mut h, b"rustc", b"1.90.0");
        field(&mut h, b"name", b"serde");
        field(&mut h, b"version", b"1.0.200");
        field(&mut h, b"checksum", b"cafe");
        count(&mut h, b"features", 0);
        count(&mut h, b"deps", 0);
        let without_opt = hex::encode(&h.finalize()[..8]);
        assert_ne!(seen, without_opt, "opt-level must change the token");
    }
}
