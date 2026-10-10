//! `index::decode` reads a zstd-framed, sha256-tailed artifact fetched
//! from a repo -- attacker-reachable bytes through a decompressor, which
//! is the shape fuzzing exists for. The crate's exhaustive single-bit
//! -flip test covers corruption of a *valid* index; this covers input
//! that was never valid to begin with: truncated frames, a length that
//! disagrees with the body, a bomb declaring far more than it carries.
//!
//! `decode` returns `Option`, so the only bug it can have here is a
//! panic, an unbounded allocation, or a hang. It must do none of them
//! for any input.

#[test]
fn decode_index() {
    bolero::check!().for_each(|input: &[u8]| {
        let _ = pkg_format::index::decode(input);
    });
}

/// `decode` rejects any input whose last 32 bytes are not the sha256 of the
/// rest, so mutated bytes fed raw almost never get past the digest. This
/// target appends the right digest so they reach the frame, the inflate cap
/// and the reader.
#[test]
fn decode_index_framed() {
    use sha2::{Digest, Sha256};
    bolero::check!().for_each(|input: &[u8]| {
        let mut bytes = input.to_vec();
        bytes.extend_from_slice(&Sha256::digest(input));
        let _ = pkg_format::index::decode(&bytes);
    });
}
