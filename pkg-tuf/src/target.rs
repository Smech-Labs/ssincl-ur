//! Target-blob verification: given a `TargetFile` entry from a verified
//! Targets metadata file and the actual bytes the client downloaded, confirm
//! the bytes match what Targets declared.
//!
//! This is the final hash check that closes the gap between TUF metadata and
//! the package payload. The Targets role tells the client "blob X has length
//! L and sha256 H"; verify_target checks both. Without this step, a chain
//! that verifies cleanly is still trustable only as far as the metadata --
//! the actual blob could be anything.
//!
//! Path keys (the `String` keys of `targets.targets`) are the consumer's
//! responsibility to look up; this primitive operates on the value once the
//! lookup has happened.

use crate::Error;
use crate::hashes;
use crate::role::TargetFile;

pub fn verify_target(target: &TargetFile, blob: &[u8]) -> Result<(), Error> {
    // Refuse to verify a target with no declared hashes: length alone is
    // not enough to defeat blob substitution, and verify_target is the
    // final boundary between TUF metadata and the actual payload bytes.
    // A producer who has a legitimate length-only use case must add it
    // as a separate primitive; this function's contract is hash-checked.
    if target.hashes.is_empty() {
        return Err(Error::TargetHashesEmpty);
    }
    if blob.len() as u64 != target.length {
        return Err(Error::TargetLengthMismatch {
            expected: target.length,
            got: blob.len() as u64,
        });
    }
    for (alg, expected_hex) in &target.hashes {
        let actual_hex = hashes::compute(alg, blob)?;
        if !hashes::eq_constant_time(actual_hex.as_bytes(), expected_hex.as_bytes()) {
            return Err(Error::TargetHashMismatch {
                algorithm: alg.clone(),
            });
        }
    }
    Ok(())
}
