//! Checks downloaded bytes against a `TargetFile`'s length and hashes.

use crate::Error;
use crate::hashes;
use crate::role::TargetFile;

pub fn verify_target(target: &TargetFile, blob: &[u8]) -> Result<(), Error> {
    // Length alone cannot defeat blob substitution.
    if target.hashes.is_empty() {
        return Err(Error::TargetHashesEmpty);
    }
    if blob.len() as u64 != target.length {
        return Err(Error::TargetLengthMismatch {
            expected: target.length,
            got: blob.len() as u64,
        });
    }
    if let Some(alg) = hashes::first_mismatch(&target.hashes, blob)? {
        return Err(Error::TargetHashMismatch {
            algorithm: alg.to_string(),
        });
    }
    Ok(())
}
