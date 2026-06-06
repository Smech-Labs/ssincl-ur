//! Structural validation of the frozen three-role bundle snapshot.

use crate::Error;
use crate::envelope::Signed;
use crate::role::{Role, Snapshot, Targets, Timestamp};

/// Validate the three-role TUF envelope a `.pkgtar` bundle carries:
/// `targets.json`, `snapshot.json`, `timestamp.json` bytes.
///
/// Unified contract (the union of pkg-tar's former read-side and
/// write-side copies, fail closed):
///
/// - Each slice must be non-empty. An empty slice is the byte-level
///   shape of a missing role and fails with
///   [`Error::MissingRoleBytes`] naming the role, rather than an
///   unattributed JSON parse error.
/// - Each slice must parse as the correct [`Signed`] envelope for its
///   slot: well-formed JSON, the role's `_type` discriminator (so
///   swapping role bytes between slots is rejected), and a supported
///   `spec_version`. Failures surface as
///   [`Error::InvalidRoleEnvelope`] naming the role and carrying the
///   underlying parse error.
/// - Roles are checked in `targets -> snapshot -> timestamp` order;
///   the first failure wins.
///
/// Structural only: signature verification, thresholds, expiry,
/// cross-role meta binding, and rollback are out of scope -- compose
/// with [`crate::verify_chain`], [`crate::check_not_expired`], and
/// [`crate::check_no_rollback`] for those.
pub fn validate_snapshot(targets: &[u8], snapshot: &[u8], timestamp: &[u8]) -> Result<(), Error> {
    validate_role_bytes::<Targets>(targets)?;
    validate_role_bytes::<Snapshot>(snapshot)?;
    validate_role_bytes::<Timestamp>(timestamp)?;
    Ok(())
}

fn validate_role_bytes<T: Role>(bytes: &[u8]) -> Result<(), Error> {
    let role = T::NAME.as_str();
    if bytes.is_empty() {
        return Err(Error::MissingRoleBytes { role });
    }
    Signed::<T>::parse(bytes).map_err(|e| Error::InvalidRoleEnvelope {
        role,
        source: Box::new(e),
    })?;
    Ok(())
}
