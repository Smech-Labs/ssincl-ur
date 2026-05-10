//! Rollback-resistance: reject any candidate role whose version is strictly
//! lower than the version of a previously trusted role of the same kind.
//!
//! This is the defence against an attacker who replays an *older* validly
//! signed envelope to roll a client back to a vulnerable state. The candidate
//! signature alone cannot tell us whether the body is a downgrade -- only the
//! comparison against trusted state can.
//!
//! Equal versions are *not* rejected here. The TUF spec treats equal-version
//! refetch as a no-op when the bytes match, and as a protocol violation when
//! they differ. That byte-equality check is callable separately and does not
//! need to live inside this primitive.

use crate::Error;
use crate::role::Role;

pub fn check_no_rollback<T: Role>(trusted: &T, candidate: &T) -> Result<(), Error> {
    if candidate.version() < trusted.version() {
        return Err(Error::Rollback {
            role: T::NAME.as_str(),
            trusted: trusted.version(),
            candidate: candidate.version(),
        });
    }
    Ok(())
}
