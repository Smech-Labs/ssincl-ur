//! Refuses a candidate older than the trusted version of its role. Equal
//! versions pass; whether equal-version bytes match is the caller's check.

use std::collections::BTreeSet;

use crate::Error;
use crate::role::{Role, RoleName, Root};

/// A trusted floor only holds while the role's keys do. After a root
/// rotation where [`role_keys_changed`] is true, discard floors before
/// comparing (TUF 5.3.11): timestamp keys -> timestamp and snapshot; snapshot
/// keys -> snapshot and targets; targets keys -> targets. Otherwise metadata a
/// stolen key signed at a huge version wedges every client.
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

/// Whether `role`'s keyids (as a set) or threshold differ between two roots.
pub fn role_keys_changed(old: &Root, new: &Root, role: RoleName) -> bool {
    role_keys(old, role) != role_keys(new, role)
}

/// Whether `new` dropped any of `role`'s keyids from `old`: the rotation that
/// retires a key, and so the only one whose old versions can no longer be
/// trusted. Adding a key or moving the threshold leaves every key that
/// signed the old versions in place, and their floors with it.
pub fn role_keys_revoked(old: &Root, new: &Root, role: RoleName) -> bool {
    match (role_keys(old, role), role_keys(new, role)) {
        (Some((was, _)), Some((now, _))) => !was.is_subset(&now),
        (None, None) => false,
        _ => true,
    }
}

fn role_keys(root: &Root, role: RoleName) -> Option<(BTreeSet<&str>, u32)> {
    let e = root.roles.get(role.as_str())?;
    Some((e.keyids.iter().map(String::as_str).collect(), e.threshold))
}
