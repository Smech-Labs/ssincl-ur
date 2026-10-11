//! Verifies `root -> timestamp -> snapshot -> targets`. Each parent's meta
//! entry must bind the child's version, and its length and hashes when given;
//! that binding is what defeats mix-and-match. Expiry and rollback are the
//! caller's checks.

use std::collections::BTreeMap;

use crate::Error;
use crate::envelope::Signed;
use crate::hashes;
use crate::role::{MetaFile, Root, Snapshot, Targets, Timestamp};
use crate::sign::verify_role;

#[derive(Debug, Clone)]
pub struct Verified {
    pub root: Root,
    pub timestamp: Timestamp,
    pub snapshot: Snapshot,
    pub targets: Targets,
}

pub fn verify_chain(
    root: &Root,
    timestamp_bytes: &[u8],
    snapshot_bytes: &[u8],
    targets_bytes: &[u8],
) -> Result<Verified, Error> {
    let timestamp_env: Signed<Timestamp> = Signed::parse(timestamp_bytes)?;
    verify_role::<Timestamp>(root, &timestamp_env)?;
    let timestamp = timestamp_env.signed;

    let snapshot_env: Signed<Snapshot> = Signed::parse(snapshot_bytes)?;
    verify_role::<Snapshot>(root, &snapshot_env)?;
    let snapshot = snapshot_env.signed;

    check_meta_binding(
        "timestamp",
        "snapshot.json",
        &timestamp.meta,
        snapshot.version,
        snapshot_bytes,
    )?;

    let targets_env: Signed<Targets> = Signed::parse(targets_bytes)?;
    verify_role::<Targets>(root, &targets_env)?;
    let targets = targets_env.signed;

    check_meta_binding(
        "snapshot",
        "targets.json",
        &snapshot.meta,
        targets.version,
        targets_bytes,
    )?;

    Ok(Verified {
        root: root.clone(),
        timestamp,
        snapshot,
        targets,
    })
}

fn check_meta_binding(
    parent_role: &'static str,
    child_filename: &'static str,
    meta: &BTreeMap<String, MetaFile>,
    child_version: u64,
    child_bytes: &[u8],
) -> Result<(), Error> {
    let entry = meta.get(child_filename).ok_or(Error::MissingMetaEntry {
        role: parent_role,
        filename: child_filename,
    })?;

    if entry.version != child_version {
        return Err(Error::MetaVersionMismatch {
            role: parent_role,
            filename: child_filename,
            expected: entry.version,
            got: child_version,
        });
    }

    if let Some(length) = entry.length
        && length != child_bytes.len() as u64
    {
        return Err(Error::MetaLengthMismatch {
            role: parent_role,
            filename: child_filename,
            expected: length,
            got: child_bytes.len() as u64,
        });
    }

    // Absent hashes are a version-only binding; an empty map claims a hash
    // binding and checks nothing.
    if entry.hashes.as_ref().is_some_and(|h| h.is_empty()) {
        return Err(Error::MetaHashesEmpty {
            role: parent_role,
            filename: child_filename,
        });
    }
    if let Some(hash_map) = &entry.hashes
        && let Some(alg) = hashes::first_mismatch(hash_map, child_bytes)?
    {
        return Err(Error::MetaHashMismatch {
            role: parent_role,
            filename: child_filename,
            algorithm: alg.to_string(),
        });
    }
    Ok(())
}
