//! Chain verification for `root -> timestamp -> snapshot -> targets`.
//!
//! The trust anchor is `root` (passed in already-trusted). Each subsequent
//! role is parsed from raw bytes, signature-verified against `root`'s
//! per-role keys and threshold, and then cross-checked against the parent
//! role's meta entry for that filename:
//!
//! - `timestamp.meta["snapshot.json"]` must agree with `snapshot.version`
//!   (and length/hashes when those are present in the meta entry).
//! - `snapshot.meta["targets.json"]` must agree with `targets.version`
//!   (and length/hashes when those are present in the meta entry).
//!
//! These bindings are what defeat mix-and-match: an attacker who substitutes
//! a different signed snapshot or targets file fails the version (or hash)
//! check even though the substitute is itself a valid signed object.
//!
//! Freshness (expiry against wall-clock) and rollback resistance against a
//! previously-trusted state are out of scope for this function -- they live
//! in separate, caller-driven checks.

use std::collections::BTreeMap;

use sha2::Digest;

use crate::Error;
use crate::envelope::Signed;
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

    if let Some(hashes) = &entry.hashes {
        for (alg, expected_hex) in hashes {
            let actual_hex = compute_hash(alg, child_bytes)?;
            if !constant_time_eq(actual_hex.as_bytes(), expected_hex.as_bytes()) {
                return Err(Error::MetaHashMismatch {
                    role: parent_role,
                    filename: child_filename,
                    algorithm: alg.clone(),
                });
            }
        }
    }
    Ok(())
}

fn compute_hash(alg: &str, bytes: &[u8]) -> Result<String, Error> {
    match alg {
        "sha256" => {
            let h = sha2::Sha256::digest(bytes);
            Ok(hex::encode(h))
        }
        other => Err(Error::UnsupportedHashAlgorithm(other.to_string())),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
