//! Helpers shared verbatim by the read and write paths.

use std::collections::HashMap;

use pkg_format::Manifest;
use sha2::{Digest, Sha256 as Sha256Hasher};

use crate::bundle::{Sha256, TufSnapshot};
use crate::error::Error;

pub(crate) fn sha256_of(bytes: &[u8]) -> Sha256 {
    let digest = Sha256Hasher::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub(crate) fn manifest_key(m: &Manifest) -> String {
    repo_layout::pkgs_target_key(
        &m.package.name,
        &m.package.subpkg,
        &m.package.version,
        m.package.release.into(),
        &m.package.arch,
    )
}

pub(crate) fn check_payload(
    m: &Manifest,
    key: &Sha256,
    blobs: &HashMap<Sha256, Vec<u8>>,
) -> Result<(), Error> {
    let blob = blobs.get(key).ok_or_else(|| Error::MissingBlob {
        sha256_hex: m.payload.sha256.clone(),
    })?;
    let actual = blob.len() as u64;
    if actual != m.payload.size {
        return Err(Error::BlobSizeMismatch {
            sha256_hex: m.payload.sha256.clone(),
            expected: m.payload.size,
            actual,
        });
    }
    Ok(())
}

// Structural validation of the three role envelopes is owned by
// pkg-tuf (validate_snapshot); this wrapper maps its errors onto
// pkg-tar's error shape. Empty role bytes are the bundle-level shape
// of a missing metadata file, so MissingRoleBytes maps to
// MissingMetadataFile (fail closed); envelope parse failures keep
// the InvalidTufEnvelope role attribution.
pub(crate) fn validate_snapshot(snap: &TufSnapshot) -> Result<(), Error> {
    pkg_tuf::validate_snapshot(&snap.targets, &snap.snapshot, &snap.timestamp).map_err(
        |e| match e {
            pkg_tuf::Error::MissingRoleBytes { role } => Error::MissingMetadataFile {
                name: metadata_name_for_role(role),
            },
            pkg_tuf::Error::InvalidRoleEnvelope { role, source } => Error::InvalidTufEnvelope {
                role,
                source: *source,
            },
            other => Error::InvalidTufEnvelope {
                role: "unknown",
                source: other,
            },
        },
    )
}

fn metadata_name_for_role(role: &'static str) -> &'static str {
    match role {
        "targets" => "targets.json",
        "snapshot" => "snapshot.json",
        "timestamp" => "timestamp.json",
        other => other,
    }
}
