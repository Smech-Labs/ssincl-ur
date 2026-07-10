//! `[[source]]` data types and the in-tree content digest.
//!
//! Parsing happens in [`crate::recipe`]; this module owns only the
//! materialised types (consumed by the pipeline) and the
//! deterministic content digest used to give an in-tree source the
//! same shape of identity (a 64-char hex sha) as a remote source.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::Error;

/// The list of sources, in fetch + unpack order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourcesToml {
    pub sources: Vec<Source>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    /// Content identity. For remote sources this is the declared
    /// `sha256` (also the fetch cache key). For in-tree sources it
    /// is the deterministic content digest of the source dir,
    /// computed at parse time.
    pub sha256: String,
    pub unpack_to: PathBuf,
    pub origin: SourceOrigin,
    /// Pin-time upstream signature attestation from `[source.attestation]`,
    /// if the recipe carries one. Carried through the pipeline but never
    /// re-verified at build time -- re-checking a signature would read
    /// the wall clock (key expiry) and break hermetic offline rebuild.
    /// The emit step binds it into the signed manifest, which is the
    /// trust anchor the co-located `upstream-key.asc` lacks. Only ever
    /// set on a remote source. See
    /// docs/design/upstream-signature-attestation.md.
    pub attestation: Option<SourceAttestation>,
}

/// A pin-time provenance fact recorded in `[source.attestation]`: the
/// source bytes at [`Source::sha256`] carried a good detached signature
/// from `key_fpr`, created at `sig_created` (RFC3339, absent when the
/// signature packet omitted the creation-time subpacket).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceAttestation {
    pub verified_by: String,
    pub key_fpr: String,
    pub sig_created: Option<String>,
}

impl Source {
    /// The remote fetch URL, or `None` for an in-tree source.
    pub fn remote_url(&self) -> Option<&str> {
        match &self.origin {
            SourceOrigin::Remote { url } => Some(url),
            SourceOrigin::InTree { .. } => None,
        }
    }
}

/// Where a source's bytes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceOrigin {
    /// Fetched from an http(s) URL and verified against `Source::sha256`.
    Remote { url: String },
    /// Copied from a recipe-relative directory. No fetch, no network.
    InTree { path: PathBuf },
}

/// Deterministic content digest of an in-tree source directory.
///
/// Walks `dir` depth-first, sorts entries by relative path, and folds
/// each file's relative path, exec bit, and bytes (and each symlink's
/// target) into a single sha256. Stable across machines and runs so it
/// can stand in for a remote source's pinned `sha256` as the recipe's
/// content identity. Changing any shipped byte changes the digest.
pub fn intree_content_digest(dir: &Path) -> Result<String, Error> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    collect_intree(dir, dir, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    for (rel, record) in entries {
        hasher.update((rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        hasher.update((record.len() as u64).to_le_bytes());
        hasher.update(&record);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn collect_intree(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), Error> {
    let read = std::fs::read_dir(dir).map_err(|source| Error::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in read {
        let entry = entry.map_err(|source| Error::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let ft = entry.file_type().map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        if ft.is_dir() {
            collect_intree(root, &path, out)?;
        } else if ft.is_symlink() {
            let target = std::fs::read_link(&path).map_err(|source| Error::Read {
                path: path.clone(),
                source,
            })?;
            let mut rec = b"L".to_vec();
            rec.extend_from_slice(target.to_string_lossy().as_bytes());
            out.push((rel, rec));
        } else {
            let bytes = std::fs::read(&path).map_err(|source| Error::Read {
                path: path.clone(),
                source,
            })?;
            let mut rec = vec![if is_executable(&path) { b'X' } else { b'F' }];
            rec.extend_from_slice(&bytes);
            out.push((rel, rec));
        }
    }
    Ok(())
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn intree_digest_is_deterministic_and_content_sensitive() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("source");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("Makefile"), b"install:\n\ttrue\n").unwrap();

        let a = intree_content_digest(&dir).unwrap();
        let b = intree_content_digest(&dir).unwrap();
        assert_eq!(a, b, "same bytes -> same digest");

        std::fs::write(dir.join("Makefile"), b"install:\n\tfalse\n").unwrap();
        let c = intree_content_digest(&dir).unwrap();
        assert_ne!(a, c, "changed bytes -> changed digest");
    }

    #[test]
    fn intree_digest_tracks_exec_bit() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("source");
        std::fs::create_dir(&dir).unwrap();
        let script = dir.join("gen.sh");
        std::fs::write(&script, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();
        let plain = intree_content_digest(&dir).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let exec = intree_content_digest(&dir).unwrap();
        assert_ne!(plain, exec, "exec bit is part of the identity");
    }

    #[test]
    fn is_executable_reads_the_exec_bit() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempdir().unwrap();
        let f = tmp.path().join("f");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_executable(&f));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_executable(&f));
    }

    #[test]
    fn remote_url_reflects_origin() {
        let remote = Source {
            name: "m".into(),
            sha256: "deadbeef".into(),
            unpack_to: PathBuf::from("."),
            origin: SourceOrigin::Remote {
                url: "https://example.org/x.tar".into(),
            },
            attestation: None,
        };
        assert_eq!(remote.remote_url(), Some("https://example.org/x.tar"));
        let intree = Source {
            name: "m".into(),
            sha256: "deadbeef".into(),
            unpack_to: PathBuf::from("."),
            origin: SourceOrigin::InTree {
                path: PathBuf::from("src"),
            },
            attestation: None,
        };
        assert_eq!(intree.remote_url(), None);
    }

    #[test]
    fn intree_digest_includes_symlink_targets() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("source");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink("target-a", dir.join("link")).unwrap();
        let a = intree_content_digest(&dir).unwrap();
        std::fs::remove_file(dir.join("link")).unwrap();
        std::os::unix::fs::symlink("target-b", dir.join("link")).unwrap();
        let b = intree_content_digest(&dir).unwrap();
        assert_ne!(a, b, "symlink target is part of identity");
    }
}
