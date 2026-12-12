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
}

impl Source {
    /// The remote fetch URL, or `None` for an in-tree source.
    pub fn remote_url(&self) -> Option<&str> {
        match &self.origin {
            SourceOrigin::Remote { url } => Some(url),
            SourceOrigin::InTree { .. } | SourceOrigin::Rolling { .. } => None,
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
    /// No pin: follows the newest upstream release, resolved when the build runs (see `rolling`).
    Rolling { spec: crate::rolling::RollingSpec },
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
    fn intree_digest_walks_nested_dirs_independent_of_creation_order() {
        let tmp = tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        for (dir, order) in [(&a, ["x/y/z.c", "x/w.c", "top.c"]), (&b, ["top.c", "x/w.c", "x/y/z.c"])] {
            for rel in order {
                let p = dir.join(rel);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, rel.as_bytes()).unwrap();
            }
        }
        assert_eq!(intree_content_digest(&a).unwrap(), intree_content_digest(&b).unwrap());
        let before = intree_content_digest(&a).unwrap();
        std::fs::write(a.join("x/y/z.c"), b"changed").unwrap();
        assert_ne!(before, intree_content_digest(&a).unwrap());
        match intree_content_digest(&tmp.path().join("missing")) {
            Err(Error::Read { .. }) => {}
            other => panic!("expected Read error, got {other:?}"),
        }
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
        };
        assert_eq!(remote.remote_url(), Some("https://example.org/x.tar"));
        let intree = Source {
            name: "m".into(),
            sha256: "deadbeef".into(),
            unpack_to: PathBuf::from("."),
            origin: SourceOrigin::InTree {
                path: PathBuf::from("src"),
            },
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
