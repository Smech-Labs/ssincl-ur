use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use pkg_resolve::RepoIndex;

use crate::cmd::Error;

/// Build a [`RepoIndex`] by walking `repo_dir`.
///
/// Two layouts are accepted in the same call:
///
/// - **Canonical** (per `docs/design/repo.md`): manifests live at
///   `<repo_dir>/pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`.
///   This is what dispatcher's `FilesystemPublisher` writes, so
///   pointing `pkg --repo` at a published stage-repo root just
///   works.
///
/// - **Flat dev layout**: manifests live directly under `<repo_dir>`
///   as `*.toml` / `*.pkg-meta` files. Used by existing pkg-cli
///   tests and ad-hoc local fixtures.
///
/// Both are scanned in the same call; a missing `<repo_dir>/pkgs/`
/// makes the canonical walk a no-op, an empty flat layer means the
/// canonical walk is the sole contributor.
pub fn load(repo_dir: &Path) -> Result<RepoIndex, Error> {
    let mut idx = RepoIndex::new();
    if !repo_dir.exists() {
        return Ok(idx);
    }
    load_flat(repo_dir, &mut idx)?;
    let pkgs_root = repo_dir.join("pkgs");
    if pkgs_root.is_dir() {
        load_canonical(&pkgs_root, &mut idx)?;
    }
    Ok(idx)
}

fn load_flat(dir: &Path, idx: &mut RepoIndex) -> Result<(), Error> {
    for entry in std::fs::read_dir(dir).map_err(|e| Error::Io {
        path: dir.to_path_buf(),
        source: e,
    })? {
        let entry = entry.map_err(|e| Error::Io {
            path: dir.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext != "toml" && ext != "pkg-meta" {
            continue;
        }
        idx.insert(read_manifest(&path)?);
    }
    Ok(())
}

fn load_canonical(pkgs_root: &Path, idx: &mut RepoIndex) -> Result<(), Error> {
    let mut stack: Vec<PathBuf> = vec![pkgs_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| Error::Io {
            path: dir.clone(),
            source: e,
        })? {
            let entry = entry.map_err(|e| Error::Io {
                path: dir.clone(),
                source: e,
            })?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|e| Error::Io {
                path: path.clone(),
                source: e,
            })?;
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file()
                && path.file_name().and_then(|s| s.to_str()) == Some("pkg-meta")
            {
                idx.insert(read_manifest(&path)?);
            }
        }
    }
    Ok(())
}

pub fn read_manifest(path: &Path) -> Result<Manifest, Error> {
    let bytes = std::fs::read(path).map_err(|e| Error::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    pkg_format::parse(&bytes).map_err(|e| Error::Manifest {
        path: path.to_path_buf(),
        source: Box::new(e),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{
        Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
        RegularFile, Signature,
    };

    fn fixture(name: &str, ver: &str) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "bin".into(),
                version: ver.into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: Vec::new(),
            },
            files: vec![FileEntry::Regular(RegularFile {
                path: format!("/usr/share/{}/marker", name),
                mode: 0o644,
                sha256: "11".repeat(32),
                size: 0,
                uid: 0,
                gid: 0,
                build_id: None,
            })],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    fn write_canonical(root: &Path, m: &Manifest) -> PathBuf {
        let dir = root
            .join("pkgs")
            .join(&m.package.name)
            .join(&m.package.subpkg)
            .join(&m.package.version)
            .join(m.package.release.to_string())
            .join(&m.package.arch);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("pkg-meta");
        std::fs::write(&p, pkg_format::canonical_bytes(m)).unwrap();
        p
    }

    #[test]
    fn load_walks_canonical_pkgs_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let m = fixture("libfoo", "1.0.0");
        write_canonical(tmp.path(), &m);

        let idx = load(tmp.path()).unwrap();
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        assert!(idx.candidates(&id).iter().any(|m| m.package.version == "1.0.0"));
    }

    #[test]
    fn load_finds_flat_and_canonical_in_one_call() {
        let tmp = tempfile::tempdir().unwrap();
        // Flat under root, canonical under pkgs/.
        let flat = fixture("libflat", "0.1.0");
        std::fs::write(
            tmp.path().join("libflat-0.1.0.toml"),
            pkg_format::canonical_bytes(&flat),
        )
        .unwrap();
        let canonical = fixture("libcanonical", "0.2.0");
        write_canonical(tmp.path(), &canonical);

        let idx = load(tmp.path()).unwrap();
        let flat_id = pkg_resolve::PackageId::new("libflat", "bin");
        let canon_id = pkg_resolve::PackageId::new("libcanonical", "bin");
        assert!(idx
            .candidates(&flat_id)
            .iter()
            .any(|m| m.package.version == "0.1.0"));
        assert!(idx
            .candidates(&canon_id)
            .iter()
            .any(|m| m.package.version == "0.2.0"));
    }

    #[test]
    fn load_handles_missing_pkgs_subdir() {
        let tmp = tempfile::tempdir().unwrap();
        // Flat only; no pkgs/ subdir.
        let m = fixture("libfoo", "1.0.0");
        std::fs::write(
            tmp.path().join("libfoo.toml"),
            pkg_format::canonical_bytes(&m),
        )
        .unwrap();

        let idx = load(tmp.path()).unwrap();
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        assert!(idx.candidates(&id).iter().any(|m| m.package.version == "1.0.0"));
    }

    #[test]
    fn load_flat_accepts_pkg_meta_extension() {
        // The flat scanner accepts both `.toml` and `.pkg-meta`. The
        // `.pkg-meta` case is the one published-stage-repo files use, and
        // it must be loaded, not skipped -- a regression that drops the
        // `.pkg-meta` arm of the extension filter would silently ignore
        // every dispatcher-published flat manifest.
        let tmp = tempfile::tempdir().unwrap();
        let m = fixture("libmeta", "1.0.0");
        std::fs::write(
            tmp.path().join("libmeta.pkg-meta"),
            pkg_format::canonical_bytes(&m),
        )
        .unwrap();

        let idx = load(tmp.path()).unwrap();
        let id = pkg_resolve::PackageId::new("libmeta", "bin");
        assert!(
            idx.candidates(&id).iter().any(|m| m.package.version == "1.0.0"),
            "a flat .pkg-meta manifest must be indexed"
        );
    }

    #[test]
    fn load_canonical_ignores_non_pkg_meta_files() {
        // The canonical walk inserts a manifest only for files actually
        // named `pkg-meta`. A stray non-manifest file in the tree (a
        // README, a checksum sidecar) must be skipped, not parsed -- if
        // the name guard were loosened to "any file", load() would try to
        // parse the stray and fail the whole index build.
        let tmp = tempfile::tempdir().unwrap();
        let m = fixture("libfoo", "1.0.0");
        write_canonical(tmp.path(), &m);
        // Drop a stray file right where the walk will encounter it.
        std::fs::write(tmp.path().join("pkgs").join("README"), b"not a manifest").unwrap();

        let idx = load(tmp.path()).expect("stray non-pkg-meta file must not fail the walk");
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        assert!(idx.candidates(&id).iter().any(|m| m.package.version == "1.0.0"));
    }
}
