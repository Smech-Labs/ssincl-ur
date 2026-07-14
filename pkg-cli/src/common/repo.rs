use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use pkg_resolve::{PackageId, RepoIndex};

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

/// A current-only index plus the packages a pointerless repo refused to
/// resolve. `index` carries at most the current N-V-R per package id; any
/// id a signer-less repo holds at several coexisting N-V-Rs is absent from
/// it and recorded in `ambiguous` (id -> the version-release strings on
/// disk) so a command that needs one can refuse loudly instead of guessing.
pub struct CurrentLoad {
    pub index: RepoIndex,
    pub ambiguous: BTreeMap<PackageId, Vec<String>>,
}

/// Build a current-only [`RepoIndex`] honoring the named-pointer discipline
/// (`docs/design/downgrades.md`): current is the pointer, never a max over
/// the content store.
///
/// - `<repo_dir>/metadata/targets.json` present -> index only the pkg-meta
///   paths that signed pointer names (the current set), mirroring the TUF
///   remote path's `targets.json` handling.
/// - absent (a signer-less scratch/closure/dev/bootstrap repo, or the flat
///   dev layout) -> no pointer exists, so resolve per name by sole-or-refuse:
///   a package present at exactly one N-V-R is indexed; one present at several
///   coexisting N-V-Rs is refused (recorded in `ambiguous`, absent from
///   `index`), never picked by comparison. Mirrors the dispatcher's
///   `sole_unpinned_nvr` rule.
pub fn load_current(repo_dir: &Path) -> Result<CurrentLoad, Error> {
    let targets_path = repo_dir.join("metadata").join("targets.json");
    if targets_path.is_file() {
        return Ok(CurrentLoad {
            index: load_pointer(repo_dir, &targets_path)?,
            ambiguous: BTreeMap::new(),
        });
    }
    let full = load(repo_dir)?;
    let mut index = RepoIndex::new();
    let mut ambiguous: BTreeMap<PackageId, Vec<String>> = BTreeMap::new();
    for id in full.ids() {
        let candidates = full.candidates(id);
        let nvrs: BTreeSet<(String, u32)> = candidates
            .iter()
            .map(|m| (m.package.version.clone(), m.package.release))
            .collect();
        if nvrs.len() <= 1 {
            for m in candidates {
                index.insert(m.clone());
            }
        } else {
            ambiguous.insert(
                id.clone(),
                nvrs.iter().map(|(v, r)| format!("{v}-{r}")).collect(),
            );
        }
    }
    Ok(CurrentLoad { index, ambiguous })
}

/// Read `metadata/targets.json` (a signed TUF `targets` envelope) and index
/// only the pkg-meta paths it names -- the current set. A named pkg-meta
/// missing from disk is a repo inconsistency and errors loudly rather than
/// being skipped.
fn load_pointer(repo_dir: &Path, targets_path: &Path) -> Result<RepoIndex, Error> {
    #[derive(serde::Deserialize)]
    struct Envelope {
        signed: pkg_tuf::Targets,
    }
    let bytes = std::fs::read(targets_path).map_err(|e| Error::Io {
        path: targets_path.to_path_buf(),
        source: e,
    })?;
    let env: Envelope = serde_json::from_slice(&bytes).map_err(|e| Error::Manifest {
        path: targets_path.to_path_buf(),
        source: Box::new(e),
    })?;
    let mut idx = RepoIndex::new();
    for key in env.signed.targets.keys() {
        if !(key.starts_with("pkgs/") && key.ends_with("/pkg-meta")) {
            continue;
        }
        idx.insert(read_manifest(&repo_dir.join(key))?);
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

    /// Write a signed-targets envelope naming exactly `keys` as current.
    /// Only the `.signed.targets` keys are read by the loader; the
    /// signatures array and TargetFile bodies are inert filler.
    fn write_targets_pointer(root: &Path, keys: &[&str]) {
        let entries: Vec<String> = keys
            .iter()
            .map(|k| format!("\"{k}\":{{\"length\":0,\"hashes\":{{}}}}"))
            .collect();
        let json = format!(
            "{{\"signed\":{{\"_type\":\"targets\",\"spec_version\":\"1.0.0\",\
             \"version\":1,\"expires\":\"2099-01-01T00:00:00Z\",\"targets\":{{{}}}}},\
             \"signatures\":[]}}",
            entries.join(",")
        );
        let meta = root.join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("targets.json"), json).unwrap();
    }

    #[test]
    fn load_current_honors_targets_pointer_over_higher_nvr() {
        // The openssl-3.5.6-vs-4.0.1 incident shape: both builds on disk, the
        // pointer names the LOWER one as current. The current index must carry
        // only the pointed N-V-R, never the max.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("openssl", "3.5.6"));
        write_canonical(tmp.path(), &fixture("openssl", "4.0.1"));
        write_targets_pointer(tmp.path(), &["pkgs/openssl/bin/3.5.6/1/x86_64/pkg-meta"]);

        let loaded = load_current(tmp.path()).unwrap();
        let id = pkg_resolve::PackageId::new("openssl", "bin");
        let cands = loaded.index.candidates(&id);
        assert_eq!(cands.len(), 1, "pointer names exactly one current build");
        assert_eq!(cands[0].package.version, "3.5.6");
        assert!(loaded.ambiguous.is_empty());
    }

    #[test]
    fn load_current_pointer_skips_non_pkg_meta_keys() {
        // targets.json also carries metadata/archive.json (and provisional
        // pins) keys; only pkgs/.../pkg-meta targets are manifests.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("libfoo", "1.0.0"));
        write_targets_pointer(
            tmp.path(),
            &["pkgs/libfoo/bin/1.0.0/1/x86_64/pkg-meta", "metadata/archive.json"],
        );
        let loaded = load_current(tmp.path()).unwrap();
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        assert_eq!(loaded.index.candidates(&id).len(), 1);
    }

    #[test]
    fn load_current_errors_when_pointer_names_missing_manifest() {
        // A pointer naming a pkg-meta absent from disk is a repo
        // inconsistency: fail loud, do not silently drop it.
        let tmp = tempfile::tempdir().unwrap();
        write_targets_pointer(tmp.path(), &["pkgs/ghost/bin/1.0.0/1/x86_64/pkg-meta"]);
        assert!(load_current(tmp.path()).is_err());
    }

    #[test]
    fn load_current_indexes_sole_nvr_without_pointer() {
        // No metadata/ (signer-less repo). A single build on disk is
        // unambiguous -> indexed, no refusal.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("libfoo", "1.0.0"));
        let loaded = load_current(tmp.path()).unwrap();
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        assert_eq!(loaded.index.candidates(&id).len(), 1);
        assert!(loaded.ambiguous.is_empty());
    }

    #[test]
    fn load_current_refuses_ambiguous_without_pointer() {
        // Two coexisting N-V-Rs, no pointer -> sole-or-refuse: the id is kept
        // out of the index and recorded as ambiguous, never picked by max.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("openssl", "3.5.6"));
        write_canonical(tmp.path(), &fixture("openssl", "4.0.1"));
        let loaded = load_current(tmp.path()).unwrap();
        let id = pkg_resolve::PackageId::new("openssl", "bin");
        assert!(
            loaded.index.candidates(&id).is_empty(),
            "an ambiguous id must not be indexed"
        );
        let versions = loaded.ambiguous.get(&id).expect("ambiguity recorded");
        assert_eq!(versions.len(), 2);
        assert!(versions.contains(&"3.5.6-1".to_string()));
        assert!(versions.contains(&"4.0.1-1".to_string()));
    }

    #[test]
    fn load_current_ambiguity_is_per_name() {
        // An unambiguous package is still resolvable even when a *different*
        // package in the same pointerless repo is ambiguous.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("openssl", "3.5.6"));
        write_canonical(tmp.path(), &fixture("openssl", "4.0.1"));
        write_canonical(tmp.path(), &fixture("zlib", "1.3.1"));
        let loaded = load_current(tmp.path()).unwrap();
        let zlib = pkg_resolve::PackageId::new("zlib", "bin");
        assert_eq!(loaded.index.candidates(&zlib).len(), 1);
        assert!(loaded
            .ambiguous
            .contains_key(&pkg_resolve::PackageId::new("openssl", "bin")));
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
