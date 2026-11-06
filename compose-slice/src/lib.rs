#![forbid(unsafe_code)]

//! Slice composition backend: builds an erofs slice from a package
//! closure through the [`compose_core::Composer`] pipeline. Spec:
//! `docs/components/compose-slice.md`.
//!
//! Prebake triggers run against the staged tree before `finalize`, so
//! their generated caches are part of the image.
//!
//! Spec divergences (maintainer-approved 2026-05-15): `open` threads a
//! `repo` + [`PayloadStore`] seam, and `sign_slice` is fallible.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use compose_core::{
    Closure, Composer, CompositionOutput, TriggerMode, TriggerResults,
};
use sha2::{Digest, Sha256};

mod error;

pub use error::Error;

pub use pkg_install::PayloadStore;
pub use pkg_resolve::RepoIndex;
pub use pkg_sign::{PrivateKey, Signature};

/// Whether this slice is a standalone base or stacks on top of an
/// existing one.
pub enum SliceMode {
    /// A self-contained base slice.
    Base,
    /// An additive slice layered over `base`. Every file/symlink path
    /// this slice owns must be absent from `base`, as a file, symlink
    /// or directory (checked at `finalize`, before the erofs is built).
    Additive { base: SliceRef },
}

/// A built base slice's owned file/symlink paths, for the additive
/// conflict check.
pub struct SliceRef {
    owned: BTreeSet<PathBuf>,
}

impl SliceRef {
    /// Build a reference from a base slice's emitted [`SliceManifest`].
    pub fn from_manifest(m: &SliceManifest) -> Self {
        Self {
            owned: m.entries.keys().cloned().collect(),
        }
    }
}

/// Deterministic description of a built slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceManifest {
    /// Relative path -> `sha256:<hex>`, `symlink:<target>`, or
    /// `symlink-bytes:<hex>` for a non-UTF-8 target.
    pub entries: BTreeMap<PathBuf, String>,
    pub erofs_sha256: String,
    pub erofs_size: u64,
}

pub struct SliceComposer<'r, 's> {
    staging_dir: PathBuf,
    mode: SliceMode,
    output: PathBuf,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
}

/// The image goes to `<parent>/<name>.erofs`, a sibling of
/// `staging_dir`, so it is never inside the tree it is built from.
pub fn open<'r, 's>(
    staging_dir: &Path,
    mode: SliceMode,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<SliceComposer<'r, 's>, Error> {
    let name = staging_dir
        .file_name()
        .ok_or_else(|| Error::io(staging_dir, std::io::Error::other("staging_dir has no final component")))?;
    let parent = staging_dir
        .parent()
        .ok_or_else(|| Error::io(staging_dir, std::io::Error::other("staging_dir has no parent")))?;
    let mut out_name = name.to_os_string();
    out_name.push(".erofs");
    Ok(SliceComposer {
        staging_dir: staging_dir.to_path_buf(),
        mode,
        output: parent.join(out_name),
        repo,
        store,
    })
}

/// `output` is the image path, taken literally. It must not lie inside
/// `staging_dir`, checked on resolved paths.
pub fn open_at<'r, 's>(
    staging_dir: &Path,
    output: &Path,
    mode: SliceMode,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<SliceComposer<'r, 's>, Error> {
    if compose_core::path_within(output, staging_dir) {
        return Err(Error::OutputInsideStaging {
            output: output.into(),
            staging: staging_dir.into(),
        });
    }
    Ok(SliceComposer {
        staging_dir: staging_dir.to_path_buf(),
        mode,
        output: output.to_path_buf(),
        repo,
        store,
    })
}

impl<'r, 's> SliceComposer<'r, 's> {
    /// The path `finalize` will write the erofs image to.
    pub fn output_path(&self) -> &Path {
        &self.output
    }
}

impl<'r, 's> Composer for SliceComposer<'r, 's> {
    fn write_files(&mut self, closure: &Closure) -> Result<(), compose_core::Error> {
        compose_core::extract_closure(closure, self.repo, self.store, &self.staging_dir)
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        // Drop files are already staged by write_files and bake in as-is.
        Ok(())
    }

    fn run_triggers(
        &mut self,
        mode: TriggerMode,
    ) -> Result<TriggerResults, compose_core::Error> {
        // Online runs belong to pkg-install on a live system.
        if mode != TriggerMode::Prebake {
            return Ok(TriggerResults::default());
        }
        compose_core::prebake_staged(&self.staging_dir)
    }

    fn finalize(self) -> Result<CompositionOutput, compose_core::Error> {
        if let SliceMode::Additive { base } = &self.mode {
            let paths = walk_paths(&self.staging_dir).map_err(Error::into_compose_core)?;
            if let Some(p) = additive_conflict(&paths, &base.owned) {
                return Err(Error::AdditiveConflict(p).into_compose_core());
            }
        }

        run_mkfs(&self.staging_dir, &self.output).map_err(Error::into_compose_core)?;

        Ok(CompositionOutput {
            artifact: self.output,
            triggers: TriggerResults::default(),
        })
    }
}

/// A path owned by both slices, or an owned path of one slice that is
/// a directory prefix of the other's (a file there would shadow the
/// whole subtree once the slices are stacked).
fn additive_conflict(add: &BTreeSet<PathBuf>, base: &BTreeSet<PathBuf>) -> Option<PathBuf> {
    let hit = |p: &Path, other: &BTreeSet<PathBuf>| {
        p.ancestors().find(|a| !a.as_os_str().is_empty() && other.contains(*a)).map(Path::to_path_buf)
    };
    add.iter()
        .find_map(|p| hit(p, base))
        .or_else(|| base.iter().find_map(|p| hit(p, add)))
}

fn walk(
    root: &Path,
    visit: &mut dyn FnMut(PathBuf, &Path, &std::fs::Metadata) -> Result<(), Error>,
) -> Result<(), Error> {
    fn rec(
        root: &Path,
        dir: &Path,
        visit: &mut dyn FnMut(PathBuf, &Path, &std::fs::Metadata) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let rd = std::fs::read_dir(dir).map_err(|e| Error::io(dir, e))?;
        for ent in rd {
            let ent = ent.map_err(|e| Error::io(dir, e))?;
            let path = ent.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| Error::io(&path, e))?;
            if meta.is_dir() {
                rec(root, &path, visit)?;
            } else if meta.is_file() || meta.file_type().is_symlink() {
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                visit(rel, &path, &meta)?;
            } else {
                return Err(Error::io(&path, std::io::Error::other("unsupported file type")));
            }
        }
        Ok(())
    }
    rec(root, root, visit)
}

/// Owned (file and symlink) paths under `root`, relative to it.
/// Directories are structural and excluded from the ownership set.
fn walk_paths(root: &Path) -> Result<BTreeSet<PathBuf>, Error> {
    let mut out = BTreeSet::new();
    walk(root, &mut |rel, _, _| {
        out.insert(rel);
        Ok(())
    })?;
    Ok(out)
}

/// The ownership map: each path from [`walk_paths`] mapped to its
/// content signature (`sha256:<hex>` / `symlink:<target>`).
fn walk_entries(root: &Path) -> Result<BTreeMap<PathBuf, String>, Error> {
    let mut out = BTreeMap::new();
    walk(root, &mut |rel, path, meta| {
        let sig = if meta.file_type().is_symlink() {
            let target = std::fs::read_link(path).map_err(|e| Error::io(path, e))?;
            symlink_sig(&target)
        } else {
            format!("sha256:{}", sha256_file(path)?.0)
        };
        out.insert(rel, sig);
        Ok(())
    })?;
    Ok(out)
}

fn symlink_sig(target: &Path) -> String {
    match target.to_str() {
        Some(t) => format!("symlink:{t}"),
        None => format!("symlink-bytes:{}", hex::encode(target.as_os_str().as_bytes())),
    }
}

fn sha256_file(path: &Path) -> Result<(String, u64), Error> {
    let mut f = std::fs::File::open(path).map_err(|e| Error::io(path, e))?;
    let mut h = Sha256::new();
    let n = std::io::copy(&mut f, &mut h).map_err(|e| Error::io(path, e))?;
    Ok((hex::encode(h.finalize()), n))
}

/// Build a byte-reproducible erofs image of `staging_dir` at `output`.
pub fn build_erofs(staging_dir: &Path, output: &Path) -> Result<SliceManifest, Error> {
    let entries = walk_entries(staging_dir)?;
    run_mkfs(staging_dir, output)?;
    let (erofs_sha256, erofs_size) = sha256_file(output)?;
    Ok(SliceManifest {
        entries,
        erofs_sha256,
        erofs_size,
    })
}

fn run_mkfs(staging_dir: &Path, output: &Path) -> Result<(), Error> {
    run_mkfs_with(Path::new("mkfs.erofs"), staging_dir, output)
}

fn run_mkfs_with(program: &Path, staging_dir: &Path, output: &Path) -> Result<(), Error> {
    if output.exists() {
        std::fs::remove_file(output).map_err(|e| Error::io(output, e))?;
    }

    let out = Command::new(program)
        .arg("-T1")
        .arg("-U")
        .arg("00000000-0000-0000-0000-000000000000")
        .arg(output)
        .arg(staging_dir)
        .output()
        .map_err(|e| spawn_err(program, e))?;
    if !out.status.success() {
        return Err(Error::Mkfs {
            code: compose_core::exit_code(&out.status),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

fn spawn_err(tool: &Path, e: std::io::Error) -> Error {
    if compose_core::spawn_missing(&e) {
        Error::MkfsMissing
    } else {
        Error::Spawn {
            tool: tool.to_path_buf(),
            source: e,
        }
    }
}

/// Sign the raw erofs bytes of a built slice image.
pub fn sign_slice(slice: &Path, key: &PrivateKey) -> Result<Signature, Error> {
    let bytes = std::fs::read(slice).map_err(|e| Error::io(slice, e))?;
    Ok(pkg_sign::sign_bytes(key, &bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_err_maps_notfound_to_mkfs_missing() {
        let e = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(matches!(spawn_err(Path::new("mkfs.erofs"), e), Error::MkfsMissing));
    }

    #[test]
    fn spawn_err_maps_other_kinds_to_spawn() {
        let e = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(matches!(spawn_err(Path::new("mkfs.erofs"), e), Error::Spawn { .. }));
    }

    #[test]
    fn non_utf8_symlink_targets_keep_distinct_signatures() {
        use std::ffi::OsStr;
        let t = tempfile::tempdir().unwrap();
        let s = t.path();
        std::os::unix::fs::symlink(OsStr::from_bytes(b"t\xff"), s.join("one")).unwrap();
        std::os::unix::fs::symlink(OsStr::from_bytes(b"t\xfe"), s.join("two")).unwrap();
        std::os::unix::fs::symlink("plain", s.join("three")).unwrap();
        let m = walk_entries(s).unwrap();
        assert_eq!(m[Path::new("one")], "symlink-bytes:74ff");
        assert_eq!(m[Path::new("two")], "symlink-bytes:74fe");
        assert_eq!(m[Path::new("three")], "symlink:plain");
    }

    #[test]
    fn a_missing_mkfs_binary_is_reported_as_mkfs_missing() {
        let t = tempfile::tempdir().unwrap();
        let r = run_mkfs_with(
            Path::new("/nonexistent/mkfs.erofs"),
            t.path(),
            &t.path().join("out.erofs"),
        );
        assert!(matches!(r, Err(Error::MkfsMissing)), "got {r:?}");
    }

    #[test]
    fn an_output_path_that_is_a_directory_fails_removal_with_its_path() {
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("out.erofs");
        std::fs::create_dir(&out).unwrap();
        match run_mkfs_with(Path::new("/nonexistent/mkfs.erofs"), t.path(), &out) {
            Err(Error::Io { path, .. }) => assert_eq!(path, out),
            other => panic!("expected Io on {out:?}, got {other:?}"),
        }
    }

    #[test]
    fn an_unlistable_directory_names_its_path() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("locked");
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&d).is_ok() {
            eprintln!("skip: running with CAP_DAC_OVERRIDE");
            return;
        }
        let r = walk_paths(t.path());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        match r {
            Err(Error::Io { path, .. }) => assert_eq!(path, d),
            other => panic!("expected Io on {d:?}, got {other:?}"),
        }
    }

    #[test]
    fn a_missing_file_fails_the_streaming_hash_with_its_path() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("gone");
        assert!(matches!(sha256_file(&p), Err(Error::Io { path, .. }) if path == p));
    }

    #[test]
    fn streaming_hash_of_a_large_file_matches_its_bytes() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("big");
        let bytes: Vec<u8> = (0..(1u32 << 20) + 17).map(|i| (i % 251) as u8).collect();
        std::fs::write(&p, &bytes).unwrap();
        let (hex_sum, n) = sha256_file(&p).unwrap();
        assert_eq!(hex_sum, hex::encode(Sha256::digest(&bytes)));
        assert_eq!(n, bytes.len() as u64);
    }

    #[test]
    fn walk_paths_matches_the_keys_of_walk_entries() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("usr/bin")).unwrap();
        std::fs::write(t.path().join("usr/bin/a"), b"a").unwrap();
        std::os::unix::fs::symlink("a", t.path().join("usr/bin/l")).unwrap();
        let keys: BTreeSet<PathBuf> = walk_entries(t.path()).unwrap().into_keys().collect();
        assert_eq!(walk_paths(t.path()).unwrap(), keys);
        assert_eq!(keys.len(), 2);
    }

    #[test]
    fn additive_conflict_covers_equal_and_prefix_paths() {
        let set = |v: &[&str]| v.iter().map(PathBuf::from).collect::<BTreeSet<_>>();
        let base = set(&["usr/bin/a", "lib"]);
        assert_eq!(additive_conflict(&set(&["usr/share/x"]), &base), None);
        assert_eq!(additive_conflict(&set(&["usr/bin/b"]), &base), None);
        assert_eq!(additive_conflict(&set(&["usr/bin/a"]), &base), Some("usr/bin/a".into()));
        assert_eq!(additive_conflict(&set(&["usr/bin"]), &base), Some("usr/bin".into()));
        assert_eq!(additive_conflict(&set(&["lib/fw/x"]), &base), Some("lib".into()));
        assert_eq!(additive_conflict(&set(&["usr/bin/a/x"]), &base), Some("usr/bin/a".into()));
        assert_eq!(additive_conflict(&set(&["usr/bin/ab"]), &base), None);
    }

    #[test]
    fn a_symlink_to_a_directory_is_owned_and_not_descended() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("usr/lib")).unwrap();
        std::fs::write(t.path().join("usr/lib/x"), b"x").unwrap();
        std::os::unix::fs::symlink("usr/lib", t.path().join("lib")).unwrap();
        let m = walk_entries(t.path()).unwrap();
        assert_eq!(m[Path::new("lib")], "symlink:usr/lib");
        assert!(!m.contains_key(Path::new("lib/x")));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn an_empty_staging_dir_owns_nothing() {
        let t = tempfile::tempdir().unwrap();
        assert!(walk_entries(t.path()).unwrap().is_empty());
        assert!(walk_paths(t.path()).unwrap().is_empty());
    }

    #[test]
    fn non_utf8_file_names_keep_their_bytes() {
        use std::ffi::OsStr;
        let t = tempfile::tempdir().unwrap();
        let name = OsStr::from_bytes(b"f\xff");
        std::fs::write(t.path().join(name), b"z").unwrap();
        let m = walk_entries(t.path()).unwrap();
        assert!(m.contains_key(Path::new(name)));
    }

    #[test]
    fn an_unreadable_file_names_its_path() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("secret");
        std::fs::write(&f, b"s").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&f).is_ok() {
            eprintln!("skip: running with CAP_DAC_OVERRIDE");
            return;
        }
        match walk_entries(t.path()) {
            Err(Error::Io { path, .. }) => assert_eq!(path, f),
            other => panic!("expected Io on {f:?}, got {other:?}"),
        }
        assert!(walk_paths(t.path()).unwrap().contains(Path::new("secret")));
    }

    #[test]
    fn a_fifo_in_the_staged_tree_is_rejected_not_read() {
        let t = tempfile::tempdir().unwrap();
        let fifo = t.path().join("pipe");
        let st = std::process::Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(st.success());
        match walk_entries(t.path()) {
            Err(Error::Io { path, source }) => {
                assert_eq!(path, fifo);
                assert!(source.to_string().contains("unsupported file type"));
            }
            other => panic!("expected Io on the fifo, got {other:?}"),
        }
    }
}
