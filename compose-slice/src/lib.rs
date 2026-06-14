#![forbid(unsafe_code)]

//! Slice composition backend for urlinux.
//!
//! Builds an immutable, signed erofs slice from a verified package
//! closure. Slices are the recommended deployment target for atomic,
//! rollback-capable systems: a base slice plus N additive slices,
//! every owned path belonging to exactly one slice.
//!
//! Spec: [`docs/components/compose-slice.md`](../../docs/components/compose-slice.md).
//! This crate implements [`compose_core::Composer`]; the shared
//! pipeline (signature verify -> write_files -> apply_drops ->
//! run_triggers -> finalize) lives in `compose-core`.
//!
//! ## Trigger model
//!
//! Slices are an offline backend: the caller passes
//! [`compose_core::TriggerMode::Prebake`]. Triggers run during
//! composition, in a sandbox, against the staged tree (via
//! `triggers-runner`), and the generated cache files (ldconfig,
//! icon/font caches, ...) are written into the staging tree *before*
//! `finalize` builds the erofs -- so they are part of the image and
//! hashed into the slice manifest. `run_triggers` returns the
//! per-rule results; `finalize` returns an empty `TriggerResults`
//! and the pipeline backfills it with the prebake results.
//!
//! ## Spec divergences (maintainer-approved 2026-05-15)
//!
//! - The spec's planned `open(staging_dir, mode)` cannot extract
//!   payload bytes -- a closure only carries manifest refs. Like
//!   compose-fhs, `open` threads a `repo` + [`PayloadStore`] seam.
//!   The store is re-used from `pkg-install`, which adds a dependency
//!   the spec's dependency list omits. Both divergences were chosen
//!   explicitly by the maintainer; `docs/components/compose-slice.md`
//!   is flagged for reconciliation rather than edited here.
//! - `sign_slice` returns `Result<Signature, Error>` (the sketch says
//!   `-> Signature`); reading the built image off disk to sign it can
//!   fail, so the fallible shape is honest. Same precedent as
//!   compose-fhs returning `Result` where its sketch did not.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use compose_core::{
    Closure, Composer, CompositionOutput, TriggerMode, TriggerResults,
};
use sha2::{Digest, Sha256};

mod error;

pub use error::Error;

// Re-export the seam callers need to construct a `SliceComposer`,
// mirroring compose-fhs. `pkg-install` owns `PayloadStore`;
// `pkg-resolve` owns `RepoIndex`; `pkg-sign` owns the key/signature
// vocabulary used by `sign_slice`.
pub use pkg_install::PayloadStore;
pub use pkg_resolve::RepoIndex;
pub use pkg_sign::{PrivateKey, Signature};

/// Whether this slice is a standalone base or stacks on top of an
/// existing one.
pub enum SliceMode {
    /// A self-contained base slice.
    Base,
    /// An additive slice layered over `base`. Every file/symlink path
    /// this slice owns must be absent from `base` (checked at
    /// `finalize`, before the erofs is built).
    Additive { base: SliceRef },
}

/// A reference to a previously-built base slice, for the additive
/// conflict check. Holds the base's owned file/symlink paths
/// (directories are structural and may legitimately coexist across
/// slices, so they are not part of the ownership set).
pub struct SliceRef {
    owned: std::collections::BTreeSet<PathBuf>,
}

impl SliceRef {
    /// Build a reference from a base slice's emitted [`SliceManifest`].
    pub fn from_manifest(m: &SliceManifest) -> Self {
        Self {
            owned: m.entries.keys().cloned().collect(),
        }
    }
}

/// Deterministic description of a built slice: the relative path of
/// every owned file/symlink mapped to a content signature, plus the
/// digest and size of the erofs image itself. Two runs over the same
/// closure produce an equal `SliceManifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceManifest {
    /// Relative path -> content signature. Regular files map to
    /// `sha256:<hex>`; symlinks to `symlink:<target>`. Ordered
    /// (BTreeMap) so iteration and any derived hash are stable.
    pub entries: BTreeMap<PathBuf, String>,
    /// SHA-256 of the built erofs image bytes.
    pub erofs_sha256: String,
    /// Size of the built erofs image in bytes.
    pub erofs_size: u64,
}

/// Slice composer. Lifetimes mirror the borrowed repo (`'r`) and
/// payload store (`'s`), as in `pkg_install::Engine`.
pub struct SliceComposer<'r, 's> {
    /// The staged tree payloads extract into and triggers run against.
    pub staging_dir: PathBuf,
    /// Base or additive.
    pub mode: SliceMode,
    /// Where `finalize` writes the erofs image. Derived in `open` as a
    /// sibling of `staging_dir` so the image is never inside the tree
    /// it is built from.
    output: PathBuf,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
}

/// Construct a slice composer.
///
/// `staging_dir` must have a parent and a final component: the erofs
/// image is written to `<parent>/<name>.erofs` so it is never nested
/// inside the directory being imaged. `repo` + `store` are the
/// payload seam (see the crate-level spec-divergence note).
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

impl<'r, 's> SliceComposer<'r, 's> {
    /// The path `finalize` will write the erofs image to.
    pub fn output_path(&self) -> &Path {
        &self.output
    }
}

impl<'r, 's> Composer for SliceComposer<'r, 's> {
    fn write_files(&mut self, closure: &Closure) -> Result<(), compose_core::Error> {
        self.extract(closure).map_err(Error::into_compose_core)
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        // Drops (sysusers.d, tmpfiles.d, systemd-preset, factory) ship
        // as ordinary files in package payloads and are already in the
        // staged tree after write_files. Pre-populating /etc and /var
        // from them so the slice is self-contained at first boot is a
        // post-MVP refinement tracked in STATUS; for now the staged
        // drop files bake into the erofs as-is, which is sufficient
        // for the base/additive mount+verify acceptance criteria.
        Ok(())
    }

    fn run_triggers(
        &mut self,
        mode: TriggerMode,
    ) -> Result<TriggerResults, compose_core::Error> {
        // Slices are offline; the caller passes Prebake. Be defensive:
        // an Online request against a slice has nothing to do on the
        // staged tree (the live-system run is pkg-install's path).
        if mode != TriggerMode::Prebake {
            return Ok(TriggerResults::default());
        }
        self.prebake().map_err(Error::into_compose_core)
    }

    fn finalize(self) -> Result<CompositionOutput, compose_core::Error> {
        let entries = walk_entries(&self.staging_dir).map_err(Error::into_compose_core)?;

        if let SliceMode::Additive { base } = &self.mode {
            if let Some(p) = entries.keys().find(|p| base.owned.contains(*p)) {
                return Err(Error::AdditiveConflict(p.clone()).into_compose_core());
            }
        }

        let manifest =
            build_erofs(&self.staging_dir, &self.output).map_err(Error::into_compose_core)?;
        debug_assert_eq!(manifest.entries, entries);

        // Empty trigger results: the pipeline backfills the prebake
        // results returned by run_triggers (compose-core/pipeline.rs).
        Ok(CompositionOutput {
            artifact: self.output,
            triggers: TriggerResults::default(),
        })
    }
}

impl<'r, 's> SliceComposer<'r, 's> {
    fn extract(&self, closure: &Closure) -> Result<(), Error> {
        let mut install: Vec<&pkg_resolve::Selected> = closure.install.iter().collect();
        install.extend(closure.upgrade.iter().map(|(_, new)| new));
        for sel in install {
            // Same resolution compose-core's verify step uses
            // (compose-core/src/verify.rs::repo_manifest), so the
            // bytes we extract are exactly the bytes whose signature
            // the pipeline already trusted.
            let manifest = self
                .repo
                .candidates(&sel.id)
                .iter()
                .find(|m| m.package.version == sel.version)
                .ok_or_else(|| Error::RepoMiss(sel.to_string()))?;
            let reader = self
                .store
                .open(&manifest.payload.sha256)
                .map_err(|source| Error::Store {
                    sha256: manifest.payload.sha256.clone(),
                    source,
                })?;
            pkg_payload::open(reader, manifest)
                .extract_to(&self.staging_dir)
                .map_err(Error::Payload)?;
        }
        Ok(())
    }

    fn prebake(&self) -> Result<TriggerResults, Error> {
        let entries = walk_entries(&self.staging_dir)?;
        // Logical install paths ("/usr/lib/..."), not staged paths --
        // trigger rules match on the FHS path; triggers-runner roots
        // execution at staging_dir in Prebake mode.
        let changed: Vec<PathBuf> = entries
            .keys()
            .map(|rel| Path::new("/").join(rel))
            .collect();

        let ruleset = triggers_core::default_ruleset();
        let affected: Vec<&triggers_core::TriggerRule> = ruleset
            .iter()
            .filter(|rule| changed.iter().any(|p| rule.matches_path(p)))
            .collect();

        let mut runner =
            triggers_runner::open(triggers_runner::RunMode::Prebake, &self.staging_dir);
        let results = runner.run_with_changes(&affected, &changed);
        Ok(TriggerResults { results })
    }
}

/// Walk `root` and return the ownership map: every regular file and
/// symlink under `root`, keyed by its path relative to `root`, mapped
/// to a content signature (`sha256:<hex>` / `symlink:<target>`).
/// Directories are structural and excluded from the ownership set.
/// Deterministic: a BTreeMap keyed by relative path.
fn walk_entries(root: &Path) -> Result<BTreeMap<PathBuf, String>, Error> {
    fn rec(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, String>) -> Result<(), Error> {
        let rd = std::fs::read_dir(dir).map_err(|e| Error::io(dir, e))?;
        for ent in rd {
            let ent = ent.map_err(|e| Error::io(dir, e))?;
            let path = ent.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| Error::io(&path, e))?;
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path).map_err(|e| Error::io(&path, e))?;
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                out.insert(rel, format!("symlink:{}", target.display()));
            } else if meta.is_dir() {
                rec(root, &path, out)?;
            } else {
                let bytes = std::fs::read(&path).map_err(|e| Error::io(&path, e))?;
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                out.insert(rel, format!("sha256:{}", sha256_hex(&bytes)));
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    rec(root, root, &mut out)?;
    Ok(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Build a deterministic erofs image of `staging_dir` at `output` and
/// return its [`SliceManifest`].
///
/// Determinism: `mkfs.erofs` is invoked with a fixed timestamp
/// (`-T1`), a zero UUID (`-U 00000000-0000-0000-0000-000000000000`),
/// and `--all-root` (uid/gid normalized) so the same staged tree
/// yields byte-identical image bytes. erofs orders directory entries
/// deterministically itself; no compression is requested.
pub fn build_erofs(staging_dir: &Path, output: &Path) -> Result<SliceManifest, Error> {
    let entries = walk_entries(staging_dir)?;

    which_mkfs()?;
    // Overwrite any stale image so a partial previous run cannot leak
    // into the new one.
    if output.exists() {
        std::fs::remove_file(output).map_err(|e| Error::io(output, e))?;
    }

    let out = Command::new("mkfs.erofs")
        .arg("-T1")
        .arg("-U")
        .arg("00000000-0000-0000-0000-000000000000")
        .arg("--all-root")
        .arg(output)
        .arg(staging_dir)
        .output()
        .map_err(|e| spawn_err("mkfs.erofs", e))?;
    if !out.status.success() {
        return Err(Error::Mkfs {
            code: exit_code(&out.status),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }

    let image = std::fs::read(output).map_err(|e| Error::io(output, e))?;
    Ok(SliceManifest {
        entries,
        erofs_sha256: sha256_hex(&image),
        erofs_size: image.len() as u64,
    })
}

fn which_mkfs() -> Result<(), Error> {
    let probe = Command::new("mkfs.erofs").arg("--help").output();
    match probe {
        Ok(_) => Ok(()),
        Err(e) => Err(spawn_err("mkfs.erofs", e)),
    }
}

/// Classify a process-spawn `io::Error`: a missing binary becomes the
/// distinct [`Error::MkfsMissing`]; anything else is a generic io
/// error tagged with the tool name. Pure, so the NotFound-vs-other
/// split is unit-testable without removing erofs-utils from PATH.
fn spawn_err(tool: &str, e: std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::NotFound {
        Error::MkfsMissing
    } else {
        Error::io(tool, e)
    }
}

/// Process exit code, normalizing signal death (no numeric code) to
/// `-1`. Pure, so the signal-death default is unit-testable.
fn exit_code(status: &std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_err_maps_notfound_to_mkfs_missing() {
        let e = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(matches!(spawn_err("mkfs.erofs", e), Error::MkfsMissing));
    }

    #[test]
    fn spawn_err_maps_other_kinds_to_generic_io() {
        let e = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(matches!(spawn_err("mkfs.erofs", e), Error::Io { .. }));
    }

    #[test]
    fn exit_code_returns_real_code_on_normal_exit() {
        let status = Command::new("sh").arg("-c").arg("exit 3").status().unwrap();
        assert_eq!(exit_code(&status), 3);
    }

    #[test]
    fn exit_code_defaults_to_minus_one_on_signal_death() {
        // `kill -TERM $$` terminates by signal, so `code()` is None and
        // the default must be the negative sentinel, not 1.
        let status = Command::new("sh").arg("-c").arg("kill -TERM $$").status().unwrap();
        assert!(status.code().is_none(), "expected signal death, got {status:?}");
        assert_eq!(exit_code(&status), -1);
    }
}

/// Sign a built slice image with `key`. The signature is over the
/// raw erofs bytes (ed25519, via `pkg-sign`), the same crypto a
/// consumer uses to verify the slice before mounting it.
pub fn sign_slice(slice: &Path, key: &PrivateKey) -> Result<Signature, Error> {
    let bytes = std::fs::read(slice).map_err(|e| Error::io(slice, e))?;
    Ok(pkg_sign::sign_bytes(key, &bytes))
}
