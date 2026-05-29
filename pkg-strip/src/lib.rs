#![forbid(unsafe_code)]
//! ELF stripping and debug-symbol separation for urlinux package builds.
//!
//! Runs inside `pkg-build`'s build phase, after install and before
//! `walk_staging` captures file hashes -- stripping mutates binary
//! content, so the manifest must hash the stripped binary that ships.
//! The build-id is read Rust-native here; the debug-section separation
//! itself is delegated to `eu-strip` (elfutils) via [`Separator`].
//!
//! Authoritative spec: `docs/design/debuginfo.md`.
//!
//! Status: scaffold. The pure helpers ([`is_elf`], [`read_build_id`],
//! [`scan`], and the `layout` functions) are implemented; [`strip_tree`]
//! returns [`Error::NotImplemented`] until the destructive rewrite and
//! build-id relinking land alongside the pkg-build wiring.

use std::fs;
use std::path::Path;

mod elf;
mod error;
mod layout;

pub use elf::{is_elf, read_build_id};
pub use error::Error;
pub use layout::{build_id_link_path, debug_file_path, eu_strip_argv};

/// One ELF file discovered in a staging tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfScan {
    /// Path relative to the staging root, with a leading `/`.
    pub install_path: String,
    /// Build-id read from the ELF, or `None` if absent or unreadable.
    pub build_id: Option<String>,
}

/// A binary that was stripped, paired with the build-id recorded for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedBinary {
    pub install_path: String,
    pub build_id: Option<String>,
}

/// A non-fatal condition surfaced for maintainer review (e.g. an ELF that
/// shipped without a build-id when one was expected).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripWarning {
    pub install_path: String,
    pub message: String,
}

/// Result of stripping a staging tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StripOutcome {
    pub stripped: Vec<StrippedBinary>,
    pub debug_files: Vec<String>,
    pub warnings: Vec<StripWarning>,
}

/// Knobs for a strip pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripConfig {
    /// Warn when an ELF carries no build-id (the toolchain should always
    /// emit one; a missing id usually means a prebuilt blob slipped in).
    pub warn_missing_build_id: bool,
}

impl Default for StripConfig {
    fn default() -> Self {
        Self { warn_missing_build_id: true }
    }
}

/// Separates debug data out of an ELF binary into `debug_out`, strips the
/// binary in place, and leaves a `.gnu_debuglink`. Implemented by the caller
/// so the actual `eu-strip` process runs inside pkg-build's sandbox.
pub trait Separator {
    fn separate(&self, input: &Path, debug_out: &Path) -> Result<(), Error>;
}

/// Walk a staging tree and return every ELF file, sorted by install path.
/// A file with ELF magic but an unreadable build-id is still reported with
/// `build_id: None` -- that is a downstream warning, not a scan failure.
pub fn scan(staging: &Path) -> Result<Vec<ElfScan>, Error> {
    let mut out = Vec::new();
    scan_dir(staging, staging, &mut out)?;
    out.sort_by(|a, b| a.install_path.cmp(&b.install_path));
    Ok(out)
}

fn scan_dir(root: &Path, dir: &Path, out: &mut Vec<ElfScan>) -> Result<(), Error> {
    let entries = fs::read_dir(dir).map_err(|source| Error::Io { path: dir.to_path_buf(), source })?;
    for entry in entries {
        let entry = entry.map_err(|source| Error::Io { path: dir.to_path_buf(), source })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|source| Error::Io { path: path.clone(), source })?;
        if meta.is_dir() {
            scan_dir(root, &path, out)?;
        } else if meta.is_file() {
            let data = fs::read(&path).map_err(|source| Error::Io { path: path.clone(), source })?;
            if !is_elf(&data) {
                continue;
            }
            let build_id = read_build_id(&data).unwrap_or(None);
            let install_path = install_path_of(root, &path)?;
            out.push(ElfScan { install_path, build_id });
        }
    }
    Ok(())
}

fn install_path_of(root: &Path, path: &Path) -> Result<String, Error> {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rel = rel.to_str().ok_or_else(|| Error::NonUtf8Path(path.to_path_buf()))?;
    Ok(format!("/{rel}"))
}

/// Strip every ELF in `staging`, writing debug data into `/usr/lib/debug`.
pub fn strip_tree(
    _staging: &Path,
    _separator: &dyn Separator,
    _config: &StripConfig,
) -> Result<StripOutcome, Error> {
    Err(Error::NotImplemented(
        "strip_tree: walk + eu-strip separate + build-id relink",
    ))
}
