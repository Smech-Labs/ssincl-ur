#![forbid(unsafe_code)]

mod check;
pub mod elf;
pub mod proc_maps;
pub mod proc_modules;
mod restart;

pub use check::{RemoveBlocker, check_removable};
pub use restart::{NeedsRestart, RestartScanUnavailable, needs_restart};

use std::path::{Path, PathBuf};

use pkg_format::{FileEntry, Manifest, RegularFile};

pub(crate) fn regular_files(manifest: &Manifest) -> impl Iterator<Item = &RegularFile> {
    manifest.files.iter().filter_map(|f| match f {
        FileEntry::Regular(r) => Some(r),
        _ => None,
    })
}

/// Filesystem and /proc sources used by the scanner. Defaults to a real
/// system view; tests inject fake roots.
#[derive(Debug, Clone)]
pub struct Scanner {
    pub rootfs: PathBuf,
    pub proc_dir: PathBuf,
}

impl Default for Scanner {
    fn default() -> Self {
        Self {
            rootfs: PathBuf::from("/"),
            proc_dir: PathBuf::from("/proc"),
        }
    }
}

impl Scanner {
    pub fn new(rootfs: impl Into<PathBuf>, proc_dir: impl Into<PathBuf>) -> Self {
        Self { rootfs: rootfs.into(), proc_dir: proc_dir.into() }
    }

    pub(crate) fn resolve(&self, abs_path: &Path) -> PathBuf {
        let stripped = abs_path.strip_prefix("/").unwrap_or(abs_path);
        self.rootfs.join(stripped)
    }
}
