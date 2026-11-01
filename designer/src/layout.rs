//! `<data-dir>/` directory layout: designer's state dir,
//! `/var/lib/dispatcher/designer` on a deployed host
//! (`deploy_env::Layout::component("designer")`).
//!
//! Tracked subtrees are intent (closures, proposals);
//! untracked subtrees are iteration (candidates, journal, logs).
//! See `docs/components/designer.md` for the full table.

use std::path::{Path, PathBuf};

use crate::error::Error;

/// All paths designer reads/writes, anchored at `<data-dir>/`.
#[derive(Debug, Clone)]
pub struct DataDirs {
    /// `<data-dir>/`
    pub root: PathBuf,
    /// `<data-dir>/config.toml`
    pub config_path: PathBuf,
    /// `<data-dir>/closures/`
    pub closures: PathBuf,
    /// `<data-dir>/proposals/`
    pub proposals: PathBuf,
    /// `<data-dir>/candidates/`
    pub candidates: PathBuf,
    /// `<data-dir>/work/`
    pub work: PathBuf,
    /// `<data-dir>/logs/`
    pub logs: PathBuf,
    /// `<data-dir>/journal.sqlite`
    pub journal_path: PathBuf,
    /// `<data-dir>/designer.pid` -- written by `designer run`
    /// while the loop is active; read by designer-mcp to wake the
    /// loop via SIGUSR1 after a decide-class call.
    pub pid_path: PathBuf,
}

impl DataDirs {
    pub fn at(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            config_path: root.join("config.toml"),
            closures: root.join("closures"),
            proposals: root.join("proposals"),
            candidates: root.join("candidates"),
            work: root.join("work"),
            logs: root.join("logs"),
            journal_path: root.join("journal.sqlite"),
            pid_path: root.join("designer.pid"),
            root,
        }
    }

    /// Per-closure package store: `closures/<name>/store/`. The
    /// dispatcher publishes each closure member's build into this
    /// repo-shaped dir (keyed by N-V-R) and resolves later members'
    /// build_deps from it ahead of stage-dev; the designer reaps it
    /// when a member is accepted or abandoned. See
    /// docs/components/designer.md "Closure store".
    pub fn closure_store(&self, closure_name: &str) -> PathBuf {
        self.closures.join(closure_name).join("store")
    }

    /// Per-closure image store: `closures/<name>/images/`, the store's
    /// sibling, where the dispatcher publishes a closure compose. Reaped
    /// with the closure. See docs/design/image-store.md "Closure images".
    pub fn closure_images(&self, closure_name: &str) -> PathBuf {
        self.closures.join(closure_name).join("images")
    }

    /// All subdirectories that must exist after `init`. The journal
    /// file is created separately by `Journal::open_or_init`.
    pub fn required_dirs(&self) -> [&Path; 5] {
        [
            &self.closures,
            &self.proposals,
            &self.candidates,
            &self.work,
            &self.logs,
        ]
    }
}

/// Create every subdirectory in [`DataDirs::required_dirs`].
///
/// Idempotent: rerunning over a populated tree is a no-op. Does
/// not touch the journal or config file -- callers handle those
/// explicitly so the init flow can be split into "is this dir
/// already initialized?" + "go ahead and lay it out".
pub fn init_data_dir(dirs: &DataDirs) -> Result<(), Error> {
    for d in dirs.required_dirs() {
        std::fs::create_dir_all(d)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn paths_anchor_at_root() {
        let dirs = DataDirs::at("/tmp/designer-x");
        assert_eq!(dirs.root, Path::new("/tmp/designer-x"));
        assert_eq!(dirs.closures, Path::new("/tmp/designer-x/closures"));
        assert_eq!(dirs.journal_path, Path::new("/tmp/designer-x/journal.sqlite"));
    }

    #[test]
    fn init_creates_every_subdir() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        init_data_dir(&dirs).unwrap();
        for d in dirs.required_dirs() {
            assert!(d.is_dir(), "missing {:?}", d);
        }
    }

    #[test]
    fn init_is_idempotent() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        init_data_dir(&dirs).unwrap();
        init_data_dir(&dirs).unwrap();
        for d in dirs.required_dirs() {
            assert!(d.is_dir(), "missing {:?}", d);
        }
    }
}
