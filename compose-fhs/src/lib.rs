#![forbid(unsafe_code)]

//! FHS-install backend: materializes a closure onto `/` or a staged tree via pkg-install.
//!
//! Spec: [`docs/components/compose-fhs.md`](../../docs/components/compose-fhs.md).

use std::path::{Path, PathBuf};

use compose_core::{Closure, Composer, CompositionOutput, TriggerMode, TriggerResults};

mod error;

pub use error::Error;

pub use pkg_install::PayloadStore;
pub use pkg_resolve::RepoIndex;

/// Default trigger mode; offline suppression lives in the apply options, not here.
pub const DEFAULT_MODE: TriggerMode = TriggerMode::Online;

/// FHS-install composer; lifetimes mirror `pkg_install::Engine<'r, 's>`.
pub struct FhsComposer<'r, 's> {
    state_root: PathBuf,
    target_root: PathBuf,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
    pending_closure: Option<Closure>,
}

impl<'r, 's> FhsComposer<'r, 's> {
    /// `open_at` with `target_root = "/"`.
    pub fn open(
        state_root: &Path,
        repo: &'r RepoIndex,
        store: &'s dyn PayloadStore,
    ) -> Result<Self, Error> {
        Self::open_at(state_root, Path::new("/"), repo, store)
    }

    pub fn open_at(
        state_root: &Path,
        target_root: &Path,
        repo: &'r RepoIndex,
        store: &'s dyn PayloadStore,
    ) -> Result<Self, Error> {
        Ok(Self {
            state_root: state_root.to_path_buf(),
            target_root: target_root.to_path_buf(),
            repo,
            store,
            pending_closure: None,
        })
    }

    /// Configured state root (parent of `installed/`).
    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    pub fn target_root(&self) -> &Path {
        &self.target_root
    }

    pub fn is_online(&self) -> bool {
        self.target_root == Path::new("/")
    }

    /// Test seam; not part of the spec surface.
    #[doc(hidden)]
    pub fn repo(&self) -> &RepoIndex {
        self.repo
    }

    /// Test seam; not part of the spec surface.
    #[doc(hidden)]
    pub fn store(&self) -> &dyn PayloadStore {
        self.store
    }
}

impl<'r, 's> Composer for FhsComposer<'r, 's> {
    fn write_files(&mut self, closure: &Closure) -> Result<(), compose_core::Error> {
        // Buffered: pkg-install's apply is one transaction, not splittable into phases.
        self.pending_closure = Some(closure.clone());
        Ok(())
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        // Drops ship as ordinary payload files; pkg-install extracts them.
        Ok(())
    }

    // Empty defers to finalize's results; the only mutant is an equivalent one.
    #[cfg_attr(test, mutants::skip)]
    fn run_triggers(
        &mut self,
        _mode: TriggerMode,
    ) -> Result<TriggerResults, compose_core::Error> {
        Ok(TriggerResults::default())
    }

    fn finalize(mut self) -> Result<CompositionOutput, compose_core::Error> {
        let closure = self
            .pending_closure
            .take()
            .ok_or_else(|| Error::WriteFilesSkipped.into_compose_core())?;

        let proc_dir = proc_dir_for(&self.target_root);

        let mut engine = pkg_install::Engine::open_with(
            &self.state_root,
            self.repo,
            self.store,
            self.target_root.clone(),
            proc_dir,
        )
        .map_err(Error::from_pkg_install)?;

        // Only the live system has processes and modules for the GC scan to protect.
        let plan = if self.is_online() {
            engine
                .plan_from_closure(closure)
                .map_err(Error::from_pkg_install)?
        } else {
            pkg_install::Plan::from_closure(self.repo, closure)
                .map_err(Error::from_pkg_install)?
        };

        let tx = engine
            .apply_with(plan, apply_options_for(&self.target_root))
            .map_err(Error::from_pkg_install)?;

        Ok(CompositionOutput {
            artifact: self.target_root,
            triggers: TriggerResults {
                results: tx.triggers_run,
            },
        })
    }
}

// Nothing observes an offline tree until finalize returns, so it needs no barrier before the promote.
pub(crate) fn apply_options_for(target_root: &Path) -> pkg_install::ApplyOptions {
    let online = target_root == Path::new("/");
    pkg_install::ApplyOptions {
        skip_triggers: !online,
        sync: if online {
            pkg_install::SyncPolicy::Barrier
        } else {
            pkg_install::SyncPolicy::Once
        },
        context: compose_core::compose_context(),
        ..Default::default()
    }
}

// Offline: a never-created sentinel, so pkg-gc (NotFound -> empty) never scans host processes.
pub(crate) fn proc_dir_for(target_root: &Path) -> PathBuf {
    if target_root == Path::new("/") {
        PathBuf::from("/proc")
    } else {
        target_root.join(".compose-fhs-no-proc-scan-sentinel")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn online_target_root_gets_live_proc() {
        assert_eq!(proc_dir_for(Path::new("/")), PathBuf::from("/proc"));
    }

    #[test]
    fn buildroot_target_root_gets_sentinel_under_target() {
        let chosen = proc_dir_for(Path::new("/tmp/some-buildroot"));
        assert_eq!(
            chosen,
            PathBuf::from("/tmp/some-buildroot/.compose-fhs-no-proc-scan-sentinel")
        );
    }

    #[test]
    fn online_apply_options_run_triggers_and_sync_behind_a_barrier() {
        let opts = apply_options_for(Path::new("/"));
        assert!(!opts.skip_triggers);
        assert_eq!(opts.sync, pkg_install::SyncPolicy::Barrier);
        assert_eq!(opts.context.kind, "compose");
        assert!(!opts.force);
    }

    #[test]
    fn buildroot_apply_options_skip_triggers_and_sync_once() {
        let opts = apply_options_for(Path::new("/tmp/some-buildroot"));
        assert!(opts.skip_triggers);
        assert_eq!(opts.sync, pkg_install::SyncPolicy::Once);
        assert_eq!(opts.context.kind, "compose");
        assert!(!opts.force);
    }

    #[test]
    fn sentinel_path_does_not_exist_after_choice() {
        let buildroot = tempfile::tempdir().unwrap();
        let chosen = proc_dir_for(buildroot.path());
        assert!(
            !chosen.exists(),
            "sentinel must not exist on disk; finalize relies on NotFound to short-circuit pkg-gc scans"
        );
    }
}
