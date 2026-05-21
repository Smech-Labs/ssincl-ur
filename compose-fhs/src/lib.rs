#![forbid(unsafe_code)]

//! FHS-install backend for urlinux composition.
//!
//! Materializes a closure of packages onto a target filesystem path:
//!
//! - `target_root = "/"` -- system install. The canonical online-install
//!   path; equivalent in scope to invoking `pkg-install` directly.
//! - `target_root != "/"` -- buildroot or any other staged tree, per
//!   [`docs/design/buildroot.md`](../../docs/design/buildroot.md). The
//!   produced tree is byte-identical to the `/`-rooted materialization
//!   modulo path prefix, which is what makes hermetic builds
//!   reproducible.
//!
//! Spec: [`docs/components/compose-fhs.md`](../../docs/components/compose-fhs.md).
//!
//! This crate is the thin `Composer`-trait wrapper that exposes the
//! `pkg-install` flow under `compose-core`'s unified composition API.
//! All of the actual work (plan, fetch, extract, commit, triggers)
//! lives in `pkg-install`; `write_files` and `apply_drops` buffer the
//! closure and `finalize` drives the whole transaction in one shot
//! against `pkg_install::Engine::apply`.
//!
//! **Trigger model in this crate.** `pkg-install` runs triggers in its
//! own `apply` flow, which compose-fhs drives from `finalize`. The
//! `Composer::run_triggers` method therefore returns an empty
//! `TriggerResults`; the real per-rule results (when triggers do run)
//! land on `CompositionOutput.triggers` from `finalize`, and
//! `compose-core`'s merge step (empty `run_triggers` -> defer to
//! `finalize`'s value) keeps the pipeline shape honest.
//!
//! The spec invariant "triggers run only when `target_root == /`" is
//! enforced at the apply-options layer: `finalize` calls
//! `Engine::apply_with(plan, ApplyOptions { skip_triggers:
//! !self.is_online(), .. })`. For online installs triggers dispatch
//! against `/` post-commit (the canonical pkg-install path); for
//! buildroot / staged-tree materializations the trigger rules are
//! suppressed entirely and `TxResult.triggers_run` comes back empty.

use std::path::{Path, PathBuf};

use compose_core::{Closure, Composer, CompositionOutput, TriggerMode, TriggerResults};

mod error;

pub use error::Error;

// Re-export the trait/type vocabulary callers need to construct an
// `FhsComposer`. compose-core already re-exports `Closure` /
// `RepoIndex`; pkg-install owns `PayloadStore`.
pub use pkg_install::PayloadStore;
pub use pkg_resolve::RepoIndex;

/// Default trigger mode for the FHS backend.
///
/// Online installs run triggers on the live system after `pkg-install`
/// commits. The spec invariant ("triggers run only when `target_root
/// == /`") is informational at the Composer level: see the crate-
/// level docs for the open caveat around buildroot trigger safety.
pub const DEFAULT_MODE: TriggerMode = TriggerMode::Online;

/// FHS-install composer.
///
/// Lifetime `'r` is the borrow of the repo index; `'s` is the borrow
/// of the payload store. They mirror `pkg_install::Engine<'r, 's>`.
pub struct FhsComposer<'r, 's> {
    state_root: PathBuf,
    target_root: PathBuf,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
    /// Buffered by `write_files`; consumed by `finalize`. Some after
    /// the pipeline has called `write_files`; None initially and after
    /// `finalize`.
    pending_closure: Option<Closure>,
}

impl<'r, 's> FhsComposer<'r, 's> {
    /// System-install constructor: equivalent to
    /// `open_at(state_root, Path::new("/"), repo, store)`.
    pub fn open(
        state_root: &Path,
        repo: &'r RepoIndex,
        store: &'s dyn PayloadStore,
    ) -> Result<Self, Error> {
        Self::open_at(state_root, Path::new("/"), repo, store)
    }

    /// General constructor with explicit target rootfs. Used for
    /// buildroots (per `docs/design/buildroot.md`) and for any
    /// staged-tree materialization that's not the live system.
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

    /// Configured target rootfs. `Path::new("/")` for online installs;
    /// a tmpdir for buildroots.
    pub fn target_root(&self) -> &Path {
        &self.target_root
    }

    /// True when this composer is materializing onto the live system
    /// (`target_root == "/"`). The spec invariant on triggers hinges
    /// on this.
    pub fn is_online(&self) -> bool {
        self.target_root == Path::new("/")
    }

    /// Borrow the held `RepoIndex`. Test seam; not part of the spec
    /// surface.
    #[doc(hidden)]
    pub fn repo(&self) -> &RepoIndex {
        self.repo
    }

    /// Borrow the held `PayloadStore`. Test seam; not part of the spec
    /// surface.
    #[doc(hidden)]
    pub fn store(&self) -> &dyn PayloadStore {
        self.store
    }
}

impl<'r, 's> Composer for FhsComposer<'r, 's> {
    fn write_files(&mut self, closure: &Closure) -> Result<(), compose_core::Error> {
        // Buffer the closure for finalize. pkg-install's apply path is
        // atomic (plan -> fetch -> extract -> state-commit -> unlink
        // -> triggers) and not naturally splittable into compose-core's
        // four phases. Hand the whole transaction to it in finalize.
        self.pending_closure = Some(closure.clone());
        Ok(())
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        // FHS: drops (sysusers.d, tmpfiles.d, preset, factory) ship as
        // ordinary files in package payloads. pkg-install places them
        // as part of regular file extraction; the live system's
        // systemd reacts at activation time. No per-phase work needed
        // here for the FHS backend.
        Ok(())
    }

    // `Ok(TriggerResults::default())` is provably equivalent to
    // `Ok(Default::default())` here, so cargo-mutants would otherwise
    // report a permanent missed mutant on this stub. The function is
    // structurally a deferral marker (see the trigger-model section in
    // this file's crate-level docs); compose-core's pipeline merge
    // treats an empty value as "results land on finalize" so there is
    // nothing distinguishable to test.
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
            .ok_or_else(|| Error::WriteFilesSkipped.into_compose_core_owned())?;

        let mut engine = pkg_install::Engine::open_with(
            &self.state_root,
            self.repo,
            self.store,
            self.target_root.clone(),
            PathBuf::from("/proc"),
        )
        .map_err(Error::from_pkg_install)?;

        // Online installs (target_root == "/") materialize onto the
        // live system and must respect pkg-install's GC safety net:
        // running processes that pin the old version of an upgraded
        // library, loaded kernel modules about to be replaced, etc.
        // Plan::from_closure (the pure no-GC constructor) is the
        // right tool for buildroot materialization where no live
        // /proc applies; routing the online path through there
        // silently skipped the entire --force machinery.
        // Engine::plan_from_closure runs the same scan plan() does.
        let plan = if self.is_online() {
            engine
                .plan_from_closure(closure)
                .map_err(Error::from_pkg_install)?
        } else {
            pkg_install::Plan::from_closure(self.repo, closure)
                .map_err(Error::from_pkg_install)?
        };

        let opts = pkg_install::ApplyOptions {
            force: false,
            skip_triggers: !self.is_online(),
        };
        let tx = engine
            .apply_with(plan, opts)
            .map_err(Error::from_pkg_install)?;

        Ok(CompositionOutput {
            artifact: self.target_root,
            triggers: TriggerResults {
                results: tx.triggers_run,
            },
        })
    }
}
