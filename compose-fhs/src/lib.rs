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
//! Most of the actual work (plan, fetch, extract, commit, triggers)
//! lives in `pkg-install`; the `repo` and `store` constructor
//! parameters thread directly through to `pkg_install::open`.
//!
//! **Scaffold state.** Constructors take the full set of parameters
//! `pkg_install::Engine` needs (state root, target root, `&RepoIndex`,
//! `&dyn PayloadStore`); the `Composer` trait bodies are not yet
//! wired to the engine. The next unblocker is a pkg-install API
//! decision -- see `STATUS.toml`.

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
/// commits; the spec invariant ("triggers run only when `target_root
/// == /`") falls out of this. Buildroot materializations skip the
/// trigger phase regardless of what the caller passes -- the staged
/// tree is throwaway and there is no live system to trigger against.
pub const DEFAULT_MODE: TriggerMode = TriggerMode::Online;

/// FHS-install composer.
///
/// Holds the state-root path (parent of `installed/`, `installed.staging/`,
/// `index/`), the target rootfs path, and references to the
/// `RepoIndex` + `PayloadStore` that `pkg_install::Engine` consumes.
/// `target_root == "/"` is the online-install case; any other path is
/// a buildroot or staged tree.
///
/// Lifetime `'r` is the borrow of the repo index; `'s` is the borrow
/// of the payload store. They mirror `pkg_install::Engine<'r, 's>`.
pub struct FhsComposer<'r, 's> {
    state_root: PathBuf,
    target_root: PathBuf,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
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
    ///
    /// The constructor does no filesystem work today; it captures the
    /// inputs and defers engine open to the first `Composer` method.
    /// That keeps the "open then later use" idiom cheap and
    /// side-effect-free, which matters for the buildroot lifecycle
    /// (open very early, materialize once the closure is known).
    ///
    /// `repo` and `store` mirror `pkg_install::open`'s parameters so
    /// this crate stays the thin wrapper the spec calls for.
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
    /// (`target_root == "/"`). Triggers run online only in this case;
    /// buildroots skip them.
    pub fn is_online(&self) -> bool {
        self.target_root == Path::new("/")
    }

    /// Borrow the held `RepoIndex`. Visible for testing the
    /// constructor-capture contract; not part of the spec surface.
    #[doc(hidden)]
    pub fn repo(&self) -> &RepoIndex {
        self.repo
    }

    /// Borrow the held `PayloadStore`. Same visibility note as `repo`.
    #[doc(hidden)]
    pub fn store(&self) -> &dyn PayloadStore {
        self.store
    }
}

impl<'r, 's> Composer for FhsComposer<'r, 's> {
    fn write_files(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        Err(Error::NotImplemented("write_files").into_compose_core())
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        Err(Error::NotImplemented("apply_drops").into_compose_core())
    }

    fn run_triggers(
        &mut self,
        _mode: TriggerMode,
    ) -> Result<TriggerResults, compose_core::Error> {
        // Per the spec invariant: triggers run only when target_root == "/".
        // For Online mode against /, pkg-install owns the live-system run
        // (post-commit, in the apply path), so this method returns an empty
        // TriggerResults and lets pkg-install fill it in.
        //
        // For target_root != "/" (buildroot), we return empty and skip
        // running triggers entirely.
        //
        // The full wiring lands with the pkg-install delegation chunk; for
        // now the scaffold returns an empty result so the pipeline shape
        // is observable.
        Ok(TriggerResults::default())
    }

    fn finalize(self) -> Result<CompositionOutput, compose_core::Error> {
        Err(Error::NotImplemented("finalize").into_compose_core_owned())
    }
}
