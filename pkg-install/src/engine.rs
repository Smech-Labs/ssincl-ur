use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pkg_resolve::{Closure, Goal, RepoIndex, Resolver, Selected, StateView};
use pkg_state::State;

use crate::error::Error;
use crate::plan::{FetchSpec, Plan, RemoveBlocker};
use crate::result::TxResult;

/// Transaction engine. Holds the live `pkg-state::State`, a borrowed
/// `RepoIndex`, and the rootfs / proc-dir paths used by the pkg-gc
/// scanner and (eventually) the triggers runner.
///
/// Lifetime `'r` is the borrow of the repo index; the engine is meant
/// to be opened, used for one transaction, and dropped.
pub struct Engine<'r> {
    state: State,
    repo: &'r RepoIndex,
    rootfs: PathBuf,
    proc_dir: PathBuf,
}

/// Open an engine rooted at `state_root` (the parent of `installed/`,
/// `installed.staging/`, `index/`) against the given `repo`. Online
/// install mode -- triggers and GC scans target `/` and `/proc`.
pub fn open<'r>(state_root: &Path, repo: &'r RepoIndex) -> Result<Engine<'r>, Error> {
    Engine::open_with(state_root, repo, PathBuf::from("/"), PathBuf::from("/proc"))
}

impl<'r> Engine<'r> {
    /// Open with explicit rootfs and proc-dir paths. Test harnesses
    /// pass tmpdirs; production calls go through `pkg_install::open`,
    /// which fills in `/` and `/proc`.
    pub fn open_with(
        state_root: &Path,
        repo: &'r RepoIndex,
        rootfs: PathBuf,
        proc_dir: PathBuf,
    ) -> Result<Self, Error> {
        let state = pkg_state::open(state_root).map_err(|e| Error::state(state_root, e))?;
        Ok(Self {
            state,
            repo,
            rootfs,
            proc_dir,
        })
    }

    /// Compute a `Plan` for the given goals. Pure: nothing on disk
    /// changes. The returned plan is reviewable and can be passed to
    /// `apply` (or discarded).
    ///
    /// Scaffold scope: closure, fetches, gc_checks (for `closure.remove`
    /// only), and estimated_disk (sum of payload bytes for the install
    /// and upgrade-new sides) are real. Upgrade-side GC accounting --
    /// where the new version may still satisfy the dependency the old
    /// version was providing -- is left for the apply pass.
    pub fn plan(&self, goals: &[Goal]) -> Result<Plan, Error> {
        let view = state_view_from(&self.state);
        let resolver = Resolver::from_both(self.repo, &view);
        let closure = resolver.resolve(goals)?;
        let fetches = derive_fetches(self.repo, &closure);
        let estimated_disk = sum_install_bytes(self.repo, &closure);
        let gc_checks = self.scan_remove_blockers(&closure);
        Ok(Plan {
            closure,
            fetches,
            gc_checks,
            estimated_disk,
        })
    }

    /// Apply a plan: fetch, verify, extract, commit metadata, run
    /// triggers. Not yet implemented in this scaffold -- the public
    /// surface is locked, the wiring lands in the next pass.
    pub fn apply(&mut self, plan: Plan) -> Result<TxResult, Error> {
        Err(Error::NotImplemented(
            plan.closure.install.len() + plan.closure.remove.len() + plan.closure.upgrade.len(),
        ))
    }

    /// Borrow the underlying state -- useful for tests asserting that
    /// `apply` did not mutate disk on the not-implemented path.
    pub fn state(&self) -> &State {
        &self.state
    }

    fn scan_remove_blockers(&self, closure: &Closure) -> Vec<RemoveBlocker> {
        if closure.remove.is_empty() {
            return Vec::new();
        }
        let candidates: BTreeSet<pkg_state::PackageId> = closure
            .remove
            .iter()
            .filter_map(|sel| state_id_for(&self.state, sel))
            .collect();
        if candidates.is_empty() {
            return Vec::new();
        }
        let scanner = pkg_gc::Scanner::new(self.rootfs.clone(), self.proc_dir.clone());
        scanner
            .check_removable_set(&self.state, &candidates)
            .into_iter()
            .map(|(package, reason)| RemoveBlocker { package, reason })
            .collect()
    }
}

fn state_view_from(state: &State) -> StateView {
    let manifests = state.list().map(|(_, m)| m.clone());
    StateView::from_manifests(manifests)
}

/// Walk the closure and emit one `FetchSpec` per Selected that needs
/// bytes (installs and the new side of upgrades). Removals don't fetch.
fn derive_fetches(repo: &RepoIndex, closure: &Closure) -> Vec<FetchSpec> {
    let mut fetches = Vec::with_capacity(closure.install.len() + closure.upgrade.len());
    for sel in &closure.install {
        if let Some(spec) = fetch_for(repo, sel) {
            fetches.push(spec);
        }
    }
    for (_, new) in &closure.upgrade {
        if let Some(spec) = fetch_for(repo, new) {
            fetches.push(spec);
        }
    }
    fetches
}

fn fetch_for(repo: &RepoIndex, selected: &Selected) -> Option<FetchSpec> {
    let manifest = repo_manifest(repo, selected)?;
    Some(FetchSpec {
        selected: selected.clone(),
        meta_sha256: canonical_sha256_hex(manifest),
        data_sha256: manifest.payload.sha256.clone(),
        data_size: manifest.payload.size,
    })
}

fn sum_install_bytes(repo: &RepoIndex, closure: &Closure) -> u64 {
    let mut total: u64 = 0;
    for sel in &closure.install {
        if let Some(m) = repo_manifest(repo, sel) {
            total = total.saturating_add(m.payload.size);
        }
    }
    for (_, new) in &closure.upgrade {
        if let Some(m) = repo_manifest(repo, new) {
            total = total.saturating_add(m.payload.size);
        }
    }
    total
}

fn repo_manifest<'a>(repo: &'a RepoIndex, selected: &Selected) -> Option<&'a pkg_format::Manifest> {
    repo.candidates(&selected.id)
        .iter()
        .find(|m| m.package.version == selected.version)
}

fn state_id_for(state: &State, sel: &Selected) -> Option<pkg_state::PackageId> {
    state
        .list()
        .find(|(_, m)| {
            m.package.name == sel.id.name
                && m.package.subpkg == sel.id.subpkg
                && m.package.version == sel.version
        })
        .map(|(id, _)| id.clone())
}

fn canonical_sha256_hex(manifest: &pkg_format::Manifest) -> String {
    use sha2::Digest;
    let bytes = pkg_format::canonical_bytes(manifest);
    let digest = sha2::Sha256::digest(&bytes);
    hex::encode(digest)
}
