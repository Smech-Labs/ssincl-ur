use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pkg_resolve::{Closure, Goal, RepoIndex, Resolver, Selected, StateView};
use pkg_state::State;

use crate::error::Error;
use crate::plan::{FetchSpec, Plan, RemoveBlocker};
use crate::result::TxResult;
use crate::store::PayloadStore;

/// Transaction engine. Holds the live `pkg-state::State`, a borrowed
/// `RepoIndex`, a borrowed `PayloadStore`, and the rootfs / proc-dir
/// paths used by the pkg-gc scanner and (eventually) the triggers
/// runner.
///
/// Lifetime `'r` is the borrow of the repo index; `'s` is the borrow
/// of the payload store. The engine is meant to be opened, used for
/// one transaction, and dropped.
pub struct Engine<'r, 's> {
    state: State,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
    rootfs: PathBuf,
    proc_dir: PathBuf,
}

/// Open an engine rooted at `state_root` (the parent of `installed/`,
/// `installed.staging/`, `index/`) against the given `repo` and
/// `store`. Online install mode -- triggers and GC scans target `/`
/// and `/proc`.
pub fn open<'r, 's>(
    state_root: &Path,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<Engine<'r, 's>, Error> {
    Engine::open_with(
        state_root,
        repo,
        store,
        PathBuf::from("/"),
        PathBuf::from("/proc"),
    )
}

impl<'r, 's> Engine<'r, 's> {
    /// Open with explicit rootfs and proc-dir paths. Test harnesses
    /// pass tmpdirs; production calls go through `pkg_install::open`,
    /// which fills in `/` and `/proc`.
    pub fn open_with(
        state_root: &Path,
        repo: &'r RepoIndex,
        store: &'s dyn PayloadStore,
        rootfs: PathBuf,
        proc_dir: PathBuf,
    ) -> Result<Self, Error> {
        let state = pkg_state::open(state_root).map_err(|e| Error::state(state_root, e))?;
        Ok(Self {
            state,
            repo,
            store,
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

    /// Apply a plan. Install-only happy path is wired up:
    ///
    /// 1. Reject removes / upgrades up front (next chunk of work).
    /// 2. Reject if any GC blockers are present (the override knob
    ///    lives in `--force`-style call sites which haven't landed
    ///    yet; refuse defensively for now).
    /// 3. For each `FetchSpec`, ask the store for a streaming
    ///    `Read`, then drive `pkg_payload::PayloadReader` to extract
    ///    bytes onto the rootfs. `extract_to` does its own per-file
    ///    hash verification before each rename, so a tampered or
    ///    truncated payload aborts before any committed file lands.
    /// 4. After every payload is on disk, open a `pkg-state`
    ///    `Transaction`, stage every install-side manifest, and
    ///    commit. The metadata commit is what actually marks the
    ///    transaction as done; a crash before commit leaves the
    ///    payload bytes on disk but no metadata, and pkg-state's
    ///    recovery handles the next-open cleanup.
    /// 5. Triggers and needs-restart are not wired yet; the
    ///    `TxResult` carries the install IDs and empty trigger /
    ///    restart vectors.
    pub fn apply(&mut self, plan: Plan) -> Result<TxResult, Error> {
        if !plan.closure.remove.is_empty() {
            return Err(Error::RemoveNotYetImplemented(plan.closure.remove.len()));
        }
        if !plan.closure.upgrade.is_empty() {
            return Err(Error::UpgradeNotYetImplemented(plan.closure.upgrade.len()));
        }
        if !plan.gc_checks.is_empty() {
            return Err(Error::Blocked(plan.gc_checks));
        }

        for fetch in &plan.fetches {
            let manifest = repo_manifest(self.repo, &fetch.selected)
                .ok_or_else(|| Error::ManifestMissing(fetch.selected.clone()))?;
            let reader = self
                .store
                .open(&fetch.data_sha256)
                .map_err(|source| Error::Store {
                    sha256: fetch.data_sha256.clone(),
                    source,
                })?;
            let mut payload = pkg_payload::open(reader, manifest);
            payload
                .extract_to(&self.rootfs)
                .map_err(|source| Error::Payload {
                    selected: fetch.selected.clone(),
                    source,
                })?;
        }

        let state_root = self.state.root().to_path_buf();
        let mut txn = self
            .state
            .begin_transaction()
            .map_err(|e| Error::state(&state_root, e))?;
        let mut installed = Vec::with_capacity(plan.closure.install.len());
        for sel in &plan.closure.install {
            let manifest = repo_manifest(self.repo, sel)
                .ok_or_else(|| Error::ManifestMissing(sel.clone()))?;
            installed.push(pkg_state::PackageId::from_manifest(manifest));
            txn.add(manifest.clone())
                .map_err(|e| Error::state(&state_root, e))?;
        }
        txn.commit().map_err(|e| Error::state(&state_root, e))?;

        Ok(TxResult {
            installed,
            removed: Vec::new(),
            triggers_run: Vec::new(),
            needs_restart: Vec::new(),
        })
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
