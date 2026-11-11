use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pkg_format::Manifest;

use crate::history::{self, TxnContext};
use crate::journal::{
    APPLIED_MARKER, PLAN_FILE, Plan, PlanEntry, RootsPlan, check_id, write_applied_marker,
};
use crate::lock::StoreLock;
use crate::{Error, MANIFEST_FILE, PackageId, ROOTS_FILE, Roots, RootsEdit, State};

pub(crate) const STAGED_HISTORY: &str = "history";
pub(crate) const STAGED_ROOTS: &str = "roots.toml";

const ALIAS_OCCUPIED: &str =
    "a package with a different subpkg/variant split already occupies its directory";

static TXN_COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct Transaction<'a> {
    state: &'a mut State,
    txn_dir: PathBuf,
    adds: BTreeMap<PackageId, Manifest>,
    removes: BTreeSet<PackageId>,
    seq: u64,
    context: TxnContext,
    roots_before: Roots,
    roots_after: Roots,
    finished: bool,
    /// Held for the whole transaction so no concurrent `State::open` can
    /// mistake this txn dir for an orphan and roll it back mid-commit, and
    /// so two commits cannot interleave their renames. Released on drop,
    /// including on a crash -- which is precisely when recovery should run.
    _lock: StoreLock,
}

impl<'a> Transaction<'a> {
    pub(crate) fn begin(state: &'a mut State) -> Result<Self, Error> {
        let lock = StoreLock::acquire(&state.lock_path())?;
        // Under the lock every txn dir is an orphan. Left for the next open,
        // its rollback would land on top of what this transaction commits.
        crate::state::recover_orphan_txns(state.root())?;
        state.reload_locked()?;
        let seq = history::next_seq(state.root())?;
        let roots_before = Roots::load(&state.root().join(ROOTS_FILE))?;
        let n = TXN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let txn_dir = state
            .staging_dir()
            .join(format!("txn-{}-{}", std::process::id(), n));
        fs::create_dir_all(&txn_dir).map_err(|e| Error::io(&txn_dir, e))?;
        Ok(Self {
            state,
            txn_dir,
            adds: BTreeMap::new(),
            removes: BTreeSet::new(),
            seq,
            context: TxnContext::default(),
            roots_after: roots_before.clone(),
            roots_before,
            finished: false,
            _lock: lock,
        })
    }

    /// The number this transaction's record carries if it commits a change.
    /// Allocated at begin, under the lock, so nothing else can take it.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn set_context(&mut self, ctx: TxnContext) {
        self.context = ctx;
    }

    /// For a field only known once [`Transaction::seq`] is: a rollback's
    /// pins file is named after its own number.
    pub fn context_mut(&mut self) -> &mut TxnContext {
        &mut self.context
    }

    /// The roots this transaction leaves, starting from what `roots.toml`
    /// held when the lock was taken.
    pub fn roots_mut(&mut self) -> &mut Roots {
        &mut self.roots_after
    }

    pub fn edit_roots(&mut self, edit: &RootsEdit) {
        edit.apply(&mut self.roots_after);
    }

    pub fn add(&mut self, manifest: Manifest) -> Result<(), Error> {
        let id = PackageId::from_manifest(&manifest);
        untrackable(&id)?;
        if self.adds.contains_key(&id) {
            return Err(Error::AlreadyStaged(id));
        }
        self.check_no_path_alias(&id)?;
        self.check_no_mode_conflict(&id)?;

        let staged_pkg_dir = self.txn_dir.join("add").join(id.relative_path());
        let manifest_path = staged_pkg_dir.join(MANIFEST_FILE);
        let bytes = pkg_format::canonical_bytes(&manifest);
        repo_layout::atomic_write(&manifest_path, &bytes)
            .map_err(|e| Error::io(&manifest_path, e))?;

        self.adds.insert(id, manifest);
        Ok(())
    }

    // A multi-installable kernel:bin at 6.1.0-1 and a single-instance
    // kernel:bin/6.1.0-1 are different ids that resolve to the same
    // installed/kernel/bin/6.1.0-1/, and pkg-format admits both. The
    // second one committed silently overwrote the first's manifest --
    // no error, no backup, and an in-memory map listing two packages
    // where the store holds one. A removal staged in the same
    // transaction is fine: the remove loop moves the old manifest to
    // backup/ before the add lands, which is how a package legitimately
    // changes which side of the split its version sits on.
    fn check_no_path_alias(&self, id: &PackageId) -> Result<(), Error> {
        let Some(alias) = id.path_alias() else {
            return Ok(());
        };
        let claimed = self.adds.contains_key(&alias)
            || (self.state.get(&alias).is_some() && !self.removes.contains(&alias));
        if claimed {
            return Err(Error::UntrackableId {
                id: id.clone(),
                reason: ALIAS_OCCUPIED,
            });
        }
        Ok(())
    }

    // A given (name, subpkg) is either always single-instance (variant=None)
    // or always multi-installable (variant=Some). Per docs/design/install.md
    // the mode is a per-package property; mixing modes would commit two
    // manifests at colliding paths and is invalid by design. Reject here
    // rather than letting commit fail with an opaque rename collision.
    //
    // Judged against the post-commit set, not the pre-state: commit runs
    // the remove loop before the add loop, so a staged-for-removal id is
    // already out of installed/ by the time the adds land. Removes only
    // grow, so a later one cannot invalidate an earlier add -- but it does
    // mean a mode change has to stage its remove before its add.
    fn check_no_mode_conflict(&self, id: &PackageId) -> Result<(), Error> {
        let existing = self
            .state
            .list()
            .map(|(eid, _)| eid)
            .filter(|eid| !self.removes.contains(*eid))
            .chain(self.adds.keys())
            .find(|eid| {
                eid.name == id.name
                    && eid.subpkg == id.subpkg
                    && eid.variant.is_some() != id.variant.is_some()
            });
        if let Some(eid) = existing {
            return Err(Error::ModeConflict {
                name: id.name.clone(),
                subpkg: id.subpkg.clone(),
                existing: mode_label(&eid.variant),
                attempted: mode_label(&id.variant),
            });
        }
        Ok(())
    }

    pub fn remove(&mut self, id: &PackageId) -> Result<(), Error> {
        untrackable(id)?;
        if self.state.get(id).is_none() {
            return Err(Error::NotInstalled(id.clone()));
        }
        self.removes.insert(id.clone());
        Ok(())
    }

    /// Read-only view of packages staged for addition in this transaction.
    /// Order is the BTreeMap iteration order (sorted by PackageId).
    pub fn staged_adds(&self) -> impl Iterator<Item = (&PackageId, &Manifest)> {
        self.adds.iter()
    }

    /// Read-only view of packages staged for removal in this transaction.
    /// Order is the BTreeSet iteration order (sorted by PackageId).
    pub fn staged_removes(&self) -> impl Iterator<Item = &PackageId> {
        self.removes.iter()
    }

    /// Read-only borrow of the underlying state. Lets a consumer that holds
    /// a `&Transaction` look up the manifests of staged-remove ids without
    /// needing a separate `&State` borrow (which would conflict with the
    /// `&mut State` the Transaction itself holds).
    pub fn state(&self) -> &State {
        self.state
    }

    /// `Ok(Some(seq))` names the record written; `Ok(None)` means the
    /// transaction changed nothing and consumed no number.
    pub fn commit(mut self) -> Result<Option<u64>, Error> {
        let root = self.state.root().to_path_buf();
        let installed = self.state.installed_dir();
        let backup_root = self.txn_dir.join("backup");

        // An in-place add overwrites the only copy of the old manifest, so it
        // is backed up and planned as a remove for rollback to restore. By
        // path, since a staged remove of an alias id already covers it.
        let staged_out: BTreeSet<PathBuf> =
            self.removes.iter().map(PackageId::relative_path).collect();
        let mut displaced: Vec<PackageId> = Vec::new();
        for id in self.adds.keys() {
            let rel = id.relative_path();
            let on_disk = installed.join(&rel).join(MANIFEST_FILE);
            if staged_out.contains(&rel) || !crate::state::present(&on_disk)? {
                continue;
            }
            let bytes = fs::read(&on_disk).map_err(|e| Error::io(&on_disk, e))?;
            let existing = pkg_format::parse_installed(&bytes).map_err(|e| Error::parse(&on_disk, e))?;
            if PackageId::from_manifest(&existing) != *id {
                return Err(Error::UntrackableId {
                    id: id.clone(),
                    reason: ALIAS_OCCUPIED,
                });
            }
            displaced.push(id.clone());
        }

        let recorded = history::build(
            self.seq,
            &self.context,
            self.state.manifests_map(),
            &self.adds,
            &self.removes,
            &self.roots_before,
            &self.roots_after,
        );
        if self.adds.is_empty() && self.removes.is_empty() && recorded.is_none() {
            fs::remove_dir_all(&self.txn_dir).map_err(|e| Error::io(&self.txn_dir, e))?;
            self.finished = true;
            return Ok(None);
        }
        // A reinstall of the same builds still rewrites their manifests,
        // but it changed nothing a record would show.
        if let Some((record, snapshot)) = &recorded {
            history::write_staged(&self.txn_dir.join(STAGED_HISTORY), record, snapshot)?;
        }

        let roots_path = root.join(ROOTS_FILE);
        let roots_plan = if self.roots_after == self.roots_before {
            None
        } else {
            let staged = self.txn_dir.join(STAGED_ROOTS);
            repo_layout::atomic_write(&staged, self.roots_after.to_toml()?.as_bytes())
                .map_err(|e| Error::io(&staged, e))?;
            Some(RootsPlan {
                existed: crate::state::present(&roots_path)?,
            })
        };

        // Without a plan, recovery cannot tell a landed add from what was there.
        let plan = Plan {
            adds: self.adds.keys().map(PlanEntry::from).collect(),
            removes: self
                .removes
                .iter()
                .chain(displaced.iter())
                .map(PlanEntry::from)
                .collect(),
            roots: roots_plan,
        };
        plan.write_durably(&self.txn_dir.join(PLAN_FILE))?;

        // From here the txn dir is the only way back: Drop must not remove it.
        self.finished = true;

        maybe_crash_at("after-plan-write");

        let apply = (|| -> Result<(), Error> {
            let mut dirs_to_fsync: BTreeSet<PathBuf> = BTreeSet::new();
            let record = |dirs: &mut BTreeSet<PathBuf>, dir: PathBuf| {
                if let Some(parent) = dir.parent() {
                    dirs.insert(parent.to_path_buf());
                }
                dirs.insert(dir);
            };

            // Move the manifest, never the directory that holds it.
            // `installed/<name>/<subpkg>/` is shared: a subpkg that is a
            // path prefix of another one ("lang" vs "lang/en") nests the
            // deeper package's directory inside this one, and so does a
            // multi-installable variant. Renaming the directory carries
            // those off to backup/ with no plan entry naming them, and
            // the txn dir is deleted at the end of a successful commit.
            for id in self.removes.iter().chain(displaced.iter()) {
                let rel = id.relative_path();
                let target = installed.join(&rel);
                let backup = backup_root.join(&rel);
                fs::create_dir_all(&backup).map_err(|e| Error::io(&backup, e))?;
                let from = target.join(MANIFEST_FILE);
                let to = backup.join(MANIFEST_FILE);
                fs::rename(&from, &to).map_err(|e| Error::io(&from, e))?;
                record(&mut dirs_to_fsync, backup);
                record(&mut dirs_to_fsync, prune_if_empty(&target));
            }

            maybe_crash_at("after-removes-before-adds");
            maybe_fail_at("after-removes-before-adds")?;

            // Symmetrically: land the manifest into the target directory
            // rather than renaming a directory onto it. A directory
            // rename fails outright (ENOTEMPTY) when anything else lives
            // under the target, which is exactly the prefix-subpkg and
            // variant case above; a file rename is still the atomic
            // replace the commit guarantee rests on.
            for id in self.adds.keys() {
                let rel = id.relative_path();
                let staged = self.txn_dir.join("add").join(&rel);
                let target = installed.join(&rel);
                fs::create_dir_all(&target).map_err(|e| Error::io(&target, e))?;
                let from = staged.join(MANIFEST_FILE);
                let to = target.join(MANIFEST_FILE);
                fs::rename(&from, &to).map_err(|e| Error::io(&to, e))?;
                record(&mut dirs_to_fsync, staged);
                record(&mut dirs_to_fsync, target);
            }

            // Last, so an interrupted commit's roots are judged by whether
            // the old file reached backup/, as the manifests are.
            if let Some(rp) = &plan.roots {
                if rp.existed {
                    let to = crate::state::parked_roots(&self.txn_dir, &plan);
                    let parent = to.parent().expect("under the txn dir").to_path_buf();
                    fs::create_dir_all(&parent).map_err(|e| Error::io(&parent, e))?;
                    fs::rename(&roots_path, &to).map_err(|e| Error::io(&roots_path, e))?;
                    dirs_to_fsync.insert(parent);
                }
                maybe_fail_at("roots-before-rename-in")?;
                let from = self.txn_dir.join(STAGED_ROOTS);
                fs::rename(&from, &roots_path).map_err(|e| Error::io(&roots_path, e))?;
                dirs_to_fsync.insert(self.txn_dir.clone());
                dirs_to_fsync.insert(root.clone());
            }

            // Without this, a successful commit can be lost on crash: the file
            // contents are durable (atomic_write fsyncs the staged manifest)
            // but the commit renames here are directory metadata changes in
            // installed/, which the journal may not have committed yet.
            for dir in &dirs_to_fsync {
                fsync_dir(dir)?;
            }

            Ok(())
        })();

        // Every failure above is before the applied marker.
        if let Err(e) = apply {
            self.roll_back_inline(&root, &plan);
            return Err(e);
        }

        maybe_crash_at("after-fsync-before-marker");

        if let Err(e) = maybe_fail_at("before-marker-write")
            .and_then(|()| write_applied_marker(&self.txn_dir))
            .and_then(|()| maybe_fail_at("after-marker-write"))
        {
            // The marker can have landed although the write reported failure
            // (the parent fsync is its last step). Take it back first: a
            // rollback that stops part way under a marker reads as applied.
            let marker = self.txn_dir.join(APPLIED_MARKER);
            let unmarked = match fs::remove_file(&marker) {
                Ok(()) => true,
                Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            };
            if unmarked && fsync_dir(&self.txn_dir).is_ok() {
                self.roll_back_inline(&root, &plan);
            }
            return Err(e);
        }

        maybe_crash_at("after-marker");

        let removed: Vec<PackageId> = self.removes.iter().cloned().collect();
        let added: Vec<_> = std::mem::take(&mut self.adds).into_iter().collect();
        let roots = std::mem::take(&mut self.roots_after);
        self.state.apply_committed(added, removed, roots);

        maybe_crash_at("after-marker-before-history");

        // Committed whatever happens here. A failed settle leaves the txn
        // dir, applied, for the next open to finish moving the record.
        if history::settle(&self.txn_dir.join(STAGED_HISTORY), &root).is_ok() {
            let _ = crate::state::retire_txn_dir(&self.txn_dir);
        }
        Ok(recorded.map(|_| self.seq))
    }

    // Put disk back at pre-commit so an Err from commit means that in-process
    // too. If this fails, the txn dir stays and the next open recovers it.
    fn roll_back_inline(&self, root: &Path, plan: &Plan) {
        if crate::state::roll_back_per_plan(&self.txn_dir, root, plan).is_ok() {
            let _ = crate::state::retire_txn_dir(&self.txn_dir);
        }
    }

    pub fn rollback(mut self) -> Result<(), Error> {
        fs::remove_dir_all(&self.txn_dir).map_err(|e| Error::io(&self.txn_dir, e))?;
        self.finished = true;
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = fs::remove_dir_all(&self.txn_dir);
        }
    }
}

// pkg_format::check_name admits "." and "..", and check_subpkg admits
// any depth, so a parsed manifest can carry an id that recovery's plan
// validator refuses. Refuse it here, before anything is staged.
fn untrackable(id: &PackageId) -> Result<(), Error> {
    check_id(id).map_err(|reason| Error::UntrackableId {
        id: id.clone(),
        reason,
    })
}

// Drop a package's directory once its manifest is gone, but only when
// nothing else lives there -- a deeper subpkg or a variant would still
// be inside. Returns the directory whose entries changed, which is the
// parent when the prune happened and the directory itself otherwise.
fn prune_if_empty(dir: &Path) -> PathBuf {
    match (fs::remove_dir(dir).is_ok(), dir.parent()) {
        (true, Some(parent)) => parent.to_path_buf(),
        _ => dir.to_path_buf(),
    }
}

fn mode_label(variant: &Option<String>) -> String {
    match variant {
        Some(v) => format!("multi-installable ({v})"),
        None => "single-instance".to_string(),
    }
}

pub(crate) fn fsync_dir(path: &Path) -> Result<(), Error> {
    let f = File::open(path).map_err(|e| Error::io(path, e))?;
    f.sync_all().map_err(|e| Error::io(path, e))?;
    Ok(())
}

// Test-only fail-point hook. At the matching PKG_STATE_CRASH_AT, writes the
// PKG_STATE_CRASH_READY marker and parks so the parent can SIGKILL a known point.
#[cfg(not(feature = "crash-points"))]
fn maybe_crash_at(_: &str) {}

#[cfg(feature = "crash-points")]
fn maybe_crash_at(point: &str) {
    let Ok(target) = std::env::var("PKG_STATE_CRASH_AT") else {
        return;
    };
    if target != point {
        return;
    }
    if let Ok(marker) = std::env::var("PKG_STATE_CRASH_READY") {
        let _ = fs::write(marker, b"ready");
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

// Test-only error injection. Any of the comma-separated points in
// PKG_STATE_FAIL_AT that matches `point` fails there with an io error.
#[cfg(not(feature = "crash-points"))]
pub(crate) fn maybe_fail_at(_: &str) -> Result<(), Error> {
    Ok(())
}

#[cfg(feature = "crash-points")]
pub(crate) fn maybe_fail_at(point: &str) -> Result<(), Error> {
    match std::env::var("PKG_STATE_FAIL_AT") {
        Ok(v) if v.split(',').any(|p| p == point) => Err(Error::io(
            Path::new(point),
            std::io::Error::other("injected failure"),
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsync_dir_surfaces_open_errors() {
        // fsync_dir is the durability barrier behind every commit rename;
        // it must actually open and sync the path. A path that can't be
        // opened has to error -- a silently-Ok no-op would drop the fsync
        // and the crash-consistency guarantee with it.
        let tmp = tempfile::TempDir::new().unwrap();
        let missing = tmp.path().join("nonexistent");
        let err = fsync_dir(&missing).expect_err("unopenable path must error");
        assert!(matches!(err, Error::Io { .. }), "{err:?}");
    }
}
