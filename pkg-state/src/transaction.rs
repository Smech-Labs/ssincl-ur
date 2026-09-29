use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pkg_format::Manifest;

use crate::journal::{APPLIED_MARKER, PLAN_FILE, Plan, PlanEntry, check_id, write_applied_marker};
use crate::lock::StoreLock;
use crate::{Error, MANIFEST_FILE, PackageId, State};

const ALIAS_OCCUPIED: &str =
    "a package with a different subpkg/variant split already occupies its directory";

static TXN_COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct Transaction<'a> {
    state: &'a mut State,
    txn_dir: PathBuf,
    adds: BTreeMap<PackageId, Manifest>,
    removes: BTreeMap<PackageId, ()>,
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
        crate::state::recover_orphan_txns(&state.staging_dir(), &state.installed_dir())?;
        state.reload_locked()?;
        let n = TXN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let txn_dir = state
            .staging_dir()
            .join(format!("txn-{}-{}", std::process::id(), n));
        fs::create_dir_all(&txn_dir).map_err(|e| Error::io(&txn_dir, e))?;
        Ok(Self {
            state,
            txn_dir,
            adds: BTreeMap::new(),
            removes: BTreeMap::new(),
            finished: false,
            _lock: lock,
        })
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
            || (self.state.get(&alias).is_some() && !self.removes.contains_key(&alias));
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
            .filter(|eid| !self.removes.contains_key(*eid))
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
        self.removes.insert(id.clone(), ());
        Ok(())
    }

    /// Read-only view of packages staged for addition in this transaction.
    /// Order is the BTreeMap iteration order (sorted by PackageId).
    pub fn staged_adds(&self) -> impl Iterator<Item = (&PackageId, &Manifest)> {
        self.adds.iter()
    }

    /// Read-only view of packages staged for removal in this transaction.
    /// Order is the BTreeMap iteration order (sorted by PackageId).
    pub fn staged_removes(&self) -> impl Iterator<Item = &PackageId> {
        self.removes.keys()
    }

    /// Read-only borrow of the underlying state. Lets a consumer that holds
    /// a `&Transaction` look up the manifests of staged-remove ids without
    /// needing a separate `&State` borrow (which would conflict with the
    /// `&mut State` the Transaction itself holds).
    pub fn state(&self) -> &State {
        self.state
    }

    pub fn commit(mut self) -> Result<(), Error> {
        let installed = self.state.installed_dir();
        let backup_root = self.txn_dir.join("backup");

        // An add whose id is already installed and not also staged for
        // removal overwrites a manifest that exists nowhere else. The
        // rollback's DropAdd step deletes installed/<rel>/manifest.toml
        // whether or not the add put it there, so without a backup an
        // interrupted in-place replacement leaves the package
        // unregistered with its files still in the rootfs. Back it up
        // like a remove and name it in the plan's remove list -- that
        // list means "restore this from backup/ on rollback", which is
        // exactly right. It is not an applied remove: the transaction
        // still ends with the id installed, at different bytes.
        //
        // Asked of the store, and an occupant with a different id is
        // refused: backing it up under the add's id would unregister it.
        //
        // Compared by path rather than by id, because two ids can name
        // one directory (see `check_no_path_alias`): a transaction that
        // moves a package across the subpkg/variant split removes one id
        // and adds the other, and the remove already covers the manifest.
        let staged_out: BTreeSet<PathBuf> =
            self.removes.keys().map(PackageId::relative_path).collect();
        let mut displaced: Vec<PackageId> = Vec::new();
        for id in self.adds.keys() {
            let rel = id.relative_path();
            let on_disk = installed.join(&rel).join(MANIFEST_FILE);
            if staged_out.contains(&rel) || !on_disk.is_file() {
                continue;
            }
            let bytes = fs::read(&on_disk).map_err(|e| Error::io(&on_disk, e))?;
            let existing = pkg_format::parse(&bytes).map_err(|e| Error::parse(&on_disk, e))?;
            if PackageId::from_manifest(&existing) != *id {
                return Err(Error::UntrackableId {
                    id: id.clone(),
                    reason: ALIAS_OCCUPIED,
                });
            }
            displaced.push(id.clone());
        }

        // Persist a plan.toml describing the operations so State::open
        // can roll the transaction back if we crash before the applied
        // marker is written. Without this, recovery has no way to know
        // which installed/ entries are partial adds vs which were
        // already there.
        let plan = Plan {
            adds: self.adds.keys().map(PlanEntry::from).collect(),
            removes: self
                .removes
                .keys()
                .chain(displaced.iter())
                .map(PlanEntry::from)
                .collect(),
        };
        plan.write_durably(&self.txn_dir.join(PLAN_FILE))?;

        // From this point on, installed/ may be partially mutated and
        // the txn_dir holds the only path back -- backup/<id>/ entries
        // produced by the remove loop, plan.toml itself for the
        // recovery path. Mark the transaction "finished" so that an
        // error returned below does NOT cause Drop to remove the
        // txn_dir; State::open's recover_orphan_txns will read
        // plan.toml and roll back from backup. Without this, a
        // transient I/O error mid-rename loses the backed-up packages
        // forever. Pre-plan errors do not reach this point, so the
        // trivial "added staged, never committed" path is still
        // cleaned up by Drop.
        self.finished = true;

        maybe_crash_at("after-plan-write");

        let apply = (|| -> Result<(Vec<PackageId>, Vec<PackageId>), Error> {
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
            let mut applied_removes = Vec::new();
            for id in self.removes.keys().chain(displaced.iter()) {
                let rel = id.relative_path();
                let target = installed.join(&rel);
                let backup = backup_root.join(&rel);
                fs::create_dir_all(&backup).map_err(|e| Error::io(&backup, e))?;
                let from = target.join(MANIFEST_FILE);
                let to = backup.join(MANIFEST_FILE);
                fs::rename(&from, &to).map_err(|e| Error::io(&from, e))?;
                record(&mut dirs_to_fsync, backup);
                record(&mut dirs_to_fsync, prune_if_empty(&target));
                if self.removes.contains_key(id) {
                    applied_removes.push(id.clone());
                }
            }

            maybe_crash_at("after-removes-before-adds");
            maybe_fail_at("after-removes-before-adds")?;

            // Symmetrically: land the manifest into the target directory
            // rather than renaming a directory onto it. A directory
            // rename fails outright (ENOTEMPTY) when anything else lives
            // under the target, which is exactly the prefix-subpkg and
            // variant case above; a file rename is still the atomic
            // replace the commit guarantee rests on.
            let mut applied_adds = Vec::new();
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
                applied_adds.push(id.clone());
            }

            // Without this, a successful commit can be lost on crash: the file
            // contents are durable (atomic_write fsyncs the staged manifest)
            // but the commit renames here are directory metadata changes in
            // installed/, which the journal may not have committed yet.
            for dir in &dirs_to_fsync {
                fsync_dir(dir)?;
            }

            Ok((applied_removes, applied_adds))
        })();

        // Every failure above is before the applied marker.
        let (applied_removes, applied_adds) = match apply {
            Ok(v) => v,
            Err(e) => {
                self.roll_back_inline(&installed, &plan);
                return Err(e);
            }
        };

        maybe_crash_at("after-fsync-before-marker");

        // The applied marker says "every rename is durable; on the next
        // open, do not roll back -- just clean up." Recovery uses the
        // marker plus plan.toml to make a three-way decision: marker
        // present -> cleanup, plan present without marker -> roll back
        // per plan, neither -> discard (commit never started).
        if let Err(e) =
            write_applied_marker(&self.txn_dir).and_then(|()| maybe_fail_at("after-marker-write"))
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
                self.roll_back_inline(&installed, &plan);
            }
            return Err(e);
        }

        maybe_crash_at("after-marker");

        let added: Vec<(PackageId, Manifest)> = self
            .adds
            .iter()
            .filter(|(id, _)| applied_adds.contains(id))
            .map(|(id, m)| (id.clone(), m.clone()))
            .collect();
        self.state.apply_committed(added, applied_removes);

        let _ = crate::state::retire_txn_dir(&self.txn_dir);
        Ok(())
    }

    // Put disk back at pre-commit so an Err from commit means that in-process
    // too. If this fails, the txn dir stays and the next open recovers it.
    fn roll_back_inline(&self, installed: &Path, plan: &Plan) {
        if crate::state::roll_back_per_plan(&self.txn_dir, installed, plan).is_ok() {
            let _ = crate::state::retire_txn_dir(&self.txn_dir);
        }
    }

    pub fn rollback(mut self) -> Result<(), Error> {
        let txn_dir = self.txn_dir.clone();
        fs::remove_dir_all(&txn_dir).map_err(|e| Error::io(&txn_dir, e))?;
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
