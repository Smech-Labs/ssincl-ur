use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pkg_format::Manifest;

use crate::index::PathIndex;
use crate::journal::{APPLIED_MARKER, PLAN_FILE, Plan};
use crate::lock::StoreLock;
use crate::roots::Roots;
use crate::transaction::{Transaction, fsync_dir};
use crate::{
    Error, INDEX_DIR, INSTALLED_DIR, LOCK_FILE, MANIFEST_FILE, PackageId, ROOTS_FILE, STAGING_DIR,
};

pub struct State {
    root: PathBuf,
    manifests: BTreeMap<PackageId, Manifest>,
    index: PathIndex,
    roots: Roots,
}

impl State {
    pub fn open(root: &Path) -> Result<Self, Error> {
        ensure_dir(&root.join(INSTALLED_DIR))?;
        ensure_dir(&root.join(STAGING_DIR))?;
        ensure_dir(&root.join(INDEX_DIR))?;
        check_same_filesystem(&root.join(INSTALLED_DIR), &root.join(STAGING_DIR))?;

        {
            // Recovery reads a txn dir's contents and decides it is an
            // orphan. Another process's in-flight commit looks exactly like
            // one, so this must not run alongside a live transaction. Held
            // for the scan only -- readers do not serialize on the lifetime
            // of a `State`.
            let _lock = StoreLock::acquire(&root.join(LOCK_FILE))?;
            recover_orphan_txns(&root.join(STAGING_DIR), &root.join(INSTALLED_DIR))?;
        }

        Self::load(root)
    }

    /// Open for reading, touching nothing.
    ///
    /// `open` creates directories, takes the store lock and runs orphan
    /// recovery, all of which need write access to a root-owned store. That
    /// is right for anything that will go on to modify the store, and wrong
    /// for `list`, `query`, `search` and `verify`, which only read: it made
    /// them fail for an ordinary user with
    ///
    ///   error: state: io error at "/var/lib/pkg/.lock": Permission denied
    ///
    /// because the lock file is opened for write. Asking what is installed is
    /// not a privileged question, and answering it must not depend on being
    /// able to repair the store.
    ///
    /// What a reader gets is the last coherent committed state, never a
    /// partial one. `commit` renames every remove out of `installed/` before
    /// it renames any add in, so the raw tree in that window holds neither
    /// side; instead of trusting the tree, this reconstructs the state each
    /// unfinished transaction started from -- dropping its planned adds and
    /// overlaying the manifests its remove loop parked under
    /// `installed.staging/txn-*/backup/`.
    ///
    /// A shared `flock` would close only half of that: a writer killed
    /// mid-commit holds no lock at all, and that is the case this crate's
    /// recovery machinery exists for. Reconstruction covers both, needs no
    /// privilege beyond reading the store, and never blocks on a writer.
    ///
    /// Residual and deliberate: a commit that lands while the `installed/`
    /// walk is in progress can yield the pre-commit state just as the
    /// post-commit one becomes true. That is stale but coherent. Narrowing it
    /// further wants a commit generation counter -- a new durable write in the
    /// commit path -- and is out of scope here.
    pub fn open_readonly(root: &Path) -> Result<Self, Error> {
        let mut manifests = load_all(&root.join(INSTALLED_DIR))?;
        overlay_pre_commit(&root.join(STAGING_DIR), &mut manifests)?;
        Self::assemble(root, manifests)
    }

    fn load(root: &Path) -> Result<Self, Error> {
        Self::assemble(root, load_all(&root.join(INSTALLED_DIR))?)
    }

    fn assemble(root: &Path, manifests: BTreeMap<PackageId, Manifest>) -> Result<Self, Error> {
        let index = PathIndex::build(&manifests);
        let roots = Roots::load(&root.join(ROOTS_FILE))?;
        Ok(Self {
            root: root.to_path_buf(),
            manifests,
            index,
            roots,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn list(&self) -> impl Iterator<Item = (&PackageId, &Manifest)> {
        self.manifests.iter()
    }

    pub fn get(&self, id: &PackageId) -> Option<&Manifest> {
        self.manifests.get(id)
    }

    pub fn owner_of(&self, path: &Path) -> Option<&PackageId> {
        self.index.owner_of(path)
    }

    /// The current selection roots -- what the operator explicitly asked
    /// for. Read-only; mutate via `update_roots`. This is the snapshot this
    /// `State` last read, not necessarily what is on disk now -- another
    /// process may have written since.
    pub fn roots(&self) -> &Roots {
        &self.roots
    }

    /// Read-modify-write the selection roots under the store lock.
    ///
    /// The `Roots` handed to `f` is re-read from disk inside the lock, not the
    /// snapshot `open` took -- another process may have written since. Writes
    /// only if `f` left the set different from what was on disk. Independent of
    /// the manifest transaction: roots record intent, the installed set records
    /// reality, and converge reconciles the two, so a crash between a manifest
    /// commit and a roots write leaves only a benign skew (an unrooted install
    /// is a dependency; a root naming a not-yet-installed package is resolved
    /// on the next converge).
    ///
    /// Must not be called while a `Transaction` is live on the same store:
    /// flock is not recursive, so this would deadlock against the caller's own
    /// lock. Within one `State` the borrow checker forbids it (`Transaction`
    /// holds `&mut State`); across two `State`s on one root it is the caller's
    /// contract to keep, by dropping the transaction first.
    pub fn update_roots<T>(&mut self, f: impl FnOnce(&mut Roots) -> T) -> Result<T, Error> {
        let _lock = StoreLock::acquire(&self.lock_path())?;
        let path = self.root.join(ROOTS_FILE);
        let before = Roots::load(&path)?;
        let mut roots = before.clone();
        let out = f(&mut roots);
        if roots != before {
            repo_layout::atomic_write(&path, &roots.to_toml()?.into_bytes())
                .map_err(|e| Error::io(&path, e))?;
            fsync_dir(&self.root)?;
        }
        self.roots = roots;
        Ok(out)
    }

    pub fn begin_transaction(&mut self) -> Result<Transaction<'_>, Error> {
        Transaction::begin(self)
    }

    pub(crate) fn installed_dir(&self) -> PathBuf {
        self.root.join(INSTALLED_DIR)
    }

    pub(crate) fn staging_dir(&self) -> PathBuf {
        self.root.join(STAGING_DIR)
    }

    pub(crate) fn lock_path(&self) -> PathBuf {
        self.root.join(LOCK_FILE)
    }

    // A State is a snapshot taken before any lock; a transaction must judge
    // against what the store holds once it has the lock.
    pub(crate) fn reload_locked(&mut self) -> Result<(), Error> {
        self.manifests = load_all(&self.installed_dir())?;
        self.index = PathIndex::build(&self.manifests);
        Ok(())
    }

    pub(crate) fn apply_committed(
        &mut self,
        added: Vec<(PackageId, Manifest)>,
        removed: Vec<PackageId>,
    ) {
        for id in &removed {
            self.manifests.remove(id);
        }
        for (id, m) in added {
            self.manifests.insert(id, m);
        }
        self.index = PathIndex::build(&self.manifests);
    }
}

fn ensure_dir(path: &Path) -> Result<(), Error> {
    fs::create_dir_all(path).map_err(|e| Error::io(path, e))
}

fn check_same_filesystem(installed: &Path, staging: &Path) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    let im = fs::metadata(installed).map_err(|e| Error::io(installed, e))?;
    let sm = fs::metadata(staging).map_err(|e| Error::io(staging, e))?;
    if im.dev() != sm.dev() {
        return Err(Error::CrossFilesystem {
            staging: staging.to_path_buf(),
            target: installed.to_path_buf(),
        });
    }
    Ok(())
}

fn load_all(installed: &Path) -> Result<BTreeMap<PackageId, Manifest>, Error> {
    let mut out = BTreeMap::new();
    let entries = match fs::read_dir(installed) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(Error::io(installed, e)),
    };
    for name_entry in entries {
        let name_entry = name_entry.map_err(|e| Error::io(installed, e))?;
        let name_path = name_entry.path();
        if !name_path.is_dir() {
            continue;
        }
        walk_subpkgs(&name_path, &mut out)?;
    }
    Ok(out)
}

// Scan the staging directory for orphan transaction directories (process
// killed mid-commit, txn-X/ left behind) and resolve each to a coherent
// state. Three-way decision per orphan:
//   * applied marker present  -> commit fully durable; just clean up
//   * plan.toml present        -> commit incomplete; roll back per plan
//   * neither                  -> commit never started; discard
pub(crate) fn recover_orphan_txns(staging: &Path, installed: &Path) -> Result<(), Error> {
    for txn_dir in txn_dirs(staging)? {
        recover_one(&txn_dir, installed)?;
    }
    Ok(())
}

// A missing staging dir means the store has never been written to, not
// that the scan failed; any other read_dir error is real.
fn txn_dirs(staging: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(staging) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(Error::io(staging, e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| Error::io(staging, e))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("txn-") {
            continue;
        }
        out.push(path);
    }
    Ok(out)
}

enum TxnState {
    /// Marker present: every rename is durable, nothing to undo.
    Applied,
    /// No plan: the commit never started.
    NotStarted,
    /// A plan without the marker: the commit is interrupted, and
    /// `pre_commit_steps` says how to get back to where it began.
    Interrupted(Plan),
}

// The one definition of what an interrupted transaction is. Both the
// writing recovery path and the read-only reconstruction in
// `open_readonly` decide from this, so the two cannot drift.
fn classify_txn(txn_dir: &Path) -> Result<TxnState, Error> {
    if txn_dir.join(APPLIED_MARKER).exists() {
        return Ok(TxnState::Applied);
    }
    let plan_path = txn_dir.join(PLAN_FILE);
    if !plan_path.is_file() {
        return Ok(TxnState::NotStarted);
    }
    Ok(TxnState::Interrupted(Plan::read(&plan_path)?))
}

enum PreCommitStep {
    /// A planned add that may already have landed in installed/. The
    /// pre-commit state has no such entry either way.
    DropAdd(PackageId),
    /// A planned remove whose rename-out completed: the pre-commit
    /// manifest is the copy sitting in the transaction's backup dir.
    RestoreBackup { id: PackageId, backup: PathBuf },
}

// The decision table for an interrupted transaction, in one place. The
// writing rollback replays these against installed/; a read-only open
// replays them against its in-memory map.
fn pre_commit_steps(txn_dir: &Path, plan: &Plan) -> Vec<PreCommitStep> {
    let backup_root = txn_dir.join("backup");
    // Split the removes on whether their manifest is actually sitting in
    // backup/. The manifest, not the directory -- the remove loop
    // creates the backup directory before it renames the manifest into
    // it, so a crash between the two leaves an empty one that has
    // nothing to restore.
    let mut restores: Vec<(PackageId, PathBuf)> = Vec::new();
    let mut not_moved: BTreeSet<PathBuf> = BTreeSet::new();
    for entry in &plan.removes {
        let id = entry.id();
        let backup = backup_root.join(id.relative_path());
        if backup.join(MANIFEST_FILE).is_file() {
            restores.push((id, backup));
        } else {
            not_moved.insert(id.relative_path());
        }
    }

    let mut steps: Vec<PreCommitStep> = Vec::new();
    for entry in &plan.adds {
        let id = entry.id();
        // A directory this plan also removes from, with nothing in
        // backup/, has not been touched at all: the remove loop runs
        // before the add loop, so if the rename-out never happened the
        // rename-in cannot have either. The manifest at installed/<rel>
        // is then the pre-commit one and the only copy of it -- dropping
        // it as "the add's" destroys the package. This is also what
        // makes replaying an interrupted rollback safe: once a restore
        // has moved the backup back, the next pass sees the same shape
        // and leaves it alone. Matched by path, not by id, because a
        // transaction that moves a package across the subpkg/variant
        // split has a different id on each side of one directory.
        if not_moved.contains(&id.relative_path()) {
            continue;
        }
        steps.push(PreCommitStep::DropAdd(id));
    }
    for (id, backup) in restores {
        steps.push(PreCommitStep::RestoreBackup { id, backup });
    }
    steps
}

fn recover_one(txn_dir: &Path, installed: &Path) -> Result<(), Error> {
    if let TxnState::Interrupted(plan) = classify_txn(txn_dir)? {
        roll_back_per_plan(txn_dir, installed, &plan)?;
    }
    retire_txn_dir(txn_dir)
}

pub(crate) fn roll_back_per_plan(
    txn_dir: &Path,
    installed: &Path,
    plan: &Plan,
) -> Result<(), Error> {
    for step in pre_commit_steps(txn_dir, plan) {
        match step {
            // Only the manifest the add staged, and the directory once it
            // is empty. `installed/<rel>` can also hold packages this txn
            // never touched -- a variant under a single-instance id, a
            // deeper subpkg -- and those have no backup to restore from.
            PreCommitStep::DropAdd(id) => {
                let target = installed.join(id.relative_path());
                let manifest = target.join(MANIFEST_FILE);
                let dropped = manifest.is_file();
                if dropped {
                    fs::remove_file(&manifest).map_err(|e| Error::io(&manifest, e))?;
                }
                if fs::remove_dir(&target).is_ok() {
                    if let Some(parent) = target.parent() {
                        fsync_dir(parent)?;
                    }
                } else if dropped {
                    fsync_dir(&target)?;
                }
            }
            // Put the backed-up manifest back, replacing whatever is at
            // installed/<rel>/manifest.toml (the add rollback above may
            // already have cleared it, or a landed add may have
            // overwritten it). Only that file: the directory can also
            // hold a deeper subpkg or a variant this txn never touched,
            // and neither has a backup to restore from.
            PreCommitStep::RestoreBackup { id, backup } => {
                crate::transaction::maybe_fail_at("rollback-restore")?;
                let target = installed.join(id.relative_path());
                fs::create_dir_all(&target).map_err(|e| Error::io(&target, e))?;
                let from = backup.join(MANIFEST_FILE);
                let to = target.join(MANIFEST_FILE);
                fs::rename(&from, &to).map_err(|e| Error::io(&from, e))?;
                fsync_dir(&target)?;
            }
        }
    }
    Ok(())
}

// The read-only twin of `recover_orphan_txns`: same decision table, same
// steps, replayed against an in-memory map instead of the filesystem.
// Nothing here writes, fsyncs or locks. Reading the staging area costs no
// privilege a reader does not already have -- `installed/` and
// `installed.staging/` are both created by a bare `create_dir_all`, so both
// carry 0777 & ~umask.
//
// An unreadable staging area is an error rather than a silent fall back to
// the raw tree: a reader that cannot tell whether a commit is in flight
// cannot promise a coherent answer, and returning a possibly-torn one with
// no signal is the defect this path exists to close. A staging dir that is
// simply absent is not an error -- it means the store has never been
// written to, and a reader must not create it.
fn overlay_pre_commit(
    staging: &Path,
    manifests: &mut BTreeMap<PackageId, Manifest>,
) -> Result<(), Error> {
    for txn_dir in txn_dirs(staging)? {
        let TxnState::Interrupted(plan) = classify_txn(&txn_dir)? else {
            continue;
        };
        for step in pre_commit_steps(&txn_dir, &plan) {
            match step {
                PreCommitStep::DropAdd(id) => {
                    manifests.remove(&id);
                }
                PreCommitStep::RestoreBackup { backup, .. } => {
                    walk_subpkgs(&backup, manifests)?;
                }
            }
        }
    }
    Ok(())
}

// remove_dir_all unlinks in readdir order, so a crash part way can leave a
// plan without its applied marker and with backup/ half gone -- which
// classifies as Interrupted and half-rolls-back a finished commit. Without
// the plan, whatever survives classifies as Applied or NotStarted: discard.
pub(crate) fn retire_txn_dir(txn_dir: &Path) -> Result<(), Error> {
    let plan = txn_dir.join(PLAN_FILE);
    match fs::remove_file(&plan) {
        Ok(()) => fsync_dir(txn_dir)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::io(&plan, e)),
    }
    fs::remove_dir_all(txn_dir).map_err(|e| Error::io(txn_dir, e))
}

fn walk_subpkgs(cursor: &Path, out: &mut BTreeMap<PackageId, Manifest>) -> Result<(), Error> {
    let manifest_path = cursor.join(MANIFEST_FILE);
    if manifest_path.is_file() {
        let bytes = fs::read(&manifest_path).map_err(|e| Error::io(&manifest_path, e))?;
        let manifest = pkg_format::parse(&bytes).map_err(|e| Error::parse(&manifest_path, e))?;
        let id = PackageId::from_manifest(&manifest);
        out.insert(id, manifest);
        // Don't return: a multi-installable package's variants live in
        // sibling subdirectories one level deeper, e.g.
        //   kernel/bin/manifest.toml         (single-instance, this entry)
        //   kernel/bin/6.1.0-1/manifest.toml (variant, deeper)
        // are both valid simultaneously and the walker must find both.
    }
    for entry in fs::read_dir(cursor).map_err(|e| Error::io(cursor, e))? {
        let entry = entry.map_err(|e| Error::io(cursor, e))?;
        let path = entry.path();
        if path.is_dir() {
            walk_subpkgs(&path, out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Asking what is installed is not a privileged question. `open` needs
    // write access for recovery, so on a root-owned store an ordinary user
    // got "io error at .../.lock: Permission denied" from `pkg list`.
    #[test]
    fn open_readonly_works_where_the_lock_is_unwritable() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join(INSTALLED_DIR)).unwrap();
        let lock = root.join(LOCK_FILE);
        std::fs::write(&lock, b"").unwrap();
        let mut perms = std::fs::metadata(&lock).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&lock, perms).unwrap();

        State::open_readonly(root).expect("a reader must not need the lock");
        // Running as root defeats the permission bit, so only assert the
        // writer's failure when the bit actually bites.
        if std::fs::OpenOptions::new().write(true).open(&lock).is_err() {
            assert!(State::open(root).is_err(), "the writer path does need it");
        }
    }

    // No staging dir means no transaction has ever run here. The reader
    // treats that as "nothing interrupted" rather than creating one.
    #[test]
    fn open_readonly_does_not_create_anything() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("store");
        std::fs::create_dir_all(&root).unwrap();
        State::open_readonly(&root).expect("empty store reads as empty");
        assert!(!root.join(INSTALLED_DIR).exists(), "reader must not mkdir");
        assert!(!root.join(LOCK_FILE).exists(), "reader must not make a lock");
        assert!(
            !root.join(STAGING_DIR).exists(),
            "and the pre-commit scan must not create the staging dir either"
        );
    }

    // A delete that stops part way must never leave a plan behind: the
    // leftover would classify as Interrupted and half-roll-back a commit.
    // Both creation orders, so readdir order cannot hide a regression.
    #[test]
    fn retire_txn_dir_removes_the_plan_before_anything_else() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            return;
        }
        for plan_first in [true, false] {
            let tmp = tempfile::TempDir::new().unwrap();
            let txn = tmp.path().join("txn-1-0");
            fs::create_dir(&txn).unwrap();
            let plan = || {
                fs::write(
                    txn.join(PLAN_FILE),
                    "[[remove]]\nname = \"pkg\"\nsubpkg = \"bin\"\n",
                )
                .unwrap()
            };
            if plan_first {
                plan();
            }
            let stuck = txn.join("backup/pkg/bin");
            fs::create_dir_all(&stuck).unwrap();
            fs::write(stuck.join(MANIFEST_FILE), b"x").unwrap();
            fs::set_permissions(&stuck, fs::Permissions::from_mode(0o500)).unwrap();
            if !plan_first {
                plan();
            }

            let res = retire_txn_dir(&txn);
            fs::set_permissions(&stuck, fs::Permissions::from_mode(0o700)).unwrap();

            assert!(res.is_err(), "the undeletable backup must stop the delete");
            assert!(!txn.join(PLAN_FILE).exists(), "plan_first={plan_first}");
            assert!(matches!(classify_txn(&txn).unwrap(), TxnState::NotStarted));
        }
    }

    #[test]
    fn load_all_returns_empty_for_missing_dir() {
        let tmp = tempfile::TempDir::new().unwrap();
        let missing = tmp.path().join("nonexistent");
        let result = load_all(&missing).expect("missing dir is treated as empty");
        assert!(result.is_empty());
    }

    #[test]
    fn recover_orphan_txns_is_noop_for_missing_staging_dir() {
        let tmp = tempfile::TempDir::new().unwrap();
        let missing = tmp.path().join("nonexistent");
        let installed = tmp.path().join("installed-stub");
        recover_orphan_txns(&missing, &installed).expect("missing staging dir is a no-op");
    }

    #[test]
    fn load_all_propagates_non_notfound_read_dir_error() {
        // Only a genuine NotFound is the "empty store" sentinel; any other
        // read_dir error (here ENOTDIR, because installed is a file) must
        // surface, not be swallowed as an empty install set.
        let tmp = tempfile::TempDir::new().unwrap();
        let not_a_dir = tmp.path().join("installed-is-a-file");
        fs::write(&not_a_dir, b"x").unwrap();
        let err = load_all(&not_a_dir).expect_err("non-NotFound read_dir error must propagate");
        assert!(matches!(err, Error::Io { .. }), "{err:?}");
    }

    #[test]
    fn recover_orphan_txns_propagates_non_notfound_read_dir_error() {
        // Same NotFound-vs-other distinction for the recovery scan: a
        // staging path that exists but is not a directory must error, not
        // be treated like a missing (never-used) staging area.
        let tmp = tempfile::TempDir::new().unwrap();
        let not_a_dir = tmp.path().join("staging-is-a-file");
        fs::write(&not_a_dir, b"x").unwrap();
        let installed = tmp.path().join("installed-stub");
        let err = recover_orphan_txns(&not_a_dir, &installed)
            .expect_err("non-NotFound read_dir error must propagate");
        assert!(matches!(err, Error::Io { .. }), "{err:?}");
    }

    #[test]
    fn check_same_filesystem_surfaces_metadata_errors() {
        // The same-filesystem precondition cannot be silently skipped: if
        // either path can't be stat'd the check must error rather than
        // wave the transaction through.
        let tmp = tempfile::TempDir::new().unwrap();
        let missing = tmp.path().join("nonexistent");
        let err = check_same_filesystem(&missing, tmp.path())
            .expect_err("unstattable path must error, not pass the check");
        assert!(matches!(err, Error::Io { .. }), "{err:?}");
    }
}
