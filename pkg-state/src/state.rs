use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pkg_format::Manifest;

use crate::history::{HISTORY_DIR, History, PruneReport, Retention, TxnContext};
use crate::index::PathIndex;
use crate::journal::{APPLIED_MARKER, PLAN_FILE, Plan};
use crate::lock::StoreLock;
use crate::roots::Roots;
use crate::transaction::{STAGED_HISTORY, Transaction, fsync_dir};
use crate::{
    Error, INSTALLED_DIR, LOCK_FILE, MANIFEST_FILE, PackageId, ROOTS_FILE, STAGING_DIR,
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
        check_same_filesystem(&root.join(INSTALLED_DIR), &root.join(STAGING_DIR))?;

        let _lock = StoreLock::acquire(&root.join(LOCK_FILE))?;
        recover_orphan_txns(root)?;
        let roots = Roots::load(&root.join(ROOTS_FILE))?;
        Ok(Self::assemble(
            root,
            load_all(&root.join(INSTALLED_DIR))?,
            roots,
        ))
    }

    /// Open for reading without the lock and without writing anything. The
    /// result is a committed state: unfinished transactions are replayed back
    /// to where they began, and a read that a commit raced is taken again.
    pub fn open_readonly(root: &Path) -> Result<Self, Error> {
        let staging = root.join(STAGING_DIR);
        for attempt in 0..READONLY_ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(1 << attempt));
            }
            let before = staging_stamp(&staging)?;
            let mut manifests = load_all(&root.join(INSTALLED_DIR))?;
            let roots = Roots::load(&root.join(ROOTS_FILE))?;
            let roots = overlay_pre_commit(&staging, &mut manifests)?.unwrap_or(roots);
            if staging_stamp(&staging)? == before {
                return Ok(Self::assemble(root, manifests, roots));
            }
        }
        Err(Error::io(
            &staging,
            std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                "a commit raced every read attempt",
            ),
        ))
    }

    fn assemble(root: &Path, manifests: BTreeMap<PackageId, Manifest>, roots: Roots) -> Self {
        let index = PathIndex::build(&manifests);
        Self {
            root: root.to_path_buf(),
            manifests,
            index,
            roots,
        }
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

    /// Read-modify-write the selection roots under the store lock; `f` sees
    /// roots re-read inside the lock. A change is a transaction of kind
    /// `roots` with its own history record. Deadlocks if a `Transaction` is
    /// live on the same store through another `State`: flock is not
    /// recursive.
    pub fn update_roots<T>(&mut self, f: impl FnOnce(&mut Roots) -> T) -> Result<T, Error> {
        self.update_roots_with(TxnContext::new("roots"), f)
    }

    pub fn update_roots_with<T>(
        &mut self,
        ctx: TxnContext,
        f: impl FnOnce(&mut Roots) -> T,
    ) -> Result<T, Error> {
        let mut txn = self.begin_transaction()?;
        txn.set_context(ctx);
        let out = f(txn.roots_mut());
        txn.commit()?;
        Ok(out)
    }

    pub fn begin_transaction(&mut self) -> Result<Transaction<'_>, Error> {
        Transaction::begin(self)
    }

    /// The history records and snapshots, including any a crashed writer
    /// committed but did not yet move into `history/`. Takes no lock.
    pub fn history(&self) -> Result<History, Error> {
        History::load(&self.root.join(HISTORY_DIR), &self.staged_history_dirs()?)
    }

    /// The records numbered above `after`, oldest first, without reading
    /// the rest of history.
    pub fn records_since(&self, after: u64) -> Result<Vec<crate::Record>, Error> {
        crate::history::records_since(
            &self.root.join(HISTORY_DIR),
            &self.staged_history_dirs()?,
            after,
        )
    }

    fn staged_history_dirs(&self) -> Result<Vec<PathBuf>, Error> {
        let mut dirs = Vec::new();
        for txn in txn_dirs(&self.staging_dir())? {
            if present(&txn.join(APPLIED_MARKER))? {
                dirs.push(txn.join(STAGED_HISTORY));
            }
        }
        Ok(dirs)
    }

    /// Drop the oldest records and snapshots beyond `keep`, under the store
    /// lock. Never drops the newest record or its snapshot.
    pub fn prune_history(&mut self, keep: Retention) -> Result<PruneReport, Error> {
        crate::history::prune(&self.root, &self.lock_path(), keep)
    }

    pub(crate) fn manifests_map(&self) -> &BTreeMap<PackageId, Manifest> {
        &self.manifests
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
        roots: Roots,
    ) {
        for id in &removed {
            self.manifests.remove(id);
        }
        for (id, m) in added {
            self.manifests.insert(id, m);
        }
        self.index = PathIndex::build(&self.manifests);
        self.roots = roots;
    }
}

const READONLY_ATTEMPTS: usize = 10;

// A read is coherent if no transaction began, settled or disappeared while
// it ran: an in-flight one is replayed back by overlay_pre_commit either way.
// The staging dir's ctime catches a whole commit that came and went. A txn
// dir's own ctime catches one that ran inside it: begun-without-plan and
// mid-retire show the same flags.
#[derive(PartialEq)]
struct StagingStamp {
    ctime: (i64, i64),
    txns: Vec<(PathBuf, Option<(i64, i64)>, bool, bool)>,
}

fn staging_stamp(staging: &Path) -> Result<Option<StagingStamp>, Error> {
    use std::os::unix::fs::MetadataExt;
    let meta = match fs::metadata(staging) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::io(staging, e)),
    };
    let txns = txn_dirs(staging)?
        .into_iter()
        .map(|t| {
            let ctime = unless_gone(&t, fs::metadata(&t))?.map(|m| (m.ctime(), m.ctime_nsec()));
            let applied = present(&t.join(APPLIED_MARKER))?;
            let planned = present(&t.join(PLAN_FILE))?;
            Ok((t, ctime, applied, planned))
        })
        .collect::<Result<_, Error>>()?;
    Ok(Some(StagingStamp {
        ctime: (meta.ctime(), meta.ctime_nsec()),
        txns,
    }))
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

// Resolve every txn dir a dead writer left, per `TxnState`.
pub(crate) fn recover_orphan_txns(root: &Path) -> Result<(), Error> {
    for txn_dir in txn_dirs(&root.join(STAGING_DIR))? {
        recover_one(&txn_dir, root)?;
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
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("txn-") || !present_dir(&path)? {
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
    if present(&txn_dir.join(APPLIED_MARKER))? {
        return Ok(TxnState::Applied);
    }
    let plan_path = txn_dir.join(PLAN_FILE);
    if !present(&plan_path)? {
        return Ok(TxnState::NotStarted);
    }
    // A lockless reader can lose the plan to a commit retiring it after the check.
    match unless_gone(&plan_path, fs::read(&plan_path))? {
        Some(bytes) => Ok(TxnState::Interrupted(Plan::parse(&plan_path, &bytes)?)),
        None => Ok(TxnState::NotStarted),
    }
}

enum PreCommitStep {
    /// A planned add that may already have landed in installed/. The
    /// pre-commit state has no such entry either way.
    DropAdd(PackageId),
    /// A planned remove whose rename-out completed: the pre-commit
    /// manifest is the copy sitting in the transaction's backup dir.
    RestoreBackup { id: PackageId, backup: PathBuf },
    /// The old `roots.toml` was parked in the txn dir; it is the pre-commit one.
    RestoreRoots(PathBuf),
    /// There was no `roots.toml` before; whatever is there now is the
    /// commit's.
    DropRoots,
}

// The decision table for an interrupted transaction, in one place. The
// writing rollback replays these against installed/; a read-only open
// replays them against its in-memory map.
fn pre_commit_steps(txn_dir: &Path, plan: &Plan) -> Result<Vec<PreCommitStep>, Error> {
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
        if present(&backup.join(MANIFEST_FILE))? {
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
    // The old file goes out before the new one comes in, so with no
    // backup the new one has not landed and the live file is the old one.
    if let Some(rp) = &plan.roots {
        if !rp.existed {
            steps.push(PreCommitStep::DropRoots);
        } else {
            for backup in [txn_dir.join(PARKED_ROOTS), backup_root.join(ROOTS_FILE)] {
                if present(&backup)? {
                    steps.push(PreCommitStep::RestoreRoots(backup));
                    break;
                }
            }
        }
    }
    Ok(steps)
}

const PARKED_ROOTS: &str = "roots.old.toml";

// backup/roots.toml is where every pkg since the history store looks, so it
// stays the place unless a package named roots.toml is backed up there.
pub(crate) fn parked_roots(txn_dir: &Path, plan: &Plan) -> PathBuf {
    if plan.removes.iter().any(|e| e.name == ROOTS_FILE) {
        txn_dir.join(PARKED_ROOTS)
    } else {
        txn_dir.join("backup").join(ROOTS_FILE)
    }
}

// Recovery acts on absence, so only ENOENT may mean absent: an EIO read as
// "no plan" would discard the only copy of a removed package's manifest.
pub(crate) fn present(path: &Path) -> Result<bool, Error> {
    match fs::metadata(path) {
        Ok(m) => Ok(m.is_file()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::io(path, e)),
    }
}

// present() for a directory: a txn dir skipped on EIO is an orphan the
// next transaction commits over without recovering.
fn present_dir(path: &Path) -> Result<bool, Error> {
    match fs::metadata(path) {
        Ok(m) => Ok(m.is_dir()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::io(path, e)),
    }
}

fn recover_one(txn_dir: &Path, root: &Path) -> Result<(), Error> {
    match classify_txn(txn_dir)? {
        TxnState::Applied => crate::history::settle(&txn_dir.join(STAGED_HISTORY), root)?,
        TxnState::Interrupted(plan) => roll_back_per_plan(txn_dir, root, &plan)?,
        TxnState::NotStarted => {}
    }
    retire_txn_dir(txn_dir)
}

pub(crate) fn roll_back_per_plan(txn_dir: &Path, root: &Path, plan: &Plan) -> Result<(), Error> {
    let installed = &root.join(INSTALLED_DIR);
    for step in pre_commit_steps(txn_dir, plan)? {
        match step {
            // Only the manifest the add staged, and the directory once it
            // is empty. `installed/<rel>` can also hold packages this txn
            // never touched -- a variant under a single-instance id, a
            // deeper subpkg -- and those have no backup to restore from.
            PreCommitStep::DropAdd(id) => {
                let target = installed.join(id.relative_path());
                let manifest = target.join(MANIFEST_FILE);
                let dropped = present(&manifest)?;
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
            PreCommitStep::RestoreRoots(backup) => {
                let to = root.join(ROOTS_FILE);
                fs::rename(&backup, &to).map_err(|e| Error::io(&backup, e))?;
                fsync_dir(root)?;
            }
            PreCommitStep::DropRoots => {
                let path = root.join(ROOTS_FILE);
                match fs::remove_file(&path) {
                    Ok(()) => fsync_dir(root)?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(Error::io(&path, e)),
                }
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
//
// Returns the pre-commit roots when an interrupted transaction moved them.
fn overlay_pre_commit(
    staging: &Path,
    manifests: &mut BTreeMap<PackageId, Manifest>,
) -> Result<Option<Roots>, Error> {
    let mut roots = None;
    for txn_dir in txn_dirs(staging)? {
        let TxnState::Interrupted(plan) = classify_txn(&txn_dir)? else {
            continue;
        };
        for step in pre_commit_steps(&txn_dir, &plan)? {
            match step {
                PreCommitStep::DropAdd(id) => {
                    manifests.remove(&id);
                }
                PreCommitStep::RestoreBackup { backup, .. } => {
                    walk_subpkgs(&backup, manifests)?;
                }
                PreCommitStep::RestoreRoots(backup) => roots = Some(Roots::load(&backup)?),
                PreCommitStep::DropRoots => roots = Some(Roots::default()),
            }
        }
    }
    Ok(roots)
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
    if let Some(bytes) = unless_gone(&manifest_path, fs::read(&manifest_path))? {
        let manifest = pkg_format::parse_installed(&bytes).map_err(|e| Error::parse(&manifest_path, e))?;
        out.insert(PackageId::from_manifest(&manifest), manifest);
        // Don't return: a multi-installable package's variants live in
        // sibling subdirectories one level deeper, e.g.
        //   kernel/bin/manifest.toml         (single-instance, this entry)
        //   kernel/bin/6.1.0-1/manifest.toml (variant, deeper)
        // are both valid simultaneously and the walker must find both.
    }
    let Some(entries) = unless_gone(cursor, fs::read_dir(cursor))? else {
        return Ok(());
    };
    for entry in entries {
        let entry = entry.map_err(|e| Error::io(cursor, e))?;
        let path = entry.path();
        if path.is_dir() {
            walk_subpkgs(&path, out)?;
        }
    }
    Ok(())
}

// An entry that vanishes mid-walk was moved by a commit in flight, which a
// reader's overlay replays back; under the lock nothing moves.
fn unless_gone<T>(path: &Path, r: std::io::Result<T>) -> Result<Option<T>, Error> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(path, e)),
    }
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
        recover_orphan_txns(tmp.path()).expect("missing staging dir is a no-op");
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
        fs::write(tmp.path().join(STAGING_DIR), b"x").unwrap();
        let err = recover_orphan_txns(tmp.path())
            .expect_err("non-NotFound read_dir error must propagate");
        assert!(matches!(err, Error::Io { .. }), "{err:?}");
    }

    #[test]
    fn staging_stamp_is_none_only_for_an_absent_staging_dir() {
        let tmp = tempfile::TempDir::new().unwrap();
        assert!(staging_stamp(&tmp.path().join(STAGING_DIR)).unwrap().is_none());
        let file = tmp.path().join("file");
        fs::write(&file, b"x").unwrap();
        let res = staging_stamp(&file.join(STAGING_DIR));
        assert!(matches!(res, Err(Error::Io { .. })), "ENOTDIR is not absent");
    }

    #[test]
    fn txn_dirs_skips_a_file_named_like_a_txn() {
        let tmp = tempfile::TempDir::new().unwrap();
        fs::create_dir(tmp.path().join("txn-1-0")).unwrap();
        fs::write(tmp.path().join("txn-2-0"), b"x").unwrap();
        fs::create_dir(tmp.path().join("other")).unwrap();
        assert_eq!(txn_dirs(tmp.path()).unwrap(), [tmp.path().join("txn-1-0")]);
        assert!(!present_dir(&tmp.path().join("txn-3-0")).unwrap(), "a txn dir gone mid-scan");
    }

    #[test]
    fn drop_roots_tolerates_only_an_absent_roots_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        let txn = root.join("txn-1-0");
        fs::create_dir(&txn).unwrap();
        let plan = Plan {
            adds: vec![],
            removes: vec![],
            roots: Some(crate::journal::RootsPlan { existed: false }),
        };
        roll_back_per_plan(&txn, root, &plan).expect("no roots.toml to drop");
        fs::write(root.join(ROOTS_FILE), b"").unwrap();
        roll_back_per_plan(&txn, root, &plan).unwrap();
        assert!(!root.join(ROOTS_FILE).exists());
        fs::create_dir(root.join(ROOTS_FILE)).unwrap();
        let err = roll_back_per_plan(&txn, root, &plan).expect_err("EISDIR is not absent");
        assert!(matches!(err, Error::Io { .. }), "{err:?}");
    }

    #[test]
    fn retire_txn_dir_stops_at_a_plan_it_cannot_remove() {
        let tmp = tempfile::TempDir::new().unwrap();
        let txn = tmp.path().join("txn-1-0");
        fs::create_dir_all(txn.join(PLAN_FILE)).unwrap();
        let err = retire_txn_dir(&txn).expect_err("EISDIR is not an absent plan");
        assert!(matches!(err, Error::Io { .. }), "{err:?}");
        assert!(txn.join(PLAN_FILE).is_dir());
        fs::remove_dir(txn.join(PLAN_FILE)).unwrap();
        retire_txn_dir(&txn).expect("no plan to remove");
        assert!(!txn.exists());
    }

    #[test]
    fn load_all_surfaces_an_unreadable_manifest() {
        let tmp = tempfile::TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("pkg/bin").join(MANIFEST_FILE)).unwrap();
        let err = load_all(tmp.path()).expect_err("EISDIR is not a vanished manifest");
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
