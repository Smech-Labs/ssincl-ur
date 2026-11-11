# pkg-state

**Layer:** Install
**Sizing:** M (~4 weeks)
**Status:** MVP (~95%); consumed by pkg-install, pkg-gc, pkg-cli

## Purpose

Installed-state file layout, management and history. Each installed package is represented by its stripped `.pkg-meta` in `/var/lib/pkg/installed/<name>/<subpkg>/`. Transactional renames provide commit semantics without a database engine. The path -> package index is built in memory from `installed/` on every open; nothing about it is persisted.

## Position in architecture

- **Depends on:** pkg-format.
- **Depended on by:** pkg-install, pkg-gc, pkg-cli, compose-fhs.

## On-disk layout

Everything lives under one state root (`/var/lib/pkg/` on a real system):

```
<root>/installed/<name>/<subpkg>/manifest.toml   the stripped .pkg-meta
<root>/installed.staging/<txn-id>/               a transaction in flight
<root>/roots.toml                                explicitly-requested packages
<root>/history/<seq>.toml                        one record per committed transaction
<root>/history/<seq>.snap.toml                   installed set + roots after <seq>
<root>/.lock                                     store-wide advisory lock, 0600
```

`.lock` is not a stale-pid file. It is an `flock(2)` taken for the whole
life of a `Transaction`, and separately around the crash-recovery scan and
load in `State::open` -- see the invariants below. Readers do not take it;
they get their coherence by reconstruction instead.

## Public API surface

```rust
pub struct State { /* the state root, e.g. /var/lib/pkg/ */ }

pub fn open(root: &Path) -> Result<State, Error>;
pub fn open_readonly(root: &Path) -> Result<State, Error>;

impl State {
    pub fn open(root: &Path) -> Result<Self, Error>;

    /// Read-only. Takes no lock and writes nothing, so it works for an
    /// unprivileged user against a root-owned store. Reports the last
    /// coherent committed state, never a partial one.
    pub fn open_readonly(root: &Path) -> Result<Self, Error>;

    pub fn root(&self) -> &Path;
    pub fn list(&self) -> impl Iterator<Item = (&PackageId, &Manifest)>;
    pub fn get(&self, id: &PackageId) -> Option<&Manifest>;
    pub fn owner_of(&self, path: &Path) -> Option<&PackageId>;    // via index

    /// A snapshot, read when the `State` was opened. Another process may
    /// have written roots since; anything that mutates must go through
    /// `update_roots`, which re-reads under the lock.
    pub fn roots(&self) -> &Roots;

    /// Read-modify-write the selection roots under the store lock. The
    /// `Roots` handed to `f` is re-read from disk inside the lock, not the
    /// snapshot `open` took. Writes only if `f` left the set different from
    /// what was on disk; `f`'s return value is passed back, so a mutation
    /// can report what it actually changed.
    ///
    /// Must not be called while a `Transaction` is live on the same store:
    /// `flock` is not recursive and it would deadlock against the caller's
    /// own lock. Within one `State` the borrow checker prevents it; across
    /// two `State` instances on one root it is the caller's contract.
    pub fn update_roots<T>(&mut self, f: impl FnOnce(&mut Roots) -> T) -> Result<T, Error>;
    /// The same, recorded under `ctx` rather than as kind `roots`.
    pub fn update_roots_with<T>(&mut self, ctx: TxnContext, f: impl FnOnce(&mut Roots) -> T)
        -> Result<T, Error>;

    /// Fallible: it acquires the store lock, blocking (with a note on
    /// stderr) until any other process holding it finishes, then recovers
    /// any orphaned transaction and reloads the installed set from disk.
    pub fn begin_transaction(&mut self) -> Result<Transaction<'_>, Error>;

    /// The history records and snapshots. Read-only, lock-free like
    /// `open_readonly`; see docs/design/history.md.
    pub fn history(&self) -> Result<History, Error>;
    /// The records numbered above `after`, oldest first, reading only those
    /// files. pkg-install's log appends from it.
    pub fn records_since(&self, after: u64) -> Result<Vec<Record>, Error>;

    /// Drop the oldest records and snapshots beyond the bounds, under the
    /// store lock. Never drops the newest record or its snapshot.
    pub fn prune_history(&mut self, keep: Retention) -> Result<PruneReport, Error>;
}

/// Who and what a transaction is; written into its record verbatim.
pub struct TxnContext {
    pub kind: String,                 // "apply" by default
    pub time: i64,                    // unix seconds, recorded as UTC
    pub command: Option<String>,
    pub user: Option<String>,
    pub sudo_user: Option<String>,
    pub rollback_to: Option<u64>,
    pub pins_file: Option<String>,
    pub pinned: Vec<String>,
}

/// Root changes to apply to the roots re-read under the lock.
pub struct RootsEdit {
    pub add_packages: Vec<String>,
    pub remove_packages: Vec<String>,
    pub add_sets: Vec<String>,
    pub remove_sets: Vec<String>,
    pub replace: Option<Roots>,       // rollback: set the roots outright
}

pub struct History { /* records and snapshots under <root>/history/ */ }
impl History {
    pub fn records(&self) -> impl Iterator<Item = &Record>;   // newest first
    pub fn record(&self, seq: u64) -> Option<&Record>;
    pub fn newest(&self) -> Option<&Record>;
    pub fn has_snapshot(&self, seq: u64) -> bool;
    pub fn snapshot(&self, seq: u64) -> Result<Option<Snapshot>, Error>;
    /// Records whose `state_before` is not the previous `state_after`.
    pub fn breaks(&self) -> Vec<u64>;
    /// The installed set and roots right after `seq`: its snapshot when
    /// retained, otherwise derived backwards from the next retained
    /// snapshot through the intervening records, digest-checked per step.
    pub fn state_after(&self, seq: u64) -> Result<Snapshot, Error>;
    /// The state right before `seq`: `state_after(seq)` with `seq`
    /// undone. Answers "undo my first recorded transaction" too.
    pub fn state_before(&self, seq: u64) -> Result<Snapshot, Error>;
}

/// One committed transaction, `<root>/history/<seq>.toml`.
pub struct Record {
    pub schema: u32,
    pub seq: u64,
    pub time: String,                 // RFC 3339, UTC
    pub kind: String,
    pub command: Option<String>,
    pub user: Option<String>,
    pub sudo_user: Option<String>,
    pub rollback_to: Option<u64>,
    pub pins_file: Option<String>,
    pub pinned: Vec<String>,
    pub state_before: String,         // "sha256:<hex>" of the installed set
    pub state_after: String,
    pub changes: Vec<Change>,         // [[change]]
    pub roots: RootsDelta,
}
impl Record {
    /// "3 installed, 12 replaced, 1 removed, 1 root added, 2 pinned", zero
    /// counts left out: the one wording pkg.log and `pkg history` share.
    pub fn summary(&self) -> String;
    /// `sudo_user` when there was one, else `user`.
    pub fn who(&self) -> Option<&str>;
}
pub struct Change {
    pub action: Action,               // Install | Remove | Replace
    pub name: String,
    pub subpkg: String,
    pub from: Option<Build>,
    pub to: Option<Build>,
}
pub struct Build { pub version: String, pub release: u32, pub arch: String,
                   pub sha256: String, pub variant: Option<String> }
pub struct RootsDelta { pub added: Vec<String>, pub removed: Vec<String>,
                        pub added_sets: Vec<String>, pub removed_sets: Vec<String> }

/// The installed set and roots after a transaction, `<seq>.snap.toml`.
pub struct Snapshot {
    pub schema: u32,
    pub seq: u64,
    pub state: String,                // digest of `installed`
    pub roots: Roots,
    pub installed: Vec<Entry>,        // sorted by (name, subpkg, variant)
}
pub struct Entry { pub name: String, pub subpkg: String, pub variant: Option<String>,
                   pub version: String, pub release: u32, pub arch: String,
                   pub sha256: String }

/// The live installed set's digest, as records carry it.
pub fn state_digest<'a>(installed: impl IntoIterator<Item = &'a Manifest>) -> String;

/// The selection roots: what the operator explicitly asked for. A root
/// records intent, never a frozen expansion -- a package root is a bare
/// name, a set root a bare set name, and set membership is re-derived on
/// every converge. Everything installed that no root reaches is a
/// dependency, eligible for the orphan sweep. See docs/design/package-sets.md.
pub struct Roots { /* package names and set names */ }
impl Roots {
    pub fn packages(&self) -> impl Iterator<Item = &str>;
    pub fn sets(&self) -> impl Iterator<Item = &str>;
    pub fn is_empty(&self) -> bool;
    pub fn contains_package(&self, name: &str) -> bool;
    pub fn contains_set(&self, name: &str) -> bool;
    pub fn add_package(&mut self, name: impl Into<String>) -> bool;  // true if newly added
    pub fn add_set(&mut self, name: impl Into<String>) -> bool;
    pub fn remove_package(&mut self, name: &str) -> bool;            // true if it was present
    pub fn remove_set(&mut self, name: &str) -> bool;
}

pub struct PackageId {
    pub name: String,
    pub subpkg: String,
    /// `Some("<version>-<release>")` for a multi-installable package, `None`
    /// for single-instance. Discriminates concurrent installs (kernel 6.1
    /// vs 6.2) without colliding on the file layout.
    pub variant: Option<String>,
}
impl PackageId {
    pub fn new(name: impl Into<String>, subpkg: impl Into<String>) -> Self;
    pub fn with_variant(
        name: impl Into<String>,
        subpkg: impl Into<String>,
        variant: impl Into<String>,
    ) -> Self;
    pub fn from_manifest(m: &Manifest) -> Self;   // variant from multi_installable
}

pub struct Transaction<'a> { /* staged records under <root>/installed.staging/<txn-id>/ */ }
impl Transaction<'_> {
    pub fn add(&mut self, manifest: Manifest) -> Result<(), Error>;
    pub fn remove(&mut self, id: &PackageId) -> Result<(), Error>;
    pub fn staged_adds(&self) -> impl Iterator<Item = (&PackageId, &Manifest)>;
    pub fn staged_removes(&self) -> impl Iterator<Item = &PackageId>;
    pub fn state(&self) -> &State;
    /// The sequence number this transaction's record will carry if it
    /// commits a change. Allocated at begin, under the lock.
    pub fn seq(&self) -> u64;
    pub fn set_context(&mut self, ctx: TxnContext);
    /// For a field only known once `seq` is: a rollback names its
    /// `rollback-<seq>.toml` pins file in its own record.
    pub fn context_mut(&mut self) -> &mut TxnContext;
    pub fn roots_mut(&mut self) -> &mut Roots;          // re-read under the lock
    pub fn edit_roots(&mut self, edit: &RootsEdit);
    /// Renames manifests, roots, record and snapshot into place. `Ok(None)`
    /// when nothing changed: no record, no number consumed.
    pub fn commit(self) -> Result<Option<u64>, Error>;
    pub fn rollback(self) -> Result<(), Error>;    // removes the staged dir
}

/// The parsers run on on-disk bytes, for the test-fuzz harnesses. Each
/// answers whether the bytes were accepted; a panic is the bug.
pub mod fuzz {
    pub fn plan_read(bytes: &[u8]) -> bool;
    pub fn roots_load(bytes: &[u8]) -> bool;
    pub fn history_parse(bytes: &[u8]) -> bool;
}
```

## Key invariants

- All state changes go through `Transaction`.
- **Installed records are read at every manifest schema pkg-format knows**
  (`pkg_format::parse_installed`, floor 1 whatever `SCHEMA_MIN` says), so
  retiring a schema never makes a system unreadable. A record above
  `SCHEMA` -- a newer pkg wrote it and pkg was rolled back -- is
  `Error::NewerSchema`, never a parse error. See
  `design/manifest-schema.md`.
- **No partial state visible to other readers, and the two sides get there
  differently.** A writer is serialized: `State::open` and `Transaction` take
  the exclusive `flock(2)` below, so a writer never observes another writer's
  half-applied commit. A reader takes no lock at all -- `State::open_readonly`
  must work for an unprivileged user against a root-owned store, and a writer
  killed mid-commit holds no lock to serialize against anyway. Instead the
  reader reconstructs: `commit` renames every remove out of `installed/`
  before it renames any add in, so when the raw tree is torn the reader drops
  the transaction's planned adds and overlays the manifests its remove loop
  parked under `installed.staging/txn-*/backup/`, in memory, writing nothing.
  This holds both while a writer is live mid-commit and after a writer has
  crashed and nobody has run recovery yet.
- **`open_readonly` reports the last coherent committed state.** Never a
  partial one; never a transaction that has not written its `applied` marker.
  It takes no lock, creates no directories and writes no bytes -- including
  when `installed.staging/` does not exist, which it reads as "nothing
  interrupted" rather than creating. If it cannot determine whether a
  transaction is in flight (an unreadable staging area, a plan it cannot
  parse) it errors rather than silently falling back to the raw tree.
  A commit can also start, settle or be retired while the reader is walking
  `installed/`; the reader stamps the staging area (its ctime plus, for each
  transaction, its directory's ctime and whether it holds a plan and a
  marker) before and after, and takes the read again if the stamp moved, a
  bounded number of times. The flags alone repeat: a transaction that has not
  written its plan yet and one that retire is tearing down both have neither,
  so a whole commit fits between two equal sets of flags. Every write or
  unlink in a transaction directory moves its ctime. A manifest or directory that
  vanishes mid-walk is a commit in flight and counts as absent: the overlay
  replays that transaction back to its pre-state either way.
- **History readers tolerate a settle or a prune under them.** `history`
  and `records_since` list the staged `history/` of every applied
  transaction first and `history/` last, so a file settled in between is
  still listed. A listed staged file that is gone by the time it is read was
  settled and is read from `history/` under the same name; a listed
  `history/` file that is gone was pruned and is skipped.
- **One writer at a time, enforced by the kernel.** A `Transaction` holds an
  exclusive `flock(2)` on `<root>/.lock` for its whole life, and `State::open`
  takes the same lock around its crash-recovery scan. Without it, opening the
  store while another process had a transaction in flight would see that
  process's staging directory as crash debris and reap it. `flock` is used
  rather than a pid file because the kernel releases it when the holder dies,
  however it dies -- there is no stale-lock state to reason about, and no
  window where a live transaction looks abandoned. Because `flock` needs only
  an open fd, the file is created 0600 (an existing looser one is tightened,
  one owned by another user refused): anyone who can open it can stall every
  writer. A `State` is a snapshot taken before the lock, so
  `begin_transaction` recovers orphans and reloads the installed set under
  it; add/remove checks judge against the store, not the snapshot.
- **`commit` returning `Err` means pre-commit state**, in-process and on
  disk: a failure before the `applied` marker, or of the marker write itself,
  is rolled back inline. If that rollback fails, the transaction directory
  is left for the next open to recover. A settled transaction directory is
  retired `plan.toml` first, so a crash part way through the delete leaves
  nothing recovery could mistake for an interrupted commit. Recovery treats
  only `ENOENT` as absent; any other stat error stops it. A `plan.toml` with
  a field this pkg does not know stops it too: a plan from a later layout is
  never half-replayed as the subset an older pkg understands.
- **Transactional commit is `rename(2)` of a manifest file** -- atomic on a
  single filesystem. Deliberately not a rename of the staged *directory*:
  `installed/<name>/<subpkg>/` is not the exclusive property of the id that
  names it. A subpkg that is a path prefix of another (`lang` and `lang/en`)
  nests the deeper package's directory inside it, and so does a
  multi-installable variant, so a directory rename both fails with `ENOTEMPTY`
  on those shapes and carries off packages it does not own. The remove loop
  renames only `<rel>/manifest.toml` into `backup/<rel>/` and drops the
  directory only when nothing else is left in it; the add loop is symmetric.
- **One directory, one id.** The last segment of an installed path is either
  the trailing subpkg segment or the variant, so two different `PackageId`s
  can resolve to one directory -- multi-installable `kernel:bin` at `6.1.0-1`
  and single-instance `kernel:bin/6.1.0-1` both land at
  `installed/kernel/bin/6.1.0-1/`, and they `Display` identically. `add`
  refuses when the partner id (the same id with that segment moved across the
  subpkg/variant boundary) is already staged or installed. A removal staged in
  the same transaction is still allowed: that is how a package legitimately
  moves from one side of the split to the other.
- **Selection roots are read-modify-written under the store lock.** `roots()`
  is a snapshot taken at `open`; `update_roots` and `Transaction::edit_roots`
  re-read `roots.toml` inside the lock before applying their mutation.
  Reading a snapshot and writing the whole value back loses a concurrent
  writer's root, and an unrooted package looks like a dependency to the next
  orphan sweep.
- **Roots commit with the manifests.** A transaction's roots edit is staged
  in its directory and renamed into place by the same commit, with the old
  `roots.toml` parked at `backup/roots.toml`, or at `roots.old.toml` in the
  txn dir when the transaction backs up a package named `roots.toml` (whose
  manifest directory takes that path); recovery looks in both. A history
  record has to show the roots
  the transaction left, and a rollback restores them, so the old "benign
  skew" between a manifest commit and a later roots write is gone.
  `update_roots` is a transaction with no manifest changes, recorded with
  kind `roots` when it changed something.
- **History is exactly the committed transactions.** The record and the
  snapshot are written into the staging directory before the `applied`
  marker and renamed into `history/` as the transaction settles; recovery
  that rolls forward finishes those renames, recovery that rolls back drops
  them. A transaction that changes neither manifests nor roots writes no
  record and consumes no number. Sequence numbers are one more than the
  highest record or snapshot present (so a snapshot-only remnant is never
  reused), allocated at `begin_transaction` under the lock, and pruning
  never removes the newest record, so they never go backwards.
  A number allocated to a transaction that then rolled back is handed to the
  next one.
- **Records chain by digest.** Each record carries `state_before` and
  `state_after`; history readers report a break rather than paper over it,
  and `state_after`/`state_before` derivations refuse across one.
- The path index is in memory only, rebuilt by walking `installed/` on every open; nothing about it is written to disk.
- Stripped `.pkg-meta` is byte-identical to what was published in the repo.

## Test requirements

- **Unit:** add/remove/upgrade across various package shapes.
- **Crash recovery:** SIGKILL during commit, verify state recoverable to either pre- or post-commit state (never partial).
- **Read-only coherence:** a reader must see the pre-commit state both while a
  writer is parked mid-commit and after a writer was SIGKILLed with no
  recovery having run in between; and must not create `installed.staging/`.
- **Roots concurrency:** interleaved `update_roots` from two `State`s on one
  root must lose neither root, and a closure that changes nothing must not
  rewrite the file.
- **Concurrency:** a second process opening the store while a transaction is
  parked mid-flight must not reap its staging directory, and must block on the
  lock rather than interleave.
- **Index rebuild:** the index built on open from `installed/` answers `owner_of` for every file of every installed manifest.
- **Property-based:** random sequences of install/remove preserve invariants (no orphaned files, no dangling owners).
- **History:** every committed transaction leaves one record and one
  snapshot; a SIGKILL at each commit point leaves history and `installed/`
  in agreement after recovery; `state_after(n)` derived through records
  equals the retained snapshot it replaces; a no-op commit consumes no
  number; pruning never removes the newest record; a hand edit to
  `installed/` shows as a chain break. Proptest over random transaction
  sequences: `state_before(newest)` always equals the state before it.
- **Fuzz:** record and snapshot parsing join the existing `plan_read` and
  `roots_load` harnesses.

## Acceptance criteria for MVP

- [x] Atomic transactions: on crash, exactly one of pre-state or post-state is visible.
- [x] Index rebuild from manifest tree completes in under 1 second on a 5,000-package system.
- [x] Coverage >=90%; proptest harness exercises >=10,000 random sequences.
