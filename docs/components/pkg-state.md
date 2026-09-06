# pkg-state

**Layer:** Install
**Sizing:** M (~4 weeks)
**Status:** MVP (~95%); consumed by pkg-install, pkg-gc, pkg-cli

## Purpose

Installed-state file layout and management. Each installed package is represented by its stripped `.pkg-meta` in `/var/lib/pkg/installed/<name>/<subpkg>/`. Transactional renames provide commit semantics without a database engine. A derived path-->-package index lives alongside as a cache.

## Position in architecture

- **Depends on:** pkg-format.
- **Depended on by:** pkg-install, pkg-gc, pkg-cli, compose-fhs.

## On-disk layout

Everything lives under one state root (`/var/lib/pkg/` on a real system):

```
<root>/installed/<name>/<subpkg>/manifest.toml   the stripped .pkg-meta
<root>/installed.staging/<txn-id>/               a transaction in flight
<root>/index/                                    derived path -> package cache
<root>/roots.toml                                explicitly-requested packages
<root>/.lock                                     store-wide advisory lock
```

`.lock` is not a stale-pid file. It is an `flock(2)` taken for the whole
life of a `Transaction`, and separately around the crash-recovery scan in
`State::open` -- see the invariants below. Readers do not take it; they get
their coherence by reconstruction instead.

## Public API surface

```rust
pub struct State { /* the state root, e.g. /var/lib/pkg/ */ }

pub fn open(root: &Path) -> Result<State, Error>;

impl State {
    pub fn open(root: &Path) -> Result<Self, Error>;

    /// Read-only. Takes no lock and writes nothing, so it works for an
    /// unprivileged user against a root-owned store. Reports the last
    /// coherent committed state, never a partial one.
    pub fn open_readonly(root: &Path) -> Result<Self, Error>;

    pub fn list(&self) -> impl Iterator<Item = (&PackageId, &Manifest)>;
    pub fn get(&self, id: &PackageId) -> Option<&Manifest>;
    pub fn owner_of(&self, path: &Path) -> Option<&PackageId>;    // via index

    /// Fallible: it acquires the store lock, and blocks until any other
    /// process holding it finishes.
    pub fn begin_transaction(&mut self) -> Result<Transaction<'_>, Error>;
}

pub struct Transaction<'a> { /* staged records under <root>/installed.staging/<txn-id>/ */ }
impl Transaction<'_> {
    pub fn add(&mut self, manifest: Manifest) -> Result<(), Error>;
    pub fn remove(&mut self, id: &PackageId) -> Result<(), Error>;
    pub fn commit(self) -> Result<(), Error>;      // atomic rename into place
    pub fn rollback(self) -> Result<(), Error>;    // removes the staged dir
}
```

## Key invariants

- All state changes go through `Transaction`.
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
  Known and accepted property: a commit that lands while the reader is
  walking `installed/` can yield the pre-commit state just as the post-commit
  one becomes true. That is stale but coherent -- still pre- or post-, never
  partial. Closing it would need a commit generation counter, that is, a new
  durable write in the commit path, and is deliberately not done.
- **One writer at a time, enforced by the kernel.** A `Transaction` holds an
  exclusive `flock(2)` on `<root>/.lock` for its whole life, and `State::open`
  takes the same lock around its crash-recovery scan. Without it, opening the
  store while another process had a transaction in flight would see that
  process's staging directory as crash debris and reap it. `flock` is used
  rather than a pid file because the kernel releases it when the holder dies,
  however it dies -- there is no stale-lock state to reason about, and no
  window where a live transaction looks abandoned.
- Transactional commit is `rename(2)` of the staged directory -- atomic on a single filesystem.
- Path index is a derived cache. Loss -> walk `/var/lib/pkg/installed/` and rebuild. No invariant depends on the index being authoritative.
- Stripped `.pkg-meta` is byte-identical to what was published in the repo.

## Test requirements

- **Unit:** add/remove/upgrade across various package shapes.
- **Crash recovery:** SIGKILL during commit, verify state recoverable to either pre- or post-commit state (never partial).
- **Read-only coherence:** a reader must see the pre-commit state both while a
  writer is parked mid-commit and after a writer was SIGKILLed with no
  recovery having run in between; and must not create `installed.staging/`.
- **Concurrency:** a second process opening the store while a transaction is
  parked mid-flight must not reap its staging directory, and must block on the
  lock rather than interleave.
- **Index rebuild:** delete index, rebuild from `/var/lib/pkg/installed/`, verify identical.
- **Property-based:** random sequences of install/remove preserve invariants (no orphaned files, no dangling owners).

## Acceptance criteria for MVP

- [x] Atomic transactions: on crash, exactly one of pre-state or post-state is visible.
- [x] Index rebuild from manifest tree completes in under 1 second on a 5,000-package system.
- [x] Coverage >=90%; proptest harness exercises >=10,000 random sequences.
