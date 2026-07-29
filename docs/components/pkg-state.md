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
`State::open` -- see the invariants below.

## Public API surface

```rust
pub struct State { /* the state root, e.g. /var/lib/pkg/ */ }

pub fn open(root: &Path) -> Result<State, Error>;

impl State {
    pub fn open(root: &Path) -> Result<Self, Error>;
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

- All state changes go through `Transaction`. No partial state visible to other readers.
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
- **Concurrency:** a second process opening the store while a transaction is
  parked mid-flight must not reap its staging directory, and must block on the
  lock rather than interleave.
- **Index rebuild:** delete index, rebuild from `/var/lib/pkg/installed/`, verify identical.
- **Property-based:** random sequences of install/remove preserve invariants (no orphaned files, no dangling owners).

## Acceptance criteria for MVP

- [x] Atomic transactions: on crash, exactly one of pre-state or post-state is visible.
- [x] Index rebuild from manifest tree completes in under 1 second on a 5,000-package system.
- [x] Coverage >=90%; proptest harness exercises >=10,000 random sequences.
