# pkg-state

**Layer:** Install
**Sizing:** M (~4 weeks)
**Status:** Not started

## Purpose

Installed-state file layout and management. Each installed package is represented by its stripped `.pkg-meta` in `/var/lib/pkg/installed/<name>/<subpkg>/`. Transactional renames provide commit semantics without a database engine. A derived path-->-package index lives alongside as a cache.

## Position in architecture

- **Depends on:** pkg-format.
- **Depended on by:** pkg-install, pkg-gc, pkg-cli, compose-fhs.

## Public API surface (planned)

```rust
pub struct State { /* root path, e.g. /var/lib/pkg/installed/ */ }

pub fn open(root: &Path) -> Result<State, Error>;

impl State {
    pub fn list(&self) -> impl Iterator<Item = (PackageId, &Manifest)>;
    pub fn get(&self, id: &PackageId) -> Option<&Manifest>;
    pub fn owner_of(&self, path: &Path) -> Option<PackageId>;     // via index

    pub fn begin_transaction(&mut self) -> Transaction;
    // Transaction.commit() does atomic rename of staged dir into place
    // Transaction.rollback() removes the staged dir
}

pub struct Transaction { /* staged install records under /var/lib/pkg/installed.staging/<txn-id>/ */ }
impl Transaction {
    pub fn add(&mut self, manifest: Manifest) -> Result<(), Error>;
    pub fn remove(&mut self, id: &PackageId) -> Result<(), Error>;
    pub fn commit(self) -> Result<(), Error>;
    pub fn rollback(self) -> Result<(), Error>;
}
```

## Key invariants

- All state changes go through `Transaction`. No partial state visible to other readers.
- Transactional commit is `rename(2)` of the staged directory -- atomic on a single filesystem.
- Path index is a derived cache. Loss -> walk `/var/lib/pkg/installed/` and rebuild. No invariant depends on the index being authoritative.
- Stripped `.pkg-meta` is byte-identical to what was published in the repo.

## Test requirements

- **Unit:** add/remove/upgrade across various package shapes.
- **Crash recovery:** SIGKILL during commit, verify state recoverable to either pre- or post-commit state (never partial).
- **Index rebuild:** delete index, rebuild from `/var/lib/pkg/installed/`, verify identical.
- **Property-based:** random sequences of install/remove preserve invariants (no orphaned files, no dangling owners).

## Acceptance criteria for MVP

- [ ] Atomic transactions: on crash, exactly one of pre-state or post-state is visible.
- [ ] Index rebuild from manifest tree completes in under 1 second on a 5,000-package system.
- [ ] Coverage >=90%; proptest harness exercises >=10,000 random sequences.
