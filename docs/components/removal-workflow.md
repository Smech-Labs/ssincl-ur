# removal-workflow

**Layer:** Ops infrastructure
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

Service handling package obsolescence: marks a package for removal, checks the GC graph, schedules removal across composition targets, and finally drops from the repo with a delay for mirror sync.

## Position in architecture

- **Depends on:** pkg-resolve (for "what depends on this?"), repo-server.
- **Depended on by:** maintainer workflow.

## Public API surface (service)

```rust
pub fn propose_removal(pkg: &PackageId, reason: &str) -> Result<RemovalProposal, Error>;
pub fn approve_removal(proposal: &RemovalProposal) -> Result<RemovalSchedule, Error>;
pub fn execute_step(schedule: &mut RemovalSchedule) -> Result<(), Error>;

pub struct RemovalProposal {
    pub pkg: PackageId,
    pub reason: String,
    pub dependents: Vec<PackageId>,        // packages that still require this
    pub safe_to_remove: bool,
}

pub struct RemovalSchedule {
    pub steps: Vec<RemovalStep>,           // mark obsolete, deprecation period, final removal
    pub current_step: usize,
}
```

## Key invariants

- A package with active dependents cannot be removed without breaking them. Removal proposal surfaces the dependent set; either the dependents are also being removed, or the proposal must be rejected.
- Deprecation period: removal happens with a written notice + delay (typically 30+ days) to allow downstream users to migrate.
- Mirror-sync delay: data blobs persist on origin for a period after metadata removal, to let mirrors finish their sync without breaking clients.

## Test requirements

- **Unit:** dependent detection; schedule computation.
- **Integration:** end-to-end removal on a test repo.

## Acceptance criteria for MVP

- [ ] Dependents detected correctly.
- [ ] Removal cannot complete while dependents still exist (without `--force` and explicit acknowledgement).
- [ ] Deprecation timeline enforced.
- [ ] Coverage >=90%.
