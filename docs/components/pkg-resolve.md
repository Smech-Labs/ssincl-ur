# pkg-resolve

**Layer:** Install
**Sizing:** M (~4 weeks)
**Status:** Not started

## Purpose

Dependency resolver. Wraps `resolvo` to expose Requires/Provides/Conflicts/multi-installable semantics over our package model. Returns closures (sets of packages that satisfy a goal) for the install path and for composition.

## Position in architecture

- **Depends on:** pkg-format.
- **Depended on by:** pkg-install, compose-core, pkg-cli, autobuilder-core (for build-deps).

## Public API surface (planned)

```rust
pub struct Resolver { /* indexes a repo or a state */ }

pub fn from_repo(repo: &RepoIndex) -> Resolver;
pub fn from_state(state: &State) -> Resolver;
pub fn from_both(repo: &RepoIndex, state: &State) -> Resolver;

impl Resolver {
    pub fn resolve(&self, goals: &[Goal]) -> Result<Closure, ResolutionError>;
    pub fn explain_failure(&self, err: &ResolutionError) -> String;  // for users
}

pub enum Goal {
    Install(PackageSpec),
    Remove(PackageId),
    Upgrade(PackageId),
    Hold(PackageId),
}

pub struct Closure {
    pub install: Vec<PackageId>,
    pub remove: Vec<PackageId>,
    pub upgrade: Vec<(PackageId, PackageId)>,
}
```

## Key invariants

- Resolver is deterministic given a fixed repo + state + goals.
- Resolution failures explain *why* (which constraint, which package). Users do not see opaque SAT errors.
- Multi-installable packages model parallel-installable correctly (kernels, gcc, etc.).

## Test requirements

- **Unit:** every goal type, every constraint shape (Requires, Provides, Conflicts, version ranges).
- **Property-based:** random package graphs; resolution either succeeds with a valid closure or fails with a failing constraint identified.
- **Resolver-equivalence:** known-good resolvable scenarios from RPM produce equivalent closures.
- **Performance:** resolve a 10,000-package goal in under 5 seconds.

## Acceptance criteria for MVP

- [ ] Handles realistic RPM-shaped package graphs (Provides + Requires + Conflicts + virtual packages).
- [ ] Failure explanations are human-readable.
- [ ] Performance acceptable on a Fedora-scale package graph (~70k packages).
- [ ] Coverage >=90%; proptest exercises >=10,000 random graphs.
