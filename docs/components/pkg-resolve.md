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
    RemoveOne(Selected),
    Upgrade(PackageId),
    Hold(PackageId),
}

pub struct Selected {
    pub id: PackageId,
    pub version: String,
}

pub struct Closure {
    pub install: Vec<Selected>,
    pub remove: Vec<Selected>,
    pub upgrade: Vec<(Selected, Selected)>,  // (from, to)
}
```

### Goal semantics for multi-installable packages

A package with `multi_installable.enabled = true` (kernels, gcc, jdk,
etc.) may have several versions in state at the same time. The
resolver treats those instances independently:

- `Goal::Install(spec)`: if the selected candidate is multi-installable
  and a different version is already installed, the candidate is
  added alongside the existing instance(s). The existing instances are
  not displaced; the closure reports the new candidate in `install`,
  not `upgrade`.
- `Goal::Remove(id)`: removes every installed instance of `id`. For
  single-installable packages this is at most one; for multi-installable
  it is all of them. Each removed instance appears in `closure.remove`
  with its own version.
- `Goal::RemoveOne(selected)`: removes exactly one installed instance
  identified by `(id, version)`. If no installed instance has that
  exact version, the resolver returns `NotFound`. Used for
  multi-installable packages when the user wants to drop a specific
  version (e.g. an old kernel) while keeping the others. For
  single-installable packages it is equivalent to `Remove(id)` when
  the version matches; otherwise `NotFound`. The hold and dependent
  checks fire just like for `Remove`: if `id` is held the call
  fails, and if removing this specific instance leaves a dependent's
  requirement unmet and no surviving instance of `id` satisfies the
  requirement, `DependentBlocksRemoval` fires.
- `Goal::Upgrade(id)`: installs the highest higher-than-installed
  candidate. For single-installable packages this replaces the
  installed version (an `upgrade` entry). For multi-installable
  packages it adds the new version alongside the existing ones (an
  `install` entry) -- exactly like an `Install` goal whose constraint
  selected the same candidate.
- `Goal::Hold(id)`: pins every installed instance of `id`. No upgrades
  or removes of any instance may proceed while the hold is in effect.

Closures are deterministic. `install`, `remove`, and `upgrade` are
sorted by `Selected` (id then version).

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
