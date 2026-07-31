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
pub fn from_overlay(stack: &[RepoIndex]) -> Resolver;  // build-input stack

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
    Converge(Selected),
}

pub struct Selected {
    pub id: PackageId,
    pub version: String,
    pub release: u32,
    pub digest: String,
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
- `Goal::Converge(sel)`: make `sel.id` be exactly the artifact named by
  `sel.digest`, whatever is installed now. **This is the client update
  path** -- `pkg upgrade` issues one `Converge` per installed package,
  derived from the repo chain's pins. Following a pin is an identity
  check, never a comparison: the question is whether the installed
  artifact *is* the one the pin names, not whether it is newer. The move
  may therefore go up, down, or sideways. Switching to a different repo
  in the consume stack at an identical N-V-R is a real convergence; a
  release bump that reproduced byte-identical payloads is not. If any
  installed instance already carries `sel.digest` the goal is already
  satisfied and a hold on `sel.id` does not fire; otherwise a hold fails
  the resolution. If no candidate in the repo carries that digest the
  resolver returns `NotFound`, because a pin naming an artifact the repo
  does not have is a producer-side error and must not be papered over by
  selecting a neighbouring version.
- `Goal::Upgrade(id)`: installs the highest higher-than-installed
  candidate, by version comparison against the highest installed
  version. For single-installable packages this replaces the
  installed version (an `upgrade` entry). For multi-installable
  packages it adds the new version alongside the existing ones (an
  `install` entry) -- exactly like an `Install` goal whose constraint
  selected the same candidate. **Not the client update path.** This goal
  is max-over-repo, which contradicts the pin model: it can climb past a
  pin, and it cannot express a downgrade or a same-N-V-R repo move. Use
  `Converge` for anything driven by a pin. See
  [`pkg-cli.md`](pkg-cli.md) and [`../design/repo.md`](../design/repo.md).
- `Goal::Hold(id)`: pins every installed instance of `id`. No upgrades,
  converges, or removes of any instance may proceed while the hold is in
  effect. Converging onto an artifact that is already installed is not a
  move and so is exempt.

Closures are deterministic. `install`, `remove`, and `upgrade` are
sorted by `Selected`, which orders on `(id, version, release, digest)`.
`Selected` carries the payload digest because equality must key on
content: two repos can publish the same N-V-R built against different
buildroots, and a release bump within one repo often reproduces
byte-identical payloads. Neither case is answerable by comparing
versions.

## Cross-repo overlay (build inputs)

The install path resolves against a single repo (the release repo
the host is configured to consume) plus local state. The **build**
path is different: a recipe registry can declare a `consumes`
stack on top of its own outputs (see
[`../design/catalog.md`](../design/catalog.md)), and the resolver
sees the union of those repos as its input universe.

`from_overlay(stack)` takes that ordered slice of `RepoIndex`
values. The caller -- `autobuilder-core` driven by the catalog --
arranges the stack so that index 0 is the publishing registry's
own stage repo and subsequent entries are the registries it
consumes, in declared order.

**Precedence and shadow key.** When the same logical package
appears in more than one entry of the stack, the lowest-index
entry wins. The shadow key is `<name>/<sub>` -- *not*
`<name>/<sub>/<ver>/<rel>`. If `stack[0]` publishes any version
of `foo/bin`, every `foo/bin` in `stack[1..]` is invisible to
the resolver, regardless of version. This is the mechanism by
which a downstream registry overrides a recipe inherited from
upstream (e.g. `gnome` shipping an older `glibc-compat` than
`baseos`).

Sibling resolver runs are isolated: two registries that both
consume the same upstream do not see each other's outputs. Each
build run sees only its own `from_overlay(stack)` projection.

**Audit recording.** Every shadow hit -- every time a candidate
in `stack[i]` is hidden by a candidate at a lower index -- is
recorded in the build manifest (`<stage-root>/runs/<run-id>/
manifest.toml`) as a structured row, e.g.

```toml
[[shadowed]]
key             = "foo/bin"
chosen_repo     = "stage-gnome"
chosen_version  = "1.2"
chosen_release  = "1"
hidden_repo     = "stage-baseos"
hidden_version  = "2.0"
hidden_release  = "3"
```

Shadows are emitted at resolve time, not at parse time, so a
shadow that never participates in a resolution does not appear.
The schema for `manifest.toml` is owned by the publish path in
[`../design/stage-repo.md`](../design/stage-repo.md); this
document only commits to *what* the resolver writes.

The overlay is build-input only. It does not change the
install-time view: clients reading from a release repo still see
exactly one logical package universe per repo, and the release
repo itself never overlays.

## Key invariants

- Resolver is deterministic given a fixed repo + state + goals.
- Resolution failures explain *why* (which constraint, which package). Users do not see opaque SAT errors.
- Multi-installable packages model parallel-installable correctly (kernels, gcc, etc.).
- **Convergence is identity, not comparison.** Every goal that follows a
  producer-side pointer -- a pin, a set member -- is a `Converge` keyed on
  the payload digest. Version comparison survives only inside candidate
  selection for a constraint (`Install` with a version range, and the
  legacy `Upgrade`); it never decides whether an installed package is
  current.

## Test requirements

- **Unit:** every goal type, every constraint shape (Requires, Provides, Conflicts, version ranges). For `Converge`: the already-satisfied case, the downgrade case, the same-N-V-R cross-repo case, and the digest-not-in-repo `NotFound` case.
- **Property-based:** random package graphs; resolution either succeeds with a valid closure or fails with a failing constraint identified.
- **Resolver-equivalence:** known-good resolvable scenarios from RPM produce equivalent closures.
- **Performance:** resolve a 10,000-package goal in under 5 seconds.

## Acceptance criteria for MVP

- [ ] Handles realistic RPM-shaped package graphs (Provides + Requires + Conflicts + virtual packages).
- [ ] Failure explanations are human-readable.
- [ ] Performance acceptable on a Fedora-scale package graph (~70k packages).
- [ ] Coverage >=90%; proptest exercises >=10,000 random graphs.
