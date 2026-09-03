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

    /// `resolve` with the dependency-edge refusals downgraded to
    /// warnings -- the resolver half of `--force`. Returns the closure
    /// alongside every refusal it overrode; an empty Vec means the
    /// closure is exactly what strict `resolve` would have produced.
    /// What it will NOT relax is in "Forced resolution" below.
    pub fn resolve_forced(&self, goals: &[Goal])
        -> Result<(Closure, Vec<ResolutionError>), ResolutionError>;

    pub fn explain_failure(&self, err: &ResolutionError) -> String;  // for users
}

pub enum Goal {
    Install(PackageSpec),
    Remove(PackageId),
    RemoveOne(Selected),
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
  in the consume stack at an identical N-V-R is a real convergence. So
  is a release bump that reproduced byte-identical payloads -- it moves
  no bytes, but the installed manifest still has to end up carrying the
  label the pin named, because that record is what the next resolution
  matches a `=<version>` package require against. Such a move leaves the
  resolver as an **upgrade pair whose two sides share a digest**, which
  is the consumer's signal to rewrite the manifest and fetch nothing.
  A goal is already satisfied -- and drops out of the closure -- only
  when an installed instance matches `sel` on digest *and* on
  `(version, release)`. Multi-installable ids are the exception and keep
  the digest-only test: several instances live side by side, so an
  identical payload under another label is a sibling that is
  legitimately present, not a stale label to correct. A hold on
  `sel.id` does not fire for an already-satisfied goal; otherwise a hold
  fails the resolution. If no candidate in the repo carries that digest the
  resolver returns `NotFound`, because a pin naming an artifact the repo
  does not have is a producer-side error and must not be papered over by
  selecting a neighbouring version.
- `Goal::Hold(id)`: pins every installed instance of `id`. No converges
  or removes of any instance may proceed while the hold is in effect,
  including add-alongside ones on a multi-installable package.
  Converging onto an artifact that is already installed is not a move
  and so is exempt.

**There is no max-over-repo update goal.** The resolver deliberately
does not offer a "give me the newest build of this name" verb, the way
`dnf upgrade` does. The producer decides what is current by moving a
pin; the client converges onto whatever artifact that pointer names. A
goal that took the maximum over the repo instead would climb past a pin
whenever a repo still carried a newer build, which is the exact failure
the pin model exists to prevent, and it could express neither a
downgrade nor a same-N-V-R move between repos. Version comparison
survives only inside candidate selection for a constraint
(`Install` with a version range). See [`pkg-cli.md`](pkg-cli.md) and
[`../design/repo.md`](../design/repo.md).

Closures are deterministic. `install`, `remove`, and `upgrade` are
sorted by `Selected`, which orders on `(id, version, release, digest)`.
`Selected` carries the payload digest because equality must key on
content: two repos can publish the same N-V-R built against different
buildroots, and a release bump within one repo often reproduces
byte-identical payloads. Neither case is answerable by comparing
versions.

## Forced resolution

`resolve_forced` is the resolver half of the operator's `--force`. The
flag has exactly one meaning workspace-wide -- "I know, do it anyway"
(see [`../design/install.md`](../design/install.md)) -- and honoring it
only at apply time made resolution the one refusal an operator could not
get past, no matter what they typed.

The line it draws is **goals are strict; edges are relaxable**. A goal is
what the operator named; an edge is what the graph inferred on their
behalf.

Relaxed under `resolve_forced` -- each one dropped from the closure and
returned in the overrides Vec:

- an unsatisfiable dependency (`Conflict`/`MissingProvider`): nothing
  provides the capability. The dependent installs without it.
- a dependency whose constraint no candidate meets
  (`Conflict`/`NoVersionMatches`).
- an explicit `Conflicts` entry between two members of the closure
  (`Conflict`/`ExplicitConflict`).
- a removal an installed dependent still needs
  (`DependentBlocksRemoval`).

Never relaxed, because no override can make them coherent:

- `NotFound` on a goal -- the operator named a package the repo does not
  have. Force cannot conjure bytes. This is also what keeps a typo a
  typo.
- `NoCandidate` / a `Conflict` raised while placing a goal -- same
  reason: it is the named package itself that cannot be placed.
- `HoldViolated` -- a hold is a standing operator instruction. Silently
  overriding one operator instruction with another flag is how a pin
  stops meaning anything; release the hold instead.
- `HoldOnNonInstalled`, `MultiVersionDisallowed`, `BadConstraint`,
  `BadVersion` -- malformed input or an incoherent request, not a
  safety refusal there is anything to be brave about.

A forced closure is not marked as such. It is an ordinary `Closure`;
what was given up rides alongside it, and reporting it is the caller's
job. `pkg-cli` prints the list before the confirm prompt, so the
operator approves the damage rather than discovering it.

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
  selection for a constraint (`Install` with a version range); it never
  decides whether an installed package is current.
- **The closure records the artifact the resolver chose, label included.**
  Identity selects; the label is then carried, not discarded. Dropping a
  member because its bytes are already on disk under an older label
  writes an installed set that contradicts the very `=<version>` requires
  the closure was just proved against. Equality on `Selected` and any
  lookup that means one specific published artifact (`RepoIndex::exact`)
  therefore key on `(id, version, release, digest)`; `RepoIndex::by_digest`
  is ambiguous by construction whenever a release bump reproduced bytes,
  and is only for callers that genuinely mean "whichever build has these
  bytes".

## Test requirements

- **Unit:** every goal type, every constraint shape (Requires, Provides, Conflicts, version ranges). For `Converge`: the already-satisfied case, the downgrade case, the same-N-V-R cross-repo case, the same-digest-new-label relabel case (and its multi-installable counterpart, which stays a no-op), and the digest-not-in-repo `NotFound` case.
- **Property-based:** random package graphs; resolution either succeeds with a valid closure or fails with a failing constraint identified.
- **Resolver-equivalence:** known-good resolvable scenarios from RPM produce equivalent closures.
- **Performance:** resolve a 10,000-package goal in under 5 seconds.

## Acceptance criteria for MVP

- [ ] Handles realistic RPM-shaped package graphs (Provides + Requires + Conflicts + virtual packages).
- [ ] Failure explanations are human-readable.
- [ ] Performance acceptable on a Fedora-scale package graph (~70k packages).
- [ ] Coverage >=90%; proptest exercises >=10,000 random graphs.
