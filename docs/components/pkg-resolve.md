# pkg-resolve

**Layer:** Install
**Status:** MVP (~95%); `api_stable = false`. See [`STATUS.toml`](../../pkg-resolve/STATUS.toml).

## Purpose

Dependency resolver. Expresses Requires/Provides/Conflicts/multi-installable semantics over our package model and returns closures (sets of packages that satisfy a goal) for the install path, for composition, and for build sysroots. It is a hand-rolled, deterministic breadth-first dependency walk, not a SAT solver; `resolvo` was the original plan and is not used. A `resolvo`-backed alternative stays deferred until the BFS shows up as a performance or correctness limit.

## Position in architecture

- **Depends on:** pkg-format (`Manifest`, `Capability`, `provided_abi_token`); externals: `thiserror` only (`proptest` for tests).
- **Depended on by:** pkg-install, pkg-cli, compose-core and the compose backends (compose-fhs, compose-slice, compose-oci, compose-disk), pkg-sysroot, dispatcher (buildroot closures in `ResolveMode::Build` / `SysBuild`), designer, dispatch-web, bump-watcher. Several of those consume only the version ordering (`vercmp`, `cmp_nvr`, `parse_release`).

## Public API surface

```rust
pub fn from_repo(repo: &RepoIndex) -> Resolver<'_>;
pub fn from_state(state: &StateView) -> Resolver<'_>;
pub fn from_both<'a>(repo: &'a RepoIndex, state: &'a StateView) -> Resolver<'a>;
// (also as Resolver::from_repo / from_state / from_both)

impl<'a> Resolver<'a> {
    pub fn with_mode(self, mode: ResolveMode) -> Self;   // default Install
    pub fn resolve(&self, goals: &[Goal]) -> Result<Closure, ResolutionError>;
    /// Dependency-edge refusals downgraded to warnings -- the resolver
    /// half of `--force`. See "Forced resolution".
    pub fn resolve_forced(&self, goals: &[Goal])
        -> Result<(Closure, Vec<ResolutionError>), ResolutionError>;
    /// Installed instances not reachable from `keep_names`.
    pub fn orphans(&self, keep_names: &BTreeSet<String>)
        -> Result<Vec<Selected>, ResolutionError>;
    pub fn explain_failure(&self, err: &ResolutionError) -> String;  // for users
}

pub enum Goal {
    Install(PackageSpec),
    Remove(PackageId),
    RemoveOne(Selected),
    Hold(PackageId),
    Converge(Selected),
}

pub enum ResolveMode { Install, Build, SysBuild }

pub struct PackageId { pub name: String, pub subpkg: String }     // Display: name/subpkg
pub struct PackageSpec { pub id: PackageId, pub constraint: VersionConstraint }
pub struct Selected { pub id: PackageId, pub version: String, pub release: u32, pub digest: String }
pub struct Closure {
    pub install: Vec<Selected>,
    pub remove: Vec<Selected>,
    pub upgrade: Vec<(Selected, Selected)>,  // (from, to)
}

pub struct RepoIndex;   // new, insert, from_manifests, candidates, by_digest, exact, ids, manifests
                        // insertion order ranks ids; see "Choosing a provider"
pub struct StateView;   // new, insert, from_manifests, get, versions, ids, manifests, len

pub enum ResolutionError {
    NoCandidate { .. }, Conflict(Box<Conflict>), BadConstraint(String), BadVersion(String),
    MultiVersionDisallowed(String), NotFound(PackageId), HoldViolated { .. },
    HoldOnNonInstalled(PackageId), ContradictoryGoals(PackageId),
    DependentBlocksRemoval { .. }, DependentBlocksReplacement { .. },
}
impl ResolutionError { pub fn is_relaxable(&self) -> bool; }
pub struct Conflict { pub requirer, pub requirement, pub conflicting, pub reason: ConflictReason }
pub enum ConflictReason { NoVersionMatches { .. }, ExplicitConflict { .. }, MissingProvider { .. } }

pub enum VersionConstraint { Any, All(Vec<Atom>) }   // parse, matches, any, exact
pub fn vercmp(a: &str, b: &str) -> Ordering;         // rpmvercmp, incl. ~ and ^
pub fn cmp_nvr(va: &str, ra: u64, vb: &str, rb: u64) -> Ordering;
pub fn parse_release(r: &str) -> u64;                // unparseable -> 0
```

`cmp_nvr` is the workspace's ordering of record for "newest build wins"; consumers route their N-V-R ordering through it rather than open-coding a version split.

Not implemented: `from_overlay(stack)` (see "Cross-repo overlay" below), a targeted `Hold(Selected)` for one multi-installable instance, and any upgrade/downgrade goal (see below).

### Goal semantics for multi-installable packages

A package with `multi_installable.enabled = true` (kernels, gcc, jdk,
etc.) may have several versions in state at the same time. The
resolver treats those instances independently:

- `Goal::Install(spec)`: an installed instance whose version satisfies
  the constraint satisfies the goal (the highest one, when several do,
  so the result never depends on load order). Otherwise the highest matching
  candidate is picked. If it is multi-installable and a different
  version is already installed, it is added alongside the existing
  instance(s); the existing instances are not displaced and the closure
  reports the new candidate in `install`, not `upgrade`. A
  single-installable candidate replaces the installed instance as an
  `upgrade` pair.
- `Goal::Remove(id)`: removes every installed instance of `id`. For
  single-installable packages this is at most one; for multi-installable
  it is all of them. Each removed instance appears in `closure.remove`
  with its own version. `NotFound` if nothing is installed.
- `Goal::RemoveOne(selected)`: removes exactly one installed instance,
  matched on its payload digest. If no installed instance of `id`
  carries that digest, the resolver returns `NotFound`. Used for
  multi-installable packages when the user wants to drop a specific
  version (e.g. an old kernel) while keeping the others; accepted for
  single-installable packages too. The hold and dependent checks fire
  just like for `Remove`: if `id` is held the call fails, and if
  removing this specific instance leaves a dependent's requirement
  unmet and no surviving instance of `id` satisfies the requirement,
  `DependentBlocksRemoval` fires.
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
  A relabel is not a departure: `DependentBlocksReplacement` does not
  fire for it, even when an installed dependent's version bound (say
  `foo <2`) misses the new label. Nothing the dependent links or runs
  changes, and refusing would hold every relabel hostage to a rebuild of
  its dependents.
  The pinned artifact is looked up with `RepoIndex::exact` (digest and
  label) first, falling back to `by_digest` only for a hand-built
  `Selected` whose label no candidate carries.
  A goal is already satisfied -- and drops out of the closure -- only
  when an installed instance matches `sel` on digest *and* on
  `(version, release)`. Multi-installable ids are the exception and keep
  the digest-only test: several instances live side by side, so an
  identical payload under another label is a sibling that is
  legitimately present, not a stale label to correct. A hold on
  `sel.id` does not fire when an installed instance already carries
  `sel.digest` (whatever its label); otherwise a hold fails the
  resolution. If no candidate in the repo carries that digest the
  resolver returns `NotFound`, because a pin naming an artifact the repo
  does not have is a producer-side error and must not be papered over by
  selecting a neighbouring version.
- `Goal::Hold(id)`: pins every installed instance of `id`. No converges
  or removes of any instance may proceed while the hold is in effect,
  including a converge that would add an instance alongside on a
  multi-installable package, and an `Install` that would replace a
  single-installable instance fails with `HoldViolated`. An `Install`
  that adds a multi-installable candidate alongside is permitted, since
  it leaves the held instances untouched. Converging onto bytes that are
  already installed is not a move and so is exempt. Holding an id with
  no installed instance fails with `HoldOnNonInstalled`: there is
  nothing to pin, and silently accepting it would let the operator
  believe a later install is blocked when it is not.

### Dependents and the walk's boundaries

A closure may not take away what a surviving installed package
requires. An installed instance departs by removal (`Remove`,
`RemoveOne`) or by replacement: a different chosen build of its
single-installable id, whether a goal named it or the walk pulled it
in. When a surviving installed package required something only a
departing instance satisfied, resolution fails with
`DependentBlocksRemoval` or `DependentBlocksReplacement`, naming the
departing id, the dependent and the require. A require that was already
unsatisfied before the goals applied is not the closure's doing and
does not block. Requires the resolve mode does not walk (see "Capability
matching") are not weighed either, so whatever `orphans` returns can be
removed. A pure fresh install departs nothing and skips the check.

The dependency walk keeps the same boundaries. It never re-picks an id
or instance being removed (the require fails with
`DependentBlocksRemoval`), never places a second build of a
single-installable id that is already chosen (`Conflict` /
`NoVersionMatches` naming the chosen build), and never replaces a held
instance to satisfy a require (`HoldViolated`). For a virtual
capability it tries the next provider before failing.

A goal list that removes an id and also installs or converges the same
id asks for two final states at once and fails with
`ContradictoryGoals`.

**There is no max-over-repo update goal.** The resolver deliberately
does not offer a "give me the newest build of this name" verb, the way
`dnf upgrade` does (a `Goal::Upgrade` of that shape existed and was
removed). The producer decides what is current by moving a pin; the
client converges onto whatever artifact that pointer names. A goal that
took the maximum over the repo instead would climb past a pin whenever
a repo still carried a newer build, which is the exact failure the pin
model exists to prevent, and it could express neither a downgrade nor a
same-N-V-R move between repos. For the same reason there is no
`Goal::Downgrade`: a revert is a `Converge` onto an older digest.
Version comparison survives only inside candidate selection for a
constraint (`Install` with a version range, and dependency edges). See
[`pkg-cli.md`](pkg-cli.md) and [`../design/repo.md`](../design/repo.md).

Converging a package downward does not cascade to its dependencies.
Candidate selection still takes the highest match, so newer libraries
usually satisfy an older consumer; when they do not, resolution fails
rather than dragging the closure backwards, and the caller widens the
revert by naming more packages.

Resolving a revert is done; making one stick is not, and none of that is
this crate's work:

- **Durability.** The next `pkg upgrade` converges every installed
  package onto its repo pin and undoes the move. `Goal::Hold` is the
  in-crate half of the answer and has no CLI surface or persistence yet;
  `pkg-cli`'s `common::repos` carries the local-pin-override design.
- **Naming the target.** Superseded N-V-Rs live in the repo's cold
  `archive.json`, not `targets.json`, so a revert needs the history
  index (`pkg-cli`'s `repo_index_for_history`).
- **A revert horizon.** Whether the old artifact still exists is a
  producer-side retention question (`repo-server`).
- **Whole-system revert.** Needs a point to converge onto: a local
  transaction ledger (`pkg-state`) or a generation-stamped pin snapshot
  (`repo-server`). Given either, it is one `Converge` per entry and
  needs no new resolver capability.

Closures are deterministic. `install`, `remove`, and `upgrade` are
sorted by `Selected`, which orders on `(id, version, release, digest)`.
`Selected` carries the payload digest because equality must key on
content: two repos can publish the same N-V-R built against different
buildroots, and a release bump within one repo often reproduces
byte-identical payloads. Neither case is answerable by comparing
versions.

## Capability matching and resolve modes

A require is matched per namespace:

- `name/subpkg` package requires match the provider's package version
  against the constraint.
- `soname`: the constraint is an ABI floor compared against the
  provider's interface token (`abi` attribute, else the realname
  suffix). A bare-soname provider with no token satisfies any floor.
- `rustlib`: exact match on the provide's `abi` hash; a provide with no
  hash satisfies only an unconstrained require.
- `interp` (shebang autodep): satisfied by shipping the named file --
  an absolute path exactly, a bare name by basename under `/usr/bin` or
  `/usr/sbin`. The constraint is ignored.
- `pkgconfig`, `perl`: presence of the provide is the whole contract.
- anything else: the provide's own version (its `abi` attribute) against
  the constraint, else the provider's package version. ruby ships
  `gem:json` at json's version, not ruby's.

**Choosing a provider.** When nothing already chosen provides a virtual
capability, the walk picks a provider in two steps: first the package
id, then the build. Installed providers come before repo ones. Ids are
ranked by `RepoIndex` insertion order -- the position at which each id
was first inserted -- so a caller that inserts its repo chain in
precedence order (as `pkg-cli`'s shadowed index does) makes the
higher-precedence repo's provider win; an installed id the repo does not
carry ranks after every repo id, by id order. Within the chosen id the
highest `(version, release)` wins. Versions are never compared across
names: a lower-precedence repo, or an unrelated package in the same
repo, cannot take a soname over by carrying a bigger version number.

`rustlib`, `pkgconfig` and `perlapi` are build-provenance namespaces.
Which of them a walk honors depends on `ResolveMode`:

| mode       | context                            | rustlib | pkgconfig | perlapi |
|------------|------------------------------------|---------|-----------|---------|
| `Install`  | install/runtime transaction        | skip    | skip      | skip    |
| `Build`    | buildroot runtime-requires closure | honor   | skip      | skip    |
| `SysBuild` | `-sys` crate build-sysroot pass    | honor   | honor     | skip    |

`perlapi` is a drift-tracking record read off manifests by bump-watcher
and drives no closure. A `rustlib:` require on a package that itself
provides no `rustlib:` capability (a statically linked Rust tool) is
skipped in every mode. See
[`../design/rustlib-capability.md`](../design/rustlib-capability.md)
and [`../design/abi-rebuild.md`](../design/abi-rebuild.md).

## Orphans

`orphans(keep_names)` is the sweep behind `remove = installed -
closure(roots)` for package sets
([`../design/package-sets.md`](../design/package-sets.md)). Given the
package names still wanted (set expansion is the caller's job), it
returns every installed instance not reachable from them. Reachability
is computed inside the installed state only: every installed instance
of a kept name (every subpkg, every multi-installable variant) is
anchored with a `Converge`, and its requires closure is retained under
the resolver's `ResolveMode`. A resolver with no state has no orphans.
It assumes the installed set is closed; a pre-existing unsatisfied
require surfaces as a `ResolutionError` rather than as an orphan.

## Forced resolution

`resolve_forced` is the resolver half of the operator's `--force`. The
flag has exactly one meaning workspace-wide -- "I know, do it anyway"
(see [`../design/install.md`](../design/install.md)) -- and honoring it
only at apply time made resolution the one refusal an operator could not
get past, no matter what they typed.

The line it draws is **goals are strict; edges are relaxable**. A goal is
what the operator named; an edge is what the graph inferred on their
behalf. Only the dependency walk, the global conflict check and the
dependent check consult the relaxation; placing goals never does. The
predicate is `ResolutionError::is_relaxable` (`Conflict` and
`DependentBlocksRemoval`), public so callers can explain the line.

Relaxed under `resolve_forced` -- each one dropped from the closure and
returned in the overrides Vec, all of them rather than the first:

- an unsatisfiable dependency (`Conflict`/`MissingProvider`): nothing
  provides the capability. The dependent installs without it.
- a dependency whose constraint no candidate meets
  (`Conflict`/`NoVersionMatches`).
- an explicit `Conflicts` entry between two members of the closure
  (`Conflict`/`ExplicitConflict`).
- a removal or replacement an installed dependent still needs
  (`DependentBlocksRemoval`, `DependentBlocksReplacement`).

Never relaxed, because no override can make them coherent:

- `NotFound` on a goal -- the operator named a package the repo does not
  have. Force cannot conjure bytes. This is also what keeps a typo a
  typo.
- `NoCandidate` / a `Conflict` raised while placing a goal -- same
  reason: it is the named package itself that cannot be placed. A goal
  naming an id no repo carries is `NoCandidate`; the same miss on a
  dependency edge is `Conflict`/`MissingProvider` naming the requirer,
  and relaxes like any missing provider.
- `HoldViolated` -- a hold is a standing operator instruction. Silently
  overriding one operator instruction with another flag is how a pin
  stops meaning anything; release the hold instead.
- `HoldOnNonInstalled`, `MultiVersionDisallowed`, `ContradictoryGoals`,
  `BadConstraint` -- malformed input or an incoherent request, not a
  safety refusal there is anything to be brave about. A `BadConstraint`
  from manifest metadata names the package and the require or conflicts
  entry it came from. `BadVersion` is reserved and not currently
  produced: `vercmp` orders any string.

A forced closure is not marked as such. It is an ordinary `Closure`;
what was given up rides alongside it, and reporting it is the caller's
job. `pkg-cli` prints the list before the confirm prompt, so the
operator approves the damage rather than discovering it.

## Cross-repo overlay (build inputs)

**Not implemented.** Only `from_repo`, `from_state` and `from_both`
exist; there is no `from_overlay`, no shadow-key precedence and no
`[[shadowed]]` audit rows. Consumers must not assume the overlay is
available. The rest of this section is the planned design, post-MVP.

The install path resolves against a single repo (the release repo
the host is configured to consume) plus local state. The **build**
path is different: a recipe registry can declare a `consumes`
stack on top of its own outputs (see
[`../design/catalog.md`](../design/catalog.md)), and the resolver
sees the union of those repos as its input universe.

`from_overlay(stack)` would take that ordered slice of `RepoIndex`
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

- Resolver is deterministic given a fixed repo + state + goals, and independent of the order the caller inserted manifests beyond the provider ranking it chose: closures are sorted, candidate selection takes the highest `(version, release)` by `cmp_nvr` within one id, repo-side ties go to the earliest-indexed candidate, and virtual providers are ranked by id before version.
- Resolution failures explain *why* (which constraint, which package). `explain_failure` renders the `Conflict` directly, and a one-party failure (missing provider, no version in range) never names the requirer as its own blocker.
- Multi-installable packages model parallel-installable correctly (kernels, gcc, etc.); a single-installable id never ends up with two chosen versions, whether two goals or a goal and a require ask for them.
- A closure never breaks an installed package that is not part of it: removals and replacements are both checked against installed dependents.
- **Convergence is identity, not comparison.** Every goal that follows a
  producer-side pointer -- a pin, a set member -- is a `Converge` keyed on
  the payload digest. Version comparison survives only inside candidate
  selection for a constraint; it never decides whether an installed
  package is current.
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
- **Goals are strict under `--force`.** Only inferred edges relax.

## Test requirements

- **Unit:** every goal type, every constraint shape (Requires, Provides, Conflicts, version ranges), every capability namespace and resolve mode. For `Converge`: the already-satisfied case, the downgrade case, the same-N-V-R cross-repo case, the same-digest-new-label relabel case (and its multi-installable counterpart, which stays a no-op), and the digest-not-in-repo `NotFound` case.
- **Property-based:** random package graphs whose requires point back into the graph, with installed subsets and mixed Install/Converge/Remove goals. A closure that comes back must be sound: one build per single-installable id, every Install goal placed, every brought-in manifest's requires met, and no require that held before lost. Shuffling the repo and state insertion order must not change the result. `vercmp` and `cmp_nvr` are property-tested as total orders. 1024 cases always; 10,000 cases under `--ignored`.
- **Resolver-equivalence:** known-good resolvable scenarios from RPM produce equivalent closures (`tests/rpm_equivalence.rs`).
- **Performance:** resolve a 10,000-package goal in under 5 seconds, including converging every package of a 10,000-package installed chain (`tests/perf.rs`, `--release -- --ignored`).

## Acceptance criteria for MVP

- [x] Handles realistic RPM-shaped package graphs (Provides + Requires + Conflicts + virtual packages) -- 13 dnf-shaped scenarios in `tests/rpm_equivalence.rs`.
- [x] Failure explanations are human-readable (`tests/render_and_ctor.rs`).
- [x] Performance acceptable on a Fedora-scale package graph (~70k packages) -- 10k and 70k chain and independent-install gates in `tests/perf.rs`.
- [x] Coverage >=90% (98.59% lines, `cargo llvm-cov`, 2026-09-24); proptest exercises >=10,000 random graphs (`tests/proptest_10k.rs`).
