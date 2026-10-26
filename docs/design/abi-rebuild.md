# ABI rebuild propagation

When a library bumps its ABI, every consumer linked against the old
ABI must be rebuilt before the new library can be safely published to
end users. This is the propagation problem: detect the ABI break,
enumerate the affected consumers, and dispatch the rebuilds.

This document specifies the policy. The component that implements it
is [`autobuilder-rebuild`](../components/autobuilder-rebuild.md).

## Scenario

1. Package A links to `libB.so.1` (recorded as
   `Requires[soname] = libB.so.1` in A's manifest).
2. libB bumps to a new upstream version. `pkg-build` produces a new
   libB package whose `Provides[soname] = libB.so.2`.
3. The new libB lands in the stage repo (or a release channel).
4. A's installed copy still links `libB.so.1`. Without a rebuild of
   A, either:
   - the new libB ships with a versioned-symlink hack to keep the
     old soname alive (lifetime grows unboundedly), or
   - A breaks at load time the moment the old libB is gc'd.

Either outcome is unacceptable. A must be rebuilt against the new
libB before the new libB can be promoted.

## Policy

After every successful build that lands in a stage repo:

1. The autobuilder diffs the new package's `Provides[soname]` set
   against the previous build's `Provides[soname]` set for the same
   package name.
2. A soname `s` is **ABI-broken** if any of the following hold:
   - `s` was in the old set and is not in the new set
     (soname removal).
   - `s` had a major-version-bumped sibling in the new set
     (e.g. `libB.so.1` -> `libB.so.2`); the old major is gone.
3. For each ABI-broken soname `s`, the autobuilder walks the stage
   repo's reverse-dep index and enumerates every package whose
   `Requires[soname]` referenced `s`.
4. For each affected package, the autobuilder looks up the recipe
   that produced it and emits a `recipe-rebuild` job with:
   - `cause = "abi-rebuild-of: <libB recipe name>@<new version>"`
   - `triggered_by = <the job id of the libB build>`
5. Rebuild jobs are dispatched the same way operator-initiated
   builds are. They flow through `autobuilder-deps` for ordering
   (consumers of multiple updated libraries must wait for all of
   them), then through `autobuilder-core` for the actual build.

## What counts as an "ABI break"

The MVP triggers only on the cases above (soname removal, soname
major bump). This is the conservative
fallback: it over-rebuilds but never under-rebuilds.

**Symbol-level analysis is a planned follow-on, not an indefinite
deferral.** A separate component
(`autobuilder-abi-symbols`, sized ~M) plugs in between the
conservative trigger and the rebuild queue as a precision filter.
Its job is to *lower* the rebuild count, not raise it:

- **Soname major-bumped but ABI actually compatible.** Upstream
  bumped a soname for marketing or convention reasons, but no
  symbols were removed and no signatures changed. Symbol diff
  recognises this and skips the consumer rebuilds entirely.
- **Soname removal that's actually a rename + compat symbol set.**
  Old soname gone, new soname provides a strict superset of the old
  exported symbols. Some libraries do this on major bumps; symbol
  diff catches it and downgrades the trigger to "no rebuild needed."

Why a follow-on rather than MVP-included:

- The conservative trigger is correct (no false negatives), so
  shipping it first gets propagation working end-to-end while the
  precision filter is built.
- Symbol analysis is a meaningful trust surface
  (abidiff / libabigail, or an in-tree Rust ELF reader) and worth
  its own design pass.
- C++ vtable layout, Rust crate metadata, kernel kABI, and Python C
  ABI each need their own per-language analyzer. Shipping the C
  case first and adding languages incrementally is a cleaner roll-
  out than trying to ship all of them at once.

The `autobuilder-rebuild` component is designed so the filter slots
in without restructuring: the rebuild-job list passes through an
optional `AbiSymbolsFilter` before dispatch.

## Non-soname ABI breaks

Some ABI breaks don't change a soname:

- C++ STL ABI changes (gcc-libcxx flip, libstdc++ dual ABI).
- Rust crate metadata changes. Crates carry no soname; they link by an
  exact metadata hash. This has a first-class signal -- the `rustlib:`
  capability, whose `abi` token is that hash (see
  [`rustlib-capability.md`](rustlib-capability.md) and
  [`rust-packaging.md`](rust-packaging.md)) -- so a crate bump, a
  transitive-dep hash ripple, or a rustc-toolchain upgrade ("epoch") is
  *detected* by the same reverse-dependency drift scan as a soname break.
  It is **not** repaired the same way: rustlib drift is report-only and
  never auto-seeds rebuilds. See
  [Rust: detect, do not auto-seed](#rust-detect-do-not-auto-seed) below.
  A rustc toolchain upgrade flips every crate hash at once; it is repaired
  by an epoch re-plan wave -- every Rust root re-planned through `rust_plan`
  -- not by a consumer cascade (see
  [`rust-packaging.md`, "The rustc epoch"](rust-packaging.md#the-rustc-epoch)).
- Interpreter module trees. A language runtime whose module search path is
  version-scoped -- perl's `@INC`, python's `site-packages` -- strands every
  installed module the moment it bumps, and a pure-script module carries no
  ELF and no shebang for autodep to notice it by. This has a first-class
  signal too: the `perlapi:` capability, derived from the install layout.
  See [Interpreter module trees](#interpreter-module-trees-perlapi) below.
- Kernel modules (kABI -- separate problem; out of scope here).
- Header-only library bumps (binary size unchanged, but inlined
  contents differ).

There is no recipe-level "rebuild every consumer" override. The cases
with a capability signal (`rustlib:`, `perlapi:`) are handled through
that signal. The rest -- a C++ STL flip, a header-only bump -- are rare
enough that the operator seeds the affected recipes into a closure by
hand (`redo`), scoped to the packages that actually use the library. A
blanket knob would have rebuilt the whole stage repo for each of them.

## Rust: detect, do not auto-seed

`compute_drift` treats `rustlib:` and `soname:` identically -- that is
correct, and stays. What differs is the *action*. The reconciler
(`bump-watcher`) seeds a release-bumped rebuild only for `soname:` drift.
`rustlib:` drift is counted, logged, and surfaced as a report; it seeds
nothing. Three reasons, none of them tunable away:

1. **Fan-out and depth.** A soname bump is bounded -- it reaches the
   packages that link that one library, usually a handful at depth 1. A
   rustlib hash is computed over transitive dep hashes, so a bump ripples
   to every transitive dependent. Measured over the 233 rustlib packages in
   Common (2026-07-27): median 19 transitive dependents, `libc` 60,
   `syn`/`quote`/`proc-macro2`/`unicode-ident` 104-107 (46% of the
   closure), and a graph depth of 20.
2. **It cannot converge in one pass.** The reconciler redoes each consumer
   at most once per pass, and that rebuild changes the consumer's own hash,
   re-flagging its dependents on the next pass. Depth 20 means up to 20
   sequential passes, each release-bumping another layer, and each
   intermediate state leaving the promoted set internally inconsistent --
   published packages whose recorded rustlib requires no winner satisfies.
   The reconciler then re-flags exactly that state.
3. **Per-edge is the wrong unit of repair.** For a soname, rebuilding the
   consumer is the complete and correct fix. For Rust the unit is the lock
   closure: the planner (see [`rust-packaging.md`](rust-packaging.md))
   re-plans the whole app from `Cargo.lock` and files the entire crate set
   in topo order into one closure that builds dependencies-first. Seeding
   edge-by-edge reconstructs that same wave out of order and incompletely.

The urgency that justifies auto-seeding for sonames is also absent.
`rustlib:` is build-provenance only -- `pkg_resolve`'s
`is_build_provenance_ns` makes the install resolver skip it, and every Rust
binary the Ur Project ships is statically linked. A stale rustlib hash therefore
cannot break an installed system; it blocks a future *build* of a consumer,
and that build comes from a re-plan anyway. Soname drift is a runtime
mislink hazard; rustlib drift is build-time bookkeeping.

So the drift report is the deliverable: "these N packages are now stale
against the promoted `serde`" is precisely the signal that a re-plan wave is
due. It should not file N release bumps in order to say so.

### The promotion gate

Not auto-seeding is not the same as not caring. The point at which stale
consumers stop being a report and start being damage is **promotion**: once a
crate library lands in canonical at a new metadata hash, every package
compiled against the old one has no provider, and there is no compatible
fallback the way a lingering `.so.N` gives one.

So the same drift computation runs as a gate on the accept path
(`promote::refuse_on_stranded_rustlib_consumers`). Given the candidate's
`rustlib:` provides, it reads the target registry's stage-repo overlay for
every package linking those crates at a *different* hash and refuses the
accept, naming them.

Note the direction. The soname gates above it run **downward** -- does what
this candidate needs exist? This one runs **upward** -- what does promoting
this candidate break? They are different questions, and the existing
cascade-set gate cannot answer the second one: it only sees dependents the
runner already seeded into this closure, which for a single-crate bump is
none of them. Reading the stage repo finds them whether or not anything
seeded them.

A consumer already `Accepted` in the same closure is not stranded -- staged
promotion flushes the set atomically, so it lands rebuilt alongside. That is
also the way out of the refusal: re-plan the lock closure so the consumers
rebuild against the new hash, accept them, then accept the provider last.
When the consumers are *not* in the closure, refusing is the correct answer;
the repair is a re-plan, not a promotion.

A package the signed stage repo does not pin is no consumer either. A retired
recipe keeps its published builds, and with them their pkg-meta, but nothing
can resolve or install an unpinned name, so it has no provider to lose. Every
stage-repo walk skips such a name -- as provider and as consumer, for soname
and rustlib alike -- instead of falling back to its newest build on disk.
Retracting those builds is not the fix: they were correct releases. Only a
root with no signed pointer (an unsigned bootstrap root, or a closure store's
`pins.toml`, which names only the closure's own overlay) keeps the newest-build
fallback.

## Interpreter module trees: `perlapi:`

Perl installs modules into a version-scoped tree:

```
/usr/lib/perl5/5.44.0/                                 core modules
/usr/lib/perl5/site_perl/5.44.0/                       site modules
/usr/lib/perl5/site_perl/5.44.0/<arch>/auto/.../*.so   XS objects
```

`@INC` names those directories by the interpreter's full version, so a perl
bump strands every installed module at once -- exactly a soname bump's
consequence, reached by a different mechanism. Nothing in the stack saw it
before this capability existed. A pure-perl module ships no ELF and no
shebang, so soname autodep and interp autodep both mint nothing; the package
had literally no recorded relationship to perl. Live proof: after perl went
5.42.2 -> 5.44.0, `perl-Parse-Yapp` sat published against the dead
`site_perl/5.42.2` for weeks, and `perl-XML-Parser` -- which *does* ship an
XS `.so` and so had soname edges -- was equally unflagged, because its
soname edges are to `libexpat`, not to perl.

The soname cascade does not reach this case: the packages that need the
rebuild are precisely the ones with no soname edge to perl.

### Derivation

Provides and requires come from the install layout, per subpackage, over the
file list autodep already walks. No recipe declares them:

- A subpackage shipping the directory `/usr/lib/perl5/<V>/` -- directly under
  the module root, `<V>` a version -- **provides** `perlapi:<V>`. That is the
  core module tree, so the provide lands on the subpackage that owns it
  (`perl/data`), which is also what a module actually needs staged.
- A subpackage shipping files under `/usr/lib/perl5/site_perl/<V>/` or
  `/usr/lib/perl5/vendor_perl/<V>/` **requires** `perlapi:<V>`.

`<V>` is lifted verbatim from the path. Perl's own installer decides the
granularity -- the directory carries the full triple, and 5.44.1 gets a new
one -- so recording what perl did is strictly better than deciding for
ourselves what compatibility means.

As an `AbiCap` this is namespace `perlapi`, base `perl` (a constant), token
`<V>`. Because the base is fixed, every module groups against the single
provider and any token difference is a bump -- the same shape as a soname,
where `libfoo` and `6` likewise fuse into one wire name.

### Policy

**It resolves nothing.** `perlapi:` joins `rustlib:` and `pkgconfig:` in
`pkg_resolve`'s `is_build_provenance_ns`, and unlike those two it is honored
by *no* `ResolveMode` -- not install, not the buildroot closure, not the
`-sys` pass. It exists to be read by the reconciler, which compares
manifests directly and never resolves anything.

A stale module genuinely is broken under the new interpreter, so making this
a hard require is defensible and would fail loudly at the point of use. It
is not the first cut. The instant perl bumps, every not-yet-rebuilt module
becomes unsatisfiable at once -- uninstallable for a runtime require, and
for a buildroot require it wedges every build that stages one, turning a
detectable staleness into a farm-wide stop. Detect first. Tightening is a
one-line change once the detection has run a few perl bumps.

**It does seed rebuilds**, unlike `rustlib:`. The three reasons Rust is
report-only all invert here:

1. **Depth 1.** The provider is always the interpreter. Modules do depend on
   each other (`perl-File-ShareDir` needs `perl-Class-Inspector`), but never
   through `perlapi:` -- that edge is a package require.
2. **One pass converges.** Rebuilding a module changes no other module's
   token, so a single pass repairs the whole set with no intermediate state
   in which the promoted set is internally inconsistent.
3. **Per-edge is the right unit.** Rebuilding the consumer against the new
   interpreter is the complete and correct fix. There is no lock closure to
   re-plan.

### One namespace per interpreter

Python and ruby have the same version-scoped layout and will want the same
treatment, as `pythonapi:3.13` and `rubyapi:3.4.0`. Each gets its own
namespace rather than a shared `modapi:<lang>-<version>`, which would be
mechanically tidier -- one namespace, one path table, a new language costs no
code.

The per-language split is deliberate, because the *policy* above is not
portable. A shared namespace answers `seeds_rebuild` and
`is_build_provenance_ns` for every language at once, and those answers
differ: perl's version-scoped `@INC` means a stale module is always broken,
while a pure-python wheel usually survives a minor bump, so auto-seeding a
rebuild of every python package on 3.13 -> 3.14 would be mostly waste.
Adding a language should cost a reviewed decision in each of those places,
not be inherited silently from perl.

`perlapi` follows Debian, whose `perl-base` has provided the virtual package
`perlapi-<version>` for this exact purpose for two decades; Fedora's
`perl(:MODULE_COMPAT_<version>)` is the same concept. The bare `perl:`
namespace stays reserved for module-level capabilities (`perl:XML::Parser`,
Fedora's `perl(XML::Parser)`), which is the signal that would eventually let
autodep resolve a `use Foo::Bar` instead of the recipe hand-declaring it in
`[deps.subpackage_requires]`.

## Stable-soname interface floors (additive bumps)

The cascade above fires on a soname *change* (so.1 -> so.2). But a
libtool library that only *adds* interfaces keeps its soname major
stable forever (`current - age` constant) while its realname climbs:
`libgpg-error.so.0.38.0` -> `libgpg-error.so.0.42.1`, both providing
soname `libgpg-error.so.0`. A consumer built against the newer build
may bind an interface (39..42) that the older build lacks. The soname
capability key is identical across the two, so this gap is invisible
to the Requires/Provides graph and to the soname-removal cascade -- a
consumer would install clean against the old library and fail at
runtime on an unresolved symbol.

To close this, the soname capability carries a finer token below the
major (see [`format.md`](format.md) "Dependency capabilities"):

- A versioned-soname **provide** advertises its interface token -- the
  realname suffix beyond the soname (`abi = "42.1"`), derived by
  autobuilder-core from the library's on-disk realname.
- A soname **require** carries a `>=<token>` floor: the interface the
  consumer actually linked, sourced from the build closure's provides
  (sysroot readlink fallback). No token -> empty constraint, i.e. the
  pre-existing exact-soname behaviour.
- `pkg-resolve` and the gate match the floor against the provider's
  token, read from its `abi` attribute or recovered from its realname
  in the file manifest (`pkg_format::provided_abi_token`). A
  token-bearing provider must genuinely meet the floor.
- A **bare**-soname provider (realname == soname: OpenSSL's
  `libssl.so.3`, anything that manages ABI by the soname major plus
  symbol versioning rather than a libtool minor) has no token and
  **satisfies any floor** -- the soname is its whole ABI contract. This
  is the safety valve for two failure modes the realname token cannot
  handle: (a) libraries that never carried a libtool minor, and (b)
  floors derived from a *foreign lineage's* realname -- a binary seed
  that encodes its package version into the realname
  (`libssl.so.3.5.4` -> a spurious `>=5.4` floor) that our bare
  from-source build can never reproduce. Without this, such a require
  is permanently unsatisfiable and wedges the distro. The token floor
  therefore only ever bites where it is trustworthy: a libtool library
  built in a consistent lineage, where both consumer and provider carry
  comparable tokens.

**Promotion gate (designer).** Because the gap is graph-invisible, the
finer token alone is not enough -- a floor must be met by a provider that
meets it before the consumer lands. That provider may be the **candidate's
own build** (a version-bumped library whose own tools link it satisfies the
floor on the soname it ships itself) or `dev`'s current provider. So designer's
`accept_or_flush` refuses to promote a candidate whose built pkg-meta
floors a soname require above what `dev` currently provides, naming
the unmet soname and interface. This is a **hard refuse with no
override** (unlike the soname-removal cascade's `--abi-override`): a
same-major interface gap has no safe "strand it deliberately" story --
the consumer simply cannot run. The operator promotes the provider
package first (which lands the newer interface in `dev`), then the
consumer promotes clean. Independent upstream bumps of a library and
its consumer are the common trigger (e.g. gnupg needing a newer
libgpg-error); the gate turns a would-be silent runtime break into an
explicit, ordered promotion.

## Cascading

A propagated rebuild may itself ship an ABI break (rare but real --
e.g. rebuilding A against libB also caused A's own soname to bump
because A re-exported libB types). The propagation algorithm is
identical for the cascaded round:

- Each rebuild job records `cause` and `triggered_by`, so the
  ancestry of any rebuild is fully traceable.
- The dispatcher caps cascade depth at a configurable limit
  (default 8). ClearLinux observed legitimate cascade depths up to
  5 in production (toolchain rebuilds, ICU bumps); 8 gives headroom
  without making runaway cycles invisible. Hitting the cap is a
  hard error surfaced to operators, not a silent termination. Farm
  CPU is cheap relative to a decade ago, so erring on the side of
  "let the cascade finish" rather than "cut it short" is the right
  default.
- Rebuild jobs are idempotent on (recipe, input-closure-hash): if
  two cascading triggers would queue the same rebuild, only one
  runs.

## Promotion gate

A new library version is **not promoted** out of the stage repo
until all its propagated consumer rebuilds have either succeeded or
been explicitly marked "compatible-without-rebuild" by an operator.
This is the load-bearing invariant: end users never see a stage
where libB is updated but A still links the old libB.

The gate is enforced by the `signing-farm-controller` (or whichever
component owns the promotion step). It reads the cascade graph from
the rebuild job records and refuses to sign a promotion that would
leave a known consumer un-rebuilt.

## Audit trail

Every propagated rebuild is visible end-to-end:

- `dispatch-web`'s activity feed surfaces rebuild jobs with the
  `cause = "abi-rebuild-of: ..."` field as a distinguishing chip.
- The dispatcher's audit log records the trigger relationship
  (`triggered_by` -> parent job id), so a future "why did A get
  rebuilt?" query has a definite answer.
- `dispatch-web`'s proposal/source diff (and the designer soname-abi
  promotion gate) already surface soname changes on the libB diff;
  the rebuild propagation is the *action* taken in response, not a
  separate notification surface.

## Realization in the Ur Project (designer model)

The policy above is provider-agnostic. The Ur Project realizes it in the
`designer` closure + convergence model, with two deliberate divergences
from the abstract description, plus the level-triggered reconciler
that backs them up. They are recorded here because the docs are
authoritative.

1. **The trigger fires in designer, not the dispatcher.** When a build
   in a designer closure passes, designer (`runner.rs::cascade_abi_rebuilds`)
   diffs the new build's `Provides[soname]` against the previously-promoted
   build's, and on a dropped soname calls `autobuilder_rebuild::propagate`
   over a concrete `ReverseDepIndex` (`designer/src/abi_index.rs`, a walk of
   stage-repo `pkg-meta` at each recipe's current N-V-R). Each affected
   consumer recipe is `redo`-seeded into the *same* closure (release-bumped)
   so it rebuilds
   against the new ABI via the closure store and is reviewed before anything
   promotes. The seeded target records the linkage as
   `upstream = "abi-rebuild-of: <dep>@<ver>"`.

   Every input resolves through the **closure's own registry**, never the
   instance-wide default:
   - The previous build is read from that registry's stage-repo overlay
     (its own repo, then its floor chain).
   - Consumers are indexed across its own repo **and every repo layered
     over it**, since a library's consumers sit at or above it, never
     below.
   - Consumer recipes are cloned from that registry's recipe root.

   A closure promotes into one registry, so a consumer that lives in another
   registry cannot be seeded into it. The cascade logs it, and the
   soname-drop gate below holds the provider until the consumer has been
   rebuilt in its own registry.

   The single global stage root broke this silently. It names only the
   default registry's repo, so a Common provider found no previous build
   there and every soname drop read as an addition. That is how
   accountsservice 26.27.3 dropped `libaccountsservice.so.0` and promoted
   alone (2026-09-24), stranding gdm and gnome-control-center until
   `pkg upgrade` stopped resolving.

2. **The promotion gate lives in `designer/promote.rs`, not
   signing-farm-controller**, because in this model "promotion" is a
   recipe entering the canonical registry, and that is designer's job.
   It is two-phase:
   - A consumer's rebuild is reviewed and **accepted** individually
     (`TargetState::Accepted`) -- staged, not yet in canonical. A
     dependent's review is never hidden inside the dependency's approval.
   - A soname-bumping dependency is **refused acceptance** until every one
     of its in-closure dependents is `Accepted` (the operator sees the
     blocking list). Accepting the dependency last **flushes the whole set
     to canonical atomically**.
   - So a consumer's own accept gates (`soname-abi`,
     `unsatisfiable-requires`) count its `abi-rebuild-of:` dependency's
     closure build as a provider while that dependency is not abandoned.
     Requiring it accepted would deadlock against the rule above, and the
     flush holds the consumer until the dependency lands.
   - A candidate that drops a soname some *published* package still links
     is **refused outright** (`promote::refuse_on_stranded_soname_consumers`)
     unless another package still provides that soname or the consumer lands
     in the same step. This is the upward check the rustlib gate already
     made (see "The promotion gate" under Rust), now applied to sonames. The
     in-closure rule above only sees dependents the cascade seeded; this one
     reads the stage repos directly (the target's overlay plus every repo
     layered over it), so it holds even when the cascade never ran or could
     not seed. It walks the repos only when the candidate actually drops a
     soname.
   - An override deliberately strands a dropped consumer: the approve
     request's `abi_override` reason (dispatch-web's "approve anyway" on a
     gated approve). It bypasses `abi-cascade`, `rustlib-abi` and
     `soname-drop` only, needs a non-empty reason, and the reason lands on
     the decision note as `[abi-override: <reason>]`.

   The `Accepted`-but-not-flushed gap this cascade opens is generalised by
   [staged-promotion.md](staged-promotion.md): a closure in *stage mode*
   holds every accepted target there, not just cascade consumers, and the
   operator flushes the batch explicitly. The cascade rules above are
   unchanged under stage mode -- they still gate acceptance, and a flush
   still orders dependencies before their consumers.

3. **`bump-watcher` is the level-triggered safety net.** It re-derives
   drift from the published winner set every pass and seeds a
   release-bumped rebuild of each stranded consumer into its layer's
   `<registry>-bumps` closure. Each (consumer, provider, provider N-V-R)
   is seeded once and skipped after that. A seed that cannot land would
   otherwise go silent, so a skipped consumer whose seed is more than six
   hours old and whose target is `blocked` or `abandoned` is reported with
   a `STUCK:` note. It is never re-seeded: an abandon is usually a repair
   made elsewhere, and a second redo of a blocked target lands on the same
   block. `--dry-run` contacts no designer, so it names such an old seed as
   of unknown state instead of judging it.

   A seed can only stick if something holds it, and one thing did:
   designer's closure pins. A member keeps pinning its own N-V-R until it
   stops contributing to the overlay, and a member that is not promoted
   used to keep contributing forever. When a closure's own copy of the
   provider failed to build but the same N-V-R shipped from another
   closure, every seeded consumer waited on a store build that would never
   arrive. A member whose exact N-V-R is the stage repo's current build now
   defers to base (`reap::overlay_contribution`).

**Why a release bump, and why convergence does the actual repair.**
Convergence (`dispatcher/src/convergence.rs`) keys on N-V-R presence and
will not rebuild an already-built recipe just because a dependency's ABI
shifted. So a consumer rebuild MUST bump its release: that new N-V-R is the
only signal convergence acts on, and the closure build alone never touches
the canonical stage repo. The atomic flush lands the dependency and its
release-bumped consumers in the registry together; convergence then rebuilds
them into the stage repo in build-dep order (dependency first). A same-N-V-R
republish is also forbidden by the Ur Project's reproducibility-as-identity rule
(a given N-V-R must be byte-reproducible), which independently forces the
release bump. The closure is the validation + review surface; the
release-bumped promotion + convergence is the repair.

The conservative-trigger, idempotency, audit-trail, and symbol-filter
properties above are unchanged: designer passes `None` for the
`AbiSymbolsFilter` until `autobuilder-abi-symbols` lands.

## What this is not

- **Not** a build-from-source-on-update package manager. End users
  install pre-built binaries; the rebuild happens in the build farm
  before promotion.
- **Not** a substitute for proper soname discipline in libraries.
  Libraries that bump their soname every release thrash the rebuild
  queue and waste farm CPU. That's a recipe-review problem, not an
  autobuilder problem.
- **Not** a way to keep two ABI versions of a library shipped
  simultaneously. The Ur Project's policy is "one ABI per channel"; the
  rebuild is how that's maintained. Multi-ABI shipping (the
  "compat libs" pattern) is deliberately out of scope.

## Out of scope (for now)

- Symbol-level ABI diffing in this component's MVP -- but explicitly
  *not* deferred indefinitely. `autobuilder-abi-symbols` is the
  planned follow-on precision filter; see "What counts as an ABI
  break" above.
- Cross-channel propagation (stable channel never auto-rebuilds
  because a stage repo bumped; promotions cross channels under
  separate human review).
- Inter-distro propagation (the Ur Project doesn't import binary packages
  from other distros).
