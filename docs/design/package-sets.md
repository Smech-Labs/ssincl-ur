# Package sets

A **set** is a named, unversioned list of package members -- names, or
`name/subpkg` coordinates -- that expands to a closure against whatever
repo chain resolves it. `+dev-tools`,
`+gnome-desktop`, `+stage1-core`. It is the generic form of a thing the
design already grew three times without naming:

- `image.toml [packages] { needed, excluded }` -- a flat list of names,
  versions deliberately unpinned, closure expanded by pkg-resolve
  ([`images.md`](images.md)).
- `pkg install <spec>...` and `pkg compose --closure <spec>...` -- the
  same list, typed at a prompt.
- The "curated 20-package set" (`stage1-core`) in the designer
  acceptance criteria, and the "same package set, four composition
  backends" of [`ARCHITECTURE.md`](../ARCHITECTURE.md).

The generic primitive is not "a group of packages a user installs." It
is **a named list of package names, unversioned, that expands to a
closure in whatever chain it is resolved against.** Everything else --
user-facing groups, image contents, bootstrap closures -- is a
consumer of that one primitive.

The sigil is `+name`, so a set is never mistaken for a package name in
an argument slot that accepts either (see [Grammar](#grammar)).

The payoff beyond user-facing groups: `image.toml` stops enumerating
forty names and says `needed = ["+gnome-desktop"]`; one definition
feeds compose and `pkg install` from the same source of truth.

## Grammar

The spec grammar already spends `@` on the repository suffix -- the
human-readable coordinate is `name/subpkg-version-release@repo`, e.g.
`openssl/lib-3.0.0-2@Common` ([`naming.md`](naming.md)). A set gets its
own leading sigil, `+`, and the two never overlap:

| Sigil | Position | Binds | Example |
|---|---|---|---|
| `@repo` | suffix | a spec to one repository | `openssl/lib-3.0.0-2@Common` |
| `+set`  | prefix | a name to a chain-wide set | `+dev-tools` |

- `+` is a **leading** sigil; `@` is a **trailing** one. Package names
  may contain `+` (`gtk+`, `libstdc++`), but only in non-leading
  position, so `+name` as a whole token is unambiguously a set
  reference.
- **A set reference never takes an `@repo` qualifier.** A set is
  resolved as a union across the whole chain (see "Cross-registry
  resolution"), so pinning it to one repo is meaningless; `+dev-tools@Common`
  is a grammar error, not "Common's slice of the set." Keeping the
  sigils disjoint is what makes that rule statable.
- `+` chosen for its additive reading: the cross-registry model is
  union, not shadow -- a set reference *adds* a contribution-union in,
  which is exactly what the character says.

## What a set is not

- **Not versioned.** A set names packages, never N-V-Rs. Resolution
  against the chain answers the version question, same rationale as
  recipes not pinning `[build_deps]` ([`recipes.md`](recipes.md)) and
  images not pinning versions ([`images.md`](images.md)).
- **Not tiered.** No mandatory / default / optional membership. Every
  system that shipped comps-style tiers regretted them; sets are cheap,
  so a smaller thing is a smaller set, not a sub-tier.
- **Not a build input.** A set selects already-built packages. It never
  triggers a build and carries no provenance. This is why it lives in
  curation, not in a package (see "Storage").

## The `[set]` format

A set is one TOML document living beside the registry that curates it:

```toml
[set]
name        = "dev-tools"
description = "Compilers, build systems, and debuggers"

members = ["gcc", "binutils", "make", "gdb", "+rust-toolchain"]
```

- `members` is a flat list. An entry is either a package **name**, a
  **`name/subpkg` coordinate**, or a nested `+set` reference. Never a
  version and never an `@repo` suffix: the chain answers both, and a
  member spelling either one out would be a pin wearing curation's
  clothes. Both are load errors.
- **A bare name means the package's whole runtime content; a coordinate
  means one subpkg of it.** `vim` pulls in every non-excluded runtime
  subpkg the chain carries for vim, `enhanced` included; a console set
  that wants the small build says `vim/minimal` and gets exactly that.
  The same distinction is the whole point of a `+lamp` set: it wants
  `mariadb/server`, not `mariadb/client` -- and since `server` is the one
  class a bare name never takes ([`pkg-cli.md`](../components/pkg-cli.md),
  "Subpackage expansion"), a set that wants a daemon has to say so, while
  a set naming `openssh` for `ssh` gets no `sshd` by accident. A coordinate keeps its variant
  suffix (`coreutils/lang/af`), the split being at the first `/` -- the
  same token grammar `pkg install` already accepts, so a member is
  always something an operator could have typed.
- **A coordinate is still version-blind and still name-shadowed.** It
  narrows *which* subpkg, never which repo or which N-V-R: the package
  name resolves through the chain as always (position decides, whole
  names shadow), and the coordinate then picks a subpkg out of the
  winner. A coordinate naming a subpkg the winning repo does not ship is
  a member with no answer -- held and reported, like an unpinned name,
  not a hard error that takes the rest of the set down.
- Nested sets expand depth-first at resolution time and are
  cycle-checked at registry load. A set may reference a set defined in
  another registry in the chain; the union rule below makes that well
  defined. Nesting is capped at 64 levels (`MAX_SET_DEPTH`); a deeper
  chain is an error, so a hostile `sets.json` cannot exhaust the stack.
- A member's `name` and `subpkg` follow pkg-format's package-name and
  subpkg rules (`check_name`, `check_subpkg`): `a//b` is rejected.
- A set may name packages the defining registry does not build.
  Common's `+desktop` naming `bash` (built in Base) is normal and
  correct -- membership is editorial intent, not a build claim.

Set names share the package namespace for collision purposes: a set
name equal to a package name in the same registry is a load error, so
`+x` and `x` never denote two different things in one repo. They also
follow the package-name rules, in `sets/<name>.toml`, as `sets.json`
keys and at a `+ref` site: `+a/b` and an empty name are errors.

## Storage: registry defines, repo publishes, client unions

A set follows the same three-hop path a recipe already takes, which is
the argument for the placement: [`recipes.md`](recipes.md) calls a
registry "curation policy, not definition," and set membership is
curation policy in its purest form.

```
registry (git, PR-reviewed, signed)   ->   repo (TUF target)   ->   client (union)
   sets/<name>.toml                         metadata/sets.json       resolve + install
```

### Registry

Set definitions live in the registry repo, next to `registry.toml`:

```
<registry>/
+-- registry.toml
+-- recipes/
+-- sets/
    +-- dev-tools.toml
    +-- gnome-desktop.toml
```

They inherit the whole recipe lifecycle: git-tracked, reviewed like a
pin change, validated at registry load, and signed with the registry.
Humans own set membership. The designer proposes recipes, not curation;
set edits do not route through it.

### Repo

The repo publishes `metadata/sets.json`, a TUF target sibling to
`pins.json` ([`repo.md`](repo.md)). Unlike `pins.json`, `sets.json` is
a near-verbatim copy of the registry's statement -- there is no
built-ness gate (see below), because a set makes no claim about built
artifacts. It enumerates, per set name, the `members` list and the
scalar metadata (`description`).

### Two homes deliberately rejected

- **Topology store.** Fails the classification rule in
  [`topology-store.md`](topology-store.md): the store holds routing
  edges whose mutation is reversible and signature-neutral. Set
  membership is content curation and wants review, not a GUI drag.
- **Per-package self-declaration** (a `group` capability namespace
  beside `soname` / `pkgconfig` in [`format.md`](format.md)). Tempting,
  because the capability index and chain resolution already exist and
  would give union for free. Fatal flaw: membership churn is editorial
  and fast; package rebuilds are expensive and provenance-bearing.
  Adding cmake to `+dev-tools` would require rebuilding cmake; removal
  is worse. Parked as a possible *additive selector* later
  (`members = ["+selector:group=dev-tools"]`), never as the storage.

## Cross-registry resolution: union, not shadow

This inverts the pin rule of [`repo.md`](repo.md), deliberately.

Pins **shadow** because two repos publishing `expect 5.45.4-8` are
alternatives and exactly one must win. Two repos publishing
`+dev-tools` are **contributions**: Base ships gcc / binutils / make,
Common adds cmake / ninja / git. If first-in-chain won, Common's
`+dev-tools` would have to re-enumerate everything Base ships -- which
means Common would have to track Base's contents, exactly the coupling
"pins never cross repos" exists to prevent.

So the rules:

- **Membership is the union** of `members` over every repo in the chain
  that defines the set name.
- **Scalar metadata** (`description`) takes the value from the
  highest-precedence repo that defines the set.
- **Member names are then resolved through the chain in the ordinary
  position-decides way.** Set union and package shadowing stay
  orthogonal; neither rule bends. A member name is resolved to an N-V-R
  by the first repo in the chain that pins it, exactly as any other
  install spec.
- **No subtraction in v0.** A higher repo removing a member from a lower
  repo's set is the only cross-repo override the design would contain,
  and the slice model already refused that shape ("no overrides between
  slices", [`composition.md`](composition.md)). Desktop-without-a-member
  is a differently-named set, not a subtractive edit. `excludes` is
  added only if a real case appears that a rename cannot answer.

### No built-ness gate

`pins.json` is gated so a consumer following the pointer never 404s
([`repo.md`](repo.md), "built-ness gating"). A set member with no pin
is not a 404 -- it is a name with no answer, and the client already has
a rule for that: "names no repo in the chain pins are held and
reported, never guessed at or dropped" ([`pkg-cli.md`](../components/pkg-cli.md)).
Sets are aspirational by nature, so `sets.json` publishes membership
verbatim and lets resolution decide what is currently answerable.

- **Interactive** `pkg install +foo`: an unresolvable member is
  reported and the rest proceeds.
- **Compose**: an unresolvable member is fatal, because image
  determinism demands it ([`images.md`](images.md)).

## How `pkg` unmaps a set

```
pkg install +dev-tools
  1. read metadata/sets.json from every repo in the chain
  2. union the `members` of every definition of "dev-tools"
     (a miss in every repo -> hard error: unknown set)
  3. expand nested +sets depth-first; cycle-check
  4. flatten to a member list (names and name/subpkg coordinates, verbatim --
     `vim` and `vim/minimal` are different selections and neither dedups
     the other away)
  5. resolve each member through the chain (first repo that pins its
     package name answers; a coordinate then picks that subpkg out of it)
       - a name with no pin anywhere, or a coordinate whose winning repo
         ships no such subpkg -> held and reported
         (fatal under compose / --strict)
  6. hand the resolved N-V-R list to pkg-resolve for closure expansion
  7. install
```

Steps 1-4 are pure set algebra with no version knowledge at all. Step 5
onward is the existing resolver, untouched. That seam is the whole
design: **sets never learn about versions, repos, or artifacts.** It is
also the test boundary -- steps 1-4 are a pure function over parsed
documents.

CLI surface:

```
pkg list-sets                # the sets installed here (the set selection roots),
                             #   each with installed/total members
pkg list-sets --all          # those, plus every set the chain publishes
pkg set list                 # older spelling of `pkg list-sets --all`
pkg set show +dev-tools       # union membership + which repo contributed each,
                              #   and each member's resolved N-V-R (or "unpinned")
pkg list                     # the package listing read through the roots: every
                             #   row a set accounts for collapses into `+name`
```

`pkg list-sets` is the client-side view: a set is a selection root, so "which
sets are installed" is a question about this machine's roots, not about the
chain. A root the chain no longer defines is still listed, marked
unresolvable -- a set that vanished upstream is exactly what the operator
needs to see.

`pkg list` is the same roots asked the other way round. `list-sets` answers
"how much of each set is installed"; `list` answers "how much of what is
installed does each set explain" -- on a machine rooted on one big set, most
of the listing, which is why it is the default view rather than a flag. A row
is covered by a root when the root's expansion is what put it there: a bare
member covers the package's runtime subpkgs, a `name/subpkg` member covers
that subpkg alone. So a `dev` or `man` subpkg pulled in by hand survives the
collapse, and what is left is exactly what the sets do not account for.

Coverage is a **union, not a partition**. A row two sets both name is credited
to each of them and leaves the listing once, so the `+set` row reports the
same `installed/total` fraction `list-sets` does for that set. The earlier
rule -- one claim per row, overlap broken by sort order -- made the count add
up to the rows removed, at the price of reporting `0` for a set whose members
another root happened to name first. What a set accounts for is a fact about
that set; it must not depend on which other sets are installed beside it. The
consequence is that the fractions no longer sum to the collapsed rows, which
is the correct trade: the numbers describe sets, not lines.

`+name` is accepted anywhere a package spec is accepted (`install`,
`compose --closure`, `bundle --closure`). `pkg set show` reports the
contributing repo per member because union makes provenance non-obvious,
and that is exactly what you reach for when a set surprises you.

## Client model: sets are selection roots

A set is a named pointer that expands to a list instead of an N-V-R.
The client treats it as one: **converge onto the pointer, up or down,
identity not comparison** -- the same sentence as every other client
operation ([`pkg-cli.md`](../components/pkg-cli.md)). The alternative,
expanding once at install time and forgetting the set, would be the only
place in the client where a stale local decision outranks the producer's
current statement. It is rejected for that reason.

Consequences:

- The system records the **intent** (`+dev-tools`), never the
  expansion. Membership is re-derived from `sets.json` on every
  converge. A set edited at the producer reaches installed systems the
  next time they converge, for free.
- Adding a member to a set installs it on the next converge; removing a
  member makes it a removal candidate. Both without any per-system
  action.

### Selection roots in pkg-state

Today `pkg-state` stores installed manifests and a path index and
records nothing about *why* a package is installed. Model-b adds one
persisted structure: **selection roots**, the things the operator asked
for.

```
root := explicit-package   e.g. gcc
      | set                e.g. +dev-tools
```

Everything installed that is not a root is a **dependency** -- present
only because the closure of some root pulled it in. This
explicit-vs-dependency distinction is the prerequisite for
`pkg autoremove` / orphan GC, which pkg-state cannot do today at all,
independent of sets. Model b funds a feature the package manager needed
regardless; it is not a sets-only tax.

The roots structure is written under the same atomic-transaction
discipline as the rest of pkg-state (staging + rename), never edited in
place.

### Converge algorithm

```
wanted = {}
for root in roots:
    if root is set:
        members = union_over_chain(sets.json, root.name)   # re-expand LIVE
        if members is unresolvable:                        # see "hold" below
            HOLD this root; abort the sweep
        wanted |= members
    if root is package:
        wanted |= { root.name }

closure = pkg_resolve(wanted)          # existing resolver, unchanged
remove  = installed - closure          # ordinary orphan sweep
```

A member departing a set drops one contributor to `wanted`; if nothing
else in `closure(roots)` reaches it, the ordinary orphan sweep removes
it. Sets get no dedicated removal path -- departure is just orphaning,
which is the right kind of boring. `remove = installed - closure(roots)`
is the entire rule.

The two halves run in two verbs. A bare `pkg upgrade` installs what the
re-expanded roots want and is not installed, expanding each bare name the
way `pkg install` does (runtime subpkgs plus `[install] include_subpkgs`);
`pkg autoremove` removes `installed - closure`. The hold differs by side:
the sweep aborts on an unresolvable set root, while upgrade reports that
root and proceeds, because skipping an addition acts on nothing.

### Departed member: converge, with a hold

Removal on convergence is correct **only when the set can be seen**. If
`sets.json` for the repo defining `+dev-tools` is unreachable, the union
is unknown, so `closure(roots)` is unknown, so computing
`installed - closure` would wrongly orphan everything the set wanted. An
unresolvable set root therefore **holds the whole converge for that
root** -- it does not degrade to "the set contributes nothing, remove
its members." This is the same "never act on absence of information"
posture the pin path takes; here it is correctness, not caution.

Where the chain *does* resolve the set and demonstrably no longer lists
M, and no other root reaches M, M is removed -- exactly as a pin moving
down removes a superseded subpkg ([`pkg-cli.md`](../components/pkg-cli.md),
"A subpkg the winning pin no longer carries is removed").

### Escape valve: promote to explicit

To keep M after it leaves a set, `pkg install M` promotes M to an
explicit-package root. This makes `pkg install <already-installed-dep>`
a meaningful operation -- "mark manual" -- rather than a no-op, matching
apt semantics. It is the standard and familiar way to pin a
transitively-arrived package against future orphaning.

Symmetrically, `pkg remove +dev-tools` drops the set root and removes
what the set pulled in, mirroring `pkg install +dev-tools`:

```
reach    = closure(installed members of the dropped set)
keep     = closure(remaining roots + installed - reach)
remove   = reach - keep
```

A package the set never reached is not a candidate, even when no root
reaches it either: an unrooted package laid down by a compose, or one a
removal orphaned earlier, is `pkg autoremove`'s to take, not a set
drop's. Whatever an installed package outside the set still needs stays.
The dropped set must itself resolve; if the chain no longer defines it,
the root is dropped and nothing it pulled in is removed. With several
sets dropped at once, an unresolvable one is skipped with a note and the
resolvable ones are still swept: what only the skipped set reached is
installed outside their reach, so it keeps whatever it needs.

## Validation

At registry load:

- nesting cycles among `+set` references -- error
- self-reference -- error
- a set name equal to a package name in the same registry -- error
- a member no recipe in the registry builds -- warning, not error (a set
  legitimately names packages built elsewhere in the chain)

dispatch-web gets a read-only view resolving each set against a chosen
chain -- where you actually notice that Common's `+desktop` union pulled
something unexpected out of Base.

## Deliberately not here

- **Membership tiers** (mandatory / default / optional). Rejected above.
- **Subtractive cross-repo edits** (`excludes`). Deferred until a case a
  rename cannot answer appears.
- **Per-set version or snapshot pins.** A set is unversioned; the chain
  answers versions. Same posture as images not pinning versions.
- **Routing set edits through the designer.** Curation is human-owned.
- **A `group` capability namespace on packages.** Parked as a possible
  additive selector, never as storage.
