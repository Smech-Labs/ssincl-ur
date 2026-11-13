# Autobuilder

The autobuilder consumes an upstream tarball (or several, plus nudges) and emits a signed `.pkg-meta` manifest. Replaces hand-written specs entirely. Inspired by Clear Linux's autospec but Rust-native, template-driven, and without the Python-jungle problem.

This document covers the **per-package** pipeline (one tarball in, one signed manifest out). The orchestration around it -- multi-package DAG dispatch, trigger model, worker supervision, reproducibility gate, signing service, API, auth, and UI surfaces -- lives in [`autobuilder-pipeline.md`](autobuilder-pipeline.md).

## Per-upstream git tree

Each upstream package is a recipe: a directory containing a single
`recipe.toml` plus sidecar blobs (patch files under `patches/`, an
optional `overrides.lua`, an optional `upstream-key.asc`). In the
federated layout each such directory is its own git repo; in the
local bootstrap registry they sit under `recipes/`.

[`recipes.md`](recipes.md) is authoritative for the entire
`recipe.toml` format -- identity, `[[source]]`, `[[patch]]`,
`[build_deps]`, and the override tables -- and for the
registry shape. This document is authoritative for what those fields
*mean to the pipeline*: how sources are fetched, how probes consume
the tree, how patches stage, and how manifests are emitted. Sources
are multi-source first-class -- equal footing, no "primary + extras"
asymmetry -- with each `[[source]]` either remote (fetched +
hash-verified) or in-tree (copied from the recipe directory).

## Pipeline

```
fetch sources -> verify sha256 -> unpack -> apply pre-probe patches ->
  detect build systems (probes) -> apply build patches ->
    run probes' build plans (sandboxed) -> apply post-build patches ->
      classify staging output -> emit signed .pkg-meta files
```

## Probes

Build-system probes (one Rust crate each): autotools, cmake, meson, cargo, go, setuptools, pep517, npm, yarn, maven, gradle.

Each probe answers `(applies?, build_plan: BuildPlan)` against an unpacked source tree. **Always autodiscover** -- every probe is asked, multiple can apply. **Best-probe-wins**: exactly one applying probe runs, chosen by the policy's precedence order; a recipe's `[probes].preferred` or `[probes].disabled` overrides the choice (see [`autobuilder-probes.md`](../components/autobuilder-probes.md)).

Polyglot projects (Cargo workspace + Python wrapper + C library + docs) build through the winning probe; a second build system runs from `[build] post_install` snippets, not as a second probe.

The flags, FHS paths, and environment a probe's `build_plan` emits are not hardcoded -- they come from the central probe build-flag policy ([`probe-config.md`](probe-config.md)), rendered per build from a per-distro `data/config/probes.toml`. Probes are template assemblers; the policy is the data.

## Functional split

Default classify rules turn the staging tree into subpackages:

```
/usr/lib*/lib*-gdb.py             -> <name>/debug
/usr/lib*/lib*.so.*               -> <name>/lib
/usr/include/**                   -> <name>/dev
/usr/lib*/lib*.a                  -> <name>/staticdev
/usr/lib*/pkgconfig/**            -> <name>/dev
/usr/share/pkgconfig/**           -> <name>/dev
/usr/lib*/*.o                     -> <name>/dev
/usr/share/man/**                 -> <name>/man
/usr/share/info/**                -> <name>/info
/usr/share/doc/**                 -> <name>/doc
/usr/share/locale/<L>/**          -> <name>/lang/<L>
/usr/lib/debug/**                 -> <name>/debug
/usr/bin/*, /usr/sbin/*, /usr/libexec/* -> <name>/bin
default                           -> <name>/data
```

Per-package overrides can replace specific rules. Nested subpackages (`lang/de_DE`, `tests/integration`) fall out of the path-component scheme for free. Empty subpackages are dropped. When a package emits `data`, the autobuilder adds an implicit same-version `Requires` from `bin` and `lib` to `data` so neither installs without its non-code payload or its license texts, which always ship in `data` (see `docs/design/naming.md`).

## Patches

Three apply stages: `pre-probe` (before probe detection; can retarget
the build system), `build` (after detection, before the build phase;
the default for an unannotated patch), and `post-build` (between build
and install). Patches are declared per-entry in the recipe's
`[[patch]]` array; array order is the apply order within each stage.
The `[[patch]]` declaration shape (`file`, `stage`, `strip`) is
specified in [`recipes.md`](recipes.md); apply semantics are owned by
[`autobuilder-patch`](../components/autobuilder-patch.md).

## Lua escape hatch

For long-tail oddities (~5% of upstreams) that don't fit pure declarative templates, a per-package `overrides.lua` can run small scripts in the lua-5.4 sandbox. The Rust->Lua surface is fixed and small (see [`build.md`](build.md)). Strict per-package size budget -- fail builds if any single Lua file exceeds N lines without explicit override. Aggressive default classify rules so most packages need zero Lua.

## License discovery

Per-file SPDX matching via askalono. Aggregated to package-level SPDX expression. Conflicts surface as warnings. Manifest carries both aggregate and per-file map.

## Upstream tracking

A separate service (the `upstream-watcher` component) polls release-monitoring.org, GitHub/GitLab releases, FTP indices, RSS feeds. On detected new version: download + hash the artifact, bump the recipe's `[recipe]` version and the `[[source]]` url + sha256 (a contiguous diff at the top of `recipe.toml`), and submit the candidate to the designer via designer-mcp. The designer builds and gates it (license scan, probes, rules); dispatch-web shows what would change. Maintainer reviews and approves; promotion is human-gated as for every other recipe change.

## Directory co-ownership and runtime requires

Non-skeleton directories are co-owned. A directory several packages
install into is listed in each of their pkg-metas; the install/compose
layer reference-counts it -- present while any owner is installed,
removed when the last owner leaves. This mirrors established RPM
directory semantics and is the correct model: shipping a file into
`/usr/lib/pkgconfig` is not a dependency on whoever else ships there,
it is a claim of co-ownership over the directory.

The FHS skeleton is the exception: it is a *hard, exclusive* claim of
the `filesystem` recipe, not co-owned. `filesystem` declares the
skeleton (`/usr`, `/usr/bin`, `/usr/lib`, `/usr/lib64`, `/usr/share`,
`/etc`, the usrmerge symlinks, the special-mode dirs; see
[`data/recipes/DESIGN.md`](../../data/recipes/DESIGN.md)), and no other
package re-lists those paths. A package shipping `/usr/lib/libfoo.so`
does not also claim `/usr`, `/usr/lib`; those exist
unconditionally because `filesystem` is in every closure
(`required_in_closure`). Re-listing them in every package is pure
ballooning -- the skeleton's existence is never reference-counted
against an ordinary package. Co-ownership still applies to any directory
*below* the skeleton that `filesystem` does not itself declare (e.g.
`/usr/share/man`, `/usr/lib/pkgconfig`): those stay listed in each
co-owner.

`autobuilder-core` enforces this at manifest emit: it collects the
directory set declared by the `filesystem` manifest in the build closure
(`RunConfig.closure_manifests`) and prunes exactly those paths from
every other package's file list -- from both the pkg-meta and the
payload, which stay in strict correspondence. The skeleton's own build
does not prune (it is not in its own closure), so `filesystem` remains
the sole declarer. This is the one closure-aware emit pass; it derives
no runtime requires (that pitfall is the retired derivation below) --
it only drops redundant directory claims.

An earlier draft of this design keyed a *derived runtime requires* off
directory ownership: for each externally-owned directory a package's
files lived under, emit `requires: <owner>`. That mechanism is retired.
It conflates two unrelated things -- "this directory must exist when I
am installed" (which the installer satisfies by reference-counting
co-owned dirs) and "I functionally depend on this package" (a real
edge). The disproof: a `-devel` package dropping `foo.pc` into
`/usr/lib/pkgconfig` has no runtime relationship to the pkg-config
tool. The real pkg-config relationship is a *build-time* dependency of
whatever later compiles against `foo` and invokes pkgconf to read
`foo.pc`, already captured by that consumer's build closure. Deriving a
requires from the directory produced a spurious edge -- and because the
edge named whichever package owned the dir in the *build* sysroot, that
name was frequently a stage-0 seed (`pkgconf-pkg-config`) absent from
any shipped stage, so the requires dangled.

Runtime requires are produced by a family of *dependency generators*,
each reading a real relationship from the shipped payload and emitting a
requires on a stable *capability* -- never on a build-time package name.
The providing package declares the matching capability in its
`provides`; resolution matches capability to capability, so a rename or
a seed/from-source swap never dangles.

1. **ELF DT_NEEDED.** Read each shipped ELF object's `DT_NEEDED` entries
   via the `object` crate, map each soname to the subpackage that
   provides it, emit the requires. A binary linking `libncursesw.so.6`
   requires ncurses' library subpackage. For the ELF-native base system
   this is the first and dominant generator.
2. **Script interpreter (shebang).** Read the first line of every shipped
   regular file carrying the executable bit; if it begins with `#!`,
   parse the interpreter per kernel `BINPRM_BUF_SIZE` semantics (first
   line only, single optional argument, one leading space stripped) and
   emit a requires on the interpreter. `aclocal` (a Perl script, no ELF
   linkage) requires `/usr/bin/perl`; a shell wrapper requires `/bin/sh`.
   The path is canonicalized through the UsrMerge symlinks before emit,
   so `/bin/sh` and `/usr/bin/sh` collapse to one capability. The
   `#!/usr/bin/env perl` indirection emits two edges: `/usr/bin/env` (a
   path) and the bare interpreter name `perl` (resolved by basename --
   env searches `PATH`, so no absolute path exists at emit time). This is
   the script-world DT_NEEDED: cheap, language-agnostic, one scan covers
   perl/python/sh/awk/lua. Like generator 1 it is MVP-implementable, and
   like every generator it emits a capability and stops -- it never names
   a package.
3. **Declared functional imports.** Dependencies that are not
   ELF linkage or a shebang but are declared in source the package ships:
   a Python `import foo`, a Lua `require "bar"`, a Perl `use Baz`. Each
   maps the imported unit to the capability its provider declares --
   conceptually `python(foo)`, `lua(bar)`, `perl(Baz)` -- in that
   ecosystem's capability namespace. The generator set is open: a new
   ecosystem adds a generator, never a special case in the core.

   **Perl is implemented; python and lua are not.** The perl half is
   two-sided and both halves come from the package's own files. A shipped
   `.pm` in a real `@INC` tree provides `perl:<Module::Name>` -- the path
   below the tree root with `/` -> `::`, arch directory stripped, so
   `<V>/x86_64-linux-thread-multi/XML/Parser/Expat.pm` is
   `perl:XML::Parser::Expat`. A shipped `.pm` or perl script that says
   `use Baz` requires `perl:Baz`. The interpreter supplies the base of the
   graph for free: perl's own core tree is 700-odd `.pm` files, so
   `use Carp` resolves to whoever ships `Carp.pm` by the ordinary rule and
   no core-module list exists anywhere.

   Two deliberate narrowings, both chosen by the same asymmetry -- a
   missing edge is the behaviour we have today, an invented one breaks a
   closure that would otherwise install:

   - **`use` only, never a bare `require`.** `use` is unconditional: perl
     runs it at compile time whatever block it sits in. `require` is the
     runtime form, and its dominant idiom is precisely the optional
     dependency (`eval { require Foo::Optional }`). A hard edge from that
     would make a package uninstallable over a feature it degrades
     without. Pragmas are skipped by perl's own convention (an
     all-lowercase name), with `parent` and `base` read for the module in
     their arguments.
   - **A `use` the package can satisfy itself is not an edge.** Plenty of
     packages ship a private module tree outside `@INC` and reach it with
     `use lib`: automake keeps `Automake/Config.pm` under
     `/usr/share/automake-1.18/`, and `aclocal` says `use
     Automake::Config`. That is internal wiring, and publishing it as a
     require would demand a capability nothing ever mints. So a require is
     dropped when any shipped `.pm` path ends with the module's own path
     form -- which also, and correctly, drops a distribution's `use` of
     its own sibling modules.

   Unlike `perlapi`, `perl:` is not build-provenance. A pure-perl module's
   dependency is a real runtime edge -- `use File::ShareDir` fails at load,
   not at build -- so it resolves, and fails when unprovided, in every
   mode. It carries no version: whoever ships the `.pm` satisfies it.

   **Ruby gems are implemented too**, in the `gem` namespace, and need no
   source scan: rubygems writes every installed gem's spec into
   `/usr/<libdir>/ruby/gems/<V>/specifications/` (`default/` below it for
   the gems ruby itself carries), and that generated file states both
   halves. Its `s.name` provides `gem:<name>`, with `s.version` as the
   provide's `abi`; each `add_runtime_dependency` / `add_dependency`
   requires `gem:<dep>`. Development dependencies are not edges. ruby's
   own payload ships some 85 specs, so `gem:json` resolves to ruby the
   same way `perl:Carp` does, and a require some spec in the package
   itself provides is dropped. The gem probe installs with
   `--ignore-dependencies`, so this edge is the only check that a gem's
   dependencies exist.

   The require carries the dependency's requirement in pkg's form:
   `~> 2.0` is `>=2.0, <3` (rubygems' own bump), `>= 0` is any version,
   and a list with one requirement pkg cannot express is emitted as any
   version -- looser, never wrong. The resolver matches it on the
   provide's `abi`, so ruby's default gems answer at their own versions,
   not ruby's 4.0.9.
4. **ELF dlopen note.** Read the `.note.dlopen` note (vendor `FDO`,
   type `0x407c0c0a`) from each shipped ELF object and emit a requires
   for each soname it declares. This is the FDO dlopen-metadata spec
   (`man 3 SD_ELF_NOTE_DLOPEN`): a JSON array embedded at compile time
   via the header-only `SD_ELF_NOTE_DLOPEN()` macro, one entry per
   library the binary loads through `dlopen()` rather than linking.
   These are precisely the edges generator 1 cannot see -- DT_NEEDED
   carries nothing for a runtime `dlopen`, so a PAM stack, an NSS module
   loader, a Mesa/PipeWire backend, or systemd's own optional libraries
   link clean and then fail at first `dlopen` in a closure that didn't
   happen to drag the library in. Where the providing upstream ships the
   note, this generator recovers the edge from the binary itself --
   byte-stable, reproducible, no recipe bookkeeping. Each note entry
   carries:
   - `soname`: one to five candidate sonames (version fallbacks),
     satisfied if *any* is present -- an any-of group, not an AND set
     (see "Resolution shape" below).
   - `priority`: `required`, `recommended`, or `suggested`.
   - `feature` / `description`: human-facing capability label and prose,
     carried for the review UI; not resolution input.

   Like every generator it emits a capability and stops -- it never
   names a package. The capability namespace is `soname`, the same one
   generator 1 emits into: a dlopen requires and a DT_NEEDED requires on
   the same library are indistinguishable at closure time and dedup
   against one soname index. No new namespace, no second resolver.
5. **Interpreter module ABI (install layout).** Some runtimes scope their
   module search path by their own version -- perl's `@INC` reads
   `/usr/lib/perl5/<V>/` and `/usr/lib/perl5/site_perl/<V>/`. A subpackage
   shipping the core tree provides `perlapi:<V>`; one shipping files under
   the site or vendor tree requires it. Unlike every generator above, the
   evidence is neither a file's contents nor a note but *where the files
   landed* -- which is the only evidence a pure-script module leaves, and
   the reason a perl bump used to strand its modules invisibly. Version
   granularity is whatever the interpreter's own installer chose, lifted
   verbatim from the path. See
   [`abi-rebuild.md`](abi-rebuild.md#interpreter-module-trees-perlapi).
6. **Operator-declared.** The recipe's `[deps].extra_requires` carries
   edges no generator can see -- a hard data dependency, or a `dlopen`
   whose provider does *not* ship the `.note.dlopen` note. With generator
   4 in place this is the fallback for un-annotated upstreams, not the
   primary path for dlopen edges.

Because requires key off capabilities the provider declares (a soname,
a module name) rather than build-time package names, the dangling-name
class is closed at the root: a seed and its from-source replacement both
provide the same capability, so a requires resolves against whichever is
present in the target closure.

Capability shape. requires and provides are mirror images, both keyed on
the capability, never on a package name. The soname namespace is the ELF
case: provides come from each shipped shared object's `DT_SONAME`,
requires from each shipped ELF object's `DT_NEEDED`. `autobuilder-core`
never resolves a soname to a package at emit time -- it emits the
capability and stops; the soname-to-package match happens at closure
time by indexing every soname provide in the target repo.

A soname is emitted only when the build ships a path of exactly that
name which resolves to the object carrying it -- the object itself or a
symlink to it, anywhere in the build's subpackages. A `DT_SONAME` with
no such path is a name nothing can load, so it is neither provided nor,
through a `dev` symlink to the object, required: rr's `librrpage.so`
(`linux-vdso.so.1`), the kernel's vDSO images, krb5 plugins shipped as
`otp.so` with `DT_SONAME` `otp.so.0`, and samba's Python modules whose
`DT_SONAME` contains a slash all emit nothing. A package must never
provide a capability that does not exist. Wire shape (see
[`format.md`](format.md) for the authoritative schema):

    # ncurses, libs subpackage -- provider
    [deps.provides.soname]
    "libncursesw.so.6" = {}
    "libtinfo.so.6" = {}

    # readline, libs subpackage -- provides its own, requires ncurses'
    [deps.provides.soname]
    "libreadline.so.8" = {}

    [deps.requires.soname]
    "libncursesw.so.6" = ""

The `interp` namespace is requires-only, and the asymmetry is principled.
A soname is internal ELF metadata that need not match the object's own
filename (`libfoo.so.1.2.3` carries `libfoo.so.1`, reached through a
symlink), so the soname case has to emit an explicit `provides` table. An interpreter capability, by
contrast, *is* a shipped file path -- and every package's pkg-meta
already lists every path it installs (see below). The file manifest is
therefore the provide index: emitting a parallel `deps.provides.interp`
table would only duplicate it. The shebang generator emits requires and
stops; closure-time resolution matches the required interpreter against
the existing file manifests, exactly as the soname case matches against
provides. A key starting with `/` matches a path exactly; a bare key
matches by basename (the `env` indirection). This is also why no
auto-provide of bin/sbin executables exists or is wanted: a path
participates only when some shebang requires it, so `interp:/usr/bin/rm`
never exists unless something actually shebangs `rm`.

    # automake -- aclocal is a Perl script, no ELF
    [deps.requires.interp]
    "/usr/bin/perl" = ""

    # a tool with `#!/usr/bin/env python3` -- two edges
    [deps.requires.interp]
    "/usr/bin/env" = ""
    "python3" = ""          # bare: resolved by basename against the manifest

`perlapi` is two-sided, and the contrast with `interp` is worth stating
because both come from the install layout. An `interp` capability *is* a
shipped path, so the file manifest indexes it. A `perlapi` capability is a
version token synthesized from a path (`perlapi:5.44.0`, not
`/usr/lib/perl5/5.44.0`) -- nothing in any manifest matches it literally.
It also has to be readable without the file list at all: the drift
reconciler compares a winner's provides against every consumer's requires
and deliberately never walks file manifests, which is the expensive path.
So the provide is emitted explicitly.

    # perl/data -- ships the core module tree
    [deps.provides.perlapi]
    "5.44.0" = {}

    # perl-XML-Parser/lib -- installs under site_perl/5.44.0
    [deps.requires.perlapi]
    "5.44.0" = ""

Each capability namespace (`soname`, `interp`, `perlapi`, `perl`,
`pkgconfig`, future `python`/`lua`, and `package` for explicit coordinate
edges) is its own sub-table; an unknown namespace is a loud parse error. A
package's own coordinate is implicit (the header establishes it); only
sonames, virtual names, and module exports are listed in `provides` -- the
`interp` namespace has no `provides` side at all.

dlopen priority and the closure model. The dlopen note's three-tier
`priority` does not map onto the closure model today: the Ur Project has a
single hard-requires tier and no weak/optional edge. Collapsing all
three to hard requires over-links the floor (every `suggested` codec
becomes mandatory); dropping the non-`required` tiers under-links (the
edge the note exists to record is lost). Neither is acceptable as a
silent default. Per the emit-and-stop principle -- the generator records
what the binary declares and policy decides downstream -- the priority
is carried verbatim into the wire and the closure/compose layer owns the
policy. `required` edges merge byte-identically with DT_NEEDED edges
(value `""`); `recommended`/`suggested` carry an explicit strength so a
later weak-dependency tier (compose profile, image policy) can include
or omit them without re-deriving anything. The authoritative schema
lives in [`format.md`](format.md); proposed shape:

    # a binary that dlopen's libxkbcommon, required
    [deps.requires.soname]
    "libxkbcommon.so.0" = ""              # required: identical to a DT_NEEDED edge

    # an optional codec backend, suggested, with version fallback
    [[deps.requires.soname_group]]
    any = ["libavcodec.so.61", "libavcodec.so.60"]
    strength = "suggested"

The open schema question for `format.md` is whether the single-soname
`required` case folds into the existing flat `deps.requires.soname`
table (proposed above, for zero-diff dedup with DT_NEEDED) while only
multi-soname or non-`required` entries use the `soname_group` array, or
whether all dlopen edges use the group form for uniformity. The former
is preferred: it keeps the common case a no-op against the existing
index and confines the new shape to entries that genuinely need it.

Interim policy (2026-10-02, maintainer decision), in force until the
`soname_group` schema and its resolver rule land: `required` and
`recommended` entries are emitted as flat hard `soname:` requires and
`suggested` entries are not emitted. An entry without a `priority` is
`recommended`, per the spec. A candidate that is not a plain file name
(empty, `.`, `..`, or containing `/`) is ignored. Because the flat table
cannot express any-of, each entry requires the first of its candidates the
build closure or this build provides (a closure manifest provide, the
soname as a file or a link to one under `/usr/lib{,64}` in the sysroot, or
a sibling subpackage's provide), with the same interface floor as a
DT_NEEDED require. A sibling's soname is required like a DT_NEEDED on it
(no cross-subpackage elision): on a first build the closure does not carry
it yet, and the require resolves against the sibling at install. An entry
one of whose candidates this subpackage provides itself emits nothing, and
an entry with no candidate in the closure or the build is logged and not
emitted.
Detached debug files under `/usr/lib/debug` keep their note sections and
are not scanned. For systemd 262 this adds libseccomp, libacl and libidn2
beyond what the `+sys` floor already carries; the `suggested` tier would
add gnutls, elfutils, xz, pcre2 and libpwquality.

dlopen resolution shape. The multi-soname any-of group is a genuinely
new resolution shape: the existing `soname` requires table is a flat AND
set, but a dlopen entry with `soname = ["libfoo.so.6", "libfoo.so.5"]`
is satisfied by *either*. Closure resolution gains one rule: a
`soname_group` is satisfied when at least one member resolves against
the target repo's soname provide index, unsatisfied only when none do. A
`required` group with no member present is a hard closure error exactly
as a missing DT_NEEDED soname is; a `suggested` group with none present
is dropped per policy, not an error.

dlopen primitive placement. The note walk is a read-only ELF question
and belongs in `elf-read` next to `dynamic_deps` and `build_id`, a
`dlopen_notes(data) -> Vec<String>` returning the raw JSON payload
string(s) with the caller doing the parse. `elf-read` stays JSON-free
(no serde_json in the foundational utility); `autobuilder-core`'s
autodep pass owns the JSON parse and the capability emit, alongside its
existing DT_NEEDED and shebang passes. This mirrors how the FDO tooling
exposes it (`systemd-analyze dlopen-metadata <binary>`) without taking a
runtime dependency on systemd. Emitting the note from the Ur Project's own
builds (the producer side of the spec) is deferred: it matters only once
we ship first-party binaries that `dlopen`, and is purely additive when
we do -- a build flag and a macro in the affected sources, no change to
the consumption model above.

Contents are not pruned, with the single skeleton exception above. A
package's pkg-meta lists every path it installs, including directories
it co-owns; the install layer reconciles co-ownership. The only paths
dropped are the FHS skeleton directories the `filesystem` recipe
hard-owns, which no other package re-lists.

The build-side `required_in_closure` gate is unaffected and orthogonal:
asserted at registry load, it guarantees `filesystem` is in the *build*
closure so the skeleton dirs exist in the sysroot during build and
staging. Its runtime counterpart is no longer a directory-ownership
derivation but the DT_NEEDED generator above; the promotion guard
(designer / dispatch review) still refuses a recipe whose
`build_deps` don't reach `required_in_closure`, with the registry-load
assertion as backstop.

Implementation surfaces: `autobuilder-core` manifest-emit retires the
contents-pruning and derived-requires passes built against the closure
derived-requires pass built against the closure ownership map (the
derived-requires map is removed) and gains the DT_NEEDED autodep pass
(`src/elf.rs`, via the `object` crate); the dlopen-note pass lands in
the same surface, parsing the payloads `elf-read::dlopen_notes` returns.
The build closure
(`RunConfig.closure_manifests`) is consumed by exactly one emit pass --
the skeleton-directory prune above -- and is otherwise reserved for
future closure-aware passes. `pkg-format` defines the capability-keyed
`requires`/`provides` schema -- the precondition for every generator.
Policy stays in the recipe tree, per DESIGN.md: the *dependency
generators* hardcode no path and no package name; the skeleton prune is
the one structural exception, keyed on the `filesystem` package name as
the canonical FHS-skeleton owner.

## Anti-patterns to avoid

- Lua scripts that grow into per-package mini-DSLs. Rust owns the pipeline; Lua only declares facts.
- Probes that "almost work" -- a probe should be precisely correct or explicitly inapplicable. False-positive matches cause silent overlap conflicts.
- Per-package classify overrides that drift from the default. Default ruleset evolution is the answer; per-package overrides are escape hatches, not normal practice.
