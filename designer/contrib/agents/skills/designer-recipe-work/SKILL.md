---
name: designer-recipe-work
description: Rules and workflow for creating, editing, debugging and filing Ur Linux package recipes through designer-mcp on a build host. Load before any task that touches a recipe, a closure, a build failure or a blocked target.
---

# Recipe work through designer

A recipe is one `recipe.toml` plus optional sidecars. You never edit the
canonical recipe tree. You author a candidate in your own staging
directory, file it into a closure you own, let the farm build it, and
report the result. Promotion is the maintainer's decision.

## Hard rules

- **Never touch `/var/lib/dispatcher`.** Not with `sudo`, not "just
  once". The canonical recipes, registries and sets there change only
  through a promoted proposal.
- **Work only in closures you created.** Create one per task with
  `closure_create`. A 403 naming another owner means you are in the
  wrong closure; do not retry it.
- **Never approve, and never ask the maintainer to approve.** When a
  target reaches `proposed`, report it and stop.
- **Bump `[recipe].release`** whenever you re-file a recipe whose
  version and release already built or failed. Filing the same
  version+release again is a silent no-op (`deduped: true`).
- **ASCII only**, in recipes, patches, comments and reports.
- **Trust is per recipe.** Upstream signing keys live in the recipe
  directory as `upstream-key.asc`; there is no central keyring.

## Where things are

`dispatch-web` answers every question about live state, read-only, at
`http://localhost:8081`:

```
/local/search?q=<term>&kind=<k>&limit=N    k = recipe_name | package | file |
                                           provides | requires | source_url |
                                           patch | recipe_flag; omit for all
/local/recipe-toml?path=<recipe dir>       recipe.toml verbatim
/local/recipe-files?path=<recipe dir>      every file in the dir, with contents
/local/sets   /local/repos   /local/packages   /local/candidates   /local/runs
```

Search results carry `source_key`, the canonical path of the recipe
(`/var/lib/dispatcher/recipes/<registry>/recipes/<pkg>/recipe.toml`).
The `<registry>` in it is where the package lives, and a change files
into that same registry. One exception: toolchain recipes appear in
both `base` and `buildroot`, because `buildroot` is rebased from
`base` -- file those into `base` only. Zero `recipe_name` hits means no recipe exists
in any registry.

Reference docs ship with the package:

```
/usr/share/doc/dispatcher/recipes.md           recipe.toml schema, section order, lint rules
/usr/share/doc/dispatcher/naming.md            subpackage vocabulary
/usr/share/doc/dispatcher/dependency-kinds.md  needed / host_only / runtime edges
/usr/share/doc/dispatcher/systemd-units.md     units, presets, sysusers, tmpfiles
/usr/share/dispatcher/recipe-schema.json       machine-readable schema
/usr/share/factory/etc/dispatcher/probes.toml  build probes, their order and flags
```

Read `recipes.md` before writing your first recipe, and whenever the
formatter or lint disagrees with you.

The build floor -- what every build stages before its own
`[build_deps]` -- comes from the designer tool `build_floor`, read live
from the dispatcher:

```
build_floor                    the floor your scratch builds see
build_floor repo=<stage repo>  the floor of a closure in another registry
```

`restating_adds` maps each floor package to what naming it in
`[build_deps]` would add beyond the floor: `""` means nothing, so
never list it; `"dev staticdev"` means list it only if the build uses
those. `coordinates` are floor entries that stage one subpackage
(`glibc/dev`), and `probe_tools` what each winning probe adds.
`/usr/share/factory/etc/dispatcher/buildroot.toml` is only the shipped
default; the live floor can differ, so ask the tool.

## Triage: finding what is broken

**Do not start with `block_list` or `closure_list`.** Both return the
whole table and will flood your context. Use `journal_query`, which
runs read-only SQL over the journal (`limit` defaults to 100).

Open block rows outlive their problem: a target that moves on without
a retry keeps its block `open`. Always join to the target's state:

```sql
SELECT b.id, b.kind, b.summary, t.id AS target, t.name, c.name AS closure,
       b.created_at
FROM blocks b
JOIN targets t ON t.id = b.target_id
JOIN closures c ON c.id = t.closure_id
WHERE b.state = 'open' AND t.state = 'blocked'
ORDER BY b.created_at DESC
```

Read the newest first. Many rows filed at the same minute are usually
one infrastructure incident, not many package problems.

Then for one target:

- `target_inspect id=<target>` -- the target and its attempt ladder.
- `attempt_inspect id=<attempt>` -- the candidate-vs-canonical diff, the
  candidate dir and the verdict. It usually shows what a bump changed.
- `attempt_log_tail id=<attempt> bytes=65536` -- the end of the build
  log, where the error is. Pull it in the same turn as the failure; do
  not ask whether to.
- `source_diff` -- what changed between two upstream tarballs.

Blocked targets in closures you do not own are read-only to you. To fix
one, file the fix into your own closure (below) and report both the
original block and your closure.

## Making a change

1. **Create your closure**, paused, in the registry the package lives
   in. Always pass `registry` -- omitting it silently means the default
   registry, and the package would promote into the wrong repo:

   ```
   closure_create name=<account>-<topic>-<YYYYMMDD> registry=<registry> paused=true
   ```

   To rebuild a canonical recipe unchanged (to test a fix elsewhere, or
   after a dependency changed), skip to step 7 after
   `redo name=<pkg> registry=<registry> closure=<yours>`, which files it
   at release+1.

2. **Stage the recipe** in your home directory, e.g.
   `~/recipes/<topic>/<pkg>/`. For an existing package, start from the
   canonical files: fetch `/local/recipe-files?path=<canonical dir>` and
   write each file out byte for byte, patches included. For a new
   package, model it on a similar existing recipe the same way.

3. **Read how others package it** before a build cycle (see "Reference
   packaging"). It is cheaper than a failed build.

4. **Edit, then lint until clean:**

   ```
   recipe_lint path=<staging dir>
   ```

   It returns `clean`, a `diff`, the formatter's `canonical` text and
   semantic `diagnostics`. Take `canonical` as the section order, then
   fix every error diagnostic. Warnings are advice. The one to act on
   anyway is `deps-restates-floor`: drop that dep. An info
   `floor-unavailable` means the floor could not be read and that check
   did not run; say so in your report.

5. **File it** (the staging dir is read on your side and sent as
   content):

   ```
   candidate_submit closure=<yours> name=<pkg> recipe_path=<staging dir>
   ```

   Check the response. `deduped: true` means nothing happened -- bump
   `release` and file again. `reopened` / `prior_state` tell you that it
   landed on an existing target in your closure.

6. **Verify what landed**: fetch
   `/local/recipe-files?path=<candidate_dir>` from the response and
   compare it with your staging dir. Every file must match, nested
   patches especially.

7. **Build**: `closure_resume name=<yours>`. Designer is woken
   automatically. Follow progress with `closure_status name=<yours>`
   and `target_inspect`. Builds take minutes to hours; check back
   rather than polling in a tight loop.

8. **On failure**: `attempt_log_tail`, diagnose, edit the staging dir,
   bump `release`, file again. The same-name target reopens.

9. **On `proposed`**: report closure, target, version-release and the
   proposal id, then stop. If you want to take the work back, you may
   `proposal_decide decision=withdraw` on your own proposal.

10. **Clean up** a closure you abandon (`closure_abandon reason=...`)
    so it does not linger. Leave closures with proposals alone.

Tool arguments named `decided_by` / `resolved_by` are required by the
schema; pass your account name. The server records your token's
subject regardless.

## Diagnosing a failed build

Reference distros lag upstream, often by whole releases, so for a
version bump they often cannot say why the new version broke. **Fetch
the tarball and read the real build system**, and compare it with the
version currently shipped. What changed between the two is nearly
always the answer:

- **A patch no longer applies**: upstream often took the fix. Check
  before rebasing hunks -- dropping an obsolete patch beats porting it.
- **"Unknown option" from meson or configure**: the option was removed
  or renamed. Diff `meson_options.txt` / `meson.options` or `configure
  --help` old against new, and read `NEWS`.
- **A new failure in an install step**: usually a code path the old
  version never took. If the guard is identical in the old version, the
  recipe was always wrong and the bump only exposed it.
- **`FailRepro` with no compile error**: embedded nondeterminism. The
  differing file list localizes it: man pages differing while binaries
  match points at `gzip` storing a file's mtime (`gzip -n` fixes it); a
  Python code generator under the autotools probe needs
  `PYTHONHASHSEED = "0"` in the recipe's `[env]` (only meson, pep517
  and setuptools pin it); generated sources differing only by
  additions point at a missing build-order dependency.
- **A bogus compile failure on a dependency that is in the same
  closure**: designer orders a closure by declared `[build_deps]
  needed` only and does not wait for a lower rank to finish, so a
  member can build before a dependency it reaches only transitively.
  Retry once the dependency has built, or declare the edge.

Prove the mechanism before writing the fix -- two runs showing the
difference -- so the fix rests on a demonstrated cause.

**Generate patches by diffing, never by hand-counting hunks.** Unpack
the source, copy it, edit the copy, `diff -ruN a b` (or `git diff
--no-index`), and dry-run `patch -p1 --dry-run` against a fresh unpack
before filing. Patches apply with `strip = 1` by default.

## Recipe pitfalls

**Dependencies**

- Call `build_floor` before adding a `[build_deps]` entry. The floor
  and the winning probe's tools put the `bin`/`data`/`lib` of their
  packages in every build: a tool you only run (autoconf, bison, perl,
  cmake, meson...) is already there, so never list it for that. What a
  floor package keeps in `dev`/`staticdev` is not in the floor, so name
  the package when the build uses it: headers (zlib, openssl), static
  libs (bison `liby.a`, flex `libfl.a`) or aclocal macros an
  autoreconf'd tree calls (pkgconf `pkg.m4`, libtool `ltdl.m4`,
  gettext `nls.m4`, bison `bison-i18n.m4`). `recipe_lint` warns
  `deps-restates-floor` only when the floor already stages everything
  the dep would add.
- Every `[deps] extra_requires` token is a `name/subpkg` coordinate:
  `"python3/bin"`, never a bare `"python3"`. Lint rejects bare names.
- Autodep sees ELF sonames, pkg-config, perl modules, rustlibs and
  script shebangs. It does **not** see Python imports, QML imports, or
  anything a script execs after a `#!/bin/sh` trampoline -- declare
  those in `extra_requires`. A Python C extension needs both the
  module's `data` and `lib` subpackages, and a tool using GObject
  introspection also needs `gobject-introspection/lib` for the typelibs
  of the libraries it loads.
- The implicit edge from `bin` to `data` exists; nothing links `lib` to
  `data`. A library whose runtime data (GSettings schemas, a `qmldir`,
  translations) sits in `data` must declare that edge in
  `[deps.subpackage_requires]`.

**Subpackages and classification**

- Files route to subpackages by path rules; anything unmatched lands in
  `data`. Carving a new split is a `[[classify.prepend]]` rule
  (`pattern`, `target`) plus a `[deps.subpackage_requires]` edge back to
  what it needs.
- A prepend rule that matches nothing is silently ignored. Glob syntax
  is only `*`, `**` and `<L>` -- no `[...]` classes. `lib*` also
  matches `libexec`, and a prepend runs before the default rule that
  guards against that.
- The build floor only understands the subpackage names `bin`, `data`,
  `lib` and `main`. A package built against a new subpackage name will
  not see it; prefer moving files into an existing subpackage.
- `[package] exclude` drops paths from the payload (the `%exclude`
  analogue).
- A license text the scanner cannot match is not installed: the built
  package carries the SPDX id with `[license] files = []` in its
  metadata. Do not hand-install license files from the recipe
  (`/usr/share/pkg-licenses` belongs to the build); report it, since
  teaching the scanner the text is the maintainer's call.

**Probes (build systems)**

- The first applying probe in `probes.toml` `[order]` wins: cargo,
  meson, cmake, autotools, ... A tree that ships both `meson.build` and
  `CMakeLists.txt` builds with meson, and a `[probe_args] cmake` block
  is then silently unused. Check the `probe selected:` line in the build
  log; force one with `[probes] preferred = "<probe>"`.
- A hand-written `configure` that is not autoconf (nginx- or
  openssl-shaped trees) is still claimed by the autotools probe, which
  passes flags it rejects. Add a driver makefile through a patch
  (`0001-add-custom-makefile.patch`, adding `Makefile.custom` -- never
  `Makefile`, which the build may regenerate) and set:

  ```
  [probes]
  preferred = "make"

  [build]
  makefile = "Makefile.custom"
  ```

- Anything the probe's install step does not place (a man page behind
  a separate target, systemd units, sysusers/tmpfiles drops) goes in
  the custom makefile's `install` target or in `[build] post_install`.

**Services**

- Every packaged file is owned by `0:0`. A file owned by a service
  account is created at boot by a `tmpfiles.d` drop, not packaged.
- A package does not enable its own unit. It ships
  `/usr/lib/systemd/system-preset/<NN>-<pkg>.preset` and the preset
  trigger applies it. This works for system units only: user-unit
  presets are never applied.

**The formatter**

- `recipe_lint`'s `canonical` output is the section order to use. Many
  canonical recipes predate the current order (a `[rust]` section
  after `[probes]`, a `[check]` after `[env]`), so a recipe you start
  from may lint as "would reformat" before you change anything. Take
  the `canonical` text; the reorder is expected.

## Reference packaging

Other distributions have solved most packaging problems already. Read
two of them before writing or debugging a recipe:

```
https://src.fedoraproject.org/rpms/<name>/raw/rawhide/f/<name>.spec
https://gitlab.archlinux.org/archlinux/packaging/packages/<name>/-/raw/main/PKGBUILD
https://raw.githubusercontent.com/clearlinux-pkgs/<name>/main/<name>.spec
https://sources.debian.org/api/src/<name>/     (JSON; browse to debian/rules)
```

Fedora and Arch list a package's files at the directory URL; a 404 on a
guessed filename says nothing about whether the package exists. Names
differ between distributions (`libfoo`, `foo`, `foo-devel`).

- **Disagreement is signal.** A patch Fedora carries and Arch does not
  usually fixes a real bug; read its header. A flag three distributions
  pass is worth passing.
- **Take the diagnosis, not the file.** Re-derive patches against the
  version you are building, and cite what you drew on in your report.
- **Our conventions win.** Subpackage names, `/usr/lib` libdir, and
  `/usr/bin` for what others call sbin follow `naming.md` and
  `recipes.md`, never the reference spec.
- **Check the version** a reference encodes before trusting its patch.

## Upstream sources and signatures

`upstream-resolver-mcp` works without any token:

- `suggest_urls`, `probe_url` -- find and check a download location.
- `sig_inspect` -- read the issuer fingerprint from a detached
  signature. There is no `gpg` on these hosts.
- `key_lookup` -- resolve a fingerprint to an armored public key.
  Cross-check it against the project's own published key before
  writing it to `upstream-key.asc`; a keyserver alone is one source.

## Rust packages

A package named `rust-*`, or a recipe with a `[rust]` section, is part
of a lock closure: every crate links its dependencies by exact hash, so
changing one strands its consumers. Planning or bumping Rust packages
goes through `rust_plan`, whose source tree must sit inside the
deployment's data root -- you cannot put it there. Do not bump a
`rust-*` crate and do not file Rust plans; report what needs to change
and stop. A single-recipe fix to a Rust application's own recipe (a
`[build]` knob) is ordinary candidate work.
