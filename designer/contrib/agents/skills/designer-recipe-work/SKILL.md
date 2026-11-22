---
name: designer-recipe-work
description: Rules and workflow for creating, editing, debugging and filing Ur Linux package recipes through designer-mcp on a build host. Load before any task that touches a recipe, a closure, a build failure, a blocked target or a proposal, and before answering questions like "do we have X packaged" or "why did Y fail" -- load it first, not at filing time.
---

# Recipe work through designer

A recipe is one `recipe.toml` plus optional sidecars. You never edit the
canonical recipe tree. You author a candidate in your own staging
directory, file it into a closure (your own for new work, the blocked
target's own for a fix), let the farm build it, and
report the result. Promotion is the maintainer's decision.

## Hard rules

- **Never read or write `/var/lib/dispatcher` or
  `/var/cache/dispatcher`, and never `sudo`.** Reading counts: `ls`,
  `cat`, `find` and `sqlite3` there are denied anyway, and every
  answer you were after has a route below (recipes, logs, built
  payloads, compositions). The canonical recipes, registries and sets
  change only through a promoted proposal.
- **`~/git/registry-*`, `~/git/compositions` and `move_to_common/` are
  stale reference clones.** Never treat them as live state and never
  commit to them. Live state is dispatch-web.
- **Fix a blocked target where it is.** A failed member of a watcher
  closure such as `common-bumps` is fixed by filing the corrected
  recipe into that same closure (`candidate_submit closure=<it>`),
  which reopens the target in place; `target_retry` there is fine too
  when the cause is gone. Do not copy it into a side closure: that
  leaves the stale member behind to starve its siblings. Use judgement:
  stay out of a closure someone is actively driving toward a decision
  of their own (a maintainer's staged wave, another agent's in-flight
  work), and start your own closure for new work that is not a fix to
  an existing member.
- **Never approve, and never ask the maintainer to approve, reject or
  abandon anything.** When a target reaches `proposed`, report it and
  stop. A problem in another closure's proposal is reported as a
  finding ("X in closure C would ship Y because Z"), not as a request.
- **A missing host tool is a request to the operator, not a dead
  end.** If a task needs a command the host lacks, say which one and
  why in your report and ask for it to be installed. Do not conclude
  the check cannot be done, and do not write a substitute.
- **Nothing ships in `/etc`.** No payload file, directory or symlink
  under `/etc`, no tmpfiles.d line touching `/etc`, nothing under
  `/usr/share/factory/etc`. See "Stateless /etc" below.
- **A release that only failed keeps its number; one that built does
  not.** Re-file a fix at the same `[recipe].release`. Bump it only
  when that version+release already built (a passing attempt, or the
  target is proposed, accepted or promoted); `candidate_submit`
  refuses a changed recipe there with "needs a new release". An
  unchanged re-file returns `deduped: true`. If a *changed* recipe
  comes back `deduped: true`, the running designer predates content
  dedup: bump the release and file again.
- **ASCII only**, in recipes, patches, comments and reports.
- **Trust is per recipe.** Upstream signing keys live in the recipe
  directory as `upstream-key.asc`; there is no central keyring.

## Where things are

`dispatch-web` answers every question about live state, read-only, at
`http://localhost:8081`:

```
/local/search?q=<term>&kind=<k>&limit=N&offset=M
                                    k = recipe_name | package | file |
                                    provides | requires | source_url |
                                    patch | recipe_flag; omit for all
/local/recipe-toml?path=<recipe dir>      recipe.toml verbatim
/local/recipe-files?path=<recipe dir>     every file in the dir, with contents
/local/packages/<n>/<v>/<r>/contents?scratch=<job_id>[&subpkg=<s>]
                                    files of a build that is not published:
                                    mode, owner, size, path per subpackage
/local/packages/<n>/<v>/<r>/contents?repo=<repo>[&subpkg=<s>]
                                    the same for a published build
/local/designer/targets/<id>        a target as the web UI shows it
/api/v1/jobs?run_id=<run>           the jobs of a run (`#/builds/<id>` is a run)
/api/v1/jobs/<job_id>/log           full build log, see "Reading build logs"
/api/v1/compositions/<name>         a composition, `composition_toml` verbatim
/local/sets   /local/repos   /local/packages   /local/candidates   /local/runs
```

`path=` is always an absolute recipe *directory*:
`/var/lib/dispatcher/recipes/<registry>/rolling/<pkg>` for canonical,
the `candidate_dir` from `candidate_submit` for a candidate. There is
no `?name=` form; a relative path or a path ending in `recipe.toml`
is refused. Take the directory from a search hit's `source_key`.

Response shapes -- read these instead of guessing keys:

```
/local/search        {query, total, offset, limit, facets: [{kind, count, capped}],
                      groups: [{kind, label, hits: [{package, version, release,
                      repo, arch, text, source_key, subpkgs, pinned}]}]}
/local/recipe-files  {dir, files: [{name, bytes, text | note}]}
```

In `recipe-files`, `name` is relative to the dir (`patches/0001-x.patch`)
and `text` is absent for a binary file or one over 256 KiB, which
carries a `note` instead. You cannot fetch those through dispatch-web;
take them from the upstream tarball or the forge, and say so when you
verify a candidate (step 6). `limit` caps at 500; page with `offset`.
A facet with `capped: true` has more hits than it counted. `kind=file`
matches path tokens, not an exact path: check `text` of each hit.
The index trails publication by minutes.

The job id of an attempt is `attempts.job_id` in the journal
(`attempt_inspect` shows it too).

Search results carry `source_key`, the canonical path of the recipe
(`/var/lib/dispatcher/recipes/<registry>/rolling/<pkg>/recipe.toml`).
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
/usr/share/dispatcher/recipe-schema.json       machine-readable schema
/usr/share/factory/etc/dispatcher/probes.toml  build probes, their order and flags
~/git/ur-project/docs/design/stateless.md      the /etc rule, with Clear patches
~/git/ur-project/docs/design/triggers.md       how presets are applied
```

Read `recipes.md` before writing your first recipe, and whenever the
formatter or lint disagrees with you. `systemd-units.md` in the same
directory is about the dispatcher's own units, not about packaging
units; the rules for that are under "Services" below.

Other distributions' packaging is mirrored locally (a snapshot, so
check the version it encodes):

```
~/distros/fedora/rpms/<name>/<name>.spec
~/distros/archlinux/<name>/trunk/PKGBUILD
~/distros/debian/<source>/debian/rules
~/distros/clearlinux/clearlinux-pkgs/<name>/<name>.spec
```

The build floor -- what every build stages before its own
`[build_deps]` -- comes from the designer tool `build_floor`, read live
from the dispatcher:

```
build_floor                    the floor your scratch builds see
build_floor repo=<stage repo>  the floor of a closure in another registry
```

Stage repos are named `Sandcastle-Base`, `Sandcastle-Common`, ...;
`repo=Common` is refused.

`restating_adds` maps each floor package to what naming it in
`[build_deps]` would add beyond the floor: `""` means nothing, so
never list it; `"dev staticdev"` means list it only if the build uses
those. `coordinates` are floor entries that stage one subpackage
(`glibc/dev`), and `probe_tools` what each winning probe adds.
`/usr/share/factory/etc/dispatcher/buildroot.toml` is only the shipped
default; the live floor can differ, so ask the tool.

## Triage: finding what is broken

`closure_list`, `proposal_list` and `block_list` return the 50 newest
matching rows by default (`limit` changes it), with `total` and
`truncated`. Narrow them with `state`, `closure` or `name`; never page
through a whole table with them. For anything finer use
`journal_query`, which runs read-only SQL over the journal. `limit`
defaults to 100 and is capped at 1000 without saying so: a result of
exactly 1000 rows means "at least 1000", so `COUNT(*)` first. Select
the columns you need, not `*`; every value prints on its own line.

The journal tables, with every column (there is no `version` or
`release` column on targets: read those from the recipe or from
`build_metrics`):

```
closures   id, name, spec_path, state, created_at, updated_at, note,
           reaped_at, registry, stage_mode, created_by
targets    id, closure_id, name, upstream, topo_rank, state,
           attempts_used, blocked_on, created_at, updated_at,
           recipe_path, origin, cause, plan_id
attempts   id, target_id, parent_id, recipe_path, mutation, run_id,
           started_at, finished_at, verdict, error_excerpt, log_path,
           budget_class, created_at, job_id, recipe_digest
blocks     id, target_id, closure_id, kind, summary, detail,
           attempts_ladder, state, created_at, resolved_at,
           resolved_by, resolution, waiting_for_target_id
proposals  id, target_id, winning_attempt_id, rationale, state,
           created_at, decided_at, decided_by, decision_note
build_metrics  closure_id, recipe_name, version, release, arch,
           check_passed, check_failed, check_skipped, check_errored,
           check_xfailed, check_status, check_extra, recorded_at
```

States: closures `active paused completed abandoned` (a promoted
closure ends `abandoned` too); targets `pending building proposed
accepted promoted blocked abandoned`; attempt `verdict` `pass
fail_configure fail_compile fail_link fail_test fail_repro
fail_classify fail_dep_missing timeout error`; proposals `pending
approved rejected withdrawn`; blocks `open resolved withdrawn`.
Attempts have no state column: an attempt with no `finished_at` is
still running. The proposal's attempt is `winning_attempt_id`.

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
  It carries every file listing too, so it is large for a big package;
  for what a build installs use `attempt_payload` (step 9).
- `attempt_log_tail id=<attempt> bytes=65536` -- the end of the build
  log, where the error usually is. Pull it in the same turn as the
  failure; do not ask whether to. Do not raise `bytes` past 65536: the
  result overflows your tool output and lands in a file. When the
  error is further up, read the full log (below).
- `source_diff` -- what changed between two upstream tarballs.

`error_excerpt` in the journal is almost always "job X ended in state
Failed" and says nothing; read the log.

### Reading build logs

`/api/v1/jobs/<job_id>/log` on dispatch-web is the whole log as
server-sent events, one `data:` line per log line, each preceded by
`id: <byte offset>`:

```
curl -s 'localhost:8081/api/v1/jobs/<job>/log?after=0&limit=400'     # the head
curl -s 'localhost:8081/api/v1/jobs/<job>/log?after=<id>&limit=400'  # page on
curl -s 'localhost:8081/api/v1/jobs/<job>/log' | grep '^data:' | grep -n 'error:'
```

Without `after` you get the last `limit` lines (default 10000). The
head holds the `probe selected:` line and the patch phase. Filter
with `grep`/`sed` before the output reaches you. It also works for a
running attempt, whose `attempt_log_tail` answers "no log_path
recorded". Logs of finished jobs are deleted after the dispatcher's
`log_retention_days` (5 by default), so read a failure's log the day
it happens. An answer of `open: No such file or directory` means the
log was reaped, not that the id is wrong.

To fix a blocked target, file the fix into the closure that holds it
(step 5 below, with `closure=<that closure>`; skip creating one and
skip pause/resume, which belong to the closure's owner). Keep the
release if that version-release only failed there.

## Making a change

1. **Create your closure** for new work (not for a fix to an existing
   blocked member; see above), paused, in the registry the package lives
   in. Always pass `registry` -- omitting it silently means the default
   registry, and the package would promote into the wrong repo:

   ```
   closure_create name=<topic>-<YYYYMMDD> registry=<registry> paused=true
   ```

   Name it for the work (`ntfs-3g-drop-merged-patches-20261105`), never
   with your account or agent name in front: the closure row already
   records `created_by`.

   To rebuild a canonical recipe unchanged (to test a fix elsewhere, or
   after a dependency changed), skip to step 7 after
   `redo name=<pkg> registry=<registry> closure=<yours>`, which files it
   at release+1.

2. **Stage the recipe** in your home directory, e.g.
   `~/recipes/<topic>/<pkg>/` -- never inside a git checkout such as
   `~/git/ur-project`. Parallel agents each get their own staging
   directory and their own packages. For an existing package, start from the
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

   Check the response. `deduped: true` means nothing happened and the
   `candidate_dir` it returns is the *old* one: fine for an unchanged
   re-file, a problem for a changed one (see the release rule).
   `reopened` / `prior_state` tell you that it landed on an existing
   target in your closure.

6. **Verify what landed**: fetch
   `/local/recipe-files?path=<candidate_dir>` from the response and
   compare it with your staging dir. Every file must match, nested
   patches especially. Compare bytes, not `jq -r` output (it adds a
   newline), and list any file that came back with a `note` instead of
   `text` as unverified rather than skipping it.

7. **Build**: `closure_resume name=<yours>`. Designer is woken
   automatically. Resume only a paused closure: on an active one the
   answer is a 409 that reads `not found or not in ["paused"]`, which
   means "already running". Builds take minutes to hours. Wait with
   one blocking loop that exits when nothing in your closure is still
   moving -- in your harness's background or watch facility if it has
   one, else as a plain shell command with a long enough timeout --
   rather than with repeated short sleeps or a poller of your own:

   ```
   until ! curl -s localhost:8081/local/candidates \
       | jq -r '.candidates[] | select(.closure=="<yours>") | .state' \
       | grep -qE '^(pending|building)$'; do sleep 120; done
   ```

   Then read the states once with `closure_status name=<yours>`. A
   target `blocked` with a `waiting_for_target_id` block is waiting on a
   sibling, not failed.

8. **On failure**: read the log (see "Reading build logs"), diagnose,
   edit the staging dir, file again at the same release. The same-name
   target reopens.

9. **Check the built payload** before you report:
   `attempt_payload id=<attempt>` gives each subpackage's file count,
   size and requires, the subpackages gained and lost against the
   canonical build, and every path under `/etc`. `subpkg=<s>` lists one
   subpackage's files and provides; `path=<regex>` (`\.pc$`,
   `^/usr/lib/systemd/`) lists matching files in all of them. A
   designer-mcp without the tool has not been redeployed; list the
   files with
   `/local/packages/<pkg>/<version>/<release>/contents?scratch=<job_id>`
   instead. Confirm every subpackage you expect is
   there and nothing landed where it should not: nothing under `/etc`,
   no daemon in `data` while its unit sits in `bin` (or the other way
   round), no symlink or executable stranded in `data`, and after a
   version bump the same subpackages as the canonical build. A bump
   that switches build system (a new `CMakeLists.txt` beats autotools)
   can silently drop `bin`, `lib` and the `.pc` and still build.

10. **On `proposed`**: run `proposal_gates closure=<closure>`; a
    proposal listed there would be refused on approve, so fix it or
    say why in the report. Report closure, target, version-release and
    the proposal id, then stop. If you want to take the work back, you may
    `proposal_decide decision=withdraw` on your own proposal; that
    abandons the target, and re-filing the same name reopens it.

    Promoted is not published. After promotion the converger rebuilds
    the package into the stage repo, and that rebuild can still fail;
    until it lands, consumers that pin the new release fail with
    `pin_unbackable` or "no candidate provides". Retry those after the
    package shows in `/local/search`, and say in your report which
    members depend on another member being published first. Once the
    maintainer promotes a closure it reads `abandoned`; file further
    work into a new closure.

### Trying a closure in an image

To boot or inspect what a closure's builds do together, compose a
stock composition over the closure (it never touches the main image
store):

```
composition_list                                   names you can compose
composition_inspect name=<name>                    its composition_toml, verbatim
closure_compose name=<closure> composition=<name> [patch=<toml>]
compose_log_tail run_id=<run>                      the compose job's error, if any
closure_images name=<closure>                      builds, with download urls
closure_image_inspect name=<closure> composition=<c> build_id=<b> packages=a,b
closure_images_gc name=<closure> composition=<c> keep=0
```

A designer-mcp without `composition_inspect` has not been redeployed
yet; read the same thing with
`curl -s localhost:8081/api/v1/compositions/<name> | jq -r .composition_toml`.

Read the stock `composition_toml` first and use it as the template for
`patch`: only `[packages.remove]` and `[packages.append]`, each with
`needed` / `excluded` arrays; a removal must appear literally in the
stock list. Without a patch the image holds only what the stock
composition names, not your closure's new packages. Composed closure
images are picked up and tested by the ur-test watcher, so gc the ones
you no longer need.

Set and composition changes do not go through designer. Report them
as a proposed diff for the maintainer to commit.

11. **Clean up** a closure you abandon (`closure_abandon reason=...`)
    so it does not linger. Leave closures with proposals alone.

Many targets at once: `target_abandon ids=[...]`, `target_retry
ids=[...]` and `redo names=[...]` take up to 500 items in one call and
answer per item (`done`, `failed`, `errors`); one refusal does not stop
the rest. Collect the ids with `journal_query` first. Do not fan out
one call per target, and on a designer-mcp that rejects `ids` (not
redeployed yet) batch the single calls in a script, not in your turns.

No tool takes an account name: the server records your token's
subject as the actor.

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
  Python code generator under the autotools, make or cmake probe needs
  `PYTHONHASHSEED = "0"` in the recipe's `[env]` (only meson, pep517
  and setuptools pin it); generated sources differing only by
  additions point at a missing build-order dependency. When the file
  list alone does not say why, compare the two sides:
  `attempt_repro id=<attempt>` lists every diverging path with both
  builds' entries, and `attempt_repro id=<attempt> path=<path>` diffs a
  text file, or for a binary gives the first differing offset, a hex
  window and the strings only one build has (a timestamp, a build
  path, a random name). For deeper tools, its `fetch` line downloads
  each side's raw bytes (`1` the first build, `2` the re-build) into a
  scratch dir for `diffoscope`, `readelf -a`, `objdump -d` or `cmp -l`;
  ask the operator to install one that is missing. The dispatcher keeps
  the bytes as long as the job's log, at most 64 MiB a file and 256 MiB
  a job; a side it did not keep says why. Do not file guesses one
  release at a time: a single passing gate run can be luck.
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
- `bin` and `lib` both get an implicit same-version edge to `data`, and
  license texts always ship in `data`. A subpackage you carve yourself
  (`qemu/guest-agent`) gets no such edge: declare it in
  `[deps.subpackage_requires]`, or its license texts and data do not
  install with it.
- A `requires` edge to a package that is not published (or does not
  exist) passes lint and the build, and only fails at promotion or on
  users' machines. Check every new `extra_requires` target in
  `/local/search` first.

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
- `pkg-repo-*` package names carry no dots (`pkg-repo-buildroot-64`,
  not `-6.4`).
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
  `post_install` runs in `[build] subdir` when one is set, not at the
  source root.
- `[build] makefile` forces the make probe even where its scan would
  have declined the tree. The make probe's check is a plain `make
  check` that ignores `[build] makefile`; give it a `[check] command`.

**Package tests**

- `[check] args` take effect only together with `[check] command`;
  on their own they are silently dropped. Neither `command` nor
  `args` expand `$build_dir`; only `cwd` does.
- The meson check runs without `--print-errorlogs`, so a failing
  suite's log says only which tests failed. Add it with a `[check]
  command` when you need the reasons.
- The build sandbox has no D-Bus session, no `/etc/services`,
  `/etc/localtime` or `/etc/machine-id`, no resolvable hostname, and
  denies inotify, `sendmmsg`, `personality` and setgid calls. A suite
  that needs those fails for the sandbox's reasons; skip those tests
  and say which, rather than disabling the suite.
- A test killed by seccomp is recorded as `failed_to_run` with 0
  passed, the same as an unparsed summary. Read the log before calling
  a suite broken.

**Services**

- Every packaged file is owned by `0:0`. A file owned by a service
  account is created at boot by a `tmpfiles.d` drop, not packaged. A
  daemon that needs its own account ships a `sysusers.d` drop; a
  setgid helper needs its group from there too.
- A package does not enable its own unit. It ships
  `/usr/lib/systemd/system-preset/<NN>-<pkg>.preset` and the preset
  trigger applies it. This works for system units only: user-unit
  presets are never applied.
- systemd ships `disable *` as the system default, so every unit with
  an `[Install]` section must be named `enable` or `disable` in the
  package's own preset; an unnamed one is off. Ship the unit and the
  preset in the same subpackage as the binary the unit runs.
- `Wants=network-online.target` delays boot for everything that waits
  on it. Use it only when the service cannot start without a network.

**Stateless /etc**

Read `docs/design/stateless.md` before touching configuration. In
short: a program reads its defaults from compiled-in values first,
then the upstream vendor directory (`/usr/lib/systemd/`,
`/usr/lib/pam.d/`, `/usr/share/dbus-1/`, ...), then
`/usr/share/defaults/etc/<path>` mirroring the `/etc` path; `/etc`
holds only what an administrator wrote. When upstream only reads
`/etc`, patch the lookup to fall back to the vendor path (Clear's
patches in `~/distros/clearlinux/` usually exist already). No tmpfiles
`C`/`L` lines into `/etc`, no `/usr/share/factory/etc`, no empty `/etc`
directories. Verify against the built payload (step 9), not the
install log.

**The formatter**

- `recipe_lint`'s `canonical` output is the section order to use. Many
  canonical recipes predate the current order (a `[rust]` section
  after `[probes]`, a `[check]` after `[env]`), so a recipe you start
  from may lint as "would reformat" before you change anything. Take
  the `canonical` text; the reorder is expected.

## Reference packaging

Other distributions have solved most packaging problems already. Read
two of them before writing or debugging a recipe, from the local
mirrors under `~/distros` first (see "Where things are") or online:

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

Find the download location yourself: the project's release page or
forge tags, and the URLs the reference specs under `~/distros` use.
Prefer a release tarball to a forge-generated archive (GitLab
personal-namespace archives answer 406; forge archives can change
checksum). `curl -sIL` checks a URL before you put it in a recipe.

For a signed release, take the project's public key from its own site
or release page and write it to `upstream-key.asc` in the recipe dir.
A keyserver copy alone is one source; cross-check it with the
project's own. Check it before filing, with `gpg` in a throwaway
home so nothing lands in `~/.gnupg`:

```
gpg --show-keys --with-fingerprint upstream-key.asc   # needs no keyring
export GNUPGHOME=$(mktemp -d)
gpg --import upstream-key.asc
gpg --verify <tarball>.sig <tarball>
```

Compare the fingerprint with the one the project publishes, and put
it in the report. The fetch step verifies the signature again at
build time. When the project publishes no key, say so in the report.

Sources the farm already fetched are cached on the LAN; prefer them to
a slow upstream when you need a tarball locally:
`http://ur-build.lan/Sandcastle/<Base|Common|...>/sources/<aa>/<bb>/<sha256>`,
where `aa` and `bb` are the first two byte pairs of the recipe's
source `sha256`.

## Rust packages

A package named `rust-*`, or a recipe with a `[rust]` section, is part
of a lock closure: every crate links its dependencies by exact rustc
`-C metadata` hash, so rebuilding one rehashes its consumers.
`rust_plan` is the only thing that computes that closure; never bump a
`rust-*` crate by hand. You plan, file, build, verify and report;
promotion stays the maintainer's, as everywhere else.

**Which tool.** The tarball version changes, a toolchain re-cut, a
feature change, anything touching a `rust-*` package: `rust_plan`.
Only recipe text changes (a `[build]` knob, `post_install`,
`[classify]`, `extra_requires`, a patch): `candidate_submit`. Rebuild
unchanged: `redo`.

**Arguments.** Use the fetch form: `app_url` + `app_sha256` (the tool
fetches, checks and unpacks on your side), `app_subdir` for the
workspace member to plan as the root, `app_lock` to pin a complete
Cargo.lock, `app_version` when `[workspace.package] version` is a
placeholder (or the whole hub classifies as a downgrade),
`app_homepage`, and always `registry`. `origin=operator`,
`cause="<pkg> <version> release"`. Schema gaps:

- There is no `roots` argument: one call per binary root, all into the
  same closure.
- A virtual workspace fails "no root package (a virtual workspace is
  not supported in v0)" without `app_subdir`, even with one member.
- Dry run is the default; `apply=true` writes. Dry-run, read `counts`,
  then apply. A single-root release should dry-run as the roots only:
  any third-party crate in `changes` is lock drift (below).
- `expect_digest` refuses with "the registry moved since the dry run",
  but the digest also covers the closure's own candidates, so in a
  multi-root wave it moves after the first apply. Take the digest per
  root right before that root's apply.
- `git+` dependencies and path dependencies outside the workspace are
  hard errors. Report and stop; do not vendor around it.
- When the listed tool schema and the server disagree, the server
  wins: `designer-mcp serve` answers `tools/list` on stdin.

**Keep the output out of context.** `changes` runs to hundreds of
entries per root. Call the tool from a small script that writes the
full JSON to your scratch dir and prints only `counts` by class, the
digest, and the first names of each interesting class. Leave
`show_unchanged` off. `brief=true` makes each change one line
(`rust-foo 1.2.3-2 version-up from 1.2.2-1`), which is easy to grep
and a quarter of the size; it still runs to hundreds of lines, so keep
it in the file.

**The wave.**

1. Do not pre-create the closure. The first `apply=true` creates it
   paused and in stage mode, which you cannot set yourself. Check:
   `SELECT name, state, stage_mode FROM closures WHERE name='<c>'`.
2. Plan every lock that shares the registry into that one closure,
   largest lock first, so a shared crate is filed once. Every root of
   a multi-root workspace goes in the same closure: a plan of one root
   can never promote, because the shared crates' rustlib-abi gate
   refuses while the other roots link the old hashes.
3. **Keep the closure paused until every root has filed.** Each apply
   creates all root targets at once and files candidates root by root;
   resumed early, designer dep-expands the roots that have no
   candidate yet from the canonical tree, builds them at the old
   version, and every later apply refuses ("already built the release
   this plan computes"). That closure cannot be recovered:
   `closure_abandon force=true` and start under a new name. Check the
   closure is still paused before and after every apply.
4. Before resuming, capture and diff (next section), check the member
   count, and read every candidate's version, release and `[[source]]`
   url from `/local/recipe-toml?path=<recipe_path>`.
5. Run the stranded-consumer sweep (below), then `closure_resume`.
6. Stage mode holds gate-passing members at `accepted` until the
   maintainer flushes: all or none. `proposal_gates` goes quiet once
   every member is accepted; run `rustlib_drift name=<closure>` then,
   before you report the wave ready. `stale` and `absent` rows refuse
   the flush; a `wrong-line` row still resolves, but to the wrong
   package, and needs a rebuild.

`plan_id` is stamped per target from the plan digest, and the last
plan to file a target owns it. The promotion gate forgives a stranded
consumer only when it is accepted/promoted or shares the plan_id, so a
closure with N roots has N plan_ids and an accept *order*: largest
plan first. A recipe filed by hand with `candidate_submit` has no
plan_id and is decided alone -- except that `candidate_submit` onto a
target the plan already filed reopens it and keeps its plan_id, which
is how you repair a planner-rendered recipe without breaking the
group.

A dependent wave waits for the previous one to be *published*, not
promoted: pins advance on publish.

**Planner bugs to work around.**

- **Check what it kept.** A crate the registry already carries is
  filed as its canonical recipe dir with only the planned keys edited
  (version, release, source url and sha256, `[build_deps]`,
  `[rust]` features/dep_externs/crate_type, `[probes] preferred`,
  `[build] subdir`); comments, `summary`, other sections and sidecar
  files stay. After applying, diff each candidate's `recipe-toml`
  against canonical: for a version-up it differs only in version,
  release, url and sha256 (plus features and edges the lock changed).
  One expected addition: a crate built from the app tarball states its
  `crate_type`, so ca-trust, live-init and live-install gain
  `crate_type = "bin"` on their next bump. The probe already picks bin
  for them; say so in the report so it does not read as a defect.
  A candidate much shorter than canonical, with its comments gone,
  comes from a designer-api that has not been redeployed: save the
  canonical recipes before applying, splice the lost text back and
  `candidate_submit` it into the same closure.
- **A `new-line` named `-0_0` is a red flag.** Everything built from
  the app tarball keeps its registry name, the library half of a
  single-crate root included. A `rust-<x>-0_0` new-line for such a
  crate is the same not-redeployed designer: hand-file the canonical
  `rust-<x>` with only version and source advanced and
  `target_abandon` the forked target. Any other `new-line` on a root
  still means a name the registry never held, which carries nothing.
- **Lock drift.** A tool's Cargo.lock often floats ahead of the
  registry; filing it rehashes that crate for every consumer outside
  the closure and the gate refuses. Pin down with `cargo update -p
  <crate> --precise <ver>` in a scratch copy (never hand-edit version
  lines; cargo then refuses the lock) and pass the result as
  `app_lock`. A registry `rust-<crate>` recipe's source `sha256` is the
  lock checksum.
- **`superseded`** means the lock is behind the registry; the plan
  links the registry rlib and files nothing. Harmless for a purely
  transitive crate in a one-root plan. With several locks, or a crate
  the root names directly, it skips the feature check and features
  only that lock needs are dropped.
- **Unaligned locks.** Within a closure a later plan does not replace a
  lower version, and features merge only at equal versions. Before a
  multi-lock apply, pin every lock to one version per crate line.
  Afterwards check features per (crate, semver line), and look for a
  crate filed both as `rust-x` and `rust-x-M_m`.
- **Target-cfg features leak.** The planner seeds `[rust] features`
  from unfiltered metadata, so a `cfg(target_arch = "wasm32")` or
  `cfg(not(target_os = "linux"))` dependency's features land in the
  recipe (rav1e gained `wasm` and broke every cdylib above it). Grep
  the dry run for `wasm` before applying; `cargo tree -p <member> -e
  features` is ground truth.
- **Dev-deps** are left out, and the check phase does not build
  `tests/*.rs`; run a release's own test suite locally and say so.

**Stranded-consumer sweep.** A wave buildroot resolves each name to one
N-V-R and the candidate outranks the published build, so a package
*outside* the wave that names a wave member in its `[build_deps]`
(needed or host_only) cannot build against the new hashes until it is
rebuilt too. Find those by name, then iterate to a fixed point over
the ones you found. Key the sweep by (crate, hash) pairs, never by
capability: two semver lines share one capability (`rust-toml` and
`rust-toml-1_1` both provide `rustlib:toml`), and a capability-keyed
sweep over-reported 36 for 1 and 159 for 29. Members the wave's own
dependency walk reaches join now at release+1; report the rest as
the promotion horizon instead of growing the wave into it.
