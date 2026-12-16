# Recipe workflow how-to (manual and automated)

A runbook for the everyday packaging tasks involved in making, testing,
reviewing, and operating recipes. It is procedure, not contract. The
authoritative shape of `recipe.toml`, the build phases, the security
gates, and the promotion rules live in the design docs linked at the
bottom; when this runbook and a design doc disagree, the design doc wins
and this file gets corrected.

This document has two independent operating modes:

- **Manual mode** uses a text editor, `designer`, and `dispatch-cli`.
  It does not require an AI system, MCP, or an agent session.
- **Designer mode** uses the designer service and its MCP front door to
  stage candidates and run closures. It is convenient for large batches,
  but it is not required for one recipe or for understanding the build.

The commands below assume a deployed build host with the dispatcher
services, a usable dispatcher token, and the paths from
[`design/deployment-layout.md`](design/deployment-layout.md). Run
`designer --help` and `dispatch-cli --help` on the host for the installed
binary's exact options.

## Two rules that never bend

1. **Never edit the canonical recipe tree.**
   `<registry-root>/recipes/<name>/` is off-limits. You never `cp`,
   `sed -i`, `mv`, or `Write` into it.
   Every recipe change is made to a *candidate* under
   `<data-dir>/candidates/<name>/<ulid>/`, which the designer tools
   create for you. A deployment hook actively blocks writes into the
   canonical tree; that block is a feature, not an obstacle to route
   around.
2. **Promotion is a human gate.** Moving a candidate into the canonical
   tree (`proposal_decide` approve) is a Curator-role action on the
   dispatch-web path. It is deliberately *not* exposed over MCP, and you
   never perform it -- not by tool, not by hand-copying files. Your job
   ends at "candidate built, proposed, lint-clean, license-scanned".
   A human reviews and promotes. See
   [components/designer.md](components/designer.md) "Autonomy tiers".

If a task seems to require breaking either rule, stop and ask the
maintainer.

## Manual mode: one recipe from start to scratch build

This is the smallest complete workflow. It creates a recipe outside the
canonical registry, checks its format and sidecars, submits it as a
scratch build, and inspects the result. A scratch build publishes only to
the job's scratch stage repo; it never promotes or changes the registry.

### 1. Create a working directory

Keep the working copy outside both the canonical registry and the
designer data directory. The dispatcher must be able to read the path
when it receives a scratch-build request.

```sh
mkdir -p /srv/recipe-work/hello/patches
cd /srv/recipe-work/hello
```

The minimum layout is:

```text
hello/
`-- recipe.toml
```

Add `patches/`, `overrides.lua`, and `upstream-key.asc` only when the
recipe needs them. Never edit
`<registry-root>/recipes/<name>/` for an unreviewed change.

### 2. Write `recipe.toml`

Use the strict section order from [`design/recipes.md`](design/recipes.md):
`[recipe]`, all `[[source]]` blocks, all `[[patch]]` blocks, then the
stable build tables. This is a complete small example:

```toml
[recipe]
name = "hello"
version = "2.12.3"
release = 1
description = "GNU Hello greeting program"
homepage = "https://www.gnu.org/software/hello/"
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://ftp.gnu.org/gnu/hello/hello-2.12.3.tar.gz"
sha256 = "0d5f60154382fee10b114a1c34e785d8b1f492073ae2d3a6f7b147687b366aa0"

[build_deps]
needed = [
    "filesystem",
    "gcc",
    "make",
]
```

The source hash is part of the trust boundary, not a formatting detail.
Obtain it from the upstream release material or an independently checked
release signature. Do not use a placeholder, a guessed hash, or a mutable
URL. `license_hint` must be a real SPDX expression; use
`LicenseRef-<id>` only when SPDX has no identifier for the license.

Use `[build_deps].needed` for dependencies whose build products or
runtime relationship should be visible to the package graph. Use
`host_only` for tools needed only while building and not as a produced
runtime requirement. Prefer the detected dependency graph over
`[deps].extra_requires`; add explicit runtime edges only when the
autodep pass cannot see them.

### 3. Add patches mechanically

Do not hand-count unified-diff hunk headers. Copy the pristine upstream
file to a temporary directory, edit the copy, and generate the patch:

```sh
diff -u \
    /srv/upstream/hello-2.12.3/src/file.c \
    /srv/work/hello-2.12.3/src/file.c \
    > patches/0001-portability.patch
```

Then declare it in apply order:

```toml
[[patch]]
file = "0001-portability.patch"
stage = "pre-probe"
```

The default `strip = 1` and `stage = "build"` should be omitted unless
the recipe needs another value. A patch failure is a hard build failure.

### 4. Format and lint before submitting

Run the formatter once, then use the read-only lint command as the gate:

```sh
designer fmt /srv/recipe-work/hello
designer lint /srv/recipe-work/hello
```

`designer fmt` canonicalizes section/key order and spacing and runs
semantic checks. `designer lint` writes nothing and exits non-zero on
format drift or lint errors. Fix every error before building. Warnings
are not promotion blockers by themselves, but should be understood:
common warnings include a missing homepage, version/url drift, an orphan
patch, a placeholder hash, invalid SPDX syntax, or a dependency that
restates the build floor.

To check a single file without changing it:

```sh
designer lint /srv/recipe-work/hello/recipe.toml
```

### 5. Submit a scratch build

Use `--recipe-path` for a recipe that is not in a registry:

```sh
dispatch-cli submit \
    --recipe-path /srv/recipe-work/hello \
    --stage-repo scratch
```

The command returns a job or run identifier. The scratch result is stored
under the dispatcher scratch-repo area and is never a release artifact.
The path must be readable by the dispatcher service; a path visible only
inside your shell or home directory will fail at submission or fetch time.

Inspect the job:

```sh
dispatch-cli jobs --state running
dispatch-cli job JOB_ID
dispatch-cli log JOB_ID
dispatch-cli log JOB_ID --follow
dispatch-cli events JOB_ID
```

A successful job is not the same as promotion. Confirm that the log
contains the source verification, sandbox build, reproducibility pass,
classification, package manifest, and signing results. On failure, fix
the recipe in the working directory, increment `[recipe].release` when
the same version is being re-filed, lint again, and submit a new scratch
job.

### 6. Rebuild an existing registry recipe

For a recipe already in a registry, ask the dispatcher to rebuild the
registry copy instead of submitting a path:

```sh
dispatch-cli rebuild \
    --registry dev \
    --recipe hello
```

This is an operator dispatch, not an edit operation. Edit a candidate
copy, test it with `--recipe-path`, and use the review/promotion workflow
before changing the canonical recipe.

## Manual mode: operate a closure without AI

A closure is the durable unit for a related set of recipe builds. The
manual CLI can create and operate one; no MCP client or model is involved.

### 1. Create it paused

Create the closure before adding targets so the runner cannot claim a
partially staged set:

```sh
designer create hello-fix --registry dev --note "Test hello recipe"
```

The closure starts paused. If the command reports that the name already
exists, choose a new name or abandon and reap the old terminal closure.

### 2. Add a candidate recipe

Add a recipe directory from outside the designer data directory:

```sh
designer add-seed hello-fix hello \
    --recipe-path /srv/recipe-work/hello
```

For a package with no hand-written recipe yet, `--from-url` can fetch
and verify a source and create a stub. It still requires a real license
hint:

```sh
designer add-seed hello-fix hello \
    --from-url https://ftp.gnu.org/gnu/hello/hello-2.12.3.tar.gz \
    --sha256 0d5f60154382fee10b114a1c34e785d8b1f492073ae2d3a6f7b147687b366aa0 \
    --license GPL-3.0-or-later \
    --version 2.12.3 \
    --description "GNU Hello greeting program"
```

Use `--recipe-path` for a real recipe with patches and build controls.
Use `--from-url` for a verified starting stub that you will inspect and
complete before relying on it.

### 3. Lint, then resume the closure

Lint the candidate path before making the closure active:

```sh
designer lint /srv/recipe-work/hello
designer resume hello-fix
designer run --once
```

`designer run --once` drains one design-loop step. Repeat it while the
closure has pending work:

```sh
designer run --once
designer dashboard
```

For a resident operator process, use:

```sh
designer run --watch --poll 10
```

Stop it with `Ctrl-C` or `SIGTERM`. The runner dispatches builds and
records failures, blocks, and proposals; it never approves or promotes
anything.

### 4. Inspect and recover

Use the dashboard and the dispatch CLI together:

```sh
designer dashboard
dispatch-cli jobs
dispatch-cli job JOB_ID
dispatch-cli log JOB_ID --follow
```

If a target needs more time, leave the closure active. To prevent new
work while editing or investigating:

```sh
designer pause hello-fix
```

After correcting the candidate through the service's review surface,
resume it:

```sh
designer resume hello-fix
designer run --once
```

Do not delete candidate directories or journal rows by hand. When a
closure is terminal and its history is no longer needed on disk, reclaim
only its iteration artifacts:

```sh
designer reap hello-fix --dry-run
designer reap hello-fix
```

`reap` keeps the journal history. It refuses active closures and closures
with running targets.

## Manual review and promotion

Promotion is intentionally a human decision. A passing build creates a
proposal; it does not make the candidate canonical. Review:

1. the candidate `recipe.toml`, patches, source hashes, license hint, and
   build dependencies;
2. the complete build log, including reproducibility and security gates;
3. license, malware, and upstream-signature scan status;
4. the package split, runtime dependencies, and any warnings;
5. the proposed version and release against the current registry.

Approve or reject the proposal in the dispatch-web designer review
surface using a curator-authorized account. There is no safe manual
shortcut that copies a candidate into
`<registry-root>/recipes/<name>/`: hand-copying bypasses the promotion
gate, audit record, registry commit policy, and signature handling.

After approval, verify the registry and stage-repo state with:

```sh
dispatch-cli registries
dispatch-cli layout show
dispatch-cli converge --registry dev
```

`converge` dispatches recipes that are buildable from the current
registry and stage repos; it does not replace review.

## The three MCP servers, and what each is for

- **`designer-mcp`** -- the recipe lifecycle. Clone/stage candidates
  (`redo`, `candidate_submit`, `seed_attach_upstream`), manage build
  campaigns (`closure_create`/`closure_pause`/`closure_resume`/`closure_status`), inspect
  state (`target_inspect`, `attempt_inspect`, `attempt_log_tail`,
  `proposal_list`, `block_list`), nudge work (`target_retry`,
  `attempt_replay`), and lint (`recipe_lint`). It is read-mostly plus a
  decide/control surface; it never edits recipe *files* for you beyond
  the clone -- you edit the candidate dir yourself.
- **`license-mcp`** -- per-file SPDX verdicts over submitted bytes. You
  rarely call it directly: the runner's pre-build gate and
  `designer license-gaps --scan` are the daemon paths that write
  `license_scans` rows. The old agent-callable `license_attach` is
  **retired** -- an agent cannot fabricate or attach a license verdict.
  You *supply* a license (a real SPDX `license_hint` sourced from the
  upstream COPYING/LICENSE) and *query* scan status afterward via
  `journal_query`; you never decide the verdict a reviewer relies on.
- **`upstream-resolver-mcp`** -- turns "package + version" into a
  verified tarball URL plus its integrity material. `suggest_urls` ->
  `probe_url` -> (`sig_inspect` -> `key_lookup`) -> hand the URL + sha256
  (+ pubkey) to `seed_attach_upstream`. It never downloads tarball
  bodies; it HEADs and reads sidecars.

## Before you touch a tool: consult ~/distros

`~/distros/` holds reference checkouts of other distributions. Read them
to settle real packaging decisions before guessing:

- **fedora** -- `~/distros/fedora/rpms/<pkg>/<pkg>.spec` (License:,
  BuildRequires:, %files splits, patches).
- **archlinux** -- `~/distros/archlinux/<pkg>/trunk/PKGBUILD` (depends,
  makedepends, configure flags, license array).
- **debian** -- `~/distros/debian/<pkg>/debian/` (`control`, `rules`,
  `copyright` for SPDX, `patches/`).
- **clearlinux** -- `~/distros/clearlinux/packages/` (build flags and
  splits, the autospec lineage).

Use them to decide: the SPDX `license_hint`, which configure flags map
to our `[probe_args]`, what subpackages a project naturally splits into,
and whether a patch is upstream-standard. When you resolve an issue,
**cite the parity** you found ("fedora's zlib.spec uses
`--without-foo`, matched here") in the proposal note or commit message.
These are read-only references; do not copy spec macros wholesale.

## The campaign workflow

The unit of batch work is a **closure** -- a named build campaign. The
canonical sequence is five steps in order: **create-paused, seed, edit,
lint, resume.**

### 1. Create the closure already paused

`closure_create(name, note)` allocates the named campaign container.
`paused: true` is the default, so the plain call gives you exactly what
you want: a container the runner ignores until you `closure_resume` it.
It files **no** targets -- it only allocates the container -- and refuses
if the name is already taken (use a fresh name or `closure_abandon` the
old one first).

This step is not optional. `redo`/`candidate_submit` **will not
auto-create** a missing closure -- they error and point you back here. So
the old failure mode (file a recipe into a not-yet-existent name, get an
*active* closure the runner grabs mid-stage) is gone: create the closure
paused first, every time. Then seed every target against that existing
name, and `closure_resume` exactly once when the whole set is staged and
lint-clean. Confirm state any time with `closure_status(name)`.

Only pass `paused: false` for the rare case where you genuinely want the
runner building as targets land (no staging window). The default is the
right choice for batch work.

### 2. Seed targets -- pick the right door

- **`redo(name, registry, closure, [description, homepage, summary])`**
  -- the quick release bump *without copying anything by hand*. It
  clones the canonical recipe into a fresh candidate, bumps
  `[recipe].release` by +1, and files it into the closure. The +1 is
  what forces a rebuild (convergence no-ops an already-built N-V-R), so
  this is the one-call way to "rebuild package X with a small change".
  Pass `no_release_bump: true` only when you explicitly do not want the
  bump. The optional `description`/`homepage`/`summary` overwrite that
  candidate's metadata in the same call -- use them to fix end-user text
  (functionality only; never provenance, GPG/sha notes, or dep
  rationale).
- **`candidate_submit(closure, name, recipe_path)`** -- file a recipe
  dir you produced elsewhere, cloned verbatim with **no** release bump
  (the producer already stamped version+release). This is the
  version-bump handoff shape. `recipe_path` is read on **your** side by
  designer-mcp and sent as content, so a dir in your home directory
  works; designer-api never opens the path itself (it could not -- see
  the sandbox note in `docs/components/designer.md`). Re-filing the
  same package needs a distinct version+release: submit dedups on
  `(name, version, release)` and silently returns the existing target
  otherwise, so bump `[recipe].release` when you re-file a fix for a
  candidate that already failed.
- **`seed_attach_upstream(target_id, upstream_url, license_hint, ...)`**
  -- for a target that has no recipe yet (an open `upstream_url_missing`
  block): fetch + verify the tarball, write a stub candidate, and return
  the target to building. `license_hint` is required and must be a real
  SPDX expression from upstream's COPYING/LICENSE -- there is no UNKNOWN
  placeholder.

`build_deps.needed` entries that are not closure members resolve
against the published repos; designer never adds them to the closure.
If a dep is not published yet, file it in the same closure yourself.

### 3. Edit the candidate (this is the editable surface)

The clone lives at `<data-dir>/candidates/<name>/<ulid>/` and is
**not** guarded -- edit `recipe.toml`, `patches/`, and any in-tree
`source/` there with normal Edit/Write. Find the exact path from
`target_inspect` (the attempt's `recipe_path`).

`recipe.toml` edits respect the canonical format and section order
([design/recipes.md](design/recipes.md) R1-R4, F1-F7). Do not align `=`
into columns or reorder `[recipe]`; the formatter reverts it and lint
gates the drift. Keep `description`/`summary` as end-user text.

### 4. Patches: make proper unidiffs by editing a copy

This is the step agents get wrong most often. **You cannot reliably
count lines, and you must not pretend to.** A unified diff's `@@ -a,b
+c,d @@` hunk header encodes line counts; if you hand-edit a hunk body
and fudge the header, `patch` may misapply or corrupt the tree.

The reliable procedure:

1. Unpack or copy the pristine upstream file(s) somewhere outside the
   recipe tree (e.g. `/tmp/work/`). Never edit inside
   `<registry-root>/recipes/`.
2. Make your change to that working copy with a normal editor.
3. Generate the diff mechanically: `diff -u original modified` (or
   `git diff --no-index original modified`). The tool computes correct
   `@@` counts and paths -- you never write them by hand.
4. Fix the header paths to the `a/` `b/` convention the recipe expects,
   set the `strip` count to match, and drop the resulting `.patch` into
   the candidate's `patches/`, wired into a `[[patch]]` block.

Two edits *are* safe to make in place because they do not change hunk
line counts: changing **preamble** text (anything above the first
`--- `/`+++ ` pair -- Subject, From, rationale), and a pure word-swap
**within** a hunk body that leaves the line count identical. Anything
that adds or removes lines inside a hunk: regenerate the diff, do not
recount. GNU `patch` is run leniently
([components/autobuilder-patch.md](components/autobuilder-patch.md)) but
that is not licence to guess at counts.

Patch hygiene reminders: author identity is
`Auke Kok <sofar@foo-projects.org>`; the distribution's own name must
never appear in a patch filename or embedded build config -- neither
the retired codename "urlinux" nor "Ur Project"/"ur". The one exception
is the `Origin:` and `UR-TODO:` header tokens, which are specified in
[design/distribution-principles.md](design/distribution-principles.md);
ASCII only.

### 5. Lint every candidate

Run `recipe_lint(path: "<candidate-dir>")` (mirrors `designer lint`).
Passing a **directory** runs the full pass: format (F1-F7) plus the
semantic + cross-file checks -- missing/orphan patch blobs,
version/url drift, TODO placeholders, `upstream-key.asc` hygiene, missing homepage/description, and
description-content provenance, and `[build_deps]` entries that restate
the build floor (`deps-restates-floor`). **Errors gate** (a lint error blocks
promotion outright); warnings advise; infos note. Drive every candidate
to `lint_clean` before you resume the closure. Passing inline `text`
gives format-only feedback -- always lint the dir so the cross-file
checks run.

### 6. License scans are the daemon's job, not yours

You do not attach licenses. When the runner picks a target up with no
matching `license_scans` row, it fetches the sources itself, scans them
through license-mcp, and records the verdict keyed by the sha-set it
computed -- the chain of custody never includes you. A clean scan is
`auto`; an ambiguous one is `needs_review` (a curator resolves the
aggregate; promotion refuses until then). Your responsibilities are
upstream of that: supply an honest `license_hint`, and for in-tree
`path =` sources, remember that editing the payload (adding an
`SPDX-License-Identifier:` header or a `COPYING`) rotates the digest and
makes the prior scan go stale -- `designer license-gaps --scan` picks up
the fresh payload. Query status with `journal_query`; never invent it.

### 7. Resume the closure

Once every candidate is edited and lint-clean, `closure_resume(name)`.
The runner now builds them. Watch with `closure_status(name)` and
`target_inspect`/`attempt_log_tail` for failures. Re-run any target you
need to rebuild against a further edit with `target_retry` (the release
bump already dedup-defeats the prior build).

### 8. Then stop -- the human reviews

Built targets land in `proposed` with a proposal row. That is the end of
your lane. Do **not** approve, promote, or hand-copy. Report what built,
what blocked, and the parity/citations behind your changes, and leave the
promotion decision to the maintainer.

## Making a brand-new package from scratch

1. **Find the source.** `upstream-resolver-mcp.suggest_urls(name,
   version, [ecosystem, repo])` gives candidate URLs and how each mirror
   ships integrity material. `probe_url(url)` HEADs a candidate to weed
   out 404s and discover its `.sha256`/`SHA256SUMS`/`.sig`.
2. **Pin trust.** If there is a detached signature, `sig_inspect` reads
   the issuer key id; `key_lookup(fingerprint, persist: true)` resolves
   the armored pubkey. Sanity-check the fingerprint against an
   independent source before trusting it.
3. **Decide the license** from upstream's COPYING/LICENSE, cross-checked
   against the distro references in `~/distros/`. Express it as a valid
   SPDX string; for a license SPDX cannot name use the
   `LicenseRef-<id>` escape hatch.
4. **Attach** via `seed_attach_upstream` (against an open
   `upstream_url_missing` block) or scaffold a candidate and
   `candidate_submit` it into your closure.
5. From there it is the campaign workflow above: edit, lint, build,
   leave for review.

## Tool quick reference

| Need | Tool | Server |
|---|---|---|
| Create a campaign container, paused, before seeding | `closure_create` (`paused: true`) | designer-mcp |
| Rebuild a recipe with a small change | `redo` (+1 release, clones for you) | designer-mcp |
| File an externally-produced recipe | `candidate_submit` | designer-mcp |
| Attach a tarball to a recipe-less target | `seed_attach_upstream` | designer-mcp |
| Pause/resume a campaign | `closure_pause` / `closure_resume` | designer-mcp |
| Campaign + block overview | `closure_status` | designer-mcp |
| Inspect a target / attempt / log | `target_inspect` / `attempt_inspect` / `attempt_log_tail` | designer-mcp |
| Re-run a target after editing its candidate | `target_retry` | designer-mcp |
| Lint a candidate (gate before resume) | `recipe_lint` (path = dir) | designer-mcp |
| Check a build dep against the build floor | `build_floor` | designer-mcp |
| Query license/scan/journal state | `journal_query` | designer-mcp |
| Find + verify an upstream tarball URL | `suggest_urls` / `probe_url` | upstream-resolver-mcp |
| Resolve a signing key | `sig_inspect` / `key_lookup` | upstream-resolver-mcp |

You will not find a recipe-editing tool on any of these surfaces. Recipe
*content* is edited by you, in the candidate directory, with ordinary
file edits. The MCP surfaces clone, lint, schedule, inspect, and gate --
they never write recipe bytes on your behalf beyond the initial clone.

## References (authoritative)

- **Recipe format and the registry model:** [design/recipes.md](design/recipes.md)
- **Designer architecture, autonomy tiers, closures, the license gate:** [components/designer.md](components/designer.md)
- **Patch apply semantics (why line counts matter):** [components/autobuilder-patch.md](components/autobuilder-patch.md)
- **License detection and the SPDX policy:** [components/license-mcp.md](components/license-mcp.md) and [components/autobuilder-license.md](components/autobuilder-license.md)
- **Upstream URL/key resolution:** [components/upstream-resolver.md](components/upstream-resolver.md)
- **Build-flag policy that recipe overrides layer onto:** [design/probe-config.md](design/probe-config.md) and [design/toolchain-flags.md](design/toolchain-flags.md)
- **Status protocol:** [design/status.md](design/status.md)
- **Workspace conventions:** [../CLAUDE.md](../CLAUDE.md)
