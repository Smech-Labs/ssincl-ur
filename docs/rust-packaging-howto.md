# Rust packaging how-to (for agents and the maintainer)

A runbook for every lifecycle action on a Rust package: planning a new
tool, bumping one, fixing a single crate recipe, landing a set, and
recovering when a gate refuses. It is procedure, not contract. The model
lives in [`design/rust-packaging.md`](design/rust-packaging.md) and
[`design/rustlib-capability.md`](design/rustlib-capability.md); when this
file and a design doc disagree, the design doc wins and this file gets
corrected.

Read [`recipe-workflow-howto.md`](recipe-workflow-howto.md) first. Every
rule there still applies -- never edit the canonical tree, promotion is a
human gate, patches are made by diffing. This file adds what is different
about Rust.

## The one idea everything follows from

**The unit of change is the lock closure, not the recipe.**

Every crate is compiled once to a `.rlib` and linked by exact rustc
metadata hash. That hash is the ABI token, and a `rustlib:` require is an
*exact match* -- there is no compatible fallback the way a lingering
`.so.N` gives one. So the moment a crate is rebuilt to a new hash, every
consumer of the old hash has no provider at all.

Three consequences you will meet constantly:

1. **Interior `rust-*` crates are never bumped on their own.** Their
   version is whatever a consumer root's `Cargo.lock` resolves. The
   upstream-watcher marks them rust-managed and never polls them. You do
   not "update rust-serde"; you advance a root's lock and re-plan.
2. **A plan lands all-or-none.** `rust_plan` stamps every target it files
   with a `plan_id`, and the flush holds the whole set until every member
   is decided.
3. **Promoting a rehashed crate whose consumers still link the old hash
   is refused.** That refusal is correct. See
   [Recovering from a refused promotion](#recovering-from-a-refused-promotion).

## Action: plan a Rust tool (crates.io root)

For an upstream tool published as a crate or a source tarball -- cbindgen,
ripgrep, a CLI we ship.

1. **Get the source on disk and pin it.** Fetch the release tarball,
   verify, unpack it somewhere outside `/data`:

   ```
   cd <scratch> && curl -sSLO <url> && sha256sum <tarball>
   tar xzf <tarball>
   ```

   Keep the URL and sha256 -- they become `app_url` / `app_sha256`. Use
   `upstream-resolver-mcp` (`suggest_urls` -> `probe_url`) if you do not
   already know the canonical URL.

2. **Dry-run the plan.** `rust_plan` is dry-run by default: it writes
   nothing and creates no closure.

   ```
   rust_plan
     app_url     = <url>                          # designer-api fetches and
     app_sha256  = <sha>                          # verifies this itself
     closure     = <tool>-<version>-common
     registry    = common
   ```

   There are two ways to give it the source. **Prefer the fetch form above:**
   designer-api downloads `app_url`, refuses it unless the bytes hash to
   `app_sha256`, unpacks it into its own staging area, plans, and deletes the
   tree when the call returns. Nothing needs root, and the plan is derived
   from the same bytes the generated `[[source]]` records a hash for.
   `app_url` must be `http://` or `https://`.

   The other way is `app_dir`, a tree already unpacked on the server. It is
   resolved inside designer-api's own hardened unit and fenced to the
   deployment data root: a path outside it is refused, and `/home` and `/tmp`
   do not exist for the service. The data root is `0750 dispatch:dispatch`,
   so that form belongs to a producer running as `dispatch` --
   upstream-watcher, which stages the tree itself. An operator or an agent
   cannot write such a path and should use the fetch form.

3. **Read the `changes` list.** This is the whole point -- see
   [Reading the plan diff](#reading-the-plan-diff). Do not skip to apply
   because the list is long; scan the *classes*, which are few.

4. **Apply, quoting the digest.**

   ```
   rust_plan ... apply = true  expect_digest = <digest from step 2>
   ```

   `expect_digest` refuses the apply if the registry moved between your
   read and your write. Always pass it.

   The closure is created **paused and in stage mode**. Nothing builds and
   nothing can reach canonical until you say so.

   Re-planning into a closure that already holds a hand-fixed candidate
   (a patch, `[env]`, `post_install` refiled on top of the plan) keeps it:
   same version, same source and at least the plan's release means the
   plan's deps and features are unioned into that candidate rather than a
   fresh render replacing it. The response lists those under `carried`.

5. **Resume and let it build.** `closure_resume`. It builds
   dependencies-first by topo rank.

6. **Then stop.** Report status. Promotion is the maintainer's.

## Action: plan an Ur Project workspace tool

For our own tools -- `pkg` (from `pkg-cli`), `boot-manager`. These are
workspace hubs: one member plus dozens of sibling path crates.

Same as above with four differences:

- **`app_subdir` names the MEMBER**, not the workspace root. That is how you
  choose which member to plan: it is relative to the single top-level
  directory the tarball unpacks to, and fenced against it. (On the `app_dir`
  form, point the path at the member instead.) `plan_app` reads `Cargo.lock`
  from the workspace root itself, which is also where `app_lock` is written.
- **`app_url` / `app_sha256` are the Ur Project release tarball**, and every
  internal crate shares it. Each recipe selects its crate with
  `[build] subdir`.
- **Pass `app_homepage`.** Workspace members declare no homepage (nothing
  publishes them), so without it the recipes carry none.
- **Pass `app_version`, always.** `[workspace.package] version` is the
  permanent placeholder `0.0.0` -- version-stamp bakes the real version
  from the git tag at build time, so no manifest anywhere ever carries it.
  Without the stamp every internal crate and the root classify as
  `downgrade` against the last release (49 of them for 0.0.10) and the
  plan is unreadable.

```
rust_plan
  app_url       = http://ur-build.lan/dist/ur-project-<version>.tar.gz
  app_sha256    = <sha>
  app_subdir    = pkg-cli
  closure       = pkg-<version>-common
  registry      = common
  app_homepage  = https://ur.foo-projects.org/
  app_version   = <version>
```

Plan from the **release tarball**, not the live working tree -- the tree's
dep set drifts ahead of the release. This does *not* fix the
version: `git archive`'s `export-subst` rewrites only
`version-stamp/src/version.txt`, so the tarball's `Cargo.toml` says
`0.0.0` exactly like the tree's. `app_version` is what fixes it.

The tarball's own `Cargo.lock` can sit ahead of the registry on a few
third-party crates, since cargo regenerates it at release time. Pass the
corrected lock as `app_lock` rather than editing a staged tree, so the pin is
a request argument on the record.

A lib+bin root splits into two packages: the binary under its `[[bin]]`
target name (`pkg-cli` ships `pkg`) plus `rust-<crate>` for the library
half.

## Action: bump a Rust tool to a new version

Exactly the "plan a tool" flow again, into a **new closure**, with the new
tarball. There is no separate bump path.

The re-plan is what advances the interior crates: cargo re-resolves the
lock, and the diff shows you which crates moved. Crates whose line the
registry already carries at an equal-or-newer version are reported
`unchanged` / `superseded` and are **not** filed -- a lock is a lower
bound, so the closure resolves them from canonical.

## Action: fix one `rust-*` recipe

When the recipe itself is wrong -- a missing `[build]` knob, a wrong
feature set, a `license_scan_exclude`. Not a version change.

1. Copy the canonical recipe dir to a scratch dir. **Never edit
   `/data/recipes/` in place.**
2. Make the edit. **Bump `release`** -- the recipe bytes changed, and a
   given N-V-R must stay byte-reproducible.
3. `recipe_lint path=<scratch dir>` until clean.
4. `closure_create` (paused), `candidate_submit`, `closure_resume`.
5. **Check the ABI token after it builds.** If your change was meant to be
   inert, prove it:

   ```
   grep -A3 '^\[deps.provides.rustlib' \
     /data/repo/Common/pkgs/<name>/rustlib/<v>/<old-rel>/x86_64/pkg-meta
   grep -A3 '^\[deps.provides.rustlib' \
     /data/designer/closures/<closure>/store/pkgs/<name>/rustlib/<v>/<new-rel>/x86_64/pkg-meta
   ```

   Same `abi = "..."` means nothing is stranded and promotion will pass.
   A *different* token means you have rehashed the crate: read
   [Recovering from a refused promotion](#recovering-from-a-refused-promotion)
   before going further.

A worked example is closure `rust-feature-normalize-20260729`, which added
the missing `[probes]`/`[rust]` sections to three recipes and verified all
three tokens were unchanged.

## Action: land a plan

Members are reviewed one at a time; the **set lands in one atomic step**.

1. Review and accept each member (`proposal_decide` approve, Curator, via
   the dispatch-web approval surface). Each accept stages -- it writes
   nothing to canonical and reports `staged: true` with a
   `staged_reason`.
2. Watch progress:

   ```
   closure_status name=<closure>
   ```

   The `plans` array carries `members`, `decided`, `abandoned`,
   `complete`, `waiting_on`. **That is the number that matters** -- the
   per-state target counts do not, because a closure can hold several
   plans plus unplanned targets.
3. When `complete` is true, **flush**. The closure view in dispatch-web
   carries a stage-mode bar; once anything is staged it grows a
   **`promote N staged`** button. It confirms with the full member list
   before writing, then reports `Promoted X of N` plus anything held.

   The flush is all-or-nothing with a rollback ledger: every member is
   written and advanced to `promoted`, or the tree is restored and nothing
   is. The same thing over the API is
   `POST /designer/v1/closures/<name>/flush` (Curator).

A flush that reports `Promoted 0 of N` with members **held** is telling
you the set is incomplete. Read the hold reason -- it names exactly what
it is waiting on, e.g. `plan rustplan:9f2c... is 41/44 accepted; a lock
closure lands all-or-none`. Decide the remaining members and flush again;
nothing was written in the meantime.

Turning stage mode **off** does not un-stage anything: already-staged
members stay staged until flushed. It only changes what the *next* accept
does. Note that a plan member ignores the toggle entirely -- it always
stages, because the set has to land through the ledgered flush.

## Recovering from a refused promotion

```
accept refused: 'rust-serde' publishes serde@bbbb, and 19 package(s) in
Common were compiled against a different hash of it: ... A rustlib require
is an exact hash match, so promoting this leaves every one of them with no
provider at all.
```

This means you are trying to land a rehashed crate on its own. **Do not
look for a way around it.** The repair is:

1. Re-plan the lock closure of a root that pulls the affected crates, so
   the consumers rebuild against the new hash.
2. Accept the consumers into the same closure.
3. Accept the provider last. The set then flushes together.

Consumers already `Accepted` in the same closure are exempt from the gate,
which is exactly why that order works.

If the consumers genuinely should be stranded (they are being removed, or
you are certain they are compatible), that is an `abi_override` decision --
and note that as of 2026-07-29 **no surface wires the override**, so it is
a maintainer conversation, not a flag you can pass.

## Responding to a rustlib drift report

`bump-watcher` reports `rustlib:` drift but deliberately **never seeds
rebuilds** for it (a soname bump reaches a handful of packages at depth 1;
a rustlib bump ripples to every transitive dependent -- measured median 19,
worst 107 of 233, graph depth 20).

A drift report is the signal that **a re-plan wave is due**, not a list of
recipes to bump. Find the root(s) whose closure covers the stale crates and
re-plan them. Report-only drift keeps re-reporting until a re-plan lands,
which is intended -- it is level-triggered.

## Withdrawing a plan

`proposal_decide` with `reject` or `withdraw` (both available over MCP;
approve is not). An `Abandoned` member does **not** hold its plan -- a
withdrawal is a decision, not an omission -- so a plan with one dropped
crate can still flush.

To drop the whole thing, `closure_abandon`.

## Reading the plan diff

| class | filed | what it means | when to worry |
| --- | --- | --- | --- |
| `new` | yes | registry has no recipe for this crate | no |
| `new-line` | yes | another semver line of this crate is already published; this adds a **coexisting** package | **read these** -- confirm two lines are genuinely needed |
| `version-up` | yes | registry has this line at an older version | no |
| `release-up` | yes | same version, re-filed at `release + 1` | no |
| `feature-up` | yes | same version, but the canonical build lacks features this lock needs; re-cut at `release + 1` with the union | **read these** -- each one rehashes a shared crate |
| `abi-up` | yes | a registry package that links a `feature-up` -- a crate library directly or transitively, or a binary, which records the exact hash too; its canonical recipe re-filed verbatim at `release + 1` | check the count -- this is the wave a feature-up costs |
| `downgrade` | yes | older than the registry, filed anyway -- only the root and workspace members | **read these** -- is this the release you meant? |
| `unchanged` | no | registry already at exactly this version, with every feature the lock needs | no |
| `superseded` | no | registry carries this line at a **newer** version | no; the lock is a lower bound |

`unchanged` entries are counted but not listed (a settled re-plan is ~200
of them); pass `show_unchanged = true` if you need them. `superseded`
always lists, because declining to file what the lock asked for is a
decision you should see.

Sanity checks before applying:

- Does `would_file` match roughly what you expected? A bump of one tool
  should not file 200 crates.
- Any `downgrade` other than the root and its workspace members? There
  should be none.
- Any `new-line` you cannot explain? Each one is a second copy of a crate
  living in the registry forever.
- How many `abi-up`? Each is a rebuild of someone else's crate. A tool that
  pulls in dozens may be better off with a feature patched off in its
  `Cargo.toml` than rebuilding the gtk stack.

## Never do this

- **Never bump a `rust-*` interior crate to "latest".** It has no
  meaningful latest. Advance a root's lock and re-plan.
- **Never edit a `rust-*` recipe's version by hand** to match a lock. Let
  the planner write it.
- **Never apply a plan you have not read the diff of.** The 2026-07-28
  incident -- 44 targets filed, 38 withdrawn by hand -- is what dry-run
  exists to prevent.
- **Never promote a crate library one at a time out of a plan.** That is
  what the plan set and the rustlib gate are for.
- **Never hand-edit `[rust] features`** to make a build pass. The feature
  set is cargo's unified resolution; if it is wrong, the fix is in the
  root's lock or in the planner.
- **Never treat a rustlib drift report as a work list of bumps.**

## Known-open issues

Check these are still true before relying on them:

- **`--abi-override` is advertised but unwired.** The soname cascade
  refusal names a flag no surface passes: `accept_or_flush` has no caller
  outside tests, and the approve path always passes `None`. The
  dispatch-web help text repeats the instruction, so it reads as
  actionable when it is not.
- **`runner::cascade_abi_rebuilds` still auto-seeds rustlib consumers**,
  unlike `bump-watcher` which was gated to soname-only. Bounded (each
  recipe seeded at most once per closure) but the same edge-triggered
  vector.
- **The feature axis of crate identity is only half resolved.** A lock
  that needs more features than a published crate carries now plans as
  `feature-up` plus an `abi-up` for every consumer, since features feed the
  ABI token. There is still one recipe per crate version, so the published
  set only ever grows, and every growth is a rebuild wave.
- **Two generators still exist.** `gen-rust-external-recipes.sh` and
  `gen-rust-internal-recipes.sh` predate `rust_plan`'s workspace support.
  Feature parity is there; retiring them is a maintainer call.
- **Services run from per-machine installed binaries.** A designer or
  bump-watcher change is not live until the binary is redeployed.

## Tool quick reference

| want | call |
| --- | --- |
| see what a plan would do | `rust_plan` (no `apply`) |
| file a plan | `rust_plan apply=true expect_digest=<d>` |
| show unchanged crates too | `rust_plan show_unchanged=true` |
| per-plan progress | `closure_status name=<c>` -> `plans[]` |
| which plan a target is in | `target_inspect` -> `plan_id` |
| file one hand-edited recipe | `closure_create` + `candidate_submit` |
| check a recipe's format | `recipe_lint path=<dir>` |
| a build failed | `attempt_log_tail` -- pull it in the same turn |
| land the set | `promote N staged` on the closure view (or `POST /designer/v1/closures/<c>/flush`) |

## References (authoritative)

- [`design/rust-packaging.md`](design/rust-packaging.md) -- the model:
  compiled crates, the metadata hash as ABI, line naming, the plan diff,
  internal crates, all-or-none landing.
- [`design/rustlib-capability.md`](design/rustlib-capability.md) -- the
  capability shape and why it is build-provenance only.
- [`design/abi-rebuild.md`](design/abi-rebuild.md) -- drift detection,
  "Rust: detect, do not auto-seed", and the promotion gate.
- [`design/staged-promotion.md`](design/staged-promotion.md) -- stage
  mode, planned sets, the three holders, flush atomicity.
- [`recipe-workflow-howto.md`](recipe-workflow-howto.md) -- the general
  recipe rules this file builds on.
- [`design/recipes.md`](design/recipes.md) -- `recipe.toml` schema and
  section order.
