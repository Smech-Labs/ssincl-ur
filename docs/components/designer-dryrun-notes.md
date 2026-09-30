# Designer dry-run notes

Living document. Each entry captures one end-to-end exercise of
the `designer` + `designer-mcp` surfaces against real artifacts
(real recipes, real dispatcher data tree, real journals), as a
backstop for the unit-test suite which by nature uses simplified
inputs.

Authoritative spec: [`designer.md`](designer.md). Anything in
this file that contradicts the spec is a finding to triage, not
an alternate truth.

The seed-suggestion, curation-rule and knowledge-rule surfaces these
entries exercise were removed in migration `0027`; the entries stay
as a historical record.

## 2026-05-18 -- designer V1 against `data/recipes/dev/m4`

### Setup

- Fresh `designer init` into a tmp data dir.
- Loaded a one-seed closure pointing `recipe_path` at the
  existing operator-authored recipe under `data/recipes/dev/m4`
  (real upstream m4-1.4.19 + an `overrides.toml` + one patch in
  `patches/`).
- No live dispatcher; the dry-run exercised every surface that
  doesn't depend on actually dispatching builds:
  - `designer init / load-closure / status / suggest`
  - `designer-mcp serve` (read + decide + control + audit tools)
  - `recipe_gen::add_build_dep` against the real recipe contents
  - `journal_query` against the real schema

### What worked

- `designer init` produces a working config + journal; schema
  reports v6.
- `load-closure` parses a real closure.toml + populates the
  targets table cleanly.
- `designer-mcp serve` gracefully degrades `attempt_replay` when
  no dispatcher token exists -- prints one stderr line, leaves
  the rest of the MCP surface usable.
- `block_resolve(propose_rule, ...)` over MCP against a
  hand-injected `novel_failure` block created a candidate rule
  with the right `derived_from_block_id`, returned the target
  to building, and surfaced in `rule_list` with the supplied
  `budget_class = "known_pattern"`.
- `suggestion_accept` against an `m4 needs readline` suggestion
  (with `source_attempt_id` linked to the hand-injected failed
  attempt) mutated the real recipe, auto-seeded the readline
  target, and opened the wait block -- one MCP call, three
  side effects, all coherent on the next `closure_status`
  query.

### Bug found + fixed in the same slice

`recipe_gen::add_build_dep` was hand-copying only `sources.toml`
+ `patches/series`, silently dropping every other file in the
source recipe directory. Against the real m4 recipe this would
have lost:

- `overrides.toml` -- per-recipe probe configuration the
  autobuilder reads.
- `patches/0001-config-disable-nodiscard.patch` -- the actual
  patch file referenced by `patches/series`.

The mutated candidate would have failed differently from the
original at build time, with no audit trace.

Fix: clone the source recipe directory verbatim (recursive,
file-at-a-time, atomic per file), then overwrite `recipe.toml`
with the mutated TOML. New regression test
`add_build_dep_clones_unknown_recipe_artifacts` plants
`overrides.toml` + a nested `arch/x86_64/extra.toml` in the
source and asserts both survive into the candidate. Commit
`08e1512`.

### Open papercuts (none blocking)

- ~~**Init config has no comments.**~~ Fixed: `designer init`
  now writes a hand-commented template that explains each
  knob, calls out which paths typically live OUTSIDE the
  designer data dir, and shows the inline-vs-file
  dispatcher-token shapes. Template-vs-default parity locked
  in by a unit test.
- ~~**No telemetry line on `retire_underperforming_rules`
  firing.**~~ Fixed: every auto-retire firing now writes one
  stderr line via `designer run` (`designer auto-retire: rule
  ... (slug) -- NF / NS`) and one stdout line via the
  operator-driven `designer retire-rules` CLI. The CLI also
  no longer requires a dispatcher token -- it goes straight
  to the journal via `retire_underperforming_rules_against`.
- **No per-target ExploreBudget override.** The matrix is global.
  Useful once a kernel-or-similar genuinely expensive target
  exists to test against; speculative without one.

### Not yet validated

- ~~Live dispatcher + actual scratch build through to a
  Proposed promotion.~~ Validated in the second pass below
  (same day).
- `attempt_replay` against a real dispatch run-id. Only the
  graceful-degrade path was exercised in the first pass.
- `manifest_scan` emitting suggestions on Pass. Live-built
  artifacts confirm hello and m4 have empty
  `[deps.requires]` (both are leaf-level), so the path runs
  cleanly without emitting anything. A non-leaf target with
  populated requires hasn't been exercised yet.

## 2026-05-18 (second pass) -- live dispatcher, real builds

### Setup additions over the first pass

- Built `target/debug/dispatch` once.
- Minted a PASETO operator token for `sub=designer` via
  `dispatch token-mint --auth-key-hex <auth-dev.seed.hex>
  --role operator`; wrote it to `data/keys/designer.token`
  inside designer's data dir (path explicitly absolute in
  config since the comment in the init template now warns
  about cwd-relative paths).
- Started the dispatcher in the background against the
  existing `data/config/dispatch.toml`. Socket came up at
  `data/state/api.sock`.

### What designer actually did

One-seed closure pointing at `data/recipes/dev/recipes/hello`
(the existing tiny hello.c recipe with a primed autobuilder
cache):

```
designer run data --once
  -> designer run: proposed (target 01KR... -> proposal 01KR...)
```

That single command:

- Bumped the target to Building.
- POSTed `/api/v1/jobs` over the UDS with the recipe path +
  scratch stage repo.
- Polled the job to Succeeded (~2 seconds for hello).
- Wrote the verdict back as Pass on the attempt row.
- Created a pending proposal with the rationale
  `"1 attempt; operator-provided recipe at <path> passed
  scratch build (run 01KR...)"`.
- Advanced the target to Proposed.
- Ran `manifest_scan` against the published pkg-meta at
  `data/repo/stage-dev/pkgs/hello/main/1.0.0/1/x86_64/pkg-meta`
  -- `[deps.requires]` is empty, so zero suggestions emitted.

Second target, m4 (added to the same closure, same recipe
dir as the dry-run fixture):

```
designer run data --once
  -> designer run: proposed (target 01M4TT -> proposal 01KR...)
```

Took ~97 seconds. The dispatcher assembled a 19-package
sysroot from `data/repo/stage0/pkgs`, the autobuilder ran
configure + make + make install in the sandbox, produced the
m4 binary + locale variants + docs, published a fresh batch
of pkg-meta files. m4's `[deps.requires]` is also empty
(it's a leaf macro processor), so manifest_scan again
no-op'd cleanly.

`closure_status hello-real` reflected the final state:
`target_counts.proposed = 2`, `pending = 0`, `blocked = 0`.

### Decide flow

`proposal_decide(id=hello's proposal, decision="approve",
decided_by="auke", note="hello good")` returned cleanly with
`state=approved` and `designer_woken=false` (no designer
running in --watch mode at that moment). Per spec, the
target stays in Proposed until the operator runs the
dispatch-UI's mechanical copy + git add -- designer never
invokes git.

### Findings

No designer-side bugs surfaced in this pass. The whole
autonomy loop -- pick target, dispatch, wait, classify,
propose, scan manifest, accept-via-MCP -- runs cleanly
against real builds. The autobuilder + dispatcher are doing
all the heavy lifting; designer is correctly the thin
orchestration layer the doc asks for.

### Operational note for future runs

The dispatcher token has to be a real minted PASETO -- a
plausible-looking placeholder doesn't get past the verifier.
The minting flow is:

```
SEED=$(cat data/keys/auth-dev.seed.hex)
target/debug/dispatch token-mint \
    --auth-key-hex $SEED \
    --role operator --sub designer \
    --exp-secs 86400 > <designer-dir>/data/keys/designer.token
```

This is now done by `make init` (via its `mcp` target) at the
workspace root: it mints the operator-role `designer.token` and
writes `.mcp.json`. Not a designer-code concern.

## 2026-05-18 (third pass) -- auto-seed + dashboard

### Trigger

The second-pass live build worked, but `closure_status m4`
showed proposed=1 with no other targets in the closure --
even though m4's recipe declares 19 build_deps in its
`[build_deps].needed` list. The operator had no easy way to
see the transitive surface designer was implicitly assuming.

### Slice 24: auto-seed build_deps on load

Migration 0007 adds `closure_id` to `seed_suggestions` so
load-time emissions know which closure they belong to. The
new helper `closure::seed_build_deps_from_recipe(journal,
closure_id, recipe_dir, parent_name)` reads
`recipe_dir/recipe.toml`, walks `[build_deps].needed`, and
inserts a `ClosureExpand` suggestion for each dep that
isn't already a target in the closure and isn't already a
pending suggestion. Best-effort: a missing or malformed
recipe.toml skips the scan without unwinding the load.

Called from both `closure::load_to_journal` (after each
seed insert) and `designer add-seed` (after a fresh target
insert with a recipe_path). The add-seed CLI's success line
now reports the suggestion count:

```
designer add-seed: ok
  closure:      stage1
  target:       m4 (id 01...)
  build_deps:   19 suggestion(s)
```

`tool_suggestion_accept`'s auto-seed step grew to read the
suggestion's `closure_id` first (load-time path) before
falling back to deriving it from `source_attempt_id`
(manifest-scan path).

### Slice 25: dashboard CLI

`designer dashboard <data-dir>` prints a one-screen
snapshot:

```
== designer dashboard ==
  closure              state    pend  bld  prop  prom  blk  abnd  total
  stage1               active      0    0     2     0    0     0      2

  pending proposals  : 1
  pending suggestions: 19
  curated rules      : 0
  open blocks        : 0

  decide via: designer-mcp serve <data-dir> (...)
  or query : designer status <data-dir>
```

Journal-only -- no dispatcher token required, so it works
against an idle data dir. Designed to compose with
`watch -n 5 designer dashboard data` for a live progress
view while a long-running `designer run --watch` is in
flight.

### End-to-end verification

Fresh data dir, live dispatcher, two-seed closure pointing
at the existing hello + m4 dev recipes:

```
designer load-closure  -> 2 targets, 19 suggestions emitted
designer dashboard     -> pending=2, suggestions=19, proposals=0
designer run           -> idle after 2 iterations, proposed=2
designer dashboard     -> proposed=2, proposals=2, suggestions=19
designer-mcp           -> proposal_decide(hello, approve)
designer dashboard     -> proposed=2, proposals=1, suggestions=19
```

Approval path through designer-mcp is unchanged. The visible
delta vs second-pass: instead of an empty suggestions
column, the operator now sees all 19 dependencies of m4
ready for review the moment they load the closure.

The 19 names from m4's recipe.toml: gcc, cpp, binutils,
glibc, glibc-devel, libgcc, libxcrypt, libxcrypt-devel,
kernel-headers, bash, coreutils, diffutils, findutils,
grep, sed, make, tar, xz, patch. Each is a candidate for
operator-driven add-seed or suggestion_accept depending on
whether the operator wants to design it from scratch or
absorb from stage0.
