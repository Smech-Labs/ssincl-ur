# Designer dry-run notes

Living document. Each entry captures one end-to-end exercise of
the `designer` + `designer-mcp` surfaces against real artifacts
(real recipes, real dispatcher data tree, real journals), as a
backstop for the unit-test suite which by nature uses simplified
inputs.

Authoritative spec: [`designer.md`](designer.md). Anything in
this file that contradicts the spec is a finding to triage, not
an alternate truth.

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

- Live dispatcher + actual scratch build through to a Proposed
  promotion. That's a setup/operations slice, not a designer-
  code slice -- requires a running dispatcher, an issued
  PASETO token for designer, and the autobuilder pipeline
  working against the seeded recipes.
- `attempt_replay` against a real dispatch run-id. Only the
  graceful-degrade path was exercised (no dispatcher
  available).
- `manifest_scan` emitting suggestions on Pass. The real
  `data/repo/stage-dev/pkgs/.../pkg-meta` files exist from a
  prior build but their `[deps.requires]` are empty (m4 is
  leaf-level), so the manifest path no-ops cleanly without
  emitting anything.
