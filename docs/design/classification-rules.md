# Classification rules

Designer learns to spot dependency-relevant signals in build logs.
The mechanism is an extension of the existing `knowledge_rules`
table: a new rule **kind** that, when matched, emits a
`seed_suggestion` instead of mutating the recipe in place. Over
time, an operator-curated corpus of these rules accumulates -- the
urlinux equivalent of Clear Linux autospec's
`failed_commands` / `configure_whitelist` data files -- but
authored organically by Claude during MCP review sessions, gated
through the same propose -> promote -> retire lifecycle that
covers every other rule today.

This document specifies the policy. The implementing component is
[`designer`](../components/designer.md); no new crate.

## Background -- what already exists

Designer's journal already carries a `knowledge_rules` table.
Each row represents a pattern designer (or the operator) believes
generalizes across recipes. The row schema lives at
`designer/src/rows.rs:148` (`KnowledgeRule`); the firing point
lives at `designer/src/runner.rs:822` (`rule_condition_matches`).
Today's shape, by example:

```json
condition = {"verdict": "fail_compile", "log_match": "readline/readline.h"}
mutation  = {"add_build_deps": ["readline"]}
```

The runner walks active rules on every failed attempt. The first
rule whose condition matches the attempt's verdict + log excerpt
fires; its mutation is applied (build_deps added) and a fresh
attempt is dispatched. Successful application increments
`successes`; reversals increment `failures`. An operator promotes
a candidate rule to `curated` once they're confident in it; the
`retire` path covers rules that stop helping.

The data is in place. The mechanism is in place. What is missing
is a second **rule kind** that surfaces matches as suggestions
for human review instead of acting autonomously.

## The two-kind model

A new column `knowledge_rules.kind` distinguishes the two
behaviors:

| `kind` | Trigger | Mutation effect |
|--|--|--|
| `mutation` (today's default) | runner loop | recipe edit + retry |
| `classification` (new) | post-failure scan | emits one `seed_suggestion` |

The same row schema otherwise. The same lifecycle. The same
success/failure counters (a classification rule "succeeds" when
its emitted suggestion is accepted; "fails" when rejected). The
same MCP propose/promote/retire surface.

The two kinds are complementary, not exclusive. A rule typically
starts life as `classification` -- it surfaces the pattern, the
operator confirms, the suggestion flows through the existing
review loop. Once the operator has accepted the rule's
suggestions enough times to trust them, the rule **graduates** to
`mutation` and fires autonomously thereafter. Graduation is
operator-driven, not automatic.

## Condition language

Today's condition body supports two fields. Classification rules
need a slightly richer matcher; both kinds share the schema. The
new shape, with all fields optional:

```toml
verdict        = "fail_configure"      # one of AttemptVerdict
log_scope      = "configure"           # or "build" / "link" / "any" (default)
match_kind     = "literal"             # or "regex"
pattern        = "checking for readline.h... no"
```

Compatibility: rules persisted with today's `{"log_match": "..."}`
shape continue to fire. The runner treats the legacy `log_match`
field as `{pattern: <value>, match_kind: "literal", log_scope: "any"}`.

`log_scope` partitions the log so a "missing header" check on the
configure phase doesn't trigger against an identical-looking
warning at compile time. Implementation note: log scoping reads
the existing per-phase log boundaries written by `pkg-build`'s
phase trace (the `=== phase: configure ===` / `=== phase: build
===` markers added in 2026-05-20).

`match_kind = "regex"` uses Rust's `regex` crate syntax. Captures
are positional (`\1`, `\2`, ...) and named (`(?P<name>...)`); both
are addressable from the emission template (below).

## Emission shape for classification rules

Mutation rules use the existing `mutation` body
(`{"add_build_deps": [...]}` etc.). Classification rules reuse the
same field but with a new shape:

```toml
[emit_suggestion]
name_template = "${cap1}"          # or a literal package name
detail        = "configure error '${cap0}' implies missing ${cap1}"
confidence    = "high"             # high / medium / low
source_kind   = "AttemptDep"       # default; matches today's enum
```

`name_template` expands `${cap0}` (the entire match), `${capN}`
(positional), and `${name}` (named captures) at fire time. A
literal value with no placeholders is the common shape for
single-package rules.

The emitted `seed_suggestion` carries:

- `name` -- the expanded `name_template`
- `detail` -- the expanded `detail`
- `source_kind` -- as specified, default `AttemptDep`
- `source_attempt_id` -- the failing attempt that fired the rule
- `confidence` -- as specified
- (new field) `derived_from_rule_id` -- the rule that fired

`derived_from_rule_id` closes the success/failure feedback loop:
when the operator accepts the suggestion, the rule's `successes`
counter bumps; on reject, `failures`. The counters drive
graduation decisions and dead-rule retirement, mirroring how
mutation rules already work today.

## Where the classifier fires

The runner already inspects every terminal attempt. The
classification step inserts cleanly:

1. Attempt finishes with a `Fail*` verdict.
2. Runner reads the attempt's log file (the same one already
   captured via `attempts.log_path`).
3. For each active rule with `kind = classification`:
   - extract the log slice matching the rule's `log_scope`;
   - test the rule's `pattern` against the slice;
   - if matched, expand the `emit_suggestion` template and
     `journal.insert_suggestion(...)` with `derived_from_rule_id`
     set.
4. Mutation rules continue to run in the existing autonomous
   path (after classification, before the recipe-mutation retry
   step). This ordering means a graduated rule no longer emits
   a suggestion -- it just acts.

A single failed attempt may emit multiple suggestions if multiple
rules match different signatures in the same log. The existing
`pending_suggestion_exists_for_name` dedupe (in `journal.rs`)
prevents duplicates for the same `name` already in flight.

## MCP affordances

Claude's primary involvement is during failure review:

- `attempt_log_tail` (exists) -- inspect the log of a failed
  attempt.
- `rule_propose` (extend) -- accepts `kind = "classification"` plus
  the new condition/emit fields. Claude composes a candidate rule
  after inspecting one or more failed attempts; the rule lands as
  `state = candidate` for operator review.
- `rule_promote` (exists) -- operator approves a candidate rule.
  No code change needed; the existing path already accepts both
  kinds.
- `rule_retire` (exists) -- operator retires a rule that has
  stopped helping. Same lifecycle.
- `rule_graduate` (new) -- operator promotes a curated
  classification rule to mutation. The body conversion (`emit_suggestion`
  -> `add_build_deps`) is automatic for the common shape;
  ambiguous bodies require operator confirmation in the MCP call.

The rule lifecycle for classification:

```
proposed (kind=classification)
  -> candidate (operator promote)
  -> curated   (operator graduate -> kind=mutation)
                 OR
                 retired (operator retire)
```

## How the corpus accrues

A new urlinux operator working through their first few
autotools-heavy recipes encounters:

1. A `m4` attempt fails. `attempt.verdict = fail_configure`. Log
   contains `configure: error: GNU M4 1.4.6 or later is required`.
2. Claude inspects via `attempt_log_tail`, sees the line,
   proposes a rule:
   - `condition`: `log_scope=configure, match_kind=literal, pattern="GNU M4 1.4.6"`.
   - `emit_suggestion`: `name_template="m4-bootstrap", confidence=high`.
3. Operator promotes the candidate rule. The pending suggestion
   it just emitted is now linked to a curated rule.
4. Operator accepts the suggestion. The existing accept flow
   seeds `m4-bootstrap` as a target. The rule's `successes`
   counter bumps to 1.
5. Six months later, a fresh `flex` recipe hits the same configure
   error. The classification rule fires automatically; a
   suggestion appears in review without Claude needing to look at
   the log. Operator accepts (or rejects -- the rule's counters
   track both).

After a few hundred recipes the corpus is broad enough that most
common dependency signals are auto-classified; novel patterns
remain Claude's job. This is exactly the autospec corpus shape,
authored organically through the same review surface that already
handles every other operator decision.

## Schema changes

One column added to `knowledge_rules`:

```sql
ALTER TABLE knowledge_rules ADD COLUMN kind TEXT NOT NULL DEFAULT 'mutation';
CREATE INDEX knowledge_rules_kind_state ON knowledge_rules(kind, state);
```

One column added to `seed_suggestions`:

```sql
ALTER TABLE seed_suggestions ADD COLUMN derived_from_rule_id TEXT;
```

Both default-NULL / default-`mutation`, so the migration is
strictly additive. No existing row needs touching.

The migration carries a new `schema_version` bump; see
[`docs/design/status.md`](status.md) for the journal schema
discipline.

## Worked examples

Each rule below is the candidate body shape, in TOML. The journal
stores them as JSON inside the existing `condition` / `mutation`
columns; the TOML form is what Claude composes during a review
session and what an operator reads in the MCP.

### 1. Missing standard library link

```toml
slug        = "link-error-lreadline"
kind        = "classification"
description = "linker error mentioning -lreadline implies the readline recipe"

[condition]
verdict    = "fail_link"
log_scope  = "link"
match_kind = "literal"
pattern    = "-lreadline"

[emit_suggestion]
name_template = "readline"
confidence    = "high"
detail        = "linker failed with -lreadline; readline package required"
```

### 2. Capture-driven generic linker error

```toml
slug        = "link-error-generic-l"
kind        = "classification"
description = "any -lFOO linker error proposes FOO as a candidate package"

[condition]
verdict    = "fail_link"
log_scope  = "link"
match_kind = "regex"
pattern    = "cannot find -l(?P<lib>[a-zA-Z0-9_+\\-.]+)"

[emit_suggestion]
name_template = "${lib}"
confidence    = "medium"     # generic; the operator may correct the name
detail        = "linker can't resolve -l${lib}"
```

### 3. Configure macro pin -- pkg-config probe

```toml
slug        = "configure-pkg-check-modules-missing"
kind        = "classification"
description = "PKG_CHECK_MODULES failure names the pkg-config module"

[condition]
verdict    = "fail_configure"
log_scope  = "configure"
match_kind = "regex"
pattern    = "No package '(?P<mod>[^']+)' found"

[emit_suggestion]
name_template = "${mod}"
confidence    = "medium"
detail        = "configure: pkg-config module ${mod} missing"
```

### 4. Missing build tool

```toml
slug        = "missing-build-tool-meson"
kind        = "classification"
description = "configure complained that meson is not installed"

[condition]
verdict    = "fail_configure"
log_scope  = "configure"
match_kind = "regex"
pattern    = "(?i)meson(:| not found| not installed| is required)"

[emit_suggestion]
name_template = "meson"
confidence    = "high"
detail        = "configure phase needs meson; recipe should declare it"
```

### 5. Header search failure

```toml
slug        = "configure-header-not-found"
kind        = "classification"
description = "configure could not find a given header"

[condition]
verdict    = "fail_configure"
log_scope  = "configure"
match_kind = "regex"
pattern    = "checking for (?P<hdr>[a-zA-Z0-9_./+\\-]+\\.h(?:pp)?)\\.\\.\\. no"

[emit_suggestion]
name_template = "${hdr}"      # the operator will rename to the package
confidence    = "low"
detail        = "configure: missing header ${hdr}; need the package that provides it"
```

This rule is low-confidence on purpose: the header name is not
the package name (`zlib.h` vs `zlib`; `readline/readline.h` vs
`readline`). The operator either accepts after renaming (the
existing accept flow lets them set the target name independently)
or rejects, which retroactively dampens the rule. Over time
header-to-package rules get split out into specific high-confidence
rules and this one survives only as a fallback.

### 6. Autoconf macro test failure

```toml
slug        = "configure-ac-prog-yacc-missing"
kind        = "classification"
description = "AC_PROG_YACC failed; one of bison / byacc / yacc is missing"

[condition]
verdict    = "fail_configure"
log_scope  = "configure"
match_kind = "literal"
pattern    = "checking for yacc... no"

[emit_suggestion]
name_template = "bison"
confidence    = "medium"
detail        = "AC_PROG_YACC found no yacc -- recipe should pull in bison"
```

(Six worked examples, covering: literal-vs-regex, capture
expansion, configure-vs-link scope, high-vs-low confidence,
deliberately-imprecise fallback. That spans the schema's surface
area.)

## Out of scope for this design

- Confidence-driven scoring across multiple matching rules
  (`rule_first_match` is the v1 behavior; if two rules match the
  same log, the first by `created_at` wins, ties broken by slug).
  Smarter resolution can land later without schema change.
- Cross-recipe log corpus mining (autospec's
  `configure_whitelist` is a thousand-line bulk-import; the
  organic-accumulation model deliberately avoids that shape).
- A separate `autobuilder-diagnose` crate. The classifier is
  cheap enough to live inside designer's runner; factor out only
  if compose-* eventually needs the same logic.
- Pattern-language metaprogramming (rules calling other rules,
  conditional emission). Each rule fires independently against
  one log; that's the contract.

## Implementing-phase checklist

When the implementing session opens:

- [ ] Migration: `kind` column on `knowledge_rules`,
      `derived_from_rule_id` on `seed_suggestions`, schema-version
      bump.
- [ ] Condition matcher refactor: extract today's
      `rule_condition_matches` to handle `log_scope` + `match_kind`.
      Legacy field translation lands here.
- [ ] Phase-scoped log slicing: re-use `pkg-build`'s
      `=== phase: X ===` markers from `pkg-build/src/run.rs` to
      partition logs.
- [ ] Classification firing path in `designer/src/runner.rs`,
      before the mutation firing path.
- [ ] MCP: extend `rule_propose` to accept `kind` + new body
      shape; add `rule_graduate`.
- [ ] Tests: regex captures, scope partitioning, dedupe via
      `pending_suggestion_exists_for_name`, counter increments
      from accept/reject, the legacy condition shape continues to
      fire.
- [ ] Six worked-example rules above land as fixtures, used both
      as the migration's seed corpus and the test suite's golden
      patterns.

## See also

- [`recipes.md`](recipes.md) -- recipe shape that classification
  rule emissions ultimately mutate.
- [`status.md`](status.md) -- atomic-rename protocol for the
  schema migration's `STATUS.toml` update.
- [`../components/designer.md`](../components/designer.md) --
  designer component spec; this design becomes a section there
  when the implementation lands.
- [`abi-rebuild.md`](abi-rebuild.md) -- ABI rebuild policy;
  classification rules are the "this build failed" complement to
  ABI's "this build succeeded but broke consumers" path.
