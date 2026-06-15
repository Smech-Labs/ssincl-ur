# Review workflow how-to (for agents)

A runbook for a **read-only** per-crate review pass. You are handed one
crate. You read it, you measure it, you surface what is wrong with it,
and you change **nothing**. The deliverable is a findings report, not a
fix.

This complements mutation testing, which only measures whether the test
suite *detects* behavior changes. It says nothing about whether the code
is idiomatic, in sync with the design docs, or free of the antipatterns
listed in the workspace `CLAUDE.md`. This pass covers those other axes.

It is procedure, not contract. The authoritative shape of every
component is its design doc; when this runbook and a design doc disagree,
the design doc wins and this file gets corrected.

Audience: an agent given a single crate name and told "review it". The
pass is designed to run repeatedly -- the mechanical half is
deterministic and cheap, so a re-run on an unchanged crate produces a
byte-stable report, and a re-run after churn shows exactly what moved.

## The one rule that never bends

**You make no changes.** No edits to source, tests, docs, `STATUS.toml`,
`Cargo.toml`, or anything else under the crate -- or anywhere else in the
workspace. No `cargo fix`, no `cargo clippy --fix`, no `cargo fmt`, no
"while I'm here" cleanup. You do not even fix a typo. A review that
mutates the thing under review is not a review.

The output of your work is one report file (see "Where findings go").
That file is the only thing you write, and it lives outside the tracked
tree. Surfacing is the whole job; fixing is someone else's, gated behind
human review and lane ownership.

If a finding looks trivial to fix and you are tempted -- write it down
with a one-line suggested fix and move on. That is the correct outcome.

## Stay in your lane

Other agents own other crates and may be editing them right now.

- Review **only** the crate you were assigned. Read anything; write
  nothing outside your report.
- Reading another crate's source to judge "is this logic duplicated?" is
  encouraged. Modifying it -- never.
- A finding that implicates another crate (a shared helper that should be
  factored, an API mismatch) goes in your report as a cross-crate note.
  You do not open that other crate's files for editing.

## Where findings go

Write the report to `review-reports/<crate>.md` at the workspace root.
This directory is working output, not a project artifact -- exclude it
per-clone the same way `CLAUDE.md` is excluded:

```
echo review-reports/ >> .git/info/exclude
```

Do not commit it, do not add it to the shared `.gitignore`, and do not
touch any `STATUS.toml` to record findings. If the maintainer wants a
finding tracked durably, that is their call to make in the owning crate's
`STATUS.toml` later; your job ends at the report.

If you cannot write the file for any reason, emit the full report as your
final message instead. The report content matters; its storage does not.

## Phase 0 -- scope and inputs (read first, measure second)

**Model.** Your dispatch should name a model tier; if it does not, ask
before starting -- do not silently under-review a crate on a cheap model.
The tiers:

- **Opus** -- the first deep pass on a big logic crate (dispatcher,
  designer, autobuilder-core, dispatch-web, compose-*). Phase 2 here is
  dense with doc/code drift, cross-crate near-duplication, and `unsafe`
  soundness judgment -- the subtle cross-referencing that a weaker model
  either rubber-stamps (missing real drift) or hallucinates (noise). A
  missed finding on these crates is the most costly.
- **Sonnet** -- the default for the fan-out: first pass on leaf and
  small crates, where the judgment surface is thinner. Capable enough,
  and far cheaper across the whole workspace.
- **Sonnet or Haiku** -- recurring Phase-1-only regression sweeps. The
  mechanical sweep is deterministic; pay nothing for it.

Match the tier to the work, not the crate's importance in the abstract:
a Phase-1-only re-run of dispatcher is still a cheap-model job.

Before any command, load the contract you are reviewing against:

1. The crate's `STATUS.toml` -- note `phase`, `api_stable`, claimed
   progress, open blockers. You will check these claims against reality.
2. `docs/components/<crate>.md` if it exists -- this is the interface
   contract. Drift from it is a finding.
3. The `docs/design/*.md` docs the crate implements (follow the links in
   the component doc and `CLAUDE.md`). The design docs are authoritative;
   code that diverges without the doc being updated first is a finding.
4. The crate's own `CLAUDE.md` for per-crate conventions and known
   rough edges.

Hold these in mind as the yardstick for Phase 2.

## Phase 1 -- mechanical sweep (deterministic, cheap, same every run)

Run these exact commands. They are the fast, repeatable core of the
pass. Substitute the crate name for `<crate>`. Record raw counts in the
report so a re-run is diffable at a glance.

**Static analysis.** The headline signal. Categorize; never fix.

```
cargo clippy -p <crate> --all-targets 2>&1 | grep -E "^(warning|error)" | sort | uniq -c | sort -rn
```

Note the dominant lint classes. A single antipattern repeated 100x
(e.g. `result_large_err` from one oversized error enum) is **one**
finding with a count, not 100 findings.

**Suppression inventory.** Every `#[allow(...)]` is a deliberate waiver;
confirm each is still justified.

```
grep -rn "#\[allow(" --include="*.rs" <crate>/src
```

**Debt markers.**

```
grep -rn -E "(TODO|FIXME|XXX|HACK)" --include="*.rs" <crate>/src
```

**Panic surface in non-test code.** `unwrap`/`expect`/`panic!`/
`unreachable!`/`todo!`/`unimplemented!` reachable at runtime. Most hits
are in tests (fine); the finding is any of these on a non-test code path
that can be driven by input.

```
grep -rn -E "\.unwrap\(\)|\.expect\(|panic!|unreachable!|todo!|unimplemented!" --include="*.rs" <crate>/src
```

**Formatting -- measure, do not act.** This workspace's style is
hand-maintained, **not** rustfmt-default. `cargo fmt --check` reports
thousands of false diffs workspace-wide; it is noise, not debt. Do
**not** run `cargo fmt`. Only flag formatting if a specific block is
visibly inconsistent with its own neighbors.

**Convention compliance.** The ASCII-only rule is enforceable by grep --
any non-ASCII byte in code, comments, or strings is a finding (the
dispatch-web outcome glyphs are the one authorized carve-out):

```
grep -rnP "[^\x00-\x7F]" --include="*.rs" <crate>/src
```

**Test posture (read, do not run a full campaign).** Record what
exists: count `#[test]`/`proptest!`/`#[cfg(test)]`, note presence of
`tests/`, fuzz targets, and any mutation-survivor notes already in
`STATUS.toml`. Do **not** kick off `cargo mutants` or `cargo llvm-cov`
unless the assignment explicitly asks for it -- those are expensive and
out of scope for the quick pass. Judge adequacy against the component
class in `docs/design/testing.md`.

**Dependency surface.** Read `<crate>/Cargo.toml`. Flag any dependency
not obviously justified by the component doc, any unpinned or
loosely-pinned version, and any new signature surface. Supply-chain
caution is a standing workspace anti-pattern.

## Phase 2 -- judgment review (the part grep cannot do)

These need reading. Go in this order; stop drilling a dimension once you
have a concrete finding or have satisfied yourself it is clean.

1. **Doc/code drift.** Does the public surface match
   `docs/components/<crate>.md`? Does behavior match the `docs/design/`
   doc it implements? Drift is the single most valuable thing this pass
   finds, because nothing else looks for it. Cite the doc line and the
   code line.
2. **STATUS.toml honesty.** Does `phase` match how finished the code
   actually is? Is `api_stable = true` on a surface that is visibly
   still moving? Are listed blockers still real; are real blockers
   listed?
3. **Cross-crate near-duplication.** Logic that is "almost the same" as
   another crate's and should be factored into a shared crate. Name the
   other crate and the duplicated concept; do not open its files.
4. **Composition divergence** (only for `compose-*` crates). Backends
   must share `compose-core`; backend-specific logic belongs only in
   materializer methods. Logic that should be in the shared core but was
   copied into a backend is a finding.
5. **Error handling.** Oversized error variants returned by value
   (`result_large_err`), errors swallowed or flattened to strings that
   lose context, `?` that discards a more specific error.
6. **`unsafe` justification.** Every `unsafe` block must have a clear,
   correct reason. An `unsafe` without an obvious invariant is a
   finding; so is one whose stated invariant does not actually hold.
7. **Async/blocking hazards** (for the daemon-class crates). Blocking
   I/O, heavy CPU, or lock-holding on an async executor thread; a
   single-flight or caching gap on a hot path.
8. **Comment discipline.** Multi-paragraph docstrings, comments that
   restate what the code already says, stale comments describing code
   that has since changed. The house rule is comment only the non-obvious
   WHY.

## Phase 3 -- write the report

One file, `review-reports/<crate>.md`. Structure it so two runs diff
cleanly:

```
# Review: <crate>  (commit <short-sha>, <ISO date>, model <tier>, phases <1|1+2>)

## Summary
- clippy: <N> warnings (<dominant lint> xM, ...)
- allow(): <N>   debt markers: <N>   non-test panic surface: <N>
- doc/code drift: <N findings>   cross-crate: <N>   other: <N>
- overall: <one sentence -- is this crate in good shape or not>

## Findings
### [BLOCKER] <short title>
file:line -- what is wrong, why it matters, one-line suggested fix.
### [MAJOR] ...
### [MINOR] ...
### [NOTE] ...

## Mechanical baseline (raw counts, for diffing re-runs)
<the Phase 1 numbers verbatim>
```

Rules for the report:

- **Severity.** BLOCKER = wrong behavior, unsound `unsafe`, or a broken
  doc contract. MAJOR = antipattern with real cost or notable drift.
  MINOR = local cleanup. NOTE = observation, no action implied.
- **Deterministic ordering.** Within a severity, order findings by
  `file:line`. This is what makes a re-run diffable: unchanged findings
  stay on the same lines, new ones slot in, fixed ones disappear.
- **Collapse repetition.** One antipattern repeated across the crate is
  one finding with a count and a representative `file:line`, plus "and N
  more sites".
- **Every finding is actionable and specific.** A `file:line`, what is
  wrong, why it matters, and a suggested fix. "Could be cleaner" is not a
  finding.
- **No fixes, no patches, no diffs in the report.** A suggested fix is
  one sentence of prose, not a code block to apply.

## Re-running

The pass is meant to be repeated. To review a crate again:

- Re-run Phase 1 verbatim -- the commands and their output ordering are
  stable, so the "Mechanical baseline" block diffs directly against the
  prior report. A clean re-run on an unchanged crate reproduces the same
  numbers.
- Diff the new report against the old one (`diff review-reports/<crate>.md`
  against a saved copy) to see what was fixed, what is new, and what
  still stands. Because findings are ordered by `file:line`, the diff is
  meaningful.
- The cheap path is "Phase 1 only" -- the mechanical sweep alone catches
  regressions in minutes. Reserve the full Phase 2 read for the first
  pass on a crate and after substantial churn.

## What this pass never does

- Never edits the crate, or any other crate, or any doc or `STATUS.toml`.
- Never runs `cargo fix`, `clippy --fix`, or `cargo fmt`.
- Never commits or stages anything (the report is untracked).
- Never opens another crate's files for editing to chase a cross-crate
  finding -- it notes it and stops.
- Never kicks off `cargo mutants` / `cargo llvm-cov` unless explicitly
  asked.
- Never prompts the maintainer to approve, reject, or promote anything --
  it reports state and stops.

## References

- Workspace conventions and anti-patterns: `CLAUDE.md`
- Architecture: [ARCHITECTURE.md](ARCHITECTURE.md)
- Per-component contracts: [components/](components/)
- Design docs (authoritative): [design/](design/)
- Testing discipline by component class: [design/testing.md](design/testing.md)
- Status protocol and schema: [design/status.md](design/status.md)
- Dependency ordering: [dependency-graph.md](dependency-graph.md)
