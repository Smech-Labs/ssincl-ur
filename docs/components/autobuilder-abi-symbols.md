# autobuilder-abi-symbols

**Layer:** Autobuilder
**Sizing:** M (~5 weeks)
**Status:** Not started

## Purpose

Precision filter for `autobuilder-rebuild`. Implements the
`AbiSymbolsFilter` hook: given a proposed rebuild job (consumer C is
scheduled for rebuild because library L changed), decide whether C
*actually* depends on a symbol that changed. If not, drop the job.

The conservative trigger in `autobuilder-rebuild` over-rebuilds by
design (no false negatives). This component lowers the rebuild
count by inspecting symbol-level changes and dropping rebuilds whose
consumer doesn't reference any changed symbol.

Specified in [`design/abi-rebuild.md`](../design/abi-rebuild.md)
under "What counts as an ABI break".

## Position in architecture

- **Depends on:** pkg-format (manifest schema), autobuilder-rebuild
  (the `AbiSymbolsFilter` trait + `RebuildJob` types), `object`
  crate (Rust-native ELF reader).
- **Depended on by:** signing-farm-controller (passes an instance
  into `autobuilder-rebuild::propagate`). Dispatcher does not link
  this crate.

Tier 6 in the dependency graph: depends on autobuilder-rebuild
(Tier 5).

## Why pure-Rust ELF, not libabigail/abidiff

- Supply-chain hygiene: the Ur Project is Rust-native; pulling
  `libabigail` adds a C++ binary dep + its libxml2 / libelf chain
  to the build farm.
- Reproducibility: an external binary's version drift would silently
  change filter decisions across farms. An in-tree analyzer pins
  behaviour to the crate version.
- Scope match: the only question we ask is "did any symbol C
  references actually change shape or disappear?" That's well
  within the `object` crate's capabilities; abidiff's deeper
  analysis (vtable layout, DWARF type comparison) is helpful but
  not required for MVP.

`abidiff` may still be useful as an *additional* signal in a future
cross-check mode (compare in-tree result with external tool, flag
disagreements). Out of scope for MVP.

## Per-language analyzer scope

| Language | MVP | Notes |
|---|---|---|
| C / ELF | yes | Exported symbol set, soname, GNU symbol versioning (`@@`). The bulk of the problem. |
| C++ | partial | Mangled-name set diff; signature changes surface as name changes via Itanium ABI mangling. Vtable layout diffs require DWARF -- follow-on. |
| Rust | yes | Compare crate-metadata hash from `.rmeta` / `.rlib`; any change = ABI break (no finer granularity at this layer). |
| Python C ext | follow-on | Inspect `PyInit_*` symbol + `Py_LIMITED_API` flag. Small but Python-specific code path. |
| Kernel kABI | no | Out of scope. Kernel modules have their own ABI tracking (`modules.symvers`) and a separate rebuild story. |

Each analyzer is an internal module behind a single `Analyzer` trait
so the per-language code stays contained.

## Public API surface (planned)

```rust
pub struct SymbolsFilter {
    analyzers: Vec<Box<dyn Analyzer>>,
    decision_log: DecisionLog,
}

impl SymbolsFilter {
    pub fn new() -> Self;
    pub fn with_analyzer(self, a: Box<dyn Analyzer>) -> Self;
    pub fn decisions(&self) -> &DecisionLog;
}

impl autobuilder_rebuild::AbiSymbolsFilter for SymbolsFilter {
    fn filter(
        &self,
        job: &RebuildJob,
        ctx: &FilterCtx,
    ) -> Option<RebuildJob>;
}

/// Internal trait. One impl per language family.
trait Analyzer {
    fn applies_to(&self, ctx: &FilterCtx) -> bool;
    fn diff_changed_symbols(
        &self,
        old: &Manifest,
        new: &Manifest,
    ) -> Vec<ChangedSymbol>;
    fn consumer_references(
        &self,
        consumer: &Manifest,
        changed: &[ChangedSymbol],
    ) -> Vec<ChangedSymbol>;
}

pub struct ChangedSymbol {
    pub name: String,
    pub kind: ChangeKind,
    pub language: Language,
}

pub enum ChangeKind {
    Removed,
    SignatureChanged,    // mangled name changed, or GNU version bumped
    SymbolVersionBumped, // libfoo.so.1 -> libfoo.so.2 via @@
    Added,               // not a break; recorded for completeness
}

/// Audit record. Every filter decision (keep or drop) is logged
/// here so operators can ask "why was A's rebuild skipped?" and
/// get a definite answer.
pub struct DecisionLog { /* ... */ }

pub struct Decision {
    pub job: RebuildJobRef,
    pub outcome: DecisionOutcome,
    pub changed_in_lib: Vec<ChangedSymbol>,
    pub referenced_by_consumer: Vec<ChangedSymbol>,
    pub rationale: String,
}

pub enum DecisionOutcome {
    Keep,
    Drop,
    KeepConservative, // analyzer couldn't decide; defaulted to keep
}
```

## Key invariants

- **Conservative default.** If any analyzer returns "can't decide"
  for a given job, the filter keeps the job. False positives
  (filtering when we shouldn't) ship breakage; false negatives
  (failing to filter when we could) waste CPU. The asymmetry is
  load-bearing.
- **Deterministic.** Same (job, manifests) inputs -> identical
  decision and identical decision-log entry.
- **No I/O during filtering.** Manifests are loaded by the caller
  and passed in via `FilterCtx`. The filter is a pure function
  over those inputs.
- **No cross-job state.** Each job is decided independently; the
  decision log is append-only.
- **Auditable.** Every Drop decision records the symbol-set diff
  it relied on. An operator reviewing a skipped rebuild can see
  exactly which library symbols changed and exactly which subset
  of those the consumer referenced (empty subset = skip).
- **Per-analyzer isolation.** A bug in the C++ analyzer cannot
  cause the C analyzer to make a wrong decision. Failures in one
  analyzer surface as KeepConservative on jobs that needed it.

## Test requirements

- **Unit:**
  - ELF analyzer: removed symbol, added symbol, signature change
    (via mangled-name diff), GNU symbol version bump, soname diff.
  - Rust analyzer: rmeta hash compare.
  - C++ analyzer: Itanium-mangled name set diff; positive and
    negative cases.
  - Decision log records all required fields.
- **Integration:**
  - Fixture pair: libB v1 with symbols `{a, b, c}`, libB v2 with
    symbols `{a, b, c, d}` (additive only). Consumer A references
    `{a, b}`. Filter must Drop A's rebuild.
  - Fixture pair: libB v1 `{a, b, c}`, libB v2 `{a, b'}` (removed
    c, changed b). Consumers referencing `{c}` Keep; consumers
    referencing only `{a}` Drop.
  - Major soname bump with strict-superset symbol set: Drop the
    consumer rebuilds (the "rename + compat" case in the design
    doc).
- **Property:**
  - Random (libB symbol set, consumer reference set) pairs: every
    Drop is justified by an empty
    `referenced_by_consumer` intersection. Every Keep is justified
    by either a non-empty intersection or a KeepConservative
    rationale.
- **Real-world replay:**
  - Run the filter against archived ClearLinux ABI bumps where the
    actual downstream impact is known. Measure false-positive and
    false-negative rates on real data. Use this as the calibration
    feedback loop -- this knob (which symbol-change classes count
    as "breaking") needs empirical tuning, similar to
    [[autobuilder-license-recalibrate]].

## Acceptance criteria for MVP

- [ ] ELF analyzer correctly diffs symbol sets and detects all four
      `ChangeKind` variants.
- [ ] Rust analyzer compares rmeta hashes.
- [ ] C++ analyzer diffs Itanium-mangled name sets.
- [ ] `SymbolsFilter::filter` produces Drop only when the consumer
      references zero changed symbols.
- [ ] Decision log records every decision with full rationale.
- [ ] Coverage >=90%.
- [ ] Empirical false-positive rate measured against a ClearLinux
      replay corpus; documented in `STATUS.toml` notes.

## Out of scope

- **Vtable / DWARF type analysis** for C++. Mangled-name diff
  catches signature changes; vtable-layout-only changes (rare but
  real) are a follow-on.
- **Python ABI**, **kernel kABI**: not in MVP; Python is a small
  follow-on, kABI is a separate problem.
- **Cross-tool agreement check.** Comparing in-tree result with
  `abidiff` as a paranoia mode -- nice-to-have, not MVP.
- **Filter chaining.** Single filter instance per call site. If we
  need to compose multiple filters later, that's a wrapping pattern
  the caller implements, not a feature of this crate.
