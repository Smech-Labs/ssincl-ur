# autobuilder-license

**Layer:** Autobuilder
**Sizing:** S (~2 weeks)
**Status:** MVP (100%); shipped and consumed by autobuilder-core

## Purpose

Per-file license discovery via askalono. Aggregates per-file matches into a package-level SPDX expression. Surfaces conflicts as warnings.

## Position in architecture

- **Depends on:** askalono (text matching), `spdx` (expression parsing),
  `walkdir`. The reference texts come from this crate's own `CORPUS` /
  `Store`, not from askalono's bundled cache, so the corpus is versioned
  with the crate.
- **Depended on by:** autobuilder-core.

## Public API surface

```rust
pub fn detect(source_tree: &Path) -> Result<LicenseReport, Error>;
pub fn detect_with_store(source_tree: &Path, store: &Store) -> Result<LicenseReport, Error>;
pub fn detect_with_store_filtered(
    source_tree: &Path,
    store: &Store,
    allow: Option<&BTreeSet<PathBuf>>,
) -> Result<LicenseReport, Error>;

pub struct LicenseReport {
    pub aggregate: SpdxExpression,
    pub per_file: BTreeMap<PathBuf, SpdxExpression>,
    pub conflicts: Vec<Conflict>,
    pub low_confidence: Vec<PathBuf>,
}

pub struct SpdxExpression(String);   // parse() validates; as_str() reads back
pub struct Conflict { pub a: SpdxExpression, pub b: SpdxExpression, pub reason: String }
pub enum Error { InvalidSpdx(String), Io { path: PathBuf, source: io::Error } }

// Corpus / matching internals, exposed for tools that need them.
pub use aggregate::{aggregate_spdx, find_conflicts};
pub use corpus::CORPUS;
pub use store::{Store, builtin_store, ranking_store};
pub use normalize::{grant_key, normalize_for_grouping};

impl Store {
    // Load every <spdx-id>.txt in dir; returns the count loaded.
    pub fn extend_from_reference_dir(&mut self, dir: &Path) -> Result<usize, Error>;
    pub fn extend_from_reference_dir_for_ranking(&mut self, dir: &Path) -> Result<usize, Error>;
}
pub use detect::{
    HIGH_CONFIDENCE, LOW_CONFIDENCE, MAX_FILE_BYTES, MatchOutcome, PreparedText,
    match_prepared, match_prepared_with_thresholds, match_text,
    match_text_with_thresholds, scan_contained, scan_contained_prepared,
    rank_prepared, scan_contained_topdown_prepared,
};

/// Whether `spdx` names a license whose reference text is bundled into the
/// binary. The buildroot attestation uses this to decide which discovered
/// licenses need operator-supplied reference text pinned.
pub fn is_bundled(spdx: &str) -> bool;
```

`per_file` is a `BTreeMap`, not a `HashMap`: iteration order has to be
deterministic across runs and hosts, or serializing the report becomes a
reproducibility hazard.

`extend_from_reference_dir` skips `deprecated_*`, exception ids (the
ranking variant keeps them), non-`.txt` names and texts byte-identical to
one already loaded. A `read_dir` failure (including a missing dir) or a
per-file read error is `Error::Io` with the path; only a file vanishing
mid-scan is skipped. An existing empty dir is `Ok(0)`; the caller decides
whether that is acceptable (autobuilder-core fails the build, license-api
serves an unseeded node on the bundled corpus with a warning).

The helpers license-mcp's review surface uses:

- `ranking_store()` is the bundled corpus as match-data-only templates,
  and `rank_prepared(store, text, limit)` returns the `limit` best
  `(id, score)` pairs with no confidence floor -- a reviewer shortlist,
  not a verdict; ties break on the id.
- `scan_contained_topdown_prepared` is `scan_contained_prepared` with
  askalono's TopDown strategy instead of Elimination, for attribution
  documents where Elimination stalls on a near-variant sibling. It is
  slower; run it only after Elimination found nothing.
- `normalize_for_grouping(text)` folds a notice to a key that ignores
  copyright holders, years, comment syntax and line wrapping;
  `grant_key(text)` narrows that to the span from the first grant verb
  to the end of the line holding the last one. Both return an empty
  string for text with no groupable evidence, which callers must not
  group on.

`detect_with_store_filtered`'s `allow` set restricts the walk to paths that
existed in the pristine source tree (post-unpack, post-patch, pre-build), so
a license file a build step generates cannot enter the report.

## Key invariants

- Detection is deterministic given the same source tree.
- High-confidence matches go into per-file map; low-confidence flagged separately for review.
- Aggregate SPDX is conservative: when files have different licenses, the aggregate is "<A> AND <B>" not just "<A>" (to flag the compatibility question).

## Test requirements

- **Unit:** known-license fixtures (GPL-3.0, MIT, Apache-2.0, BSD-3-Clause variants).
- **Edge cases:** dual-licensed files, files with embedded license headers vs separate LICENSE files.
- **Integration:** >=10 real upstream projects with known license stacks; verify aggregate matches reality.

## Acceptance criteria for MVP

- [x] Detects mainstream OSS licenses with high precision.
- [x] Surfaces low-confidence cases for human review.
- [x] Aggregate SPDX is correct for >=10 hand-checked real packages.
- [x] Coverage >=90%.

## References

- askalono: https://github.com/jpeddicord/askalono
- SPDX expressions: https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/
