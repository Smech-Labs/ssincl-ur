//! Per-file license discovery for the Ur Project autobuilder.
//!
//! Given a source tree, [`detect`] walks the files, identifies plausible
//! license-text candidates by filename, runs each through [`askalono`]
//! against the bundled SPDX template store, and assembles a
//! [`LicenseReport`]: a per-file SPDX map, a conservative aggregate
//! (`<A> AND <B>` for distinct licenses), known-conflict pairs, and a list
//! of low-confidence matches for human review.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;

mod aggregate;
mod corpus;
mod detect;
mod normalize;
mod store;

pub use aggregate::{aggregate_spdx, find_conflicts};
pub use normalize::{grant_key, normalize_for_grouping};
pub use corpus::CORPUS;
pub use detect::{
    HIGH_CONFIDENCE, LOW_CONFIDENCE, MAX_FILE_BYTES, MatchOutcome, PreparedText, detect,
    detect_with_store, detect_with_store_filtered, match_prepared, match_prepared_with_thresholds,
    match_text,
    match_text_with_thresholds, rank_prepared, scan_contained, scan_contained_prepared,
    scan_contained_topdown_prepared,
};
pub use store::{Store, builtin_store, ranking_store};

/// Whether `spdx` names a license whose reference text is bundled into this
/// binary (a [`CORPUS`] template). The buildroot attestation uses this to
/// decide which discovered licenses need their operator reference text
/// pinned: a bundled text is already pinned by the toolchain version behind
/// `env_fingerprint`, so only non-bundled (operator-supplied) ids get a
/// `[[license_ref]]`. The input is a raw store id from
/// `LicenseReport.per_file` (always the `-only` form for GPL-family
/// licenses, since that is what the store carries), so no `-or-later`
/// normalization is needed here.
pub fn is_bundled(spdx: &str) -> bool {
    CORPUS.iter().any(|(id, _)| *id == spdx)
}

/// An SPDX license expression. Wraps a validated SPDX string so downstream
/// consumers don't need to re-validate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpdxExpression(String);

impl SpdxExpression {
    pub fn parse(s: &str) -> Result<Self, Error> {
        spdx::Expression::parse(s).map_err(|e| Error::InvalidSpdx(e.to_string()))?;
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub a: SpdxExpression,
    pub b: SpdxExpression,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseReport {
    /// Conservative SPDX expression covering every detected license in the
    /// tree. When multiple distinct licenses are found, they are joined with
    /// `AND` alphabetically -- the consumer is meant to look at this and
    /// decide whether the combination is actually a problem.
    pub aggregate: SpdxExpression,
    /// Per-file high-confidence matches keyed by relative path
    /// (relative to the `source_tree` argument passed to [`detect`]).
    ///
    /// `BTreeMap` -- not `HashMap` -- so iteration order is
    /// deterministic across runs and across hosts. HashMap's
    /// per-process hash randomization would otherwise turn any
    /// downstream serialization or hashing of the report into a
    /// reproducibility hazard, violating the crate's "same source
    /// tree -> same LicenseReport, byte-identical" mandate.
    pub per_file: BTreeMap<PathBuf, SpdxExpression>,
    /// Pairs of licenses whose combination warrants explicit review.
    pub conflicts: Vec<Conflict>,
    /// Files with a license-shaped text whose best match scored between
    /// [`LOW_CONFIDENCE`] and [`HIGH_CONFIDENCE`]. The maintainer is expected
    /// to review these by hand and either add a per-package override or
    /// improve the templates.
    pub low_confidence: Vec<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid SPDX expression: {0}")]
    InvalidSpdx(String),
    #[error("io error reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[cfg(test)]
mod is_bundled_tests {
    use super::*;

    #[test]
    fn bundled_ids_are_recognized_and_operator_ids_are_not() {
        assert!(is_bundled("MIT"));
        assert!(is_bundled("GPL-3.0-only"));
        // curl's license ships only in the operator corpus, never bundled.
        assert!(!is_bundled("curl"));
        assert!(!is_bundled("OpenSSL"));
        // every CORPUS entry must report bundled.
        for (id, _) in CORPUS {
            assert!(is_bundled(id), "{id} should be bundled");
        }
    }
}
