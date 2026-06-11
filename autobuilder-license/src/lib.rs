//! Per-file license discovery for the urlinux autobuilder.
//!
//! Given a source tree, [`detect`] walks the files, identifies plausible
//! license-text candidates by filename, runs each through [`askalono`]
//! against the bundled SPDX template store, and assembles a
//! [`LicenseReport`]: a per-file SPDX map, a conservative aggregate
//! (`<A> AND <B>` for distinct licenses), known-conflict pairs, and a list
//! of low-confidence matches for human review.

use std::collections::BTreeMap;
use std::path::PathBuf;

mod aggregate;
mod corpus;
mod detect;
mod store;

pub use aggregate::{aggregate_spdx, find_conflicts};
pub use corpus::CORPUS;
pub use detect::{
    HIGH_CONFIDENCE, LOW_CONFIDENCE, MAX_FILE_BYTES, MatchOutcome, PreparedText, detect,
    detect_with_store, detect_with_store_filtered, match_prepared, match_prepared_with_thresholds,
    match_text,
    match_text_with_thresholds, scan_contained, scan_contained_prepared,
};
pub use store::{Store, builtin_store};

/// An SPDX license expression. Wraps a validated SPDX string so downstream
/// consumers don't need to re-validate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpdxExpression(String);

impl SpdxExpression {
    /// Parse and validate an SPDX expression string.
    pub fn parse(s: &str) -> Result<Self, Error> {
        spdx::Expression::parse(s).map_err(|e| Error::InvalidSpdx(e.to_string()))?;
        Ok(Self(s.to_string()))
    }

    /// The validated SPDX string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A conflict surfaced by the aggregator: two licenses present in the tree
/// whose combination warrants explicit maintainer review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub a: SpdxExpression,
    pub b: SpdxExpression,
    pub reason: String,
}

/// The result of license detection across a source tree.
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

/// Errors raised by license detection.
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
