//! Per-file license discovery for the urlinux autobuilder.
//!
//! Given a source tree, [`detect`] walks the files, runs each plausible
//! license-text candidate through [`askalono`], and assembles a
//! [`LicenseReport`]: a per-file SPDX map, a conservative aggregate, and
//! flagged low-confidence cases for human review.

use std::collections::HashMap;
use std::path::PathBuf;

mod corpus;
mod store;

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
/// that may have known compatibility issues.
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
    /// `AND` -- the consumer is meant to look at this and decide whether the
    /// combination is actually a problem.
    pub aggregate: SpdxExpression,
    /// Per-file high-confidence matches.
    pub per_file: HashMap<PathBuf, SpdxExpression>,
    /// Pairs of licenses whose combination warrants explicit review.
    pub conflicts: Vec<Conflict>,
    /// Files with a license-shaped text whose best match scored below the
    /// confidence threshold. The maintainer is expected to review these by
    /// hand and either add a per-package override or improve the templates.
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

/// Detect licenses across a source tree.
///
/// Walks `source_tree`, identifies plausible license-text candidates, matches
/// them against the built-in template store, and returns a [`LicenseReport`].
pub fn detect(source_tree: &std::path::Path) -> Result<LicenseReport, Error> {
    let _ = source_tree;
    // Stub: implementation lands in a follow-up commit.
    Ok(LicenseReport {
        aggregate: SpdxExpression::parse("NOASSERTION")?,
        per_file: HashMap::new(),
        conflicts: Vec::new(),
        low_confidence: Vec::new(),
    })
}
