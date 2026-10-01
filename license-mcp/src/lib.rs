//! license-mcp: per-file license detection over a curated pattern
//! corpus, served to agents (license-mcp) and reviewers (license-api).

#![forbid(unsafe_code)]

pub mod aggregate;
mod error;
pub mod gnu_notice;
pub mod http;
mod id;
mod journal;
mod manifest;
pub mod mcp;
pub mod mcp_client;
mod model;
pub mod opinion;
pub mod notice;
pub mod reference;
mod rows;
pub mod scan;
mod spdx_tag;
mod store_match;

pub use aggregate::{
    AggregateResult, AggregationPolicy, DEFAULT_SKIP_PATTERNS, EXCLUDED_SAMPLE_MAX,
    aggregate as aggregate_report, default_policy_skips,
};
pub use error::Error;
pub use id::{PatternEventId, PatternId, ScanId, UnknownId};
pub use journal::{CustomStoreSnapshot, Journal, SCHEMA_VERSION};
pub use model::PatternStatus;
pub use rows::{
    BlacklistEntry, NewPattern, NewScan, Opinion, Pattern, PatternEvent, Scan, TranslationEntry,
    RetriageReport, UnknownGroup, UnknownRow,
};
pub use scan::{
    DetectionSource, LowConfidenceHit, MAX_FILE_BYTES, PerFile, ScanReport, ScanStats,
    Submission, Unknown, scan_submissions, unknown_worth_persisting,
};
pub use spdx_tag::{SpdxTagOutcome, detect_spdx_tag};
pub use store_match::{
    HIGH_CONFIDENCE, LOW_CONFIDENCE, StoreMatchOutcome, TemplateStore, builtin_store, match_store,
    ranking_store,
};

/// Crate version, exposed so external smoke tests can prove the
/// crate is linked rather than mocked.
pub const VERSION: &str = version_stamp::VERSION;
