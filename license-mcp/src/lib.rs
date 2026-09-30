//! license-mcp: a standalone MCP server for per-file license
//! detection.
//!
//! The crate is in early scaffold. See
//! `docs/components/license-mcp.md` for the design; `STATUS.toml`
//! tracks where on that spec the code currently stands.
//!
//! Public API at scaffold time is intentionally tiny: an error
//! type, a binary build target (the MCP server itself), and a
//! `VERSION` constant so callers can sanity-check the crate is
//! linked. The richer types (`LicenseReport`, the scan tiers,
//! the MCP tool surface) land as the implementation slices fill
//! in -- the surface stays unstable (`api_stable = false` in
//! `STATUS.toml`) until the MVP gates in the spec are met.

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
