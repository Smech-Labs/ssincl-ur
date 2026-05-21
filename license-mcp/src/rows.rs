//! Row-shaped types for the journal tables. These are the input
//! shapes for `Journal::insert_*` and the output shapes for
//! `Journal::get_*` / `Journal::list_*`.
//!
//! Kept in their own module so call sites can `use crate::rows::*`
//! and not have to type `crate::journal::NewPattern` everywhere.

use crate::id::{PatternEventId, PatternId};
use crate::model::PatternStatus;

/// Input shape for [`crate::Journal::insert_pattern`].
///
/// Every field is required; the journal fills in id, status
/// (always `Candidate` at insert time), created_at, and
/// initial hit_count = 0.
#[derive(Debug, Clone)]
pub struct NewPattern {
    /// The header text askalono will fuzzy-match against.
    pub snippet_text: String,
    /// SPDX expression the snippet represents. The journal
    /// validates this with `spdx::Expression::parse_mode(LAX)`
    /// before the INSERT; an invalid value surfaces as
    /// `Error::InvalidSpdx` and no row is written.
    pub spdx: String,
    /// Agent name (typically the MCP client's persona) or human
    /// operator name. Stored verbatim in `created_by`.
    pub created_by: String,
}

/// A row from the `patterns` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    pub id: PatternId,
    pub snippet_text: String,
    pub spdx: String,
    pub status: PatternStatus,
    pub created_by: String,
    pub created_at: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<String>,
    pub hit_count: i64,
    pub retired_at: Option<String>,
    pub retire_reason: Option<String>,
}

/// A row from the `pattern_events` table -- the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternEvent {
    pub id: PatternEventId,
    pub pattern_id: PatternId,
    /// One of: "created", "promoted", "retired". The journal
    /// emits these strings; future event kinds get added in a
    /// later migration alongside whatever feature needs them.
    pub event: String,
    pub from_status: Option<PatternStatus>,
    pub to_status: PatternStatus,
    pub decided_by: String,
    pub decided_at: String,
    pub note: Option<String>,
}
