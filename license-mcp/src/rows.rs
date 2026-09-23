//! Row-shaped types for the journal tables. These are the input
//! shapes for `Journal::insert_*` and the output shapes for
//! `Journal::get_*` / `Journal::list_*`.
//!
//! Kept in their own module so call sites can `use crate::rows::*`
//! and not have to type `crate::journal::NewPattern` everywhere.

use crate::id::{PatternEventId, PatternId, ScanId, UnknownId};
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

/// Input shape for [`crate::Journal::insert_scan`]. Timings and
/// counts are computed by the caller (typically the MCP scan
/// tool around its `scan_submissions` call) and handed in; the
/// journal fills in the id only.
#[derive(Debug, Clone)]
pub struct NewScan {
    pub started_at: String,
    pub finished_at: String,
    pub submission_count: i64,
    pub matched_count: i64,
    pub unknown_count: i64,
}

/// A row from the `scans` table -- one record per `scan` MCP
/// call. Used for audit + the (future) "show me past scans" UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    pub id: ScanId,
    pub started_at: String,
    pub finished_at: String,
    pub submission_count: i64,
    pub matched_count: i64,
    pub unknown_count: i64,
}

/// A row from the `unknowns` table. Each scan that emitted
/// `no_match` verdicts writes one row per file here; the agent
/// later picks an SPDX expression for the snippet via
/// `resolve_unknown`, which inserts a Candidate pattern AND
/// fills in `resolved_by_pattern_id` + `resolved_at`.
#[derive(Debug, Clone, PartialEq)]
pub struct UnknownRow {
    pub id: UnknownId,
    pub scan_id: ScanId,
    pub label: String,
    pub snippet: String,
    pub created_at: String,
    /// `None` until the agent runs `resolve_unknown` against
    /// this id.
    pub resolved_by_pattern_id: Option<PatternId>,
    pub resolved_at: Option<String>,
    /// The low-confidence askalono suggestion captured at scan
    /// time ("probably MIT, confirm"); NULL for true residue.
    pub suggested_spdx: Option<String>,
    /// The suggestion's confidence score (0.0..1.0); NULL when
    /// there is no suggestion.
    pub suggested_score: Option<f32>,
    /// How many files in the scan shared byte-identical evidence
    /// (same snippet + suggestion). 1 for a unique file or any
    /// row from the interactive MCP scan path; >1 when the
    /// session-scan finish handler collapsed a repeated header
    /// (a gcc tree's GPL boilerplate) into this representative.
    pub occurrences: i64,
}

/// An advisory reading of one review item's snippet (migration 0010).
/// Nothing books or aggregates from it.
#[derive(Debug, Clone, PartialEq)]
pub struct Opinion {
    pub id: String,
    pub unknown_id: String,
    /// Canonical SPDX, or None for "not a license grant".
    pub spdx: Option<String>,
    pub confidence: f64,
    pub rationale: String,
    pub model: String,
    pub decided_by: String,
    pub created_at: String,
}

/// One entry of the collapsed review queue: every unresolved unknown
/// carrying the same license notice, however different the header prose
/// around it. Produced by [`crate::Journal::list_unresolved_groups`].
///
/// This is a *review* grouping. No verdict, pattern text, or aggregate
/// SPDX is derived from it, so a coarse or stale key costs review
/// efficiency and never correctness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownGroup {
    /// The shared key, prefixed by how it was derived: `grant:<notice>`
    /// when the snippet carries grant language, `snippet:<text>` for the
    /// residue that grants nothing and can only group byte-identically.
    pub group_key: String,
    /// Unresolved `unknowns` rows in this group.
    pub rows: i64,
    /// Files behind those rows -- the sum of their `occurrences`. This
    /// is the number that says how much work one decision clears.
    pub files: i64,
    /// Lowest-id member, as a stable handle for the reviewer to open.
    /// This is the id the resolve / exclude endpoints take.
    pub representative: UnknownId,
    /// Distinct `suggested_spdx` values among the members. Anything
    /// above 1 means the scanner guessed inconsistently across files
    /// that share a notice -- worth a look before deciding the group.
    pub distinct_suggestions: i64,
    /// Representative's file path, so the reviewer can see what kind of
    /// file this notice came off.
    pub label: String,
    /// Representative's full stored evidence -- the header as captured,
    /// not the stripped key. What a reviewer should actually read.
    pub snippet: String,
    /// Representative's scanner suggestion, if it had one.
    pub suggested_spdx: Option<String>,
}

/// Outcome of [`crate::Journal::retriage_unresolved`]: how much of the
/// queue an exact parser can already answer, broken down by which tier
/// answered and what it said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetriageReport {
    /// Unresolved rows examined.
    pub visited: usize,
    /// Answered by the `SPDX-License-Identifier:` short-circuit.
    pub by_spdx_tag: usize,
    /// Answered by the GNU notice grammar.
    pub by_gnu_notice: usize,
    /// Answered by a verbatim steward-published short-form notice.
    pub by_standard_notice: usize,
    /// Left queued because the evidence declares two different SPDX
    /// tags. That is a genuine review question, not residue.
    pub left_tag_conflict: usize,
    /// Left queued because no exact parser had an answer. The bulk --
    /// these are what curation is actually for.
    pub left_unanswered: usize,
    /// Counts per SPDX expression booked, for eyeballing the result
    /// before trusting it.
    pub by_spdx: std::collections::BTreeMap<String, usize>,
}

/// A row from the `blacklist` table -- vague SPDX-looking
/// tokens that the resolve_unknown gate rejects. Lifted in
/// shape from autospec's `license_blacklist` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlacklistEntry {
    pub token: String,
    pub decided_by: String,
    pub decided_at: String,
    pub retired_at: Option<String>,
    pub retire_reason: Option<String>,
}

/// A row from the `excluded_snippets` table -- the curator
/// disposition for "this file carries no license." Keyed on the
/// snippet text so the suppression is content-addressed and
/// survives rescans; `id` is the stable handle for the retire
/// route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedEntry {
    pub id: String,
    pub snippet_text: String,
    pub label_sample: Option<String>,
    pub decided_by: String,
    pub decided_at: String,
    pub retired_at: Option<String>,
    pub retire_reason: Option<String>,
}

/// A row from the `translations` table -- canonicalization
/// rules applied to agent-returned SPDX strings before
/// validation. Lifted in shape from autospec's
/// `license_translations` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslationEntry {
    pub from_string: String,
    pub to_string: String,
    pub decided_by: String,
    pub decided_at: String,
    pub retired_at: Option<String>,
    pub retire_reason: Option<String>,
}
