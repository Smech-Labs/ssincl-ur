//! The license-mcp corpus journal -- a SQLite database under
//! `data/license/journal.sqlite`.
//!
//! Two layers:
//!
//! - [`Journal::open_or_init`] applies the embedded migrations
//!   and exposes the raw connection for ad-hoc queries.
//! - Typed CRUD methods (`insert_pattern`, `list_patterns_by_status`,
//!   `promote_pattern`, `retire_pattern`, `materialize_store`)
//!   cover the corpus-curation hot path.
//!
//! All write methods are single-statement transactions in
//! autocommit mode; the connection's WAL configuration makes
//! that durable enough for our use case (one license-mcp
//! process, one writer at a time).
//!
//! The schema follows the same conventions designer's journal
//! does (ULID TEXT primary keys; RFC3339 millisecond UTC
//! timestamps emitted by sqlite's strftime; numbered SQL
//! migrations applied in order with the highest applied
//! version recorded in the `schema_version` table).

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Error;
use crate::id::{PatternEventId, PatternId};
use crate::model::PatternStatus;
use crate::rows::{NewPattern, Pattern, PatternEvent};
use crate::store_match::TemplateStore;

/// Highest schema version this binary knows how to apply.
///
/// On `open_or_init`, the journal is migrated up to this version
/// if it is older. A journal newer than this constant is treated
/// as a read-only foreign artifact -- the binary refuses to
/// downgrade-modify it. Today's value is 1; bump in lockstep
/// with each new migration file.
pub const SCHEMA_VERSION: i64 = 1;

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_initial.sql")),
];

/// Thin wrapper around a `rusqlite::Connection` carrying the
/// license-mcp corpus.
pub struct Journal {
    conn: Connection,
}

impl Journal {
    /// Open the journal at `path`, creating + migrating if
    /// absent. Pragmas (WAL, FK on, NORMAL sync) come from the
    /// migration itself so a hand-opened sqlite shell sees the
    /// same shape.
    pub fn open_or_init(path: &Path) -> Result<Self, Error> {
        let conn = Connection::open(path)?;
        apply_migrations(&conn)?;
        Ok(Self { conn })
    }

    /// Open an in-memory journal. Tests only.
    pub fn open_in_memory() -> Result<Self, Error> {
        let conn = Connection::open_in_memory()?;
        apply_migrations(&conn)?;
        Ok(Self { conn })
    }

    /// Borrow the underlying connection. Used by callers that
    /// want to run ad-hoc SQL the typed API doesn't cover.
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Read the highest applied schema version.
    pub fn schema_version(&self) -> Result<Option<i64>, Error> {
        let v: Option<i64> = self
            .conn
            .query_row(
                "SELECT MAX(version) FROM schema_version",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten();
        Ok(v)
    }

    // ---- patterns ----

    /// Insert a new pattern in `Candidate` status. The journal
    /// validates `spdx` with `spdx::Expression::parse_mode(LAX)`
    /// before the INSERT -- invalid expressions surface as
    /// [`Error::InvalidSpdx`] and nothing is written. Snippet
    /// text is stored verbatim; askalono handles canonicalization
    /// at match time.
    ///
    /// Emits a `created` row in `pattern_events` in the same
    /// (single-statement-per-call) autocommit window so the
    /// audit log mirrors the table state.
    pub fn insert_pattern(&self, new: &NewPattern) -> Result<PatternId, Error> {
        spdx::Expression::parse_mode(&new.spdx, spdx::ParseMode::LAX).map_err(|e| {
            Error::InvalidSpdx {
                expression: new.spdx.clone(),
                reason: e.to_string(),
            }
        })?;
        let id = PatternId::new();
        let now = now_rfc3339(&self.conn)?;
        self.conn.execute(
            "INSERT INTO patterns \
                 (id, snippet_text, spdx, status, created_by, created_at, hit_count) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![
                &id,
                &new.snippet_text,
                &new.spdx,
                PatternStatus::Candidate.as_str(),
                &new.created_by,
                &now,
            ],
        )?;
        self.conn.execute(
            "INSERT INTO pattern_events \
                 (id, pattern_id, event, from_status, to_status, decided_by, decided_at, note) \
             VALUES (?1, ?2, 'created', NULL, ?3, ?4, ?5, NULL)",
            params![
                &PatternEventId::new(),
                &id,
                PatternStatus::Candidate.as_str(),
                &new.created_by,
                &now,
            ],
        )?;
        Ok(id)
    }

    /// Look up a single pattern by id. Returns `Ok(None)` when
    /// the row does not exist (not an error -- callers commonly
    /// probe).
    pub fn get_pattern(&self, id: &PatternId) -> Result<Option<Pattern>, Error> {
        self.conn
            .query_row(
                "SELECT id, snippet_text, spdx, status, created_by, created_at, \
                        decided_by, decided_at, hit_count, retired_at, retire_reason \
                 FROM patterns WHERE id = ?1",
                params![id],
                row_to_pattern,
            )
            .optional()
            .map_err(Into::into)
    }

    /// List patterns in a given status, ordered by `created_at`
    /// (oldest first). Useful for the curation UI / agent tools.
    pub fn list_patterns_by_status(
        &self,
        status: PatternStatus,
    ) -> Result<Vec<Pattern>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, snippet_text, spdx, status, created_by, created_at, \
                    decided_by, decided_at, hit_count, retired_at, retire_reason \
             FROM patterns WHERE status = ?1 ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![status.as_str()], row_to_pattern)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// List every pattern in the journal, ordered by `created_at`
    /// (oldest first). The unfiltered variant of
    /// [`Self::list_patterns_by_status`]; used by the
    /// `pattern_list` MCP tool when the caller didn't request a
    /// status filter.
    pub fn list_all_patterns(&self) -> Result<Vec<Pattern>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, snippet_text, spdx, status, created_by, created_at, \
                    decided_by, decided_at, hit_count, retired_at, retire_reason \
             FROM patterns ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], row_to_pattern)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Advance a pattern through the lifecycle:
    ///   Candidate -> Proposed -> Curated
    ///
    /// Any other current state surfaces as
    /// [`Error::IllegalPatternTransition`]. Promoting a
    /// not-found id surfaces as [`Error::PatternNotFound`].
    ///
    /// Emits a `promoted` row in `pattern_events` carrying the
    /// (from, to) status pair plus the `note` (caller may pass
    /// None; the audit log keeps it as NULL).
    pub fn promote_pattern(
        &self,
        id: &PatternId,
        decided_by: &str,
        note: Option<&str>,
    ) -> Result<Pattern, Error> {
        let current = self.get_pattern(id)?.ok_or_else(|| Error::PatternNotFound {
            id: id.to_string(),
        })?;
        let next = match current.status {
            PatternStatus::Candidate => PatternStatus::Proposed,
            PatternStatus::Proposed => PatternStatus::Curated,
            PatternStatus::Curated => {
                return Err(Error::IllegalPatternTransition {
                    id: id.to_string(),
                    from: "curated",
                    action: "promote",
                });
            }
            PatternStatus::Retired => {
                return Err(Error::IllegalPatternTransition {
                    id: id.to_string(),
                    from: "retired",
                    action: "promote",
                });
            }
        };
        let now = now_rfc3339(&self.conn)?;
        self.conn.execute(
            "UPDATE patterns SET status = ?1, decided_by = ?2, decided_at = ?3 \
             WHERE id = ?4",
            params![next.as_str(), decided_by, &now, id],
        )?;
        self.conn.execute(
            "INSERT INTO pattern_events \
                 (id, pattern_id, event, from_status, to_status, decided_by, decided_at, note) \
             VALUES (?1, ?2, 'promoted', ?3, ?4, ?5, ?6, ?7)",
            params![
                &PatternEventId::new(),
                id,
                current.status.as_str(),
                next.as_str(),
                decided_by,
                &now,
                note,
            ],
        )?;
        self.get_pattern(id)?
            .ok_or_else(|| Error::PatternNotFound { id: id.to_string() })
    }

    /// Retire a pattern. Legal from any non-retired status.
    /// `reason` is mandatory: a silent retirement defeats the
    /// audit log, so [`Error::RetireReasonRequired`] surfaces if
    /// the caller passes an empty or whitespace-only string.
    pub fn retire_pattern(
        &self,
        id: &PatternId,
        decided_by: &str,
        reason: &str,
    ) -> Result<Pattern, Error> {
        if reason.trim().is_empty() {
            return Err(Error::RetireReasonRequired { id: id.to_string() });
        }
        let current = self.get_pattern(id)?.ok_or_else(|| Error::PatternNotFound {
            id: id.to_string(),
        })?;
        if current.status == PatternStatus::Retired {
            return Err(Error::IllegalPatternTransition {
                id: id.to_string(),
                from: "retired",
                action: "retire",
            });
        }
        let now = now_rfc3339(&self.conn)?;
        self.conn.execute(
            "UPDATE patterns SET status = ?1, decided_by = ?2, decided_at = ?3, \
                                  retired_at = ?3, retire_reason = ?4 \
             WHERE id = ?5",
            params![
                PatternStatus::Retired.as_str(),
                decided_by,
                &now,
                reason,
                id,
            ],
        )?;
        self.conn.execute(
            "INSERT INTO pattern_events \
                 (id, pattern_id, event, from_status, to_status, decided_by, decided_at, note) \
             VALUES (?1, ?2, 'retired', ?3, ?4, ?5, ?6, ?7)",
            params![
                &PatternEventId::new(),
                id,
                current.status.as_str(),
                PatternStatus::Retired.as_str(),
                decided_by,
                &now,
                reason,
            ],
        )?;
        self.get_pattern(id)?
            .ok_or_else(|| Error::PatternNotFound { id: id.to_string() })
    }

    /// Increment a pattern's `hit_count` by 1. Called by the
    /// scan path after a Proposed / Curated pattern matched a
    /// submission. Idempotent in the sense that double-counting
    /// is the caller's responsibility -- the journal trusts that
    /// each call represents one real match.
    pub fn increment_pattern_hit_count(&self, id: &PatternId) -> Result<(), Error> {
        let n = self.conn.execute(
            "UPDATE patterns SET hit_count = hit_count + 1 WHERE id = ?1",
            params![id],
        )?;
        if n == 0 {
            return Err(Error::PatternNotFound { id: id.to_string() });
        }
        Ok(())
    }

    /// Materialize a [`TemplateStore`] from every pattern
    /// currently in an active-matching status (Proposed or
    /// Curated). The bridge from the persisted corpus to the
    /// tier-3 matcher.
    ///
    /// Called once at server startup to populate the in-memory
    /// store; the server re-materializes whenever the corpus
    /// changes (e.g. after `resolve_unknown` or `promote_pattern`)
    /// to keep matches consistent with what's in the journal.
    pub fn materialize_store(&self) -> Result<TemplateStore, Error> {
        let mut store = TemplateStore::new();
        let mut stmt = self.conn.prepare(
            "SELECT spdx, snippet_text FROM patterns \
             WHERE status IN ('proposed', 'curated') \
             ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for r in rows {
            let (spdx, text) = r?;
            store.add(&spdx, &text);
        }
        Ok(store)
    }

    /// List every audit-log row for a pattern, oldest event
    /// first. Used by the curation UI to render the pattern's
    /// history; also handy for tests.
    ///
    /// Tiebreaker is sqlite's monotonic `rowid` rather than the
    /// row's ULID id, because ULIDs minted within the same
    /// millisecond have a random tail and would sort
    /// non-deterministically -- the audit log's chronological
    /// order is the load-bearing property here.
    pub fn list_pattern_events(
        &self,
        pattern_id: &PatternId,
    ) -> Result<Vec<PatternEvent>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, pattern_id, event, from_status, to_status, decided_by, decided_at, note \
             FROM pattern_events WHERE pattern_id = ?1 ORDER BY decided_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![pattern_id], row_to_pattern_event)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn apply_migrations(conn: &Connection) -> Result<(), Error> {
    // Migration 0001 carries the schema_version table itself
    // (and uses IF NOT EXISTS) so it is safe to apply
    // unconditionally on a fresh DB. Subsequent migrations gate
    // on the version they bump to.
    conn.execute_batch(MIGRATIONS[0].1)?;
    let current: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_version",
        [],
        |row| row.get(0),
    )?;
    for (version, sql) in MIGRATIONS.iter() {
        if *version <= current {
            continue;
        }
        conn.execute_batch(sql)?;
        conn.execute(
            "INSERT OR REPLACE INTO schema_version (version, applied_at) \
             VALUES (?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            params![version],
        )?;
    }
    // Always record migration 0001 even when nothing newer ran;
    // the first ever `open_or_init` lands here with current=0.
    if current < MIGRATIONS[0].0 {
        conn.execute(
            "INSERT OR REPLACE INTO schema_version (version, applied_at) \
             VALUES (?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            params![MIGRATIONS[0].0],
        )?;
    }
    Ok(())
}

fn now_rfc3339(conn: &Connection) -> Result<String, Error> {
    let s: String = conn.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
        [],
        |row| row.get(0),
    )?;
    Ok(s)
}

fn row_to_pattern(row: &rusqlite::Row<'_>) -> rusqlite::Result<Pattern> {
    let status_str: String = row.get(3)?;
    let status = PatternStatus::from_str(&status_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unknown pattern status {status_str:?} in journal"),
            )),
        )
    })?;
    Ok(Pattern {
        id: row.get(0)?,
        snippet_text: row.get(1)?,
        spdx: row.get(2)?,
        status,
        created_by: row.get(4)?,
        created_at: row.get(5)?,
        decided_by: row.get(6)?,
        decided_at: row.get(7)?,
        hit_count: row.get(8)?,
        retired_at: row.get(9)?,
        retire_reason: row.get(10)?,
    })
}

fn row_to_pattern_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<PatternEvent> {
    let from_status_str: Option<String> = row.get(3)?;
    let from_status = match from_status_str {
        Some(s) => Some(PatternStatus::from_str(&s).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unknown from_status {s:?} in pattern_events"),
                )),
            )
        })?),
        None => None,
    };
    let to_status_str: String = row.get(4)?;
    let to_status = PatternStatus::from_str(&to_status_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unknown to_status {to_status_str:?} in pattern_events"),
            )),
        )
    })?;
    Ok(PatternEvent {
        id: row.get(0)?,
        pattern_id: row.get(1)?,
        event: row.get(2)?,
        from_status,
        to_status,
        decided_by: row.get(5)?,
        decided_at: row.get(6)?,
        note: row.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store_match::{HIGH_CONFIDENCE, StoreMatchOutcome, match_store};

    fn fresh() -> Journal {
        Journal::open_in_memory().unwrap()
    }

    fn new_pattern(snippet: &str, spdx: &str) -> NewPattern {
        NewPattern {
            snippet_text: snippet.to_string(),
            spdx: spdx.to_string(),
            created_by: "test-agent".to_string(),
        }
    }

    const SAMPLE_HEADER: &str = "\
This file is part of the Example Project. Permission is hereby granted,
free of charge, to anyone obtaining a copy of this software to use it
under the terms of the MIT license. The software is provided as-is, with
no warranty of any kind, express or implied, including but not limited to
the warranties of merchantability and fitness for a particular purpose.
See the accompanying LICENSE file for the full text.
";

    #[test]
    fn fresh_journal_lands_at_schema_version_one() {
        let j = fresh();
        assert_eq!(j.schema_version().unwrap(), Some(SCHEMA_VERSION));
    }

    #[test]
    fn reopen_does_not_re_apply_migrations() {
        // open_or_init on an in-memory DB is a fresh DB each
        // time; for the "don't re-run" check we use a file.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        let _j1 = Journal::open_or_init(&path).unwrap();
        let j2 = Journal::open_or_init(&path).unwrap();
        assert_eq!(j2.schema_version().unwrap(), Some(SCHEMA_VERSION));
        // The schema_version table should have exactly one row
        // for version 1, not two; INSERT OR REPLACE handles that
        // but the test pins the contract.
        let n: i64 = j2
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM schema_version WHERE version = ?1",
                params![SCHEMA_VERSION],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(n, 1, "schema_version row was inserted twice on reopen");
    }

    #[test]
    fn insert_pattern_lands_as_candidate_with_audit_row() {
        let j = fresh();
        let id = j
            .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
            .unwrap();
        let row = j.get_pattern(&id).unwrap().expect("inserted pattern present");
        assert_eq!(row.snippet_text, SAMPLE_HEADER);
        assert_eq!(row.spdx, "MIT");
        assert_eq!(row.status, PatternStatus::Candidate);
        assert_eq!(row.created_by, "test-agent");
        assert_eq!(row.hit_count, 0);
        assert!(row.decided_by.is_none());
        assert!(row.decided_at.is_none());
        assert!(row.retired_at.is_none());
        assert!(row.retire_reason.is_none());

        let events = j.list_pattern_events(&id).unwrap();
        assert_eq!(events.len(), 1, "exactly one created event");
        assert_eq!(events[0].event, "created");
        assert!(events[0].from_status.is_none());
        assert_eq!(events[0].to_status, PatternStatus::Candidate);
        assert_eq!(events[0].decided_by, "test-agent");
    }

    #[test]
    fn insert_pattern_rejects_invalid_spdx() {
        let j = fresh();
        let err = j
            .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT AND nonsense fragment"))
            .unwrap_err();
        match err {
            Error::InvalidSpdx { expression, .. } => {
                assert!(expression.contains("nonsense"));
            }
            other => panic!("expected InvalidSpdx, got {other:?}"),
        }
        // And the journal should have no rows at all (atomic
        // insert; nothing partial got written).
        let n: i64 = j
            .conn()
            .query_row("SELECT COUNT(*) FROM patterns", [], |row| row.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn insert_pattern_accepts_deprecated_gpl_2_0() {
        // Same LAX-mode policy as tier 1: kernel-style `GPL-2.0`
        // (without `-only` / `-or-later`) is accepted because
        // upstream uses it.
        let j = fresh();
        j.insert_pattern(&new_pattern(SAMPLE_HEADER, "GPL-2.0"))
            .unwrap();
    }

    #[test]
    fn list_patterns_by_status_returns_only_matching_rows() {
        let j = fresh();
        let a = j.insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT")).unwrap();
        let b = j
            .insert_pattern(&new_pattern("other snippet text here", "Apache-2.0"))
            .unwrap();
        // Promote `b` to Proposed; `a` stays Candidate.
        j.promote_pattern(&b, "reviewer", Some("looks correct")).unwrap();

        let candidates = j
            .list_patterns_by_status(PatternStatus::Candidate)
            .unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].id, a);

        let proposed = j
            .list_patterns_by_status(PatternStatus::Proposed)
            .unwrap();
        assert_eq!(proposed.len(), 1);
        assert_eq!(proposed[0].id, b);

        let curated = j.list_patterns_by_status(PatternStatus::Curated).unwrap();
        assert!(curated.is_empty());
    }

    #[test]
    fn promote_walks_candidate_to_proposed_to_curated() {
        let j = fresh();
        let id = j
            .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
            .unwrap();
        let after_one = j.promote_pattern(&id, "alice", None).unwrap();
        assert_eq!(after_one.status, PatternStatus::Proposed);
        assert_eq!(after_one.decided_by.as_deref(), Some("alice"));
        assert!(after_one.decided_at.is_some());

        let after_two = j
            .promote_pattern(&id, "bob", Some("battle-tested"))
            .unwrap();
        assert_eq!(after_two.status, PatternStatus::Curated);
        assert_eq!(after_two.decided_by.as_deref(), Some("bob"));

        let events = j.list_pattern_events(&id).unwrap();
        assert_eq!(events.len(), 3, "created + 2 promoted = 3 events");
        assert_eq!(events[0].event, "created");
        assert_eq!(events[1].event, "promoted");
        assert_eq!(events[1].from_status, Some(PatternStatus::Candidate));
        assert_eq!(events[1].to_status, PatternStatus::Proposed);
        assert_eq!(events[2].event, "promoted");
        assert_eq!(events[2].from_status, Some(PatternStatus::Proposed));
        assert_eq!(events[2].to_status, PatternStatus::Curated);
        assert_eq!(events[2].note.as_deref(), Some("battle-tested"));
    }

    #[test]
    fn promote_rejects_already_curated() {
        let j = fresh();
        let id = j
            .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
            .unwrap();
        j.promote_pattern(&id, "alice", None).unwrap();
        j.promote_pattern(&id, "bob", None).unwrap();
        let err = j.promote_pattern(&id, "carol", None).unwrap_err();
        match err {
            Error::IllegalPatternTransition { from, action, .. } => {
                assert_eq!(from, "curated");
                assert_eq!(action, "promote");
            }
            other => panic!("expected IllegalPatternTransition, got {other:?}"),
        }
    }

    #[test]
    fn promote_rejects_retired() {
        let j = fresh();
        let id = j
            .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
            .unwrap();
        j.retire_pattern(&id, "alice", "false positive").unwrap();
        let err = j.promote_pattern(&id, "bob", None).unwrap_err();
        match err {
            Error::IllegalPatternTransition { from, action, .. } => {
                assert_eq!(from, "retired");
                assert_eq!(action, "promote");
            }
            other => panic!("expected IllegalPatternTransition, got {other:?}"),
        }
    }

    #[test]
    fn promote_unknown_id_returns_pattern_not_found() {
        let j = fresh();
        let fake = PatternId::new();
        let err = j.promote_pattern(&fake, "alice", None).unwrap_err();
        match err {
            Error::PatternNotFound { .. } => {}
            other => panic!("expected PatternNotFound, got {other:?}"),
        }
    }

    #[test]
    fn retire_requires_non_empty_reason() {
        let j = fresh();
        let id = j
            .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
            .unwrap();
        for empty in ["", "   ", "\t\n"] {
            let err = j.retire_pattern(&id, "alice", empty).unwrap_err();
            match err {
                Error::RetireReasonRequired { .. } => {}
                other => panic!("expected RetireReasonRequired for {empty:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn retire_from_any_active_status_succeeds_and_records_reason() {
        // From Candidate.
        {
            let j = fresh();
            let id = j
                .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
                .unwrap();
            let retired = j
                .retire_pattern(&id, "alice", "was a false positive")
                .unwrap();
            assert_eq!(retired.status, PatternStatus::Retired);
            assert_eq!(retired.retire_reason.as_deref(), Some("was a false positive"));
            assert!(retired.retired_at.is_some());
        }
        // From Proposed.
        {
            let j = fresh();
            let id = j
                .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
                .unwrap();
            j.promote_pattern(&id, "alice", None).unwrap();
            let retired = j.retire_pattern(&id, "alice", "moot now").unwrap();
            assert_eq!(retired.status, PatternStatus::Retired);
        }
        // From Curated.
        {
            let j = fresh();
            let id = j
                .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
                .unwrap();
            j.promote_pattern(&id, "alice", None).unwrap();
            j.promote_pattern(&id, "alice", None).unwrap();
            let retired = j.retire_pattern(&id, "alice", "supplanted").unwrap();
            assert_eq!(retired.status, PatternStatus::Retired);
        }
    }

    #[test]
    fn retire_rejects_already_retired() {
        let j = fresh();
        let id = j
            .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
            .unwrap();
        j.retire_pattern(&id, "alice", "first").unwrap();
        let err = j.retire_pattern(&id, "alice", "second").unwrap_err();
        match err {
            Error::IllegalPatternTransition { from, action, .. } => {
                assert_eq!(from, "retired");
                assert_eq!(action, "retire");
            }
            other => panic!("expected IllegalPatternTransition, got {other:?}"),
        }
    }

    #[test]
    fn increment_hit_count_bumps_by_one_each_call() {
        let j = fresh();
        let id = j
            .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
            .unwrap();
        for expected in 1..=3 {
            j.increment_pattern_hit_count(&id).unwrap();
            let row = j.get_pattern(&id).unwrap().unwrap();
            assert_eq!(row.hit_count, expected);
        }
    }

    #[test]
    fn increment_hit_count_unknown_id_errors() {
        let j = fresh();
        let fake = PatternId::new();
        let err = j.increment_pattern_hit_count(&fake).unwrap_err();
        match err {
            Error::PatternNotFound { .. } => {}
            other => panic!("expected PatternNotFound, got {other:?}"),
        }
    }

    #[test]
    fn materialize_store_includes_proposed_and_curated_excludes_others() {
        let j = fresh();
        let cand = j
            .insert_pattern(&new_pattern("candidate-snippet", "MIT"))
            .unwrap();
        let prop = j
            .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
            .unwrap();
        j.promote_pattern(&prop, "alice", None).unwrap();
        let cur = j
            .insert_pattern(&new_pattern(
                "other long enough text about software licenses and conditions and warranty",
                "Apache-2.0",
            ))
            .unwrap();
        j.promote_pattern(&cur, "alice", None).unwrap();
        j.promote_pattern(&cur, "bob", None).unwrap();
        let ret = j
            .insert_pattern(&new_pattern("retired snippet", "GPL-3.0"))
            .unwrap();
        j.retire_pattern(&ret, "alice", "false positive").unwrap();

        let store = j.materialize_store().unwrap();
        assert_eq!(
            store.len(),
            2,
            "store must contain exactly the Proposed and Curated patterns (not Candidate, not Retired)"
        );
        let _ = cand; // silence unused; the assertion already covers exclusion
    }

    #[test]
    fn materialize_store_matches_inserted_header_text() {
        // End-to-end tier-3 bridge: insert a header pattern,
        // promote to Proposed, materialize, and confirm the
        // store matches a (close-but-not-identical) instance of
        // the same header.
        let j = fresh();
        let id = j
            .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
            .unwrap();
        j.promote_pattern(&id, "alice", None).unwrap();

        let store = j.materialize_store().unwrap();
        assert_eq!(store.len(), 1);

        // Feed the same header back -- askalono should produce a
        // near-perfect self-match.
        match match_store(SAMPLE_HEADER.as_bytes(), &store) {
            StoreMatchOutcome::Found { spdx, score } => {
                assert_eq!(spdx, "MIT");
                assert!(
                    score >= HIGH_CONFIDENCE,
                    "self-match scored {score}, expected >= {HIGH_CONFIDENCE}"
                );
            }
            other => panic!("expected Found(MIT), got {other:?}"),
        }
    }

    #[test]
    fn materialize_store_empty_when_no_patterns() {
        let j = fresh();
        let store = j.materialize_store().unwrap();
        assert!(store.is_empty());
    }
}
