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
//! A write that touches more than one row set (a pattern and its
//! audit event, an exclusion and the rows it clears, a migration and
//! its ledger row) commits as one transaction.
//!
//! The schema follows the same conventions designer's journal
//! does (ULID TEXT primary keys; RFC3339 millisecond UTC
//! timestamps emitted by sqlite's strftime; numbered SQL
//! migrations applied in order with the highest applied
//! version recorded in the `schema_version` table).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Error;
use crate::id::{PatternEventId, PatternId, ScanId, UnknownId};
use crate::model::PatternStatus;
use crate::rows::{
    BlacklistEntry, ExcludedEntry, NewPattern, NewScan, Pattern, PatternEvent, Scan,
    RetriageReport, TranslationEntry, UnknownGroup, UnknownRow,
};
use crate::store_match::TemplateStore;

/// Highest schema version this binary knows how to apply.
///
/// On `open_or_init`, the journal is migrated up to this version
/// if it is older. A journal newer than this constant is refused
/// untouched ([`Error::JournalTooNew`]) -- the binary never
/// downgrade-modifies it. Bump in lockstep with each new migration file.
pub const SCHEMA_VERSION: i64 = 11;

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_initial.sql")),
    (2, include_str!("../migrations/0002_scans_and_unknowns.sql")),
    (
        3,
        include_str!("../migrations/0003_blacklist_and_translations.sql"),
    ),
    (4, include_str!("../migrations/0004_unknown_suggestion.sql")),
    (5, include_str!("../migrations/0005_unknown_score.sql")),
    (
        6,
        include_str!("../migrations/0006_unknown_occurrences.sql"),
    ),
    (
        7,
        include_str!("../migrations/0007_excluded_snippets.sql"),
    ),
    (8, include_str!("../migrations/0008_unknown_group_key.sql")),
    (9, include_str!("../migrations/0009_unknown_retriage.sql")),
    (10, include_str!("../migrations/0010_opinions.sql")),
    (
        11,
        include_str!("../migrations/0011_unknown_snippet_prefix.sql"),
    ),
];

/// Snapshot returned by [`Journal::materialize_store`].
///
/// The askalono Store is keyed by **pattern_id** (not SPDX),
/// because two distinct patterns can share an SPDX expression
/// (e.g. an MIT header from project A and another from project
/// B; both are valid MIT but the snippets differ enough that
/// they need separate templates). The companion map looks up
/// the (PatternId, spdx) tuple for the askalono name a match
/// reports, so callers can both surface the SPDX to the agent
/// and bump the pattern's hit_count.
pub struct CustomStoreSnapshot {
    pub store: TemplateStore,
    pub by_template_name: HashMap<String, (PatternId, String)>,
}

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

    pub fn open_in_memory() -> Result<Self, Error> {
        let conn = Connection::open_in_memory()?;
        apply_migrations(&conn)?;
        Ok(Self { conn })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Run `f` in a transaction, or inline when the caller already
    /// holds one (SQLite does not nest BEGIN).
    pub(crate) fn atomically<T, E: From<rusqlite::Error>>(
        &self,
        f: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        if !self.conn.is_autocommit() {
            return f();
        }
        let tx = self.conn.unchecked_transaction()?;
        let v = f()?;
        tx.commit()?;
        Ok(v)
    }

    /// Read the highest applied schema version.
    pub fn schema_version(&self) -> Result<Option<i64>, Error> {
        let v: Option<i64> = self
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                row.get::<_, Option<i64>>(0)
            })
            .optional()?
            .flatten();
        Ok(v)
    }

    /// Insert a new pattern in `Candidate` status. The journal
    /// validates `spdx` with `spdx::Expression::parse_mode(LAX)`
    /// before the INSERT -- invalid expressions surface as
    /// [`Error::InvalidSpdx`] and nothing is written. Snippet
    /// text is stored verbatim; askalono handles canonicalization
    /// at match time.
    ///
    /// Emits a `created` row in `pattern_events` in the same
    /// transaction so the audit log mirrors the table state.
    pub fn insert_pattern(&self, new: &NewPattern) -> Result<PatternId, Error> {
        self.atomically(|| self.insert_pattern_inner(new))
    }

    fn insert_pattern_inner(&self, new: &NewPattern) -> Result<PatternId, Error> {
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

    /// The status a now-retired pattern held immediately before it was
    /// retired, read from its retire event. Distinguishes a rejected
    /// candidate (`Candidate`) from a retired once-active pattern
    /// (`Proposed` / `Curated`). `None` when the pattern has no retire
    /// event or the stored value does not parse.
    pub fn retire_origin(&self, id: &PatternId) -> Result<Option<PatternStatus>, Error> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT from_status FROM pattern_events \
                 WHERE pattern_id = ?1 AND event = 'retired' \
                 ORDER BY decided_at DESC, id DESC LIMIT 1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw.and_then(|s| PatternStatus::parse(&s)))
    }

    /// List patterns in a given status, ordered by `created_at`
    /// (oldest first). Useful for the curation UI / agent tools.
    pub fn list_patterns_by_status(&self, status: PatternStatus) -> Result<Vec<Pattern>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, snippet_text, spdx, status, created_by, created_at, \
                    decided_by, decided_at, hit_count, retired_at, retire_reason \
             FROM patterns WHERE status = ?1 ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![status.as_str()], row_to_pattern)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// How many patterns hold `status`. The counting half of
    /// [`Self::list_patterns_by_status`] -- corpus_stats wants the
    /// number, not the rows, and the rows carry the full snippet
    /// text (kilobytes each, tens of thousands of them).
    pub fn count_patterns_by_status(&self, status: PatternStatus) -> Result<i64, Error> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM patterns WHERE status = ?1",
                params![status.as_str()],
                |row| row.get(0),
            )
            .map_err(Into::into)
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
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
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
        self.atomically(|| self.promote_pattern_inner(id, decided_by, note))
    }

    fn promote_pattern_inner(
        &self,
        id: &PatternId,
        decided_by: &str,
        note: Option<&str>,
    ) -> Result<Pattern, Error> {
        let current = self
            .get_pattern(id)?
            .ok_or_else(|| Error::PatternNotFound { id: id.to_string() })?;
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
        self.atomically(|| self.retire_pattern_inner(id, decided_by, reason))
    }

    fn retire_pattern_inner(
        &self,
        id: &PatternId,
        decided_by: &str,
        reason: &str,
    ) -> Result<Pattern, Error> {
        if reason.trim().is_empty() {
            return Err(Error::RetireReasonRequired { id: id.to_string() });
        }
        let current = self
            .get_pattern(id)?
            .ok_or_else(|| Error::PatternNotFound { id: id.to_string() })?;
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

    /// Materialize a [`CustomStoreSnapshot`] from every pattern
    /// currently in an active-matching status (Proposed or
    /// Curated). The bridge from the persisted corpus to the
    /// tier-3 matcher.
    ///
    /// The askalono store is keyed by **pattern_id** (not by
    /// SPDX expression) so a tier-3 match resolves back to a
    /// specific corpus row -- needed for the hit_count bump and
    /// for surfacing which pattern matched in the per-file
    /// report. The companion `by_template_name` map looks up
    /// the (PatternId, spdx) tuple from the askalono name.
    ///
    /// Called by the scan tool on every call (so curation edits
    /// take effect without a server restart); slice 5+ may
    /// cache.
    pub fn materialize_store(&self) -> Result<CustomStoreSnapshot, Error> {
        let mut store = TemplateStore::empty();
        let mut by_template_name: HashMap<String, (PatternId, String)> = HashMap::new();
        let mut stmt = self.conn.prepare(
            "SELECT id, spdx, snippet_text FROM patterns \
             WHERE status IN ('proposed', 'curated') \
             ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, PatternId>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for r in rows {
            let (pattern_id, spdx, text) = r?;
            let template_name = pattern_id.as_str().to_string();
            store.add(&template_name, &text);
            by_template_name.insert(template_name, (pattern_id, spdx));
        }
        Ok(CustomStoreSnapshot {
            store,
            by_template_name,
        })
    }

    /// Insert a `scans` row. The id is minted by the journal;
    /// timings and counts come from the caller (the MCP scan
    /// tool already has them after running the ladder).
    pub fn insert_scan(&self, new: &NewScan) -> Result<ScanId, Error> {
        let id = ScanId::new();
        self.conn.execute(
            "INSERT INTO scans \
                 (id, started_at, finished_at, submission_count, matched_count, unknown_count) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &id,
                &new.started_at,
                &new.finished_at,
                new.submission_count,
                new.matched_count,
                new.unknown_count,
            ],
        )?;
        Ok(id)
    }

    /// Look up one scan by id. Returns `Ok(None)` when missing.
    pub fn get_scan(&self, id: &ScanId) -> Result<Option<Scan>, Error> {
        self.conn
            .query_row(
                "SELECT id, started_at, finished_at, submission_count, matched_count, unknown_count \
                 FROM scans WHERE id = ?1",
                params![id],
                row_to_scan,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Insert an `unknowns` row tied to a previously-inserted
    /// scan. The id is minted by the journal and returned for
    /// the caller to surface to the agent.
    pub fn insert_unknown(
        &self,
        scan_id: &ScanId,
        label: &str,
        snippet: &str,
        suggested_spdx: Option<&str>,
        suggested_score: Option<f32>,
    ) -> Result<UnknownId, Error> {
        self.insert_unknown_grouped(scan_id, label, snippet, suggested_spdx, suggested_score, 1)
    }

    /// Insert one unknown row that stands in for `occurrences`
    /// files sharing byte-identical evidence. `label` is the
    /// representative (first) file; the count lets the review
    /// surface say "appears in N files" without storing N copies
    /// of the snippet. The session-scan finish handler dedups by
    /// (snippet, suggested_spdx) and calls this; the interactive
    /// MCP scan path uses [`insert_unknown`] (occurrences = 1).
    pub fn insert_unknown_grouped(
        &self,
        scan_id: &ScanId,
        label: &str,
        snippet: &str,
        suggested_spdx: Option<&str>,
        suggested_score: Option<f32>,
        occurrences: i64,
    ) -> Result<UnknownId, Error> {
        let id = UnknownId::new();
        let now = now_rfc3339(&self.conn)?;
        // Derived here rather than passed in so the stored key can never
        // disagree with the stored snippet, whichever path inserted it.
        let group_key = autobuilder_license::grant_key(snippet);
        self.conn.execute(
            "INSERT INTO unknowns (id, scan_id, label, snippet, created_at, \
                                   suggested_spdx, suggested_score, occurrences, group_key) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                &id,
                scan_id,
                label,
                snippet,
                &now,
                suggested_spdx,
                suggested_score,
                occurrences.max(1),
                &group_key
            ],
        )?;
        Ok(id)
    }

    /// Recompute `group_key` for every unresolved unknown, returning
    /// (rows visited, rows whose key changed). Rows written before
    /// migration 0008 carry `''`, which reads as "grants nothing" and
    /// leaves them grouping byte-identically -- correct but useless on a
    /// backlog. Idempotent, and safe to re-run after a `grant_key`
    /// change: the key is review-queue metadata only, so a rewrite
    /// cannot alter a verdict, a pattern, or an aggregate. `apply = false`
    /// counts the rewrites without writing.
    pub fn backfill_group_keys(&self, apply: bool) -> Result<(usize, usize), Error> {
        let mut rows = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT id, snippet, group_key FROM unknowns WHERE resolved_at IS NULL")?;
            let mapped = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in mapped {
                rows.push(row?);
            }
        }
        let visited = rows.len();
        let mut changed = 0usize;
        let tx = self.conn.unchecked_transaction()?;
        for (id, snippet, old) in rows {
            let fresh = autobuilder_license::grant_key(&snippet);
            if fresh == old {
                continue;
            }
            changed += 1;
            if !apply {
                continue;
            }
            tx.execute(
                "UPDATE unknowns SET group_key = ?1 WHERE id = ?2",
                params![&fresh, &id],
            )?;
        }
        tx.commit()?;
        Ok((visited, changed))
    }

    /// Replay the exact-parser tiers over stored evidence and book what
    /// they answer, taking those rows out of the queue.
    ///
    /// Rows queued before a tier existed stay queued forever, because
    /// nothing re-runs detection over stored snippets when the ladder
    /// improves. They are not awaiting judgment -- a rescan today would
    /// never produce them.
    ///
    /// Only `detect_spdx_tag` and `detect_notice` (the standard-notice
    /// table plus the GNU grammar) are replayed. All are exact parsers
    /// with no corpus state and no scoring, so their answer does not
    /// depend on when they run. The askalono tiers are
    /// deliberately excluded: they score against a corpus that changes,
    /// so replaying them is a different operation with a different risk.
    ///
    /// Mints no pattern and records no curator decision -- see the 0009
    /// migration. `apply == false` counts without writing.
    ///
    /// Note this sees only the stored snippet (the captured header), not
    /// the original file, so it is strictly more conservative than a
    /// rescan would be.
    pub fn retriage_unresolved(&self, apply: bool) -> Result<RetriageReport, Error> {
        let mut rows = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT id, label, snippet FROM unknowns WHERE resolved_at IS NULL")?;
            let mapped = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in mapped {
                rows.push(row?);
            }
        }

        let mut report = RetriageReport {
            visited: rows.len(),
            ..Default::default()
        };
        let tx = self.conn.unchecked_transaction()?;
        let now = now_rfc3339(&tx)?;
        for (id, label, snippet) in rows {
            // Tag first: it is the ladder's own order, and a declared
            // tag outranks anything inferred from the notice text.
            let (tier, spdx) = match crate::spdx_tag::detect_spdx_tag(snippet.as_bytes()) {
                crate::spdx_tag::SpdxTagOutcome::Found(expr) => ("spdx_tag", expr),
                // A file declaring two different tags is a real review
                // question, not residue. Leave it queued.
                crate::spdx_tag::SpdxTagOutcome::Conflict(_) => {
                    report.left_tag_conflict += 1;
                    continue;
                }
                crate::spdx_tag::SpdxTagOutcome::None => {
                    let notice = crate::notice::notice_applies(&label)
                        .then(|| crate::notice::detect_notice(snippet.as_bytes()))
                        .flatten();
                    match notice {
                        Some((crate::notice::NoticeKind::Gnu, expr)) => ("gnu_notice", expr),
                        Some((crate::notice::NoticeKind::Standard, expr)) => ("standard_notice", expr),
                        None => {
                            report.left_unanswered += 1;
                            continue;
                        }
                    }
                }
            };
            match tier {
                "spdx_tag" => report.by_spdx_tag += 1,
                "standard_notice" => report.by_standard_notice += 1,
                _ => report.by_gnu_notice += 1,
            }
            *report.by_spdx.entry(spdx.clone()).or_default() += 1;
            if apply {
                tx.execute(
                    "UPDATE unknowns SET resolved_at = ?1, resolved_by_tier = ?2, \
                                         resolved_spdx = ?3 \
                     WHERE id = ?4 AND resolved_at IS NULL",
                    params![&now, tier, &spdx, &id],
                )?;
            }
        }
        if apply {
            tx.commit()?;
        }
        Ok(report)
    }

    /// Put every re-triaged row back in the queue. The whole operation
    /// is one UPDATE because 0009 records which rows it touched; curator
    /// resolutions carry a pattern id and a NULL tier, so they are never
    /// caught by this.
    pub fn undo_retriage(&self) -> Result<usize, Error> {
        Ok(self.conn.execute(
            "UPDATE unknowns SET resolved_at = NULL, resolved_by_tier = NULL, \
                                 resolved_spdx = NULL \
             WHERE resolved_by_tier IS NOT NULL",
            [],
        )?)
    }

    /// The review queue, collapsed: one entry per distinct notice
    /// instead of one per distinct byte-identical header. Ordered by
    /// files-behind descending, so the entry that clears the most work
    /// sorts first.
    ///
    /// Rows whose `group_key` is empty grant nothing to key on and stay
    /// grouped by exact snippet, one entry each -- they are not fused
    /// into a single meaningless "no evidence" bucket.
    /// `limit` caps the returned entries; the ordering means a cap keeps
    /// the decisions that clear the most work. Pass `None` for all of
    /// them (34k-odd on the live journal -- fine for a batch tool, too
    /// much for a page).
    pub fn list_unresolved_groups(&self, limit: Option<i64>) -> Result<Vec<UnknownGroup>, Error> {
        // The representative's own columns come from a join back onto
        // the aggregate's MIN(id); a correlated subquery cannot
        // reference an aggregate, and re-querying per group would be
        // 34k round trips.
        let mut stmt = self.conn.prepare(
            "WITH g AS ( \
                 SELECT CASE WHEN group_key = '' THEN 'snippet:' || snippet \
                             ELSE 'grant:' || group_key END AS k, \
                        COUNT(*) AS n_rows, SUM(occurrences) AS n_files, MIN(id) AS repr, \
                        COUNT(DISTINCT COALESCE(suggested_spdx, '')) AS n_sugg \
                 FROM unknowns WHERE resolved_at IS NULL GROUP BY k \
             ) \
             SELECT g.k, g.n_rows, g.n_files, g.repr, g.n_sugg, \
                    u.label, u.snippet, u.suggested_spdx \
             FROM g JOIN unknowns u ON u.id = g.repr \
             ORDER BY g.n_files DESC, g.k ASC \
             LIMIT ?1",
        )?;
        let mapped = stmt.query_map([limit.unwrap_or(-1)], |r| {
            Ok(UnknownGroup {
                group_key: r.get::<_, String>(0)?,
                rows: r.get(1)?,
                files: r.get(2)?,
                representative: r.get(3)?,
                distinct_suggestions: r.get(4)?,
                label: r.get(5)?,
                snippet: r.get(6)?,
                suggested_spdx: r.get(7)?,
            })
        })?;
        Ok(mapped.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Look up one unknown by id. Returns `Ok(None)` when
    /// missing (e.g. the agent passed a stale id from a journal
    /// that was deleted or recreated).
    pub fn get_unknown(&self, id: &UnknownId) -> Result<Option<UnknownRow>, Error> {
        self.conn
            .query_row(
                "SELECT id, scan_id, label, snippet, created_at, \
                        resolved_by_pattern_id, resolved_at, suggested_spdx, suggested_score, \
                        occurrences \
                 FROM unknowns WHERE id = ?1",
                params![id],
                row_to_unknown,
            )
            .optional()
            .map_err(Into::into)
    }

    /// The unknowns attached to one scan, oldest first, at most
    /// `limit` of them. Powers the scan-detail review endpoint (the
    /// human-facing "what did this scan fail to identify" view).
    pub fn list_unknowns_for_scan(
        &self,
        scan_id: &ScanId,
        limit: Option<i64>,
    ) -> Result<Vec<UnknownRow>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, scan_id, label, snippet, created_at, \
                    resolved_by_pattern_id, resolved_at, suggested_spdx, suggested_score, \
                    occurrences \
             FROM unknowns WHERE scan_id = ?1 \
             ORDER BY created_at ASC, rowid ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![scan_id, limit.unwrap_or(-1)], row_to_unknown)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn count_unknowns_for_scan(&self, scan_id: &ScanId) -> Result<usize, Error> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM unknowns WHERE scan_id = ?1",
            params![scan_id],
            |row| row.get(0),
        )?;
        Ok(n as usize)
    }

    /// The full resolve-an-unknown curation step, shared by the
    /// MCP `resolve_unknown` tool and the HTTP review surface so
    /// both enforce identical policy: translate the loose SPDX
    /// string, refuse blacklisted values, strict-validate, refuse
    /// re-resolution, seed a Candidate pattern from the snippet,
    /// and mark the unknown resolved. Error strings are
    /// user-facing.
    pub fn resolve_unknown_curation(
        &self,
        unknown_id: &UnknownId,
        raw_spdx: &str,
        decided_by: &str,
        snippet_override: Option<String>,
    ) -> Result<(PatternId, String), Error> {
        let spdx = self.canonical_spdx(raw_spdx)?;
        let unknown = self
            .get_unknown(unknown_id)?
            .ok_or_else(|| Error::UnknownNotFound {
                id: unknown_id.to_string(),
            })?;
        if unknown.resolved_at.is_some() {
            return Err(Error::UnknownAlreadyResolved {
                id: unknown_id.to_string(),
            });
        }
        let snippet = snippet_override.unwrap_or_else(|| unknown.snippet.clone());
        if snippet.trim().is_empty() {
            return Err(Error::SnippetEmpty);
        }
        self.atomically(|| {
            let pattern_id = self.insert_pattern(&crate::rows::NewPattern {
                snippet_text: snippet,
                spdx: spdx.clone(),
                created_by: decided_by.to_string(),
            })?;
            self.mark_unknown_resolved(unknown_id, &pattern_id)?;
            Ok((pattern_id, spdx))
        })
    }

    /// The SPDX policy every decision about an unknown goes through:
    /// translate a loose string, refuse a blacklisted value or term,
    /// validate with strict ids, and spell the operators upper case.
    pub fn canonical_spdx(&self, raw_spdx: &str) -> Result<String, Error> {
        let translated = self
            .lookup_translation(raw_spdx)?
            .unwrap_or_else(|| raw_spdx.trim().to_string());
        let translated = modern_gnu_ids(&translated);
        // Term by term, before parsing: LAX would already have
        // rewritten a vague GPL into GPL-2.0-only.
        for term in std::iter::once(translated.as_str()).chain(license_terms(&translated)) {
            if self.is_blacklisted(term)? {
                return Err(Error::SpdxBlacklisted {
                    value: raw_spdx.to_string(),
                    canonical: translated.clone(),
                });
            }
        }
        if let Err(e) = spdx::Expression::parse_mode(&translated, crate::manifest::DECLARED) {
            // A bare exception id is the common stumble: exceptions
            // are not licenses, they ride WITH one.
            if spdx::exception_id(&translated).is_some() {
                return Err(Error::SpdxIsException { spdx: translated });
            }
            return Err(Error::InvalidSpdx {
                expression: translated,
                reason: e.to_string(),
            });
        }
        Ok(upper_case_operators(&translated))
    }

    /// Every unknown that hasn't been resolved yet, oldest first.
    #[cfg(test)]
    pub(crate) fn list_unresolved_unknowns(&self) -> Result<Vec<UnknownRow>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, scan_id, label, snippet, created_at, \
                    resolved_by_pattern_id, resolved_at, suggested_spdx, suggested_score, \
                    occurrences \
             FROM unknowns WHERE resolved_at IS NULL \
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map([], row_to_unknown)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Add a new blacklist token. The token is matched, ignoring
    /// case, against the post-translation SPDX submission and each
    /// license term in it. Returns an error if the token is
    /// already present and active.
    pub fn add_blacklist_token(&self, token: &str, decided_by: &str) -> Result<(), Error> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err(Error::BlacklistTokenEmpty);
        }
        let now = now_rfc3339(&self.conn)?;
        // Existing active row -> reject; existing retired ->
        // un-retire by clearing retired_at and updating
        // decided_by/at. The retire history is lost; if that
        // matters in practice we can grow an audit table.
        let existing: Option<BlacklistEntry> = self
            .conn
            .query_row(
                "SELECT token, decided_by, decided_at, retired_at, retire_reason \
                 FROM blacklist WHERE token = ?1",
                params![trimmed],
                row_to_blacklist,
            )
            .optional()?;
        match existing {
            Some(row) if row.retired_at.is_none() => Err(Error::BlacklistTokenAlreadyActive {
                token: trimmed.to_string(),
            }),
            Some(_retired) => {
                self.conn.execute(
                    "UPDATE blacklist \
                     SET decided_by = ?1, decided_at = ?2, \
                         retired_at = NULL, retire_reason = NULL \
                     WHERE token = ?3",
                    params![decided_by, &now, trimmed],
                )?;
                Ok(())
            }
            None => {
                self.conn.execute(
                    "INSERT INTO blacklist (token, decided_by, decided_at) \
                     VALUES (?1, ?2, ?3)",
                    params![trimmed, decided_by, &now],
                )?;
                Ok(())
            }
        }
    }

    /// Retire a blacklist token (no longer enforced).
    /// `reason` is mandatory.
    pub fn retire_blacklist_token(
        &self,
        token: &str,
        decided_by: &str,
        reason: &str,
    ) -> Result<(), Error> {
        let token = token.trim();
        if reason.trim().is_empty() {
            return Err(Error::RetireReasonRequired {
                id: token.to_string(),
            });
        }
        let now = now_rfc3339(&self.conn)?;
        let n = self.conn.execute(
            "UPDATE blacklist \
             SET retired_at = ?1, retire_reason = ?2, decided_by = ?3, decided_at = ?1 \
             WHERE token = ?4 AND retired_at IS NULL",
            params![&now, reason, decided_by, token],
        )?;
        if n == 0 {
            return Err(Error::BlacklistTokenNotFound {
                token: token.to_string(),
            });
        }
        Ok(())
    }

    /// List blacklist rows. When `include_retired` is false
    /// (the common case), only active rows are returned.
    pub fn list_blacklist(&self, include_retired: bool) -> Result<Vec<BlacklistEntry>, Error> {
        let sql = if include_retired {
            "SELECT token, decided_by, decided_at, retired_at, retire_reason \
             FROM blacklist ORDER BY token ASC"
        } else {
            "SELECT token, decided_by, decided_at, retired_at, retire_reason \
             FROM blacklist WHERE retired_at IS NULL ORDER BY token ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], row_to_blacklist)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// `true` when `token` is an active blacklist entry, ignoring
    /// case; inputs are trimmed.
    pub fn is_blacklisted(&self, token: &str) -> Result<bool, Error> {
        let trimmed = token.trim();
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM blacklist \
             WHERE token = ?1 COLLATE NOCASE AND retired_at IS NULL",
            params![trimmed],
            |row| row.get(0),
        )?;
        Ok(n > 0)
    }

    /// Add a translation rule. Errors if an active rule
    /// already exists for `from_string`.
    pub fn add_translation(
        &self,
        from_string: &str,
        to_string: &str,
        decided_by: &str,
    ) -> Result<(), Error> {
        let from_trim = from_string.trim();
        let to_trim = to_string.trim();
        if from_trim.is_empty() || to_trim.is_empty() {
            return Err(Error::TranslationEmpty);
        }
        let now = now_rfc3339(&self.conn)?;
        let existing: Option<TranslationEntry> = self
            .conn
            .query_row(
                "SELECT from_string, to_string, decided_by, decided_at, \
                        retired_at, retire_reason \
                 FROM translations WHERE from_string = ?1",
                params![from_trim],
                row_to_translation,
            )
            .optional()?;
        match existing {
            Some(row) if row.retired_at.is_none() => Err(Error::TranslationAlreadyActive {
                from_string: from_trim.to_string(),
            }),
            Some(_retired) => {
                self.conn.execute(
                    "UPDATE translations \
                     SET to_string = ?1, decided_by = ?2, decided_at = ?3, \
                         retired_at = NULL, retire_reason = NULL \
                     WHERE from_string = ?4",
                    params![to_trim, decided_by, &now, from_trim],
                )?;
                Ok(())
            }
            None => {
                self.conn.execute(
                    "INSERT INTO translations (from_string, to_string, decided_by, decided_at) \
                     VALUES (?1, ?2, ?3, ?4)",
                    params![from_trim, to_trim, decided_by, &now],
                )?;
                Ok(())
            }
        }
    }

    /// Retire a translation. `reason` is mandatory.
    pub fn retire_translation(
        &self,
        from_string: &str,
        decided_by: &str,
        reason: &str,
    ) -> Result<(), Error> {
        let from_string = from_string.trim();
        if reason.trim().is_empty() {
            return Err(Error::RetireReasonRequired {
                id: from_string.to_string(),
            });
        }
        let now = now_rfc3339(&self.conn)?;
        let n = self.conn.execute(
            "UPDATE translations \
             SET retired_at = ?1, retire_reason = ?2, decided_by = ?3, decided_at = ?1 \
             WHERE from_string = ?4 AND retired_at IS NULL",
            params![&now, reason, decided_by, from_string],
        )?;
        if n == 0 {
            return Err(Error::TranslationNotFound {
                from_string: from_string.to_string(),
            });
        }
        Ok(())
    }

    pub fn list_translations(&self, include_retired: bool) -> Result<Vec<TranslationEntry>, Error> {
        let sql = if include_retired {
            "SELECT from_string, to_string, decided_by, decided_at, retired_at, retire_reason \
             FROM translations ORDER BY from_string ASC"
        } else {
            "SELECT from_string, to_string, decided_by, decided_at, retired_at, retire_reason \
             FROM translations WHERE retired_at IS NULL ORDER BY from_string ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], row_to_translation)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// If an active translation maps `from_string` to a
    /// canonical SPDX, return the canonical value. Otherwise
    /// return None; the caller uses `from_string` as-is.
    pub fn lookup_translation(&self, from_string: &str) -> Result<Option<String>, Error> {
        let trimmed = from_string.trim();
        self.conn
            .query_row(
                "SELECT to_string FROM translations \
                 WHERE from_string = ?1 COLLATE NOCASE AND retired_at IS NULL \
                 ORDER BY from_string = ?1 DESC, from_string LIMIT 1",
                params![trimmed],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(Into::into)
    }

    /// The active suppression set: every snippet a curator has
    /// marked "no license." Loaded once per scan session (frozen
    /// for determinism, like the custom store) and checked before
    /// any unknown is emitted.
    pub fn load_excluded_set(&self) -> Result<HashSet<String>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT snippet_text FROM excluded_snippets WHERE retired_at IS NULL")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut set = HashSet::new();
        for r in rows {
            set.insert(r?);
        }
        Ok(set)
    }

    /// Mark `snippet` as carrying no license. Content-addressed and
    /// idempotent: re-excluding an active snippet is a no-op that
    /// returns the existing id; a previously-retired snippet is
    /// un-retired. Returns the row's stable id.
    pub fn exclude_snippet(
        &self,
        snippet: &str,
        label_sample: Option<&str>,
        decided_by: &str,
    ) -> Result<String, Error> {
        if snippet.trim().is_empty() {
            return Err(Error::ExcludedSnippetEmpty);
        }
        let now = now_rfc3339(&self.conn)?;
        let existing: Option<(String, Option<String>)> = self
            .conn
            .query_row(
                "SELECT id, retired_at FROM excluded_snippets WHERE snippet_text = ?1",
                params![snippet],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match existing {
            Some((id, None)) => Ok(id),
            Some((id, Some(_retired))) => {
                self.conn.execute(
                    "UPDATE excluded_snippets \
                     SET decided_by = ?1, decided_at = ?2, label_sample = ?3, \
                         retired_at = NULL, retire_reason = NULL \
                     WHERE id = ?4",
                    params![decided_by, &now, label_sample, &id],
                )?;
                Ok(id)
            }
            None => {
                let id = ulid::Ulid::new().to_string();
                self.conn.execute(
                    "INSERT INTO excluded_snippets \
                     (id, snippet_text, label_sample, decided_by, decided_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![&id, snippet, label_sample, decided_by, &now],
                )?;
                Ok(id)
            }
        }
    }

    /// Clear every still-unresolved unknown carrying `snippet` from
    /// the review queue (resolved-at stamped, no pattern). Sweeps
    /// duplicates already queued in other scans so the curator's
    /// "no license" decision takes effect at once, not one row at a
    /// time. Returns how many rows were cleared.
    pub fn clear_unknowns_with_snippet(&self, snippet: &str) -> Result<usize, Error> {
        let now = now_rfc3339(&self.conn)?;
        let n = self.conn.execute(
            "UPDATE unknowns SET resolved_at = ?1 \
             WHERE substr(snippet, 1, 256) = substr(?2, 1, 256) \
               AND snippet = ?2 AND resolved_at IS NULL",
            params![&now, snippet],
        )?;
        Ok(n)
    }

    /// The curator disposition behind the "No license" button:
    /// look up the unknown, suppress its exact snippet, and clear
    /// every queued row carrying that snippet. Returns the excluded
    /// row id and the number of queue rows cleared.
    pub fn exclude_unknown(
        &self,
        unknown_id: &UnknownId,
        decided_by: &str,
    ) -> Result<(String, usize), Error> {
        let unknown = self
            .get_unknown(unknown_id)?
            .ok_or_else(|| Error::UnknownNotFound {
                id: unknown_id.to_string(),
            })?;
        self.atomically(|| {
            let excluded_id =
                self.exclude_snippet(&unknown.snippet, Some(&unknown.label), decided_by)?;
            let cleared = self.clear_unknowns_with_snippet(&unknown.snippet)?;
            Ok((excluded_id, cleared))
        })
    }

    /// File an advisory opinion on an unknown's snippet. `spdx` None
    /// reads "this is not a license grant"; Some goes through the same
    /// translate / blacklist / validate policy a booking does. Returns
    /// the stored row.
    pub fn file_opinion(
        &self,
        unknown_id: &UnknownId,
        spdx: Option<&str>,
        confidence: f64,
        rationale: &str,
        model: &str,
        decided_by: &str,
    ) -> Result<crate::rows::Opinion, Error> {
        if !(0.0..=1.0).contains(&confidence) {
            return Err(Error::BadRequest(format!(
                "confidence {confidence} is outside 0.0..=1.0"
            )));
        }
        if rationale.trim().is_empty() || model.trim().is_empty() {
            return Err(Error::BadRequest(
                "rationale and model must be non-empty".to_string(),
            ));
        }
        let spdx = spdx.map(|s| self.canonical_spdx(s)).transpose()?;
        let unknown = self
            .get_unknown(unknown_id)?
            .ok_or_else(|| Error::UnknownNotFound {
                id: unknown_id.to_string(),
            })?;
        let id = ulid::Ulid::new().to_string();
        let now = now_rfc3339(&self.conn)?;
        self.conn
            .execute(
                "INSERT INTO opinions (id, snippet, unknown_id, spdx, confidence, rationale, \
                                       model, decided_by, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    &id,
                    &unknown.snippet,
                    unknown_id.to_string(),
                    &spdx,
                    confidence,
                    rationale.trim(),
                    model.trim(),
                    decided_by,
                    &now,
                ],
            )?;
        Ok(crate::rows::Opinion {
            id,
            unknown_id: unknown_id.to_string(),
            spdx,
            confidence,
            rationale: rationale.trim().to_string(),
            model: model.trim().to_string(),
            decided_by: decided_by.to_string(),
            created_at: now,
        })
    }

    /// The newest opinion filed on this exact snippet, from any row.
    pub fn latest_opinion(&self, snippet: &str) -> Result<Option<crate::rows::Opinion>, Error> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, unknown_id, spdx, confidence, rationale, model, decided_by, created_at \
                 FROM opinions WHERE snippet = ?1 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![snippet],
                |r| {
                    Ok(crate::rows::Opinion {
                        id: r.get(0)?,
                        unknown_id: r.get(1)?,
                        spdx: r.get(2)?,
                        confidence: r.get(3)?,
                        rationale: r.get(4)?,
                        model: r.get(5)?,
                        decided_by: r.get(6)?,
                        created_at: r.get(7)?,
                    })
                },
            )
            .optional()?)
    }

    /// List excluded-snippet rows. Active-only unless
    /// `include_retired`.
    pub fn list_excluded(&self, include_retired: bool) -> Result<Vec<ExcludedEntry>, Error> {
        let sql = if include_retired {
            "SELECT id, snippet_text, label_sample, decided_by, decided_at, \
                    retired_at, retire_reason \
             FROM excluded_snippets ORDER BY decided_at DESC, id DESC"
        } else {
            "SELECT id, snippet_text, label_sample, decided_by, decided_at, \
                    retired_at, retire_reason \
             FROM excluded_snippets WHERE retired_at IS NULL \
             ORDER BY decided_at DESC, id DESC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], row_to_excluded)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Retire an exclusion (the snippet may surface again on the
    /// next scan). `reason` is mandatory, same as blacklist /
    /// pattern retire.
    pub fn retire_excluded(&self, id: &str, decided_by: &str, reason: &str) -> Result<(), Error> {
        if reason.trim().is_empty() {
            return Err(Error::RetireReasonRequired { id: id.to_string() });
        }
        let now = now_rfc3339(&self.conn)?;
        let n = self.conn.execute(
            "UPDATE excluded_snippets \
             SET retired_at = ?1, retire_reason = ?2, decided_by = ?3, decided_at = ?1 \
             WHERE id = ?4 AND retired_at IS NULL",
            params![&now, reason, decided_by, id],
        )?;
        if n == 0 {
            return Err(Error::ExcludedSnippetNotFound { id: id.to_string() });
        }
        Ok(())
    }

    /// Stamp an unknown row with the pattern that resolved it.
    /// Surfaces:
    ///   - `Error::PatternNotFound` (variant name reused for
    ///     consistency) when the unknown id is unknown.
    ///   - A `not-already-resolved` invariant: re-resolving a
    ///     resolved row is a no-op + return error so callers
    ///     don't silently double-write.
    pub fn mark_unknown_resolved(
        &self,
        id: &UnknownId,
        pattern_id: &PatternId,
    ) -> Result<(), Error> {
        let current = self
            .get_unknown(id)?
            .ok_or_else(|| Error::UnknownNotFound { id: id.to_string() })?;
        if current.resolved_at.is_some() {
            return Err(Error::UnknownAlreadyResolved { id: id.to_string() });
        }
        let now = now_rfc3339(&self.conn)?;
        self.conn.execute(
            "UPDATE unknowns SET resolved_by_pattern_id = ?1, resolved_at = ?2 \
             WHERE id = ?3",
            params![pattern_id, &now, id],
        )?;
        Ok(())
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
    pub fn list_pattern_events(&self, pattern_id: &PatternId) -> Result<Vec<PatternEvent>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, pattern_id, event, from_status, to_status, decided_by, decided_at, note \
             FROM pattern_events WHERE pattern_id = ?1 ORDER BY decided_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![pattern_id], row_to_pattern_event)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

fn apply_migrations(conn: &Connection) -> Result<(), Error> {
    let has_ledger: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_version')",
        [],
        |row| row.get(0),
    )?;
    if has_ledger {
        let found: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |row| row.get(0),
        )?;
        if found > SCHEMA_VERSION {
            return Err(Error::JournalTooNew {
                found,
                supported: SCHEMA_VERSION,
            });
        }
    }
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
    if current < MIGRATIONS[0].0 {
        conn.execute(
            "INSERT OR REPLACE INTO schema_version (version, applied_at) \
             VALUES (?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            params![MIGRATIONS[0].0],
        )?;
    }
    for (version, sql) in MIGRATIONS.iter().skip(1) {
        if *version <= current {
            continue;
        }
        apply_migration(conn, *version, sql)?;
    }
    Ok(())
}

/// One migration and its ledger row, or neither: a crash between the
/// two would re-run a non-idempotent ALTER on the next open.
fn apply_migration(conn: &Connection, version: i64, sql: &str) -> Result<(), Error> {
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(sql)?;
    tx.execute(
        "INSERT OR REPLACE INTO schema_version (version, applied_at) \
         VALUES (?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
        params![version],
    )?;
    tx.commit()?;
    Ok(())
}

/// The license and exception terms of an SPDX expression as written,
/// a trailing `+` dropped, operators and parentheses skipped.
fn license_terms(expr: &str) -> impl Iterator<Item = &str> {
    expr.split(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .filter(|t| {
            !t.is_empty()
                && !["AND", "OR", "WITH"].iter().any(|op| t.eq_ignore_ascii_case(op))
        })
        .map(|t| t.strip_suffix('+').unwrap_or(t))
}

/// `expr` with `and`/`or`/`with` spelled upper case, the form every
/// other stored expression uses.
/// Rewrite the deprecated GNU ids to their current form, so a stored value
/// never carries one: `GPL-2.0+` -> `GPL-2.0-or-later`, bare `GPL-2.0` ->
/// `GPL-2.0-only`; likewise LGPL, AGPL and GFDL.
pub(crate) fn modern_gnu_ids(expr: &str) -> String {
    expr.split_whitespace()
        .map(|w| {
            let core = w.trim_start_matches('(').trim_end_matches(')');
            let open = &w[..w.len() - w.trim_start_matches('(').len()];
            let close = &w[w.trim_end_matches(')').len()..];
            match modern_gnu_id(core) {
                Some(id) => format!("{open}{id}{close}"),
                None => w.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn modern_gnu_id(id: &str) -> Option<String> {
    let (base, later) = match id.strip_suffix('+') {
        Some(b) => (b, true),
        None => (id, false),
    };
    let (family, version) = base.split_once('-')?;
    let family = ["GPL", "LGPL", "AGPL", "GFDL"].into_iter().find(|f| f.eq_ignore_ascii_case(family))?;
    let mut digits = version.split('.');
    let well_formed = matches!(
        (digits.next(), digits.next(), digits.next()),
        (Some(a), Some(b), None) if [a, b].iter().all(|d| d.len() == 1 && d.bytes().all(|c| c.is_ascii_digit()))
    );
    well_formed.then(|| format!("{family}-{version}-{}", if later { "or-later" } else { "only" }))
}

fn upper_case_operators(expr: &str) -> String {
    expr.split_whitespace()
        .map(|w| {
            if ["AND", "OR", "WITH"].iter().any(|op| w.eq_ignore_ascii_case(op)) {
                w.to_ascii_uppercase()
            } else {
                w.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The crate's single wall-clock-to-RFC3339 helper. The journal owns
/// time for its rows; mcp.rs borrows it for scan timestamps so the
/// format cannot drift between the two.
pub(crate) fn now_rfc3339(conn: &Connection) -> Result<String, Error> {
    let s: String = conn.query_row("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')", [], |row| {
        row.get(0)
    })?;
    Ok(s)
}

fn row_to_pattern(row: &rusqlite::Row<'_>) -> rusqlite::Result<Pattern> {
    let status_str: String = row.get(3)?;
    let status = PatternStatus::parse(&status_str).ok_or_else(|| {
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

fn row_to_scan(row: &rusqlite::Row<'_>) -> rusqlite::Result<Scan> {
    Ok(Scan {
        id: row.get(0)?,
        started_at: row.get(1)?,
        finished_at: row.get(2)?,
        submission_count: row.get(3)?,
        matched_count: row.get(4)?,
        unknown_count: row.get(5)?,
    })
}

fn row_to_unknown(row: &rusqlite::Row<'_>) -> rusqlite::Result<UnknownRow> {
    Ok(UnknownRow {
        id: row.get(0)?,
        scan_id: row.get(1)?,
        label: row.get(2)?,
        snippet: row.get(3)?,
        created_at: row.get(4)?,
        resolved_by_pattern_id: row.get(5)?,
        resolved_at: row.get(6)?,
        suggested_spdx: row.get(7)?,
        suggested_score: row.get(8)?,
        occurrences: row.get(9)?,
    })
}

fn row_to_blacklist(row: &rusqlite::Row<'_>) -> rusqlite::Result<BlacklistEntry> {
    Ok(BlacklistEntry {
        token: row.get(0)?,
        decided_by: row.get(1)?,
        decided_at: row.get(2)?,
        retired_at: row.get(3)?,
        retire_reason: row.get(4)?,
    })
}

fn row_to_excluded(row: &rusqlite::Row<'_>) -> rusqlite::Result<ExcludedEntry> {
    Ok(ExcludedEntry {
        id: row.get(0)?,
        snippet_text: row.get(1)?,
        label_sample: row.get(2)?,
        decided_by: row.get(3)?,
        decided_at: row.get(4)?,
        retired_at: row.get(5)?,
        retire_reason: row.get(6)?,
    })
}

fn row_to_translation(row: &rusqlite::Row<'_>) -> rusqlite::Result<TranslationEntry> {
    Ok(TranslationEntry {
        from_string: row.get(0)?,
        to_string: row.get(1)?,
        decided_by: row.get(2)?,
        decided_at: row.get(3)?,
        retired_at: row.get(4)?,
        retire_reason: row.get(5)?,
    })
}

fn row_to_pattern_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<PatternEvent> {
    let from_status_str: Option<String> = row.get(3)?;
    let from_status = match from_status_str {
        Some(s) => Some(PatternStatus::parse(&s).ok_or_else(|| {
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
    let to_status = PatternStatus::parse(&to_status_str).ok_or_else(|| {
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
    use crate::store_match::{HIGH_CONFIDENCE, StoreMatchOutcome};
    use autobuilder_license::match_text;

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
    fn a_journal_newer_than_this_binary_is_refused_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        {
            let j = Journal::open_or_init(&path).unwrap();
            j.conn()
                .execute(
                    "INSERT INTO schema_version (version, applied_at) VALUES (?1, 'x')",
                    params![SCHEMA_VERSION + 1],
                )
                .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        let e = Journal::open_or_init(&path).err().expect("newer journal must be refused");
        assert!(matches!(
            e,
            Error::JournalTooNew { found, supported }
                if found == SCHEMA_VERSION + 1 && supported == SCHEMA_VERSION
        ));
        assert!(e.to_string().contains("upgrade license-api"), "{e}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_failed_pattern_write_leaves_neither_the_row_nor_its_event() {
        let j = fresh();
        j.conn()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_events BEFORE INSERT ON pattern_events \
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .unwrap();
        assert!(j.insert_pattern(&new_pattern("MIT header", "MIT")).is_err());
        let n: i64 = j
            .conn()
            .query_row("SELECT COUNT(*) FROM patterns", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        j.conn().execute_batch("DROP TRIGGER fail_events").unwrap();
        let id = j.insert_pattern(&new_pattern("MIT header", "MIT")).unwrap();
        j.conn()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_events BEFORE INSERT ON pattern_events \
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .unwrap();
        assert!(j.promote_pattern(&id, "curator", None).is_err());
        assert!(j.retire_pattern(&id, "curator", "wrong").is_err());
        assert_eq!(j.get_pattern(&id).unwrap().unwrap().status, PatternStatus::Candidate);
        assert_eq!(j.list_pattern_events(&id).unwrap().len(), 1);
    }

    #[test]
    fn a_failed_booking_leaves_no_orphan_candidate() {
        let j = fresh();
        let scan = j.insert_scan(&sample_new_scan()).unwrap();
        let u = j.insert_unknown(&scan, "a.c", "some header", None, None).unwrap();
        j.conn()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_resolve BEFORE UPDATE ON unknowns \
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .unwrap();
        assert!(j.resolve_unknown_curation(&u, "MIT", "curator", None).is_err());
        assert!(j.list_all_patterns().unwrap().is_empty());
        assert!(j.get_unknown(&u).unwrap().unwrap().resolved_at.is_none());
    }

    #[test]
    fn a_migration_that_fails_halfway_leaves_no_trace_and_reruns() {
        let j = fresh();
        let bad = "ALTER TABLE patterns ADD COLUMN zz TEXT; NOT SQL AT ALL;";
        assert!(apply_migration(j.conn(), SCHEMA_VERSION + 1, bad).is_err());
        assert_eq!(j.schema_version().unwrap(), Some(SCHEMA_VERSION));
        apply_migration(j.conn(), SCHEMA_VERSION + 1, "ALTER TABLE patterns ADD COLUMN zz TEXT;")
            .unwrap();
        assert_eq!(j.schema_version().unwrap(), Some(SCHEMA_VERSION + 1));
    }

    #[test]
    fn every_migration_books_its_row_once_and_keeps_its_time() {
        let versions = |c: &Connection| -> Vec<i64> {
            let mut st = c.prepare("SELECT version FROM schema_version ORDER BY version").unwrap();
            st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
        };
        let all: Vec<i64> = MIGRATIONS.iter().map(|(v, _)| *v).collect();
        assert_eq!(versions(fresh().conn()), all);

        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(MIGRATIONS[0].1).unwrap();
        conn.execute(
            "INSERT INTO schema_version (version, applied_at) VALUES (?1, 'first')",
            params![MIGRATIONS[0].0],
        )
        .unwrap();
        apply_migrations(&conn).unwrap();
        assert_eq!(versions(&conn), all);
        let at: String = conn
            .query_row(
                "SELECT applied_at FROM schema_version WHERE version = ?1",
                params![MIGRATIONS[0].0],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(at, "first");
    }

    #[test]
    fn license_terms_skip_operators_parens_and_a_trailing_plus() {
        let terms: Vec<_> =
            license_terms("(GPL-2.0+ OR mit) and Apache-2.0 WITH LLVM-exception").collect();
        assert_eq!(terms, ["GPL-2.0", "mit", "Apache-2.0", "LLVM-exception"]);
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
        let row = j
            .get_pattern(&id)
            .unwrap()
            .expect("inserted pattern present");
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
        let a = j
            .insert_pattern(&new_pattern(SAMPLE_HEADER, "MIT"))
            .unwrap();
        let b = j
            .insert_pattern(&new_pattern("other snippet text here", "Apache-2.0"))
            .unwrap();
        // Promote `b` to Proposed; `a` stays Candidate.
        j.promote_pattern(&b, "reviewer", Some("looks correct"))
            .unwrap();

        let candidates = j.list_patterns_by_status(PatternStatus::Candidate).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].id, a);

        let proposed = j.list_patterns_by_status(PatternStatus::Proposed).unwrap();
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
            assert_eq!(
                retired.retire_reason.as_deref(),
                Some("was a false positive")
            );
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

        let snapshot = j.materialize_store().unwrap();
        assert_eq!(
            snapshot.store.len(),
            2,
            "store must contain exactly the Proposed and Curated patterns (not Candidate, not Retired)"
        );
        assert_eq!(
            snapshot.by_template_name.len(),
            2,
            "lookup map must mirror the store size 1:1"
        );
        // Lookup keys are pattern_id strings, not SPDX, so we
        // can confirm the right two patterns are present:
        assert!(snapshot.by_template_name.contains_key(prop.as_str()));
        assert!(snapshot.by_template_name.contains_key(cur.as_str()));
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

        let snapshot = j.materialize_store().unwrap();
        assert_eq!(snapshot.store.len(), 1);

        // Feed the same header back. The store is keyed by
        // pattern_id, so the askalono name on the match equals
        // the inserted pattern's id. Cross-check via the
        // by_template_name map that pattern_id maps back to
        // ("MIT", id).
        match match_text(&snapshot.store, SAMPLE_HEADER.as_bytes()) {
            StoreMatchOutcome::Found {
                spdx: template_name,
                score,
            } => {
                assert_eq!(template_name, id.as_str());
                assert!(
                    score >= HIGH_CONFIDENCE,
                    "self-match scored {score}, expected >= {HIGH_CONFIDENCE}"
                );
                let (resolved_pid, resolved_spdx) = snapshot
                    .by_template_name
                    .get(&template_name)
                    .expect("template name must be in the lookup map");
                assert_eq!(resolved_pid, &id);
                assert_eq!(resolved_spdx, "MIT");
            }
            other => panic!("expected Found(pattern_id), got {other:?}"),
        }
    }

    #[test]
    fn materialize_store_empty_when_no_patterns() {
        let j = fresh();
        let snapshot = j.materialize_store().unwrap();
        assert!(snapshot.store.is_empty());
        assert!(snapshot.by_template_name.is_empty());
    }

    fn sample_new_scan() -> NewScan {
        NewScan {
            started_at: "2026-05-21T12:00:00.000Z".into(),
            finished_at: "2026-05-21T12:00:01.500Z".into(),
            submission_count: 10,
            matched_count: 8,
            unknown_count: 2,
        }
    }

    #[test]
    fn fresh_open_lands_at_latest_schema_version() {
        // Pinned to SCHEMA_VERSION so adding migrations
        // doesn't require touching this test every time.
        let j = fresh();
        assert_eq!(j.schema_version().unwrap(), Some(SCHEMA_VERSION));
        // Sanity: every table the slices add must be present.
        let mut stmt = j
            .conn()
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap();
        let names: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for expected in [
            "blacklist",
            "pattern_events",
            "patterns",
            "scans",
            "schema_version",
            "translations",
            "unknowns",
        ] {
            assert!(
                names.contains(&expected.to_string()),
                "expected table {expected} missing; got {names:?}"
            );
        }
    }

    #[test]
    fn insert_scan_round_trips_through_get() {
        let j = fresh();
        let id = j.insert_scan(&sample_new_scan()).unwrap();
        let row = j.get_scan(&id).unwrap().expect("scan row");
        assert_eq!(row.id, id);
        assert_eq!(row.started_at, "2026-05-21T12:00:00.000Z");
        assert_eq!(row.submission_count, 10);
        assert_eq!(row.matched_count, 8);
        assert_eq!(row.unknown_count, 2);
    }

    #[test]
    fn get_scan_unknown_id_returns_none() {
        let j = fresh();
        let fake = ScanId::new();
        assert!(j.get_scan(&fake).unwrap().is_none());
    }

    #[test]
    fn resolve_unknown_curation_bare_exception_gets_the_with_hint() {
        let j = Journal::open_in_memory().unwrap();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let uid = j
            .insert_unknown(&scan_id, "ltmain.sh", "libtool license block", None, None)
            .unwrap();
        let err = j
            .resolve_unknown_curation(&uid, "Libtool-exception", "sofar", None)
            .unwrap_err();
        assert!(err.to_string().contains("EXCEPTION"), "{err}");
        assert!(err.to_string().contains("WITH Libtool-exception"), "{err}");
        // The correct compound form books fine.
        let (pid, spdx) = j
            .resolve_unknown_curation(
                &uid,
                "GPL-2.0-or-later WITH Libtool-exception",
                "sofar",
                None,
            )
            .unwrap();
        assert_eq!(spdx, "GPL-2.0-or-later WITH Libtool-exception");
        assert!(j.get_pattern(&pid).unwrap().is_some());
    }

    #[test]
    fn the_blacklist_catches_any_case_and_any_term_of_a_compound() {
        let j = fresh();
        j.add_blacklist_token("GPL", "sofar").unwrap();
        j.add_blacklist_token("BSD", "sofar").unwrap();
        for vague in ["gpl", "Gpl", "(GPL)", "GPL AND MIT", "BSD OR MIT", "BSD-3-Clause AND bsd", "GPL+"] {
            let e = j.canonical_spdx(vague).unwrap_err();
            assert!(e.to_string().contains("blacklisted"), "{vague}: {e}");
        }
        assert_eq!(j.canonical_spdx("MIT OR Apache-2.0").unwrap(), "MIT OR Apache-2.0");
        assert_eq!(j.canonical_spdx(" MIT or Apache-2.0 ").unwrap(), "MIT OR Apache-2.0");
        assert_eq!(j.canonical_spdx("GPL-2.0+").unwrap(), "GPL-2.0-or-later");
        assert_eq!(j.canonical_spdx("GPL-2.0").unwrap(), "GPL-2.0-only");
        assert_eq!(
            j.canonical_spdx("(LGPL-2.1+ or gfdl-1.3) and MIT").unwrap(),
            "(LGPL-2.1-or-later OR GFDL-1.3-only) AND MIT"
        );
        assert_eq!(j.canonical_spdx("AGPL-3.0+").unwrap(), "AGPL-3.0-or-later");
        assert_eq!(j.canonical_spdx("GPL-2.0-only WITH Classpath-exception-2.0").unwrap(),
            "GPL-2.0-only WITH Classpath-exception-2.0");
        assert_eq!(j.canonical_spdx("GPL-2.0-or-later").unwrap(), "GPL-2.0-or-later");
        assert!(j.canonical_spdx("Apache 2").unwrap_err().to_string().contains("invalid SPDX"));

        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let u = j.insert_unknown(&scan_id, "a.c", "x", None, None).unwrap();
        assert!(j.resolve_unknown_curation(&u, "gpl", "sofar", None).unwrap_err().to_string().contains("blacklisted"));
        assert!(j.file_opinion(&u, Some("BSD OR MIT"), 0.5, "r", "m", "bot").unwrap_err().to_string().contains("blacklisted"));
        assert!(j.file_opinion(&u, Some("mit or apache-2.0"), 0.5, "r", "m", "bot").is_err());
    }

    #[test]
    fn a_translation_matches_any_case_and_prefers_the_exact_spelling() {
        let j = fresh();
        j.add_blacklist_token("GPL", "sofar").unwrap();
        j.add_translation("GPLv2", "GPL-2.0-only", "sofar").unwrap();
        assert_eq!(j.canonical_spdx("gplv2").unwrap(), "GPL-2.0-only");
        j.add_translation("gplv2", "GPL-2.0-or-later", "sofar").unwrap();
        assert_eq!(j.canonical_spdx("gplv2").unwrap(), "GPL-2.0-or-later");
        assert_eq!(j.canonical_spdx("GPLv2").unwrap(), "GPL-2.0-only");
        j.add_translation("Some GPL", "GPL-3.0-only", "sofar").unwrap();
        assert_eq!(j.canonical_spdx("Some GPL").unwrap(), "GPL-3.0-only");
    }

    #[test]
    fn exclude_unknown_suppresses_snippet_and_clears_queued_duplicates() {
        let j = fresh();
        // Two scans, both carrying the same not-a-license snippet
        // ("see the COPYING file for terms") plus one unrelated row.
        let snippet = "see the COPYING file for the terms of distribution";
        let s1 = j.insert_scan(&sample_new_scan()).unwrap();
        let s2 = j.insert_scan(&sample_new_scan()).unwrap();
        let u1 = j.insert_unknown(&s1, "a/README", snippet, None, None).unwrap();
        let _u2 = j.insert_unknown(&s2, "b/README", snippet, None, None).unwrap();
        let other = j
            .insert_unknown(&s1, "c/NOTICE", "a different snippet", None, None)
            .unwrap();
        assert_eq!(j.list_unresolved_unknowns().unwrap().len(), 3);

        let (excl_id, cleared) = j.exclude_unknown(&u1, "sofar").unwrap();
        assert_eq!(cleared, 2, "both rows sharing the snippet are cleared");

        // The suppression set carries the snippet; the unrelated row
        // stays queued.
        let set = j.load_excluded_set().unwrap();
        assert!(set.contains(snippet));
        let remaining = j.list_unresolved_unknowns().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, other);

        // No pattern was booked -- this is a no-license disposition,
        // not a license assignment.
        let n: i64 = j
            .conn()
            .query_row("SELECT COUNT(*) FROM patterns", [], |row| row.get(0))
            .unwrap();
        assert_eq!(n, 0);

        // Listed, and retire takes it back out of the active set.
        let listed = j.list_excluded(false).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, excl_id);
        j.retire_excluded(&excl_id, "sofar", "booked in error").unwrap();
        assert!(j.load_excluded_set().unwrap().is_empty());
    }

    #[test]
    fn exclude_snippet_is_idempotent_and_un_retires() {
        let j = fresh();
        let snip = "boilerplate reference, not a grant";
        let id1 = j.exclude_snippet(snip, Some("a/f"), "sofar").unwrap();
        let id2 = j.exclude_snippet(snip, Some("b/f"), "sofar").unwrap();
        assert_eq!(id1, id2, "re-excluding the same snippet is a no-op");
        assert_eq!(j.list_excluded(false).unwrap().len(), 1);

        j.retire_excluded(&id1, "sofar", "undo").unwrap();
        assert!(j.load_excluded_set().unwrap().is_empty());
        // Re-excluding un-retires the same row rather than duplicating.
        let id3 = j.exclude_snippet(snip, None, "sofar").unwrap();
        assert_eq!(id3, id1);
        assert!(j.load_excluded_set().unwrap().contains(snip));
        assert_eq!(j.list_excluded(true).unwrap().len(), 1);
    }

    #[test]
    fn exclude_clears_by_whole_snippet_through_the_prefix_index() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let head = "x".repeat(300);
        let a = j.insert_unknown(&scan_id, "a", &format!("{head} tail a"), None, None).unwrap();
        let b = j.insert_unknown(&scan_id, "b", &format!("{head} tail b"), None, None).unwrap();
        j.exclude_unknown(&a, "sofar").unwrap();
        assert!(j.get_unknown(&a).unwrap().unwrap().resolved_at.is_some());
        assert!(j.get_unknown(&b).unwrap().unwrap().resolved_at.is_none());

        let plan: Vec<String> = j
            .conn()
            .prepare(
                "EXPLAIN QUERY PLAN UPDATE unknowns SET resolved_at = ?1 \
                 WHERE substr(snippet, 1, 256) = substr(?2, 1, 256) \
                   AND snippet = ?2 AND resolved_at IS NULL",
            )
            .unwrap()
            .query_map(params!["t", "s"], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            plan.iter().any(|p| p.contains("idx_unknowns_snippet_prefix")),
            "{plan:?}"
        );
    }

    #[test]
    fn exclude_unknown_missing_id_errors() {
        let j = fresh();
        let fake = crate::id::UnknownId::from("01MISSING");
        assert!(matches!(
            j.exclude_unknown(&fake, "sofar"),
            Err(Error::UnknownNotFound { .. })
        ));
    }

    #[test]
    fn exclude_empty_snippet_and_retire_missing_error() {
        let j = fresh();
        assert!(matches!(
            j.exclude_snippet("   ", None, "sofar"),
            Err(Error::ExcludedSnippetEmpty)
        ));
        assert!(matches!(
            j.retire_excluded("01NOPE", "sofar", "reason"),
            Err(Error::ExcludedSnippetNotFound { .. })
        ));
        assert!(matches!(
            j.retire_excluded("01NOPE", "sofar", "  "),
            Err(Error::RetireReasonRequired { .. })
        ));
    }

    #[test]
    fn insert_unknown_attaches_to_scan_and_round_trips() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let uid = j
            .insert_unknown(&scan_id, "src/main.c", "some snippet text here", None, None)
            .unwrap();
        let row = j.get_unknown(&uid).unwrap().expect("unknown row");
        assert_eq!(row.id, uid);
        assert_eq!(row.scan_id, scan_id);
        assert_eq!(row.label, "src/main.c");
        assert_eq!(row.snippet, "some snippet text here");
        assert!(row.resolved_by_pattern_id.is_none());
        assert!(row.resolved_at.is_none());
        // created_at must be a non-empty RFC3339 string.
        assert!(row.created_at.contains('T'));
    }

    /// Two files, same Apache notice, different description and
    /// copyright above it. Byte-identical dedup sees two items; notice
    /// grouping sees one.
    #[test]
    fn shared_notice_under_different_prose_collapses_to_one_review_item() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let a = "/*\n * ring.c -- lock-free ring buffer.\n * Copyright (c) 2019 Alice.\n \
                 * Licensed under the Apache License, Version 2.0\n */";
        let b = "/*\n * sha.c -- hashing helpers.\n * Copyright 2024 Bob Corp.\n \
                 * Licensed under the Apache License, Version 2.0\n */";
        j.insert_unknown(&scan_id, "ring.c", a, None, None).unwrap();
        j.insert_unknown(&scan_id, "sha.c", b, None, None).unwrap();

        let groups = j.list_unresolved_groups(None).unwrap();
        assert_eq!(groups.len(), 1, "{groups:#?}");
        assert_eq!(groups[0].rows, 2);
        assert_eq!(groups[0].files, 2);
        assert!(groups[0].group_key.starts_with("grant:"));
        assert_eq!(groups[0].distinct_suggestions, 1);
    }

    #[test]
    fn distinct_notices_stay_distinct_review_items() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        j.insert_unknown(&scan_id, "a.c", "/* Licensed under the Apache License, Version 2.0 */", None, None)
            .unwrap();
        j.insert_unknown(&scan_id, "b.c", "/* Permission is hereby granted, free of charge */", None, None)
            .unwrap();
        assert_eq!(j.list_unresolved_groups(None).unwrap().len(), 2);
    }

    /// Evidence that grants nothing has no notice to key on. It must
    /// keep grouping byte-identically rather than fusing into one
    /// meaningless bucket -- otherwise a curator decision on the group
    /// would span unrelated files.
    #[test]
    fn residue_without_grant_language_does_not_fuse() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        j.insert_unknown(&scan_id, "a.spec", "Summary: hello\nVersion: 1.0\n", None, None)
            .unwrap();
        j.insert_unknown(&scan_id, "b.spec", "Summary: goodbye\nVersion: 2.0\n", None, None)
            .unwrap();
        let groups = j.list_unresolved_groups(None).unwrap();
        assert_eq!(groups.len(), 2, "{groups:#?}");
        assert!(groups.iter().all(|g| g.group_key.starts_with("snippet:")));
    }

    #[test]
    fn groups_sort_by_files_behind_them_descending() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let mit = "/* Permission is hereby granted, free of charge */";
        let apache = "/* Licensed under the Apache License, Version 2.0 */";
        j.insert_unknown_grouped(&scan_id, "a.c", mit, None, None, 3).unwrap();
        j.insert_unknown_grouped(&scan_id, "b.c", apache, None, None, 40).unwrap();
        let groups = j.list_unresolved_groups(None).unwrap();
        assert_eq!(groups[0].files, 40);
        assert_eq!(groups[1].files, 3);
    }

    #[test]
    fn resolved_rows_leave_the_group_queue() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let text = "/* Licensed under the Apache License, Version 2.0 */";
        let uid = j.insert_unknown(&scan_id, "a.c", text, None, None).unwrap();
        assert_eq!(j.list_unresolved_groups(None).unwrap().len(), 1);
        j.resolve_unknown_curation(&uid, "Apache-2.0", "tester", None)
            .unwrap();
        assert!(j.list_unresolved_groups(None).unwrap().is_empty());
    }

    const GNU_NOTICE: &str = "/* This program is free software; you can redistribute it \
        and/or modify it under the terms of the GNU General Public License as published by \
        the Free Software Foundation; either version 2 of the License, or (at your option) \
        any later version. */";

    #[test]
    fn retriage_books_what_the_gnu_grammar_answers_and_leaves_the_rest() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        j.insert_unknown(&scan_id, "gnu.c", GNU_NOTICE, None, None)
            .unwrap();
        j.insert_unknown(&scan_id, "odd.c", "/* Licensed under the terms of planet zorp */", None, None)
            .unwrap();

        let r = j.retriage_unresolved(true).unwrap();
        assert_eq!(r.visited, 2);
        assert_eq!(r.by_gnu_notice, 1);
        assert_eq!(r.by_spdx_tag, 0);
        assert_eq!(r.left_unanswered, 1);
        assert_eq!(r.by_spdx.get("GPL-2.0-or-later"), Some(&1));

        let open = j.list_unresolved_unknowns().unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].label, "odd.c");
    }

    #[test]
    fn retriage_books_standard_notices_but_not_history_documents() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let mpl = "/* This Source Code Form is subject to the terms of the Mozilla Public\n \
                   * License, v. 2.0. If a copy of the MPL was not distributed with this\n \
                   * file, You can obtain one at http://mozilla.org/MPL/2.0/. */";
        j.insert_unknown(&scan_id, "nss/lib/cert.c", mpl, None, None).unwrap();
        j.insert_unknown(&scan_id, "cpio/NEWS", "* Licensed under the GPLv3.", None, None)
            .unwrap();

        let r = j.retriage_unresolved(true).unwrap();
        assert_eq!(r.by_standard_notice, 1);
        assert_eq!(r.by_gnu_notice, 0);
        assert_eq!(r.left_unanswered, 1);
        assert_eq!(r.by_spdx.get("MPL-2.0"), Some(&1));
        let open = j.list_unresolved_unknowns().unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].label, "cpio/NEWS");
    }

    #[test]
    fn an_opinion_follows_its_snippet_and_the_newest_wins() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let header = "/* Released under the terms of the Frobnitz license. */";
        let first = j.insert_unknown(&scan_id, "a.c", header, None, None).unwrap();
        j.file_opinion(&first, Some("Apache-2.0"), 0.6, "reads like Apache", "m1", "bot")
            .unwrap();
        // A later scan of the same header sees the opinion already filed.
        let second = j.insert_unknown(&scan_id, "b.c", header, None, None).unwrap();
        let o = j.latest_opinion(header).unwrap().unwrap();
        assert_eq!(o.spdx.as_deref(), Some("Apache-2.0"));
        assert_eq!(o.unknown_id, first.to_string());
        j.file_opinion(&second, None, 0.9, "a reference, grants nothing", "m2", "bot").unwrap();
        let o = j.latest_opinion(header).unwrap().unwrap();
        assert_eq!(o.spdx, None);
        assert_eq!(o.model, "m2");
        assert!(j.latest_opinion("other").unwrap().is_none());
    }

    #[test]
    fn an_opinion_goes_through_the_booking_policy() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let u = j.insert_unknown(&scan_id, "a.c", "x", None, None).unwrap();
        assert!(j.file_opinion(&u, Some("not an spdx ((("), 0.5, "r", "m", "bot").is_err());
        assert!(j.file_opinion(&u, Some("MIT"), 1.5, "r", "m", "bot").is_err());
        assert!(j.file_opinion(&u, Some("MIT"), 0.5, " ", "m", "bot").is_err());
        let missing = UnknownId::from("01NOSUCHUNKNOWN0000000000");
        assert!(j.file_opinion(&missing, Some("MIT"), 0.5, "r", "m", "bot").unwrap_err().to_string().contains("not found"));
        assert_eq!(j.file_opinion(&u, Some("MIT"), 0.5, "r", "m", "bot").unwrap().spdx.as_deref(), Some("MIT"));
    }

    #[test]
    fn retriage_dry_run_counts_without_writing() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        j.insert_unknown(&scan_id, "gnu.c", GNU_NOTICE, None, None)
            .unwrap();
        let r = j.retriage_unresolved(false).unwrap();
        assert_eq!(r.by_gnu_notice, 1);
        assert_eq!(j.list_unresolved_unknowns().unwrap().len(), 1, "dry run wrote");
    }

    #[test]
    fn retriage_prefers_a_declared_tag_over_the_notice_grammar() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        // Both signals present: the declared tag is authoritative.
        let both = format!("// SPDX-License-Identifier: MIT\n{GNU_NOTICE}");
        j.insert_unknown(&scan_id, "both.c", &both, None, None).unwrap();
        let r = j.retriage_unresolved(true).unwrap();
        assert_eq!(r.by_spdx_tag, 1);
        assert_eq!(r.by_gnu_notice, 0);
        assert_eq!(r.by_spdx.get("MIT"), Some(&1));
    }

    /// A file declaring two different tags is a genuine review
    /// question, not queue residue. Re-triage must not decide it.
    #[test]
    fn retriage_leaves_conflicting_tags_queued() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        j.insert_unknown(
            &scan_id,
            "conflict.c",
            "// SPDX-License-Identifier: MIT\n// SPDX-License-Identifier: Apache-2.0\n",
            None,
            None,
        )
        .unwrap();
        let r = j.retriage_unresolved(true).unwrap();
        assert_eq!(r.left_tag_conflict, 1);
        assert_eq!(r.by_spdx_tag, 0);
        assert_eq!(j.list_unresolved_unknowns().unwrap().len(), 1);
    }

    /// The whole point of recording the tier: undo must put back what
    /// re-triage cleared and nothing a curator decided.
    #[test]
    fn undo_restores_retriaged_rows_but_never_curator_resolutions() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        j.insert_unknown(&scan_id, "gnu.c", GNU_NOTICE, None, None)
            .unwrap();
        let curated = j
            .insert_unknown(&scan_id, "mit.c", "/* Permission is hereby granted */", None, None)
            .unwrap();
        j.resolve_unknown_curation(&curated, "MIT", "sofar", None)
            .unwrap();

        assert_eq!(j.retriage_unresolved(true).unwrap().by_gnu_notice, 1);
        assert!(j.list_unresolved_unknowns().unwrap().is_empty());

        assert_eq!(j.undo_retriage().unwrap(), 1);
        let open = j.list_unresolved_unknowns().unwrap();
        assert_eq!(open.len(), 1, "only the re-triaged row comes back");
        assert_eq!(open[0].label, "gnu.c");
        // The curator's row keeps its pattern and stays resolved.
        let still = j.get_unknown(&curated).unwrap().unwrap();
        assert!(still.resolved_at.is_some());
        assert!(still.resolved_by_pattern_id.is_some());
    }

    #[test]
    fn retriage_is_idempotent() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        j.insert_unknown(&scan_id, "gnu.c", GNU_NOTICE, None, None)
            .unwrap();
        assert_eq!(j.retriage_unresolved(true).unwrap().by_gnu_notice, 1);
        let second = j.retriage_unresolved(true).unwrap();
        assert_eq!(second.visited, 0);
        assert_eq!(second.by_gnu_notice, 0);
    }

    #[test]
    fn retriaged_rows_leave_the_group_queue() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        j.insert_unknown_grouped(&scan_id, "gnu.c", GNU_NOTICE, None, None, 900)
            .unwrap();
        assert_eq!(j.list_unresolved_groups(None).unwrap().len(), 1);
        j.retriage_unresolved(true).unwrap();
        assert!(j.list_unresolved_groups(None).unwrap().is_empty());
    }

    #[test]
    fn backfill_is_idempotent_and_rewrites_only_stale_keys() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let text = "/* Copyright (c) 2020 Foo.\n * Licensed under the Apache License, Version 2.0 */";
        j.insert_unknown(&scan_id, "a.c", text, None, None).unwrap();

        // Inserts already key themselves, so a fresh journal backfills
        // to zero changes -- the property that makes re-running safe.
        assert_eq!(j.backfill_group_keys(true).unwrap(), (1, 0));

        // A pre-0008 row (empty key) is the case that needs rewriting.
        j.conn
            .execute("UPDATE unknowns SET group_key = ''", [])
            .unwrap();
        assert_eq!(j.backfill_group_keys(false).unwrap(), (1, 1));
        assert_eq!(j.backfill_group_keys(false).unwrap(), (1, 1), "dry run wrote");
        assert_eq!(j.backfill_group_keys(true).unwrap(), (1, 1));
        assert_eq!(j.backfill_group_keys(true).unwrap(), (1, 0));

        let groups = j.list_unresolved_groups(None).unwrap();
        assert_eq!(groups.len(), 1);
        assert!(groups[0].group_key.contains("apache"));
        assert!(!groups[0].group_key.contains("foo"), "holder leaked: {}", groups[0].group_key);
    }

    #[test]
    fn differing_scanner_suggestions_are_counted_not_hidden() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let text = "/* Licensed under the Apache License, Version 2.0 */";
        j.insert_unknown(&scan_id, "a.c", text, Some("Apache-2.0"), Some(0.7))
            .unwrap();
        j.insert_unknown(&scan_id, "b.c", text, Some("MIT"), Some(0.6))
            .unwrap();
        let groups = j.list_unresolved_groups(None).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].distinct_suggestions, 2);
    }

    #[test]
    fn list_unresolved_unknowns_returns_only_open_rows_oldest_first() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let u1 = j.insert_unknown(&scan_id, "a", "snippet a", None, None).unwrap();
        let u2 = j.insert_unknown(&scan_id, "b", "snippet b", None, None).unwrap();
        let u3 = j.insert_unknown(&scan_id, "c", "snippet c", None, None).unwrap();

        // Resolve u2 so it disappears from the list.
        let pid = j
            .insert_pattern(&new_pattern("resolver pattern text body", "MIT"))
            .unwrap();
        j.mark_unknown_resolved(&u2, &pid).unwrap();

        let open = j.list_unresolved_unknowns().unwrap();
        assert_eq!(open.len(), 2);
        assert_eq!(open[0].id, u1, "u1 first (oldest)");
        assert_eq!(open[1].id, u3, "u3 second");
    }

    #[test]
    fn mark_unknown_resolved_unknown_id_errors() {
        let j = fresh();
        let pid = j
            .insert_pattern(&new_pattern("any text body content", "MIT"))
            .unwrap();
        let fake = UnknownId::new();
        let err = j.mark_unknown_resolved(&fake, &pid).unwrap_err();
        match err {
            Error::UnknownNotFound { .. } => {}
            other => panic!("expected UnknownNotFound, got {other:?}"),
        }
    }

    #[test]
    fn mark_unknown_resolved_twice_errors() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let uid = j.insert_unknown(&scan_id, "a", "snippet", None, None).unwrap();
        let pid = j.insert_pattern(&new_pattern("any text", "MIT")).unwrap();
        j.mark_unknown_resolved(&uid, &pid).unwrap();
        let err = j.mark_unknown_resolved(&uid, &pid).unwrap_err();
        match err {
            Error::UnknownAlreadyResolved { .. } => {}
            other => panic!("expected UnknownAlreadyResolved, got {other:?}"),
        }
        // And the row is unchanged (resolved_by_pattern_id is
        // still the first pattern).
        let row = j.get_unknown(&uid).unwrap().unwrap();
        assert_eq!(row.resolved_by_pattern_id.as_ref(), Some(&pid));
    }

    #[test]
    fn mark_unknown_resolved_sets_pattern_id_and_timestamp() {
        let j = fresh();
        let scan_id = j.insert_scan(&sample_new_scan()).unwrap();
        let uid = j.insert_unknown(&scan_id, "a", "snippet", None, None).unwrap();
        let pid = j.insert_pattern(&new_pattern("any text", "MIT")).unwrap();
        j.mark_unknown_resolved(&uid, &pid).unwrap();
        let row = j.get_unknown(&uid).unwrap().unwrap();
        assert_eq!(row.resolved_by_pattern_id.as_ref(), Some(&pid));
        assert!(row.resolved_at.is_some());
        assert!(row.resolved_at.as_ref().unwrap().contains('T'));
    }

    #[test]
    fn add_blacklist_token_succeeds_and_is_blacklisted_reports_true() {
        let j = fresh();
        assert!(!j.is_blacklisted("BSD").unwrap());
        j.add_blacklist_token("BSD", "alice").unwrap();
        assert!(j.is_blacklisted("BSD").unwrap());
        // Trimmed lookups also match.
        assert!(j.is_blacklisted("  BSD  ").unwrap());
        assert!(!j.is_blacklisted("BSD-2-Clause").unwrap());
    }

    #[test]
    fn add_blacklist_token_rejects_empty() {
        let j = fresh();
        for empty in ["", "   ", "\t\n"] {
            let err = j.add_blacklist_token(empty, "alice").unwrap_err();
            assert!(matches!(err, Error::BlacklistTokenEmpty));
        }
    }

    #[test]
    fn add_blacklist_token_rejects_active_duplicate() {
        let j = fresh();
        j.add_blacklist_token("BSD", "alice").unwrap();
        let err = j.add_blacklist_token("BSD", "alice").unwrap_err();
        match err {
            Error::BlacklistTokenAlreadyActive { token } => assert_eq!(token, "BSD"),
            other => panic!("expected BlacklistTokenAlreadyActive, got {other:?}"),
        }
    }

    #[test]
    fn add_blacklist_token_un_retires_a_retired_row() {
        let j = fresh();
        j.add_blacklist_token("BSD", "alice").unwrap();
        j.retire_blacklist_token("BSD", "alice", "no longer needed")
            .unwrap();
        assert!(!j.is_blacklisted("BSD").unwrap());
        j.add_blacklist_token("BSD", "bob").unwrap();
        assert!(j.is_blacklisted("BSD").unwrap());
    }

    #[test]
    fn retire_blacklist_token_requires_reason_and_active_row() {
        let j = fresh();
        j.add_blacklist_token("GPL", "alice").unwrap();
        // Empty reason -> error.
        let err = j.retire_blacklist_token("GPL", "alice", "  ").unwrap_err();
        assert!(matches!(err, Error::RetireReasonRequired { .. }));
        // Unknown token -> error.
        let err = j
            .retire_blacklist_token("NOSUCH", "alice", "x")
            .unwrap_err();
        assert!(matches!(err, Error::BlacklistTokenNotFound { .. }));
        j.retire_blacklist_token(" GPL ", "alice", "x").unwrap();
        assert!(!j.is_blacklisted("GPL").unwrap());
    }

    #[test]
    fn list_blacklist_filters_retired_by_default() {
        let j = fresh();
        j.add_blacklist_token("a", "x").unwrap();
        j.add_blacklist_token("b", "x").unwrap();
        j.retire_blacklist_token("b", "x", "test").unwrap();
        let active = j.list_blacklist(false).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].token, "a");
        let all = j.list_blacklist(true).unwrap();
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn add_translation_and_lookup_round_trips() {
        let j = fresh();
        assert!(j.lookup_translation("Apache 2.0").unwrap().is_none());
        j.add_translation("Apache 2.0", "Apache-2.0", "alice")
            .unwrap();
        assert_eq!(
            j.lookup_translation("Apache 2.0").unwrap().as_deref(),
            Some("Apache-2.0")
        );
        // Trim is applied on lookup too.
        assert_eq!(
            j.lookup_translation("  Apache 2.0  ").unwrap().as_deref(),
            Some("Apache-2.0")
        );
        // Unknown -> None.
        assert!(j.lookup_translation("something else").unwrap().is_none());
    }

    #[test]
    fn add_translation_rejects_empty_strings() {
        let j = fresh();
        for (a, b) in [("", "x"), ("x", ""), ("   ", "x"), ("x", "  ")] {
            let err = j.add_translation(a, b, "alice").unwrap_err();
            assert!(matches!(err, Error::TranslationEmpty));
        }
    }

    #[test]
    fn add_translation_rejects_active_duplicate() {
        let j = fresh();
        j.add_translation("APL2", "Apache-2.0", "alice").unwrap();
        let err = j
            .add_translation("APL2", "Apache-2.0", "alice")
            .unwrap_err();
        match err {
            Error::TranslationAlreadyActive { from_string } => {
                assert_eq!(from_string, "APL2")
            }
            other => panic!("expected TranslationAlreadyActive, got {other:?}"),
        }
    }

    #[test]
    fn add_translation_un_retires_a_retired_row() {
        let j = fresh();
        j.add_translation("APL2", "Apache-2.0", "alice").unwrap();
        j.retire_translation("APL2", "alice", "test").unwrap();
        assert!(j.lookup_translation("APL2").unwrap().is_none());
        // Re-add with a different target SPDX -- the new row
        // takes over.
        j.add_translation("APL2", "Apache-2.0", "bob").unwrap();
        assert_eq!(
            j.lookup_translation("APL2").unwrap().as_deref(),
            Some("Apache-2.0")
        );
    }

    #[test]
    fn retire_translation_requires_reason_and_active_row() {
        let j = fresh();
        j.add_translation("GPLv3", "GPL-3.0", "alice").unwrap();
        let err = j.retire_translation("GPLv3", "alice", "  ").unwrap_err();
        assert!(matches!(err, Error::RetireReasonRequired { .. }));
        let err = j.retire_translation("NOPE", "alice", "x").unwrap_err();
        assert!(matches!(err, Error::TranslationNotFound { .. }));
        j.retire_translation(" GPLv3 ", "alice", "x").unwrap();
        assert_eq!(j.lookup_translation("GPLv3").unwrap(), None);
    }

    #[test]
    fn list_translations_filters_retired_by_default() {
        let j = fresh();
        j.add_translation("a", "A-1.0", "x").unwrap();
        j.add_translation("b", "B-1.0", "x").unwrap();
        j.retire_translation("b", "x", "test").unwrap();
        let active = j.list_translations(false).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].from_string, "a");
        let all = j.list_translations(true).unwrap();
        assert_eq!(all.len(), 2);
    }
}
