//! Local-designer read endpoint.
//!
//! `GET /local/designer` -- not proxied; dispatch-web opens
//! designer's SQLite journal under `<designer-dir>/journal.sqlite`
//! in read-only mode and projects a flat snapshot of closure /
//! target / proposal / suggestion / rule / block counts.
//!
//! Frame this view as "what designer has proposed" (and the
//! intermediate state behind those proposals), not "what designer
//! has done" -- the promotion gate remains operator-driven via
//! designer-mcp + commit; see the project's human-gated promotion
//! convention.
//!
//! Schema reference: `designer/migrations/000?_*.sql`. Column
//! names are duplicated here rather than via a designer path dep;
//! designer is `api_stable = false` and a path dep would pull in
//! the whole designer crate for what amounts to a handful of
//! SELECTs.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

/// Read-side handle threaded into the server. `journal_path` is
/// the absolute path to `<designer-dir>/journal.sqlite`. `None`
/// when no `--designer-dir` was supplied and the conventional
/// `<data-dir>/designer/journal.sqlite` is absent.
#[derive(Clone, Default)]
pub struct LocalDesigner {
    pub journal_path: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DesignerView {
    pub journal_path: String,
    pub schema_version: i64,
    pub closures: Vec<ClosureView>,
    pub pending_proposals: Vec<ProposalView>,
    pub pending_suggestions: Vec<SuggestionView>,
    /// Proposals whose state is no longer `pending` -- approved,
    /// rejected, or withdrawn. Ordered by `decided_at` descending,
    /// capped at `RECENT_LIMIT`. Drives the "filed + decided" pair
    /// of rows the SPA's activity feed renders per decision.
    pub recent_proposal_decisions: Vec<ProposalView>,
    /// Suggestions whose state is no longer `pending` -- accepted,
    /// rejected, or snoozed. Same shape and rationale as
    /// `recent_proposal_decisions`.
    pub recent_suggestion_decisions: Vec<SuggestionView>,
    pub curated_rules: Vec<RuleView>,
    pub open_blocks: Vec<BlockView>,
    pub recent_attempts: Vec<AttemptView>,
    pub totals: Totals,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Totals {
    pub closures: i64,
    pub targets: i64,
    pub pending_proposals: i64,
    pub pending_suggestions: i64,
    pub curated_rules: i64,
    pub open_blocks: i64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ClosureView {
    pub id: String,
    pub name: String,
    pub state: String,
    pub created_at: String,
    pub updated_at: String,
    pub target_counts: TargetCounts,
    /// Per-target rows belonging to this closure. Ordered by
    /// state-priority (pending / building first, terminal last)
    /// then name. Empty when the closure has no targets yet.
    pub targets: Vec<TargetView>,
}

#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct TargetCounts {
    pub pending: i64,
    pub building: i64,
    pub proposed: i64,
    pub promoted: i64,
    pub blocked: i64,
    pub abandoned: i64,
    pub total: i64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TargetView {
    pub id: String,
    pub name: String,
    pub state: String,
    pub topo_rank: i64,
    /// True when `targets.recipe_path` is set. Auto-seeded
    /// rows surfaced by `suggestion_accept` start with this
    /// false; an operator needs to land a recipe via
    /// `designer add-seed --from-url` before designer can
    /// dispatch a build.
    pub has_recipe_path: bool,
    pub attempts_used: i64,
    pub blocked_on: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ProposalView {
    pub id: String,
    pub target_id: String,
    pub rationale: String,
    pub state: String,
    pub created_at: String,
    /// `decided_at` / `decided_by` / `decision_note` are populated
    /// only for decided rows -- approved / rejected / withdrawn.
    /// Pending rows leave them all `None`.
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SuggestionView {
    pub id: String,
    /// Recipe / target name the suggestion is about.
    pub name: String,
    /// Where the suggestion came from (e.g. "build_dep_scan",
    /// "manifest_scan", "operator").
    pub source_kind: String,
    pub detail: String,
    pub confidence: String,
    pub state: String,
    pub created_at: String,
    /// `decided_at` / `decided_by` / `decision_note` are populated
    /// only for decided rows -- accepted / rejected / snoozed.
    /// Pending rows leave them all `None`.
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RuleView {
    pub id: String,
    pub slug: String,
    pub state: String,
    pub description: String,
    pub successes: i64,
    pub failures: i64,
    pub promoted_at: Option<String>,
    pub promoted_by: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct BlockView {
    pub id: String,
    pub target_id: Option<String>,
    pub closure_id: Option<String>,
    pub kind: String,
    pub summary: String,
    pub state: String,
    pub created_at: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct AttemptView {
    pub id: String,
    pub target_id: String,
    pub run_id: Option<String>,
    pub verdict: Option<String>,
    pub budget_class: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub created_at: String,
}

const RECENT_LIMIT: usize = 50;

pub fn load_view(journal_path: &Path) -> Result<DesignerView, String> {
    if !journal_path.is_file() {
        return Err(format!(
            "journal {} does not exist (is designer initialised?)",
            journal_path.display()
        ));
    }
    let conn = Connection::open_with_flags(
        journal_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|e| format!("open {} read-only: {e}", journal_path.display()))?;

    let schema_version: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |row| row.get(0),
        )
        .map_err(|e| format!("schema_version: {e}"))?;

    let closures = load_closures(&conn).map_err(|e| format!("closures: {e}"))?;
    let pending_proposals =
        load_pending_proposals(&conn).map_err(|e| format!("proposals: {e}"))?;
    let pending_suggestions =
        load_pending_suggestions(&conn).map_err(|e| format!("suggestions: {e}"))?;
    let recent_proposal_decisions = load_recent_proposal_decisions(&conn)
        .map_err(|e| format!("decided proposals: {e}"))?;
    let recent_suggestion_decisions = load_recent_suggestion_decisions(&conn)
        .map_err(|e| format!("decided suggestions: {e}"))?;
    let curated_rules = load_curated_rules(&conn).map_err(|e| format!("rules: {e}"))?;
    let open_blocks = load_open_blocks(&conn).map_err(|e| format!("blocks: {e}"))?;
    let recent_attempts =
        load_recent_attempts(&conn).map_err(|e| format!("attempts: {e}"))?;

    let totals = Totals {
        closures: closures.len() as i64,
        targets: closures.iter().map(|c| c.target_counts.total).sum(),
        pending_proposals: pending_proposals.len() as i64,
        pending_suggestions: pending_suggestions.len() as i64,
        curated_rules: curated_rules.len() as i64,
        open_blocks: open_blocks.len() as i64,
    };

    Ok(DesignerView {
        journal_path: journal_path.display().to_string(),
        schema_version,
        closures,
        pending_proposals,
        pending_suggestions,
        recent_proposal_decisions,
        recent_suggestion_decisions,
        curated_rules,
        open_blocks,
        recent_attempts,
        totals,
    })
}

fn load_closures(conn: &Connection) -> rusqlite::Result<Vec<ClosureView>> {
    let mut stmt = conn.prepare(
        "SELECT c.id, c.name, c.state, c.created_at, c.updated_at,
                SUM(CASE WHEN t.state = 'pending'   THEN 1 ELSE 0 END),
                SUM(CASE WHEN t.state = 'building'  THEN 1 ELSE 0 END),
                SUM(CASE WHEN t.state = 'proposed'  THEN 1 ELSE 0 END),
                SUM(CASE WHEN t.state = 'promoted'  THEN 1 ELSE 0 END),
                SUM(CASE WHEN t.state = 'blocked'   THEN 1 ELSE 0 END),
                SUM(CASE WHEN t.state = 'abandoned' THEN 1 ELSE 0 END),
                COUNT(t.id)
         FROM closures c
         LEFT JOIN targets t ON t.closure_id = c.id
         GROUP BY c.id ORDER BY c.name ASC",
    )?;
    let mut closures: Vec<ClosureView> = stmt
        .query_map([], |row| {
            Ok(ClosureView {
                id: row.get(0)?,
                name: row.get(1)?,
                state: row.get(2)?,
                created_at: row.get(3)?,
                updated_at: row.get(4)?,
                target_counts: TargetCounts {
                    pending: row.get(5)?,
                    building: row.get(6)?,
                    proposed: row.get(7)?,
                    promoted: row.get(8)?,
                    blocked: row.get(9)?,
                    abandoned: row.get(10)?,
                    total: row.get(11)?,
                },
                targets: Vec::new(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    // Single pass over targets, grouped into the matching closure.
    // Order: state-priority asc (actionable first), then name.
    let mut grouped = load_targets_grouped(conn)?;
    for c in closures.iter_mut() {
        if let Some(rows) = grouped.remove(&c.id) {
            c.targets = rows;
        }
    }
    Ok(closures)
}

fn load_targets_grouped(
    conn: &Connection,
) -> rusqlite::Result<std::collections::HashMap<String, Vec<TargetView>>> {
    let mut stmt = conn.prepare(
        "SELECT closure_id, id, name, state, topo_rank,
                recipe_path IS NOT NULL,
                attempts_used, blocked_on, updated_at
         FROM targets
         ORDER BY closure_id ASC,
                  CASE state
                      WHEN 'pending'   THEN 0
                      WHEN 'building'  THEN 1
                      WHEN 'blocked'   THEN 2
                      WHEN 'proposed'  THEN 3
                      WHEN 'promoted'  THEN 4
                      WHEN 'abandoned' THEN 5
                      ELSE 6
                  END ASC,
                  name ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        let closure_id: String = row.get(0)?;
        let target = TargetView {
            id: row.get(1)?,
            name: row.get(2)?,
            state: row.get(3)?,
            topo_rank: row.get(4)?,
            has_recipe_path: row.get(5)?,
            attempts_used: row.get(6)?,
            blocked_on: row.get(7)?,
            updated_at: row.get(8)?,
        };
        Ok((closure_id, target))
    })?;
    let mut grouped: std::collections::HashMap<String, Vec<TargetView>> =
        std::collections::HashMap::new();
    for row in rows {
        let (cid, t) = row?;
        grouped.entry(cid).or_default().push(t);
    }
    Ok(grouped)
}

fn load_pending_proposals(conn: &Connection) -> rusqlite::Result<Vec<ProposalView>> {
    let mut stmt = conn.prepare(
        "SELECT id, target_id, rationale, state, created_at
         FROM proposals
         WHERE state = 'pending'
         ORDER BY created_at DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([RECENT_LIMIT as i64], |row| {
        Ok(ProposalView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            rationale: row.get(2)?,
            state: row.get(3)?,
            created_at: row.get(4)?,
            decided_at: None,
            decided_by: None,
            decision_note: None,
        })
    })?;
    rows.collect()
}

fn load_recent_proposal_decisions(
    conn: &Connection,
) -> rusqlite::Result<Vec<ProposalView>> {
    // `decided_at IS NOT NULL` belt-and-braces against any rows
    // that somehow advanced state without recording the timestamp;
    // we sort on `decided_at` and the SPA dereferences it.
    let mut stmt = conn.prepare(
        "SELECT id, target_id, rationale, state, created_at,
                decided_at, decided_by, decision_note
         FROM proposals
         WHERE state != 'pending' AND decided_at IS NOT NULL
         ORDER BY decided_at DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([RECENT_LIMIT as i64], |row| {
        Ok(ProposalView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            rationale: row.get(2)?,
            state: row.get(3)?,
            created_at: row.get(4)?,
            decided_at: row.get(5)?,
            decided_by: row.get(6)?,
            decision_note: row.get(7)?,
        })
    })?;
    rows.collect()
}

fn load_pending_suggestions(conn: &Connection) -> rusqlite::Result<Vec<SuggestionView>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, source_kind, detail, confidence, state, created_at
         FROM seed_suggestions
         WHERE state = 'pending'
         ORDER BY created_at DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([RECENT_LIMIT as i64], |row| {
        Ok(SuggestionView {
            id: row.get(0)?,
            name: row.get(1)?,
            source_kind: row.get(2)?,
            detail: row.get(3)?,
            confidence: row.get(4)?,
            state: row.get(5)?,
            created_at: row.get(6)?,
            decided_at: None,
            decided_by: None,
            decision_note: None,
        })
    })?;
    rows.collect()
}

fn load_recent_suggestion_decisions(
    conn: &Connection,
) -> rusqlite::Result<Vec<SuggestionView>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, source_kind, detail, confidence, state, created_at,
                decided_at, decided_by, decision_note
         FROM seed_suggestions
         WHERE state != 'pending' AND decided_at IS NOT NULL
         ORDER BY decided_at DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([RECENT_LIMIT as i64], |row| {
        Ok(SuggestionView {
            id: row.get(0)?,
            name: row.get(1)?,
            source_kind: row.get(2)?,
            detail: row.get(3)?,
            confidence: row.get(4)?,
            state: row.get(5)?,
            created_at: row.get(6)?,
            decided_at: row.get(7)?,
            decided_by: row.get(8)?,
            decision_note: row.get(9)?,
        })
    })?;
    rows.collect()
}

fn load_curated_rules(conn: &Connection) -> rusqlite::Result<Vec<RuleView>> {
    let mut stmt = conn.prepare(
        "SELECT id, slug, state, description, successes, failures, promoted_at, promoted_by
         FROM knowledge_rules
         WHERE state = 'curated'
         ORDER BY slug ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(RuleView {
            id: row.get(0)?,
            slug: row.get(1)?,
            state: row.get(2)?,
            description: row.get(3)?,
            successes: row.get(4)?,
            failures: row.get(5)?,
            promoted_at: row.get(6)?,
            promoted_by: row.get(7)?,
        })
    })?;
    rows.collect()
}

fn load_open_blocks(conn: &Connection) -> rusqlite::Result<Vec<BlockView>> {
    let mut stmt = conn.prepare(
        "SELECT id, target_id, closure_id, kind, summary, state, created_at
         FROM blocks
         WHERE state = 'open'
         ORDER BY kind ASC, created_at DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(BlockView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            closure_id: row.get(2)?,
            kind: row.get(3)?,
            summary: row.get(4)?,
            state: row.get(5)?,
            created_at: row.get(6)?,
        })
    })?;
    rows.collect()
}

fn load_recent_attempts(conn: &Connection) -> rusqlite::Result<Vec<AttemptView>> {
    let mut stmt = conn.prepare(
        "SELECT id, target_id, run_id, verdict, budget_class, started_at, finished_at, created_at
         FROM attempts
         ORDER BY created_at DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([RECENT_LIMIT as i64], |row| {
        Ok(AttemptView {
            id: row.get(0)?,
            target_id: row.get(1)?,
            run_id: row.get(2)?,
            verdict: row.get(3)?,
            budget_class: row.get(4)?,
            started_at: row.get(5)?,
            finished_at: row.get(6)?,
            created_at: row.get(7)?,
        })
    })?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_view_rejects_missing_journal() {
        let err = load_view(Path::new("/nonexistent/journal.sqlite")).unwrap_err();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[test]
    fn load_view_against_a_real_empty_journal() {
        // Create a journal via designer's own initializer so the
        // schema matches what we query. Then close + reopen
        // read-only via our path.
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            // Minimal schema -- mirrors designer migration 0001 +
            // 0002 (suggestions) + the schema_version sentinel,
            // pared to what load_view actually selects from.
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (7, '2026-05-18T00:00:00Z');
                 CREATE TABLE closures (id TEXT, name TEXT, state TEXT, created_at TEXT, updated_at TEXT);
                 CREATE TABLE targets (id TEXT, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, run_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT);",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        assert_eq!(v.schema_version, 7);
        assert!(v.closures.is_empty());
        assert!(v.pending_proposals.is_empty());
        assert!(v.pending_suggestions.is_empty());
        assert!(v.curated_rules.is_empty());
        assert!(v.open_blocks.is_empty());
        assert!(v.recent_attempts.is_empty());
        assert_eq!(v.totals.closures, 0);
        assert_eq!(v.totals.targets, 0);
    }

    #[test]
    fn load_view_aggregates_target_counts_per_closure() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (7, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, run_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT);
                 INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t1', 'c1', 'm4', 'proposed');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t2', 'c1', 'readline', 'proposed');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t3', 'c1', 'tar', 'pending');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('t4', 'c1', 'libfoo', 'blocked');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        assert_eq!(v.closures.len(), 1);
        let c = &v.closures[0];
        assert_eq!(c.name, "stage1");
        assert_eq!(c.target_counts.proposed, 2);
        assert_eq!(c.target_counts.pending, 1);
        assert_eq!(c.target_counts.blocked, 1);
        assert_eq!(c.target_counts.total, 4);
        assert_eq!(v.totals.targets, 4);
        // Per-target rows surface, ordered by state-priority then name.
        assert_eq!(c.targets.len(), 4);
        let names: Vec<&str> = c.targets.iter().map(|t| t.name.as_str()).collect();
        // pending (tar) -> blocked (libfoo) -> proposed (m4, readline alphabetical).
        assert_eq!(names, vec!["tar", "libfoo", "m4", "readline"]);
        // has_recipe_path is false for the bare-state fixture rows.
        assert!(c.targets.iter().all(|t| !t.has_recipe_path));
    }

    #[test]
    fn target_view_carries_recipe_path_flag_and_state() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (8, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, run_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT);
                 INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0');
                 INSERT INTO targets (id, closure_id, name, state, recipe_path, attempts_used, topo_rank)
                     VALUES ('m4',  'c1', 'm4',  'building', '/abs/recipes/m4', 3, 0);
                 INSERT INTO targets (id, closure_id, name, state)
                     VALUES ('tar', 'c1', 'tar', 'pending');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        let c = &v.closures[0];
        assert_eq!(c.targets.len(), 2);

        // Order: pending first (tar), then building (m4).
        assert_eq!(c.targets[0].name, "tar");
        assert!(!c.targets[0].has_recipe_path,
            "auto-seeded row without recipe_path");
        assert_eq!(c.targets[0].attempts_used, 0);

        assert_eq!(c.targets[1].name, "m4");
        assert!(c.targets[1].has_recipe_path,
            "row with explicit recipe_path");
        assert_eq!(c.targets[1].attempts_used, 3);
    }

    #[test]
    fn targets_grouped_per_closure() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (8, 'x');
                 CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, created_at TEXT, updated_at TEXT);
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, run_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT);
                 INSERT INTO closures VALUES ('cA', 'alpha', 'active', 't0', 't0');
                 INSERT INTO closures VALUES ('cB', 'beta',  'active', 't0', 't0');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('1', 'cA', 'a1', 'pending');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('2', 'cB', 'b1', 'pending');
                 INSERT INTO targets (id, closure_id, name, state) VALUES ('3', 'cB', 'b2', 'pending');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        let by_name: std::collections::HashMap<&str, &ClosureView> =
            v.closures.iter().map(|c| (c.name.as_str(), c)).collect();
        assert_eq!(by_name["alpha"].targets.len(), 1);
        assert_eq!(by_name["alpha"].targets[0].name, "a1");
        assert_eq!(by_name["beta"].targets.len(), 2);
        let beta_names: Vec<&str> =
            by_name["beta"].targets.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(beta_names, vec!["b1", "b2"]);
    }

    #[test]
    fn load_view_filters_proposals_to_pending() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT);
                 INSERT INTO schema_version VALUES (7, 'x');
                 CREATE TABLE closures (id TEXT, name TEXT, state TEXT, created_at TEXT, updated_at TEXT);
                 CREATE TABLE targets (id TEXT, closure_id TEXT, name TEXT, state TEXT,
                                       topo_rank INTEGER NOT NULL DEFAULT 0,
                                       recipe_path TEXT,
                                       attempts_used INTEGER NOT NULL DEFAULT 0,
                                       blocked_on TEXT,
                                       updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, run_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT);
                 INSERT INTO proposals VALUES ('p1', 't1', 'hello passed', 'pending',  '2026-05-18T00:00:00Z', NULL, NULL, NULL);
                 INSERT INTO proposals VALUES ('p2', 't2', 'm4 passed',    'approved', '2026-05-18T00:00:01Z', '2026-05-19T10:00:00Z', 'auke', 'LGTM');
                 INSERT INTO proposals VALUES ('p3', 't3', 'x failed',     'rejected', '2026-05-18T00:00:02Z', '2026-05-19T11:00:00Z', 'auke', NULL);
                 INSERT INTO proposals VALUES ('p4', 't4', 'taken back',   'withdrawn', '2026-05-18T00:00:03Z', '2026-05-19T12:00:00Z', 'auke', NULL);",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        assert_eq!(v.pending_proposals.len(), 1);
        assert_eq!(v.pending_proposals[0].id, "p1");
        // decided proposals show up in their own bucket, sorted
        // newest-first.
        assert_eq!(v.recent_proposal_decisions.len(), 3);
        assert_eq!(v.recent_proposal_decisions[0].id, "p4");
        assert_eq!(v.recent_proposal_decisions[0].state, "withdrawn");
        assert_eq!(v.recent_proposal_decisions[0].decided_by.as_deref(), Some("auke"));
        assert_eq!(v.recent_proposal_decisions[1].id, "p3");
        assert_eq!(v.recent_proposal_decisions[2].id, "p2");
        assert_eq!(v.recent_proposal_decisions[2].decision_note.as_deref(), Some("LGTM"));
    }

    #[test]
    fn load_view_buckets_decided_suggestions_separately() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("journal.sqlite");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY);
                 INSERT INTO schema_version VALUES (1);
                 CREATE TABLE closures (id TEXT, name TEXT, state TEXT, created_at TEXT, updated_at TEXT);
                 CREATE TABLE targets   (id TEXT, closure_id TEXT, name TEXT, state TEXT,
                                         topo_rank INTEGER NOT NULL DEFAULT 0,
                                         recipe_path TEXT,
                                         attempts_used INTEGER NOT NULL DEFAULT 0,
                                         blocked_on TEXT,
                                         updated_at TEXT NOT NULL DEFAULT 't0');
                 CREATE TABLE proposals (id TEXT, target_id TEXT, rationale TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT, decision_note TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, run_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT);
                 INSERT INTO seed_suggestions VALUES ('s1', 'readline', 'closure_expand', 'd', 'high', 'pending',  '2026-05-18T00:00:00Z', NULL, NULL, NULL);
                 INSERT INTO seed_suggestions VALUES ('s2', 'qtbase',   'closure_expand', 'd', 'high', 'accepted', '2026-05-18T00:00:01Z', '2026-05-19T09:00:00Z', 'auke', 'sure');
                 INSERT INTO seed_suggestions VALUES ('s3', 'shim',     'manifest_scan',  'd', 'low',  'rejected', '2026-05-18T00:00:02Z', '2026-05-19T10:00:00Z', 'tui', NULL);
                 INSERT INTO seed_suggestions VALUES ('s4', 'curl',     'operator',       'd', 'high', 'snoozed',  '2026-05-18T00:00:03Z', '2026-05-19T11:00:00Z', 'auke', 'later');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        assert_eq!(v.pending_suggestions.len(), 1);
        assert_eq!(v.pending_suggestions[0].id, "s1");
        // Decisions ordered newest decided_at first.
        assert_eq!(v.recent_suggestion_decisions.len(), 3);
        assert_eq!(v.recent_suggestion_decisions[0].state, "snoozed");
        assert_eq!(v.recent_suggestion_decisions[1].state, "rejected");
        assert_eq!(v.recent_suggestion_decisions[2].state, "accepted");
        // Pending row leaves decision fields None even when surfaced.
        assert!(v.pending_suggestions[0].decided_at.is_none());
        assert!(v.pending_suggestions[0].decided_by.is_none());
    }
}
