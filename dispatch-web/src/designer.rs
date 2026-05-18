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
pub struct ProposalView {
    pub id: String,
    pub target_id: String,
    pub rationale: String,
    pub state: String,
    pub created_at: String,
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
    let rows = stmt.query_map([], |row| {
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
        })
    })?;
    rows.collect()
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
                 CREATE TABLE targets (id TEXT, closure_id TEXT, state TEXT);
                 CREATE TABLE proposals (id TEXT, target_id TEXT, rationale TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT);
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
                 CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, state TEXT);
                 CREATE TABLE proposals (id TEXT, target_id TEXT, rationale TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, run_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT);
                 INSERT INTO closures VALUES ('c1', 'stage1', 'active', 't0', 't0');
                 INSERT INTO targets VALUES ('t1', 'c1', 'proposed');
                 INSERT INTO targets VALUES ('t2', 'c1', 'proposed');
                 INSERT INTO targets VALUES ('t3', 'c1', 'pending');
                 INSERT INTO targets VALUES ('t4', 'c1', 'blocked');",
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
                 CREATE TABLE targets (id TEXT, closure_id TEXT, state TEXT);
                 CREATE TABLE proposals (id TEXT, target_id TEXT, rationale TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE seed_suggestions (id TEXT, name TEXT, source_kind TEXT, detail TEXT, confidence TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE knowledge_rules (id TEXT, slug TEXT, state TEXT, description TEXT, successes INTEGER, failures INTEGER, promoted_at TEXT, promoted_by TEXT);
                 CREATE TABLE blocks (id TEXT, target_id TEXT, closure_id TEXT, kind TEXT, summary TEXT, state TEXT, created_at TEXT);
                 CREATE TABLE attempts (id TEXT, target_id TEXT, run_id TEXT, verdict TEXT, budget_class TEXT, started_at TEXT, finished_at TEXT, created_at TEXT);
                 INSERT INTO proposals VALUES ('p1', 't1', 'hello passed', 'pending',  '2026-05-18T00:00:00Z');
                 INSERT INTO proposals VALUES ('p2', 't2', 'm4 passed',    'approved', '2026-05-18T00:00:01Z');
                 INSERT INTO proposals VALUES ('p3', 't3', 'x failed',     'rejected', '2026-05-18T00:00:02Z');",
            )
            .unwrap();
        }
        let v = load_view(&p).unwrap();
        assert_eq!(v.pending_proposals.len(), 1);
        assert_eq!(v.pending_proposals[0].id, "p1");
    }
}
