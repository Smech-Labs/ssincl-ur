//! `GET /local/upstreams`: the upstream-watcher health + coverage
//! view, read from the watcher's SQLite registry.
//!
//! The watcher consolidated its state into one DB
//! (`<data-dir>/state/upstream-watcher/upstreams.db`): one row per
//! registry recipe, watch-by-default. This endpoint opens it read-only
//! and projects it into the SPA wire shape -- the watched rows (sorted
//! actionable-first), the unwatchable/disabled rows that want a curator
//! decision, and the state counts. No dependency on the upstream-watcher
//! crate; the table is small and reviewable against
//! upstream-watcher/migrations/0001_initial.sql.
//!
//! Local read, like the other `/local/*` endpoints: launched without a
//! data-dir, or with no DB present, returns 404.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

/// Axum state: the data-dir holding `state/upstream-watcher/upstreams.db`.
#[derive(Clone, Default)]
pub struct LocalUpstreams {
    pub data_dir: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct UpstreamsView {
    pub db_path: String,
    pub counts: Counts,
    /// Unwatchable + disabled rows -- the ones needing a human, shown
    /// at the top of the view.
    pub needs_decision: Vec<DecisionRow>,
    /// Watched rows, actionable-first (behind longest first).
    pub upstreams: Vec<UpstreamRow>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Counts {
    pub watched: usize,
    pub unwatchable: usize,
    pub disabled: usize,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DecisionRow {
    pub name: String,
    /// `unwatchable` | `disabled`.
    pub state: String,
    pub backend: String,
    /// Curator note on a disabled row (why it is not watched).
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct UpstreamRow {
    pub name: String,
    /// e.g. `github rhash/RHash`, `anitya gnupg2`, `index <url>`.
    pub backend: String,
    /// Last poll outcome, or `never polled`.
    pub outcome: String,
    pub detail: String,
    /// Humanized age of the last poll (`3h`, `5m`), or `-`.
    pub age: String,
    pub failures: u32,
    pub flagged: bool,
    /// A newer upstream version the recipe has not adopted, or `None`.
    pub available: Option<String>,
    /// Humanized age of `available` (`3w`): how long the recipe lags.
    pub behind_age: Option<String>,
    /// The designer target the waiting bump lives on, for a direct link.
    pub target: Option<String>,
    /// Sort key (not serialized): unix secs the lag began, else MAX.
    #[serde(skip)]
    behind_since: u64,
}

/// One raw row off the `upstreams` table.
struct Row {
    name: String,
    state: String,
    backend: String,
    backend_param: Option<String>,
    backend_extra: Option<String>,
    disable_reason: Option<String>,
    last_poll: Option<u64>,
    outcome: Option<String>,
    detail: Option<String>,
    flagged: bool,
    consecutive_failures: u32,
    available: Option<String>,
    behind_since: Option<u64>,
    target: Option<String>,
}

/// Resolve and project the upstreams view under `data_dir`. `now` is
/// unix seconds (injected for testability). `None` (-> 404) when the
/// watch DB does not exist yet.
pub fn load_upstreams(data_dir: &Path, now: u64) -> Result<Option<UpstreamsView>, String> {
    let db_path = data_dir.join("state/upstream-watcher/upstreams.db");
    if !db_path.exists() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|e| format!("open {}: {e}", db_path.display()))?;
    let rows = read_rows(&conn).map_err(|e| format!("read {}: {e}", db_path.display()))?;

    let mut counts = Counts {
        watched: 0,
        unwatchable: 0,
        disabled: 0,
    };
    let mut needs_decision = Vec::new();
    let mut upstreams = Vec::new();
    for r in rows {
        let backend = backend_label(&r);
        match r.state.as_str() {
            "disabled" => {
                counts.disabled += 1;
                needs_decision.push(DecisionRow {
                    name: r.name,
                    state: r.state,
                    backend,
                    reason: r.disable_reason,
                });
            }
            "unwatchable" => {
                counts.unwatchable += 1;
                needs_decision.push(DecisionRow {
                    name: r.name,
                    state: r.state,
                    backend,
                    reason: r.disable_reason,
                });
            }
            _ => {
                counts.watched += 1;
                upstreams.push(UpstreamRow {
                    name: r.name,
                    backend,
                    outcome: r.outcome.unwrap_or_else(|| "never polled".into()),
                    detail: r.detail.unwrap_or_default(),
                    age: r.last_poll.map(|t| age(now, t)).unwrap_or_else(|| "-".into()),
                    failures: r.consecutive_failures,
                    flagged: r.flagged,
                    behind_age: r.behind_since.map(|t| age(now, t)),
                    available: r.available,
                    target: r.target,
                    behind_since: r.behind_since.unwrap_or(u64::MAX),
                });
            }
        }
    }
    // Unwatchable before disabled, then by name: the rows wanting a
    // backend assignment sit above the ones already decided.
    needs_decision.sort_by(|a, b| {
        decision_rank(&a.state)
            .cmp(&decision_rank(&b.state))
            .then(a.name.cmp(&b.name))
    });
    // Watched: behind recipes first (longest wait first), then erroring,
    // then off-track, then healthy by name.
    upstreams.sort_by(|a, b| {
        row_rank(a)
            .cmp(&row_rank(b))
            .then(a.behind_since.cmp(&b.behind_since))
            .then(a.name.cmp(&b.name))
    });

    Ok(Some(UpstreamsView {
        db_path: db_path.display().to_string(),
        counts,
        needs_decision,
        upstreams,
    }))
}

fn read_rows(conn: &Connection) -> rusqlite::Result<Vec<Row>> {
    let mut stmt = conn.prepare(
        "SELECT name, state, backend, backend_param, backend_extra, disable_reason, \
         last_poll, outcome, detail, flagged, consecutive_failures, \
         available, behind_since, target FROM upstreams",
    )?;
    let rows = stmt.query_map([], |r| {
        let last_poll: Option<i64> = r.get(6)?;
        let behind_since: Option<i64> = r.get(12)?;
        Ok(Row {
            name: r.get(0)?,
            state: r.get(1)?,
            backend: r.get(2)?,
            backend_param: r.get(3)?,
            backend_extra: r.get(4)?,
            disable_reason: r.get(5)?,
            last_poll: last_poll.map(|v| v as u64),
            outcome: r.get(7)?,
            detail: r.get(8)?,
            flagged: r.get::<_, i64>(9)? != 0,
            consecutive_failures: r.get::<_, i64>(10)? as u32,
            available: r.get(11)?,
            behind_since: behind_since.map(|v| v as u64),
            target: r.get(13)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn backend_label(r: &Row) -> String {
    match (&r.backend_param, &r.backend_extra) {
        (Some(p), Some(e)) => format!("{} {p} ({e})", r.backend),
        (Some(p), None) => format!("{} {p}", r.backend),
        _ => r.backend.clone(),
    }
}

fn decision_rank(state: &str) -> u8 {
    match state {
        "unwatchable" => 0,
        _ => 1, // disabled
    }
}

/// Actionability rank for the watched table -- lower sorts higher.
fn row_rank(r: &UpstreamRow) -> u8 {
    if r.available.is_some() {
        0
    } else if r.outcome == "error" {
        1
    } else if r.outcome == "off-track" {
        2
    } else if r.flagged {
        3
    } else {
        4
    }
}

/// Now in unix seconds.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn age(now: u64, then: u64) -> String {
    let s = now.saturating_sub(then);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86400 {
        format!("{}h", s / 3600)
    } else if s < 604_800 {
        format!("{}d", s / 86400)
    } else {
        format!("{}w", s / 604_800)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    const SCHEMA: &str = include_str!("../../upstream-watcher/migrations/0001_initial.sql");

    fn db(root: &Path) -> Connection {
        let path = root.join("state/upstream-watcher/upstreams.db");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn
    }

    #[allow(clippy::too_many_arguments)]
    fn insert(
        conn: &Connection,
        name: &str,
        state: &str,
        backend: &str,
        param: Option<&str>,
        extra: Option<&str>,
        reason: Option<&str>,
        outcome: Option<&str>,
        last_poll: Option<i64>,
        available: Option<&str>,
        behind_since: Option<i64>,
        target: Option<&str>,
    ) {
        conn.execute(
            "INSERT INTO upstreams (name, state, backend, backend_param, backend_extra, \
             disable_reason, recipe_dir, added_at, outcome, last_poll, available, behind_since, \
             target) VALUES (?1,?2,?3,?4,?5,?6,?7,'now',?8,?9,?10,?11,?12)",
            params![
                name,
                state,
                backend,
                param,
                extra,
                reason,
                format!("/r/{name}"),
                outcome,
                last_poll,
                available,
                behind_since,
                target,
            ],
        )
        .unwrap();
    }

    #[test]
    fn missing_db_is_none() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load_upstreams(d.path(), 1000).unwrap(), None);
    }

    #[test]
    fn projects_watched_behind_first_and_splits_out_decisions() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let conn = db(root);
        // healthy watched, behind watched, unwatchable, disabled.
        insert(&conn, "zlib", "watched", "github", Some("madler/zlib"), None, None, Some("unchanged"), Some(1_999_900), None, None, None);
        insert(&conn, "acl", "watched", "anitya", Some("acl"), None, None, Some("submitted"), Some(1_999_950), Some("2.3.2"), Some(185_600), Some("01TGTACL"));
        insert(&conn, "filesystem", "unwatchable", "none", None, None, None, None, None, None, None, None);
        insert(&conn, "bash", "disabled", "anitya", Some("bash"), None, Some("tracking a fork"), None, None, None, None, None);
        drop(conn);

        let v = load_upstreams(root, 2_000_000).unwrap().unwrap();
        assert_eq!(v.counts, Counts { watched: 2, unwatchable: 1, disabled: 1 });
        // Watched table: acl (behind) before zlib (healthy).
        assert_eq!(
            v.upstreams.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(),
            vec!["acl", "zlib"]
        );
        let acl = &v.upstreams[0];
        assert_eq!(acl.available.as_deref(), Some("2.3.2"));
        assert_eq!(acl.behind_age.as_deref(), Some("3w"));
        assert_eq!(acl.target.as_deref(), Some("01TGTACL"));
        // Needs-decision: unwatchable before disabled.
        assert_eq!(
            v.needs_decision.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            vec!["filesystem", "bash"]
        );
        assert_eq!(v.needs_decision[1].reason.as_deref(), Some("tracking a fork"));
        assert_eq!(v.needs_decision[0].backend, "none");
    }

    #[test]
    fn never_polled_watched_row_has_placeholder() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let conn = db(root);
        insert(&conn, "gnupg", "watched", "anitya", Some("gnupg2"), Some("Fedora"), None, None, None, None, None, None);
        drop(conn);
        let v = load_upstreams(root, 1000).unwrap().unwrap();
        let r = &v.upstreams[0];
        assert_eq!(r.outcome, "never polled");
        assert_eq!(r.age, "-");
        assert_eq!(r.backend, "anitya gnupg2 (Fedora)");
    }

    #[test]
    fn age_buckets_to_weeks() {
        assert_eq!(age(100 + 59, 100), "59s");
        assert_eq!(age(100 + 3600, 100), "1h");
        assert_eq!(age(100 + 86_400, 100), "1d");
        assert_eq!(age(100 + 604_800, 100), "1w");
        assert_eq!(age(100 + 3 * 604_800, 100), "3w");
    }
}
