//! `GET /local/tests`: the per-package test-health overview.
//!
//! One row per package: its latest checked build (the most recent job that
//! ran a package-check suite), the pass/fail/skip/error/xfail counts, the
//! signed delta versus the build checked before it, and any curator verdict
//! (Waived/Rejected) recorded against that exact N-V-R.
//!
//! Two read-only sources under the data tree, joined here -- no dependency on
//! the dispatcher or designer crates:
//!   - `<data-dir>/state/orchestrator.db`, table `jobs` (the `check_*` columns,
//!     migration v8) JOIN `runs` for the registry. `check_status IS NOT NULL`
//!     marks a build that ran a check; latest-wins by `id DESC` (ULID).
//!     Scratch-class runs are excluded -- designer probes and bare scratch
//!     dispatches are throwaway, not the canonical test health of a package.
//!     They mirror the dispatcher's `is_scratch_class`: the `_scratch`
//!     registry sentinel, or any run carrying a `recipe_path`.
//!   - `<data-dir>/designer/journal.sqlite`, table `test_verdicts` (migration
//!     0017), append-only, newest row per N-V-R wins.
//!
//! Local read, like the other `/local/*` endpoints: launched without a
//! data-dir returns 404; the verdict source is optional (absent journal or a
//! pre-0017 journal just yields no verdicts).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusqlite::Connection;
use serde::Serialize;

use crate::designer::{open_read_only, table_exists};

/// Axum state: the orchestrator DB (check results) and, optionally, the
/// designer journal (curator verdicts). `db_path` is `None` when dispatch-web
/// was launched without a data-dir, or `orchestrator.db` is absent -- the
/// handler then 404s.
#[derive(Clone, Default)]
pub struct LocalTests {
    pub db_path: Option<Arc<PathBuf>>,
    pub journal_path: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TestsView {
    pub summary: TestsSummary,
    pub packages: Vec<PackageTests>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TestsSummary {
    pub total: usize,
    pub no_suite: usize,
    pub with_failures: usize,
    pub waived: usize,
    pub rejected: usize,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PackageTests {
    pub recipe: String,
    pub version: String,
    pub release: u64,
    pub registry: Option<String>,
    /// snake_case token: ran / no_suite / parse_error / failed_to_run /
    /// timed_out / no_tests.
    pub status: String,
    pub counts: Counts,
    /// Signed delta versus the previous checked build. `None` when this is the
    /// only checked build of the package.
    pub delta: Option<CountsDelta>,
    pub finished_at: Option<String>,
    pub verdict: Option<Verdict>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Counts {
    pub passed: u32,
    pub failed: u32,
    pub skipped: u32,
    pub errored: u32,
    pub xfailed: u32,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CountsDelta {
    pub passed: i64,
    pub failed: i64,
    pub skipped: i64,
    pub errored: i64,
    pub xfailed: i64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Verdict {
    /// 'Waived' | 'Rejected'.
    pub status: String,
    pub rationale: String,
    pub decided_by: String,
    pub decided_at: String,
}

/// One row off the top-2-per-recipe window query.
struct CheckRow {
    recipe: String,
    version: String,
    release: u64,
    registry: Option<String>,
    counts: Counts,
    status: String,
    finished_at: Option<String>,
}

/// Open both sources read-only and project the per-package view. Missing
/// `orchestrator.db` is a backend error (the resolver only sets `db_path` when
/// the file exists); an absent or pre-0017 journal just yields no verdicts.
pub fn load_tests_view(db_path: &Path, journal_path: Option<&Path>) -> Result<TestsView, String> {
    let conn = open_read_only(db_path)?;
    let rows = read_check_rows(&conn).map_err(|e| format!("read {}: {e}", db_path.display()))?;

    let verdicts = match journal_path {
        Some(jp) => load_verdicts(jp)?,
        None => HashMap::new(),
    };

    // The query returns rows ordered (recipe, rn): rn=1 is the latest checked
    // build, rn=2 the one before it. BTreeMap keys by recipe for the sorted
    // output; the per-recipe Vec preserves rn order.
    let mut by_recipe: BTreeMap<String, Vec<CheckRow>> = BTreeMap::new();
    for r in rows {
        by_recipe.entry(r.recipe.clone()).or_default().push(r);
    }

    let mut packages: Vec<PackageTests> = Vec::new();
    for (_recipe, builds) in by_recipe {
        let mut it = builds.into_iter();
        let Some(latest) = it.next() else { continue };
        let delta = it.next().map(|prev| CountsDelta {
            passed: latest.counts.passed as i64 - prev.counts.passed as i64,
            failed: latest.counts.failed as i64 - prev.counts.failed as i64,
            skipped: latest.counts.skipped as i64 - prev.counts.skipped as i64,
            errored: latest.counts.errored as i64 - prev.counts.errored as i64,
            xfailed: latest.counts.xfailed as i64 - prev.counts.xfailed as i64,
        });
        let verdict = verdicts
            .get(&(latest.recipe.clone(), latest.version.clone(), latest.release))
            .cloned();
        packages.push(PackageTests {
            recipe: latest.recipe,
            version: latest.version,
            release: latest.release,
            registry: latest.registry,
            status: latest.status,
            counts: latest.counts,
            delta,
            finished_at: latest.finished_at,
            verdict,
        });
    }

    let summary = TestsSummary {
        total: packages.len(),
        no_suite: packages.iter().filter(|p| p.status == "no_suite").count(),
        with_failures: packages
            .iter()
            .filter(|p| p.counts.failed > 0 || p.counts.errored > 0)
            .count(),
        waived: packages
            .iter()
            .filter(|p| p.verdict.as_ref().is_some_and(|v| v.status == "Waived"))
            .count(),
        rejected: packages
            .iter()
            .filter(|p| p.verdict.as_ref().is_some_and(|v| v.status == "Rejected"))
            .count(),
    };

    Ok(TestsView { summary, packages })
}

fn read_check_rows(conn: &Connection) -> rusqlite::Result<Vec<CheckRow>> {
    let mut stmt = conn.prepare(
        "SELECT recipe, version, release, registry, check_passed, check_failed, \
                check_skipped, check_errored, check_xfailed, check_status, finished_at \
         FROM ( \
           SELECT j.recipe AS recipe, j.version AS version, j.release AS release, \
                  r.registry AS registry, j.check_passed AS check_passed, \
                  j.check_failed AS check_failed, j.check_skipped AS check_skipped, \
                  j.check_errored AS check_errored, j.check_xfailed AS check_xfailed, \
                  j.check_status AS check_status, j.finished_at AS finished_at, \
                  ROW_NUMBER() OVER (PARTITION BY j.recipe ORDER BY j.id DESC) AS rn \
           FROM jobs j JOIN runs r ON r.id = j.run_id \
           WHERE j.check_status IS NOT NULL \
             AND r.registry <> '_scratch' AND r.recipe_path IS NULL \
         ) WHERE rn <= 2 ORDER BY recipe, rn",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(CheckRow {
            recipe: r.get(0)?,
            version: r.get(1)?,
            release: r.get::<_, i64>(2)? as u64,
            registry: r.get(3)?,
            counts: Counts {
                passed: r.get::<_, Option<i64>>(4)?.unwrap_or(0) as u32,
                failed: r.get::<_, Option<i64>>(5)?.unwrap_or(0) as u32,
                skipped: r.get::<_, Option<i64>>(6)?.unwrap_or(0) as u32,
                errored: r.get::<_, Option<i64>>(7)?.unwrap_or(0) as u32,
                xfailed: r.get::<_, Option<i64>>(8)?.unwrap_or(0) as u32,
            },
            status: r.get(9)?,
            finished_at: r.get(10)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Newest verdict per `(recipe, version, release)`. Tolerates an absent journal
/// or a pre-0017 journal (no `test_verdicts` table) by returning an empty map.
fn load_verdicts(journal_path: &Path) -> Result<HashMap<(String, String, u64), Verdict>, String> {
    if !journal_path.exists() {
        return Ok(HashMap::new());
    }
    let conn = open_read_only(journal_path)?;
    if !table_exists(&conn, "test_verdicts").map_err(|e| e.to_string())? {
        return Ok(HashMap::new());
    }
    let mut map = HashMap::new();
    // Ascending rowid so the newest row (highest rowid) overwrites, matching
    // designer's own "newest row per target wins" read.
    let mut stmt = conn
        .prepare(
            "SELECT recipe_name, version, release, status, rationale, decided_by, decided_at \
             FROM test_verdicts ORDER BY rowid",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as u64,
                Verdict {
                    status: r.get(3)?,
                    rationale: r.get(4)?,
                    decided_by: r.get(5)?,
                    decided_at: r.get(6)?,
                },
            ))
        })
        .map_err(|e| e.to_string())?;
    for r in rows {
        let (recipe, version, release, verdict) = r.map_err(|e| e.to_string())?;
        map.insert((recipe, version, release), verdict);
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// orchestrator.db with: bash checked twice (latest release 7, plus a
    /// later non-checked job that must be ignored), zlib checked once. Two
    /// scratch-class runs (the `_scratch` sentinel and a registry run carrying
    /// a `recipe_path`) publish checks that must be excluded from the view.
    fn orch_fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("orchestrator.db");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE runs (id TEXT PRIMARY KEY, registry TEXT, recipe_path TEXT);
             CREATE TABLE jobs (
                 id TEXT PRIMARY KEY, run_id TEXT, recipe TEXT, version TEXT, release INTEGER,
                 check_passed INTEGER, check_failed INTEGER, check_skipped INTEGER,
                 check_errored INTEGER, check_xfailed INTEGER, check_status TEXT, finished_at TEXT);
             INSERT INTO runs VALUES
                 ('r1', 'default', NULL),
                 ('r2', '_scratch', '/r/bash'),
                 ('r3', 'default', '/r/curl');
             INSERT INTO jobs VALUES
                 ('j01','r1','bash','5.2',6, 30,2,1,0,0,'ran','2026-06-20T00:00:00Z'),
                 ('j02','r1','bash','5.2',7, 35,1,1,0,0,'ran','2026-06-27T00:00:00Z'),
                 ('j03','r1','bash','5.2',7, NULL,NULL,NULL,NULL,NULL,NULL,'2026-06-28T00:00:00Z'),
                 ('j04','r1','zlib','1.3',1, 10,0,0,0,0,'no_suite','2026-06-15T00:00:00Z'),
                 ('j05','r2','bash','5.2',9, 99,9,9,9,9,'ran','2026-06-30T00:00:00Z'),
                 ('j06','r3','curl','8.8',1, 40,0,0,0,0,'ran','2026-06-30T00:00:00Z');",
        )
        .unwrap();
        (dir, db)
    }

    fn journal_with_verdicts() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("journal.sqlite");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE test_verdicts (
                 id TEXT PRIMARY KEY, target_id TEXT, recipe_name TEXT, version TEXT,
                 release INTEGER, registry TEXT, status TEXT, rationale TEXT,
                 decided_by TEXT, decided_at TEXT);
             INSERT INTO test_verdicts VALUES
                 ('v1','t1','bash','5.2',7,'default','Waived','flaky','curator','2026-06-27T01:00:00Z'),
                 ('v2','t1','bash','5.2',7,'default','Rejected','real regression','curator','2026-06-27T02:00:00Z');",
        )
        .unwrap();
        (dir, db)
    }

    fn pkg<'a>(v: &'a TestsView, name: &str) -> &'a PackageTests {
        v.packages.iter().find(|p| p.recipe == name).unwrap()
    }

    #[test]
    fn latest_build_counts_and_delta() {
        let (_d, db) = orch_fixture();
        let v = load_tests_view(&db, None).unwrap();
        // Sorted by recipe; the non-checked j03 is ignored, latest is j02.
        let names: Vec<&str> = v.packages.iter().map(|p| p.recipe.as_str()).collect();
        assert_eq!(names, vec!["bash", "zlib"]);

        let bash = pkg(&v, "bash");
        assert_eq!((bash.version.as_str(), bash.release), ("5.2", 7));
        assert_eq!(bash.registry.as_deref(), Some("default"));
        assert_eq!(bash.counts, Counts { passed: 35, failed: 1, skipped: 1, errored: 0, xfailed: 0 });
        let d = bash.delta.as_ref().unwrap();
        assert_eq!((d.passed, d.failed, d.skipped), (5, -1, 0));
    }

    #[test]
    fn scratch_class_runs_are_omitted() {
        let (_d, db) = orch_fixture();
        let v = load_tests_view(&db, None).unwrap();
        // curl (registry run carrying a recipe_path) never appears.
        assert!(v.packages.iter().all(|p| p.recipe != "curl"));
        // bash's scratch check (release 9, newest job id) is skipped, so the
        // latest surviving build stays the real registry one at release 7.
        let bash = pkg(&v, "bash");
        assert_eq!(bash.release, 7);
        assert_eq!(bash.registry.as_deref(), Some("default"));
    }

    #[test]
    fn single_build_has_no_delta() {
        let (_d, db) = orch_fixture();
        let v = load_tests_view(&db, None).unwrap();
        let zlib = pkg(&v, "zlib");
        assert!(zlib.delta.is_none());
        assert_eq!(zlib.status, "no_suite");
        assert!(zlib.verdict.is_none());
    }

    #[test]
    fn summary_counts() {
        let (_d, db) = orch_fixture();
        let v = load_tests_view(&db, None).unwrap();
        assert_eq!(v.summary.total, 2);
        assert_eq!(v.summary.no_suite, 1);
        assert_eq!(v.summary.with_failures, 1); // bash has 1 failure
        assert_eq!(v.summary.waived, 0);
        assert_eq!(v.summary.rejected, 0);
    }

    #[test]
    fn every_count_deltas_and_failures_include_errors() {
        let (_d, db) = orch_fixture();
        Connection::open(&db)
            .unwrap()
            .execute_batch(
                "INSERT INTO jobs VALUES
                     ('j07','r1','acl','2.3',1, 5,0,0,3,0,'ran','2026-06-20T00:00:00Z'),
                     ('j08','r1','acl','2.3',2, 6,0,1,1,2,'ran','2026-06-27T00:00:00Z'),
                     ('j09','r1','attr','1.0',1, 4,0,0,0,0,'ran','2026-06-27T00:00:00Z');",
            )
            .unwrap();
        let v = load_tests_view(&db, None).unwrap();
        assert_eq!(
            pkg(&v, "acl").delta,
            Some(CountsDelta { passed: 1, failed: 0, skipped: 1, errored: -2, xfailed: 2 })
        );
        assert_eq!(v.summary.total, 4);
        assert_eq!(v.summary.no_suite, 1);
        assert_eq!(v.summary.with_failures, 2);
    }

    #[test]
    fn verdict_attaches_newest_by_nvr() {
        let (_d, db) = orch_fixture();
        let (_j, journal) = journal_with_verdicts();
        let v = load_tests_view(&db, Some(&journal)).unwrap();
        let bash = pkg(&v, "bash");
        let verdict = bash.verdict.as_ref().unwrap();
        // v2 (Rejected) is newer than v1 (Waived) and wins.
        assert_eq!(verdict.status, "Rejected");
        assert_eq!(verdict.rationale, "real regression");
        assert_eq!(v.summary.rejected, 1);
        assert_eq!(v.summary.waived, 0);
        // zlib (1.3-1) has no verdict row.
        assert!(pkg(&v, "zlib").verdict.is_none());
    }

    #[test]
    fn absent_journal_yields_no_verdicts() {
        let (_d, db) = orch_fixture();
        let v = load_tests_view(&db, Some(Path::new("/no/such/journal.sqlite"))).unwrap();
        assert!(v.packages.iter().all(|p| p.verdict.is_none()));
    }

    #[test]
    fn pre_0017_journal_tolerated() {
        let (_d, db) = orch_fixture();
        let jdir = tempfile::tempdir().unwrap();
        let journal = jdir.path().join("journal.sqlite");
        Connection::open(&journal)
            .unwrap()
            .execute_batch("CREATE TABLE proposals (id TEXT PRIMARY KEY);")
            .unwrap();
        let v = load_tests_view(&db, Some(&journal)).unwrap();
        assert!(v.packages.iter().all(|p| p.verdict.is_none()));
    }

    #[test]
    fn missing_orchestrator_db_is_an_error() {
        assert!(load_tests_view(Path::new("/no/such/orchestrator.db"), None).is_err());
    }
}
