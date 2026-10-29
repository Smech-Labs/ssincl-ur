//! `journal_query`: read-only SQL over the journal under an authorizer and a time budget.

use serde_json::{Value, json};

use crate::journal::Journal;

use super::arg_string;

/// On its own read-only connection when the journal is a file, so a long
/// read holds neither the writer connection nor anything a write waits on.
pub(crate) fn tool_journal_query(journal: &Journal, args: &Value) -> Result<Value, String> {
    match journal.path() {
        Some(path) => query_file(path, args),
        None => query_on(journal.conn(), args),
    }
}

/// For a caller that must not hold the journal while the query runs.
pub(crate) fn query_file(path: &std::path::Path, args: &Value) -> Result<Value, String> {
    let j = Journal::open_read_only(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    query_on(j.conn(), args)
}

fn query_on(conn: &rusqlite::Connection, args: &Value) -> Result<Value, String> {
    const DEFAULT_LIMIT: usize = 100;
    const MAX_LIMIT: usize = 1000;

    let sql = arg_string(args, "sql")?;
    let limit = args
        .get("limit")
        .and_then(|v| v.as_u64())
        .map(|n| (n as usize).clamp(1, MAX_LIMIT))
        .unwrap_or(DEFAULT_LIMIT);

    // Some PRAGMAs take effect at prepare time, so the guard goes on before the first prepare.
    let guard = QueryGuard::install(conn)?;
    let mut stmt = conn.prepare(&sql).map_err(|e| {
        if guard.denied() {
            format!(
                "journal_query is read-only; statement would write to the journal or \
                 change the connection (only SELECT and schema-introspection PRAGMAs run): {e}"
            )
        } else if e.to_string().contains("no such column") || e.to_string().contains("no such table") {
            format!("prepare: {e}\n{}", schema_hint(conn))
        } else {
            format!("prepare: {e}")
        }
    })?;
    if !stmt.readonly() {
        return Err(
            "journal_query is read-only; statement would write to the journal"
                .to_string(),
        );
    }

    let column_names: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    let col_count = column_names.len();

    let mut rows_out: Vec<Value> = Vec::new();
    let mut truncated = false;
    let mut rows = stmt.query([]).map_err(|e| format!("query: {e}"))?;
    while let Some(row) = rows.next().map_err(|e| format!("step: {e}"))? {
        if rows_out.len() >= limit {
            truncated = true;
            break;
        }
        let mut cells: Vec<Value> = Vec::with_capacity(col_count);
        for i in 0..col_count {
            cells.push(value_ref_to_json(row.get_ref(i).map_err(|e| {
                format!("get column {i}: {e}")
            })?));
        }
        rows_out.push(Value::Array(cells));
    }

    let row_count = rows_out.len();
    Ok(json!({
        "columns": column_names,
        "rows": rows_out,
        "row_count": row_count,
        "truncated": truncated,
        "limit": limit,
    }))
}

/// Every journal table with its columns, one line each, for the error a
/// guessed column name gets: the schema is the answer the caller needs next.
fn schema_hint(conn: &rusqlite::Connection) -> String {
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
        .unwrap_or_default();
    let mut out = String::from("journal tables:");
    for t in tables {
        let cols = conn
            .prepare(&format!("SELECT * FROM \"{}\" LIMIT 0", t.replace('"', "\"\"")))
            .map(|s| s.column_names().join(", "))
            .unwrap_or_default();
        out.push_str(&format!("\n  {t}: {cols}"));
    }
    out
}

const JOURNAL_QUERY_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// journal_query's authorizer and time budget, removed on drop.
struct QueryGuard<'c> {
    conn: &'c rusqlite::Connection,
    denied: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl<'c> QueryGuard<'c> {
    fn denied(&self) -> bool {
        self.denied.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn install(conn: &'c rusqlite::Connection) -> Result<Self, String> {
        use rusqlite::hooks::{AuthAction, Authorization};
        const INTROSPECTION: &[&str] = &[
            "table_info",
            "table_xinfo",
            "index_list",
            "index_info",
            "index_xinfo",
            "foreign_key_list",
        ];
        let denied = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = denied.clone();
        conn.authorizer(Some(move |ctx: rusqlite::hooks::AuthContext<'_>| match ctx.action {
            AuthAction::Select
            | AuthAction::Read { .. }
            | AuthAction::Function { .. }
            | AuthAction::Recursive => Authorization::Allow,
            AuthAction::Pragma { pragma_name, .. }
                if INTROSPECTION.contains(&pragma_name.to_ascii_lowercase().as_str()) =>
            {
                Authorization::Allow
            }
            _ => {
                flag.store(true, std::sync::atomic::Ordering::Relaxed);
                Authorization::Deny
            }
        }))
        .map_err(|e| format!("authorizer: {e}"))?;
        let guard = QueryGuard { conn, denied };
        let started = std::time::Instant::now();
        conn.progress_handler(10_000, Some(move || started.elapsed() > JOURNAL_QUERY_BUDGET))
            .map_err(|e| format!("progress handler: {e}"))?;
        Ok(guard)
    }
}

impl Drop for QueryGuard<'_> {
    fn drop(&mut self) {
        let _ = self
            .conn
            .authorizer(None::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>);
        let _ = self.conn.progress_handler(0, None::<fn() -> bool>);
    }
}

fn value_ref_to_json(v: rusqlite::types::ValueRef<'_>) -> Value {
    use rusqlite::types::ValueRef::*;
    match v {
        Null => Value::Null,
        Integer(i) => json!(i),
        Real(f) => json!(f),
        Text(b) => match std::str::from_utf8(b) {
            Ok(s) => Value::String(s.to_string()),
            // The journal never writes non-UTF-8 text, but a future column must not crash this.
            Err(_) => Value::String(format!("<non-utf8 {} bytes>", b.len())),
        },
        Blob(b) => json!({ "blob_bytes": b.len() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::{Value, json};

    use crate::mcp::test_support::*;
    use crate::model::ClosureState;

    #[test]
    fn journal_query_select_returns_rows() {
        let j = fresh();
        let _c = seed_closure(&j, "stage1");
        let v = call(&j, "journal_query", json!({
            "sql": "SELECT name, state FROM closures",
        }));
        let body = payload(&v);
        assert_eq!(body["columns"], json!(["name", "state"]));
        assert_eq!(body["row_count"], 1);
        assert_eq!(body["rows"][0], json!(["stage1", "active"]));
        assert_eq!(body["truncated"], false);
    }

    /// Y1 (review 2026-10-27): the file path waits out a held lock (the
    /// journal's busy timeout) instead of failing "database is locked".
    #[test]
    fn journal_query_file_waits_for_a_held_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        drop(Journal::open_or_init(&path).unwrap());
        let holder = rusqlite::Connection::open(&path).unwrap();
        holder.pragma_update(None, "locking_mode", "EXCLUSIVE").unwrap();
        holder.execute_batch("BEGIN EXCLUSIVE; CREATE TABLE held(x);").unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            holder.execute_batch("COMMIT; PRAGMA locking_mode = NORMAL; SELECT 1 FROM held;").unwrap();
        });
        let v = query_file(&path, &json!({ "sql": "SELECT count(*) FROM closures" }));
        release.join().unwrap();
        assert_eq!(v.unwrap()["rows"][0], json!([0]));
    }

    #[test]
    fn journal_query_rejects_writes() {
        let j = fresh();
        let _c = seed_closure(&j, "stage1");
        let v = call(&j, "journal_query", json!({
            "sql": "UPDATE closures SET state='paused'",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("read-only"));
        let after = j.closure_by_name("stage1").unwrap().unwrap();
        assert_eq!(after.state, ClosureState::Active); // unchanged
    }

    #[test]
    fn journal_query_rejects_delete() {
        let j = fresh();
        let _c = seed_closure(&j, "stage1");
        let v = call(&j, "journal_query", json!({
            "sql": "DELETE FROM closures",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(j.closure_by_name("stage1").unwrap().is_some());
    }

    #[test]
    fn journal_query_malformed_sql_is_tool_error() {
        let j = fresh();
        let v = call(&j, "journal_query", json!({
            "sql": "SELECT FROM WHERE",
        }));
        assert_eq!(v["result"]["isError"], true);
        assert!(tool_text(&v).contains("prepare"));
    }

    #[test]
    fn a_guessed_column_is_answered_with_the_tables_columns() {
        let j = fresh();
        let v = call(&j, "journal_query", json!({ "sql": "SELECT t.version FROM targets t" }));
        assert_eq!(v["result"]["isError"], true);
        let text = tool_text(&v);
        assert!(text.contains("no such column"), "{text}");
        let targets = text.lines().find(|l| l.trim_start().starts_with("targets:")).unwrap();
        assert!(targets.contains("recipe_path") && targets.contains("plan_id"), "{targets}");
        assert!(text.lines().any(|l| l.trim_start().starts_with("attempts:")));
    }

    #[test]
    fn journal_query_respects_limit_and_sets_truncated() {
        let j = fresh();
        let c = seed_closure(&j, "stage1");
        for n in 0..5 {
            let _ = seed_target(&j, &c, &format!("t{n}"));
        }
        let v = call(&j, "journal_query", json!({
            "sql": "SELECT name FROM targets ORDER BY name ASC",
            "limit": 3,
        }));
        let body = payload(&v);
        assert_eq!(body["row_count"], 3);
        assert_eq!(body["truncated"], true);
        assert_eq!(body["limit"], 3);
        let names: Vec<&str> = body["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r[0].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["t0", "t1", "t2"]);
    }

    #[test]
    fn journal_query_clamps_limit_above_max() {
        let j = fresh();
        let v = call(&j, "journal_query", json!({
            "sql": "SELECT 1 AS one",
            "limit": 999999,
        }));
        let body = payload(&v);
        assert_eq!(body["limit"], 1000);
    }

    #[test]
    fn journal_query_pragma_table_info_is_readonly() {
        // PRAGMA table_info returns rows; verify it works as a
        // schema-introspection escape hatch.
        let j = fresh();
        let _ = seed_closure(&j, "x");
        let v = call(&j, "journal_query", json!({
            "sql": "PRAGMA table_info('closures')",
        }));
        let body = payload(&v);
        assert!(body["row_count"].as_u64().unwrap() >= 6,
            "expected >=6 columns on closures, got {}", body["row_count"]);
    }

    /// A file journal is queried on its own read-only connection; the guard
    /// holds there too, and nothing reaches the writer connection.
    #[test]
    fn a_file_journal_is_queried_on_a_read_only_connection_under_the_same_guard() {
        let dir = tempfile::tempdir().unwrap();
        let j = Journal::open_or_init(&dir.path().join("journal.sqlite")).unwrap();
        let _ = seed_closure(&j, "stage1");
        let v = tool_journal_query(&j, &json!({ "sql": "SELECT name FROM closures" })).unwrap();
        assert_eq!(v["rows"], json!([["stage1"]]));
        for sql in [
            "ATTACH DATABASE ':memory:' AS x",
            "BEGIN",
            "PRAGMA foreign_keys = OFF",
            "DELETE FROM closures",
            "SELECT load_extension('x')",
        ] {
            assert!(tool_journal_query(&j, &json!({ "sql": sql })).is_err(), "{sql}");
        }
        assert!(j.conn().is_autocommit());
        assert!(j.closure_by_name("stage1").unwrap().is_some());
    }

    #[test]
    fn journal_query_refuses_statements_that_change_the_connection() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        for sql in [
            "ATTACH DATABASE ':memory:' AS x",
            "DETACH DATABASE main",
            "BEGIN",
            "PRAGMA foreign_keys = OFF",
            "PRAGMA writable_schema = 1",
            "PRAGMA foreign_keys",
            "WITH t AS (SELECT 1) DELETE FROM closures",
        ] {
            let v = call(&j, "journal_query", json!({ "sql": sql }));
            assert_eq!(v["result"]["isError"], true, "{sql}: {v}");
        }
        let fk: i64 = j.conn().query_row("PRAGMA foreign_keys", [], |r| r.get(0)).unwrap();
        assert_eq!(fk, 1);
        assert!(j.conn().is_autocommit());
        let attached: i64 = j
            .conn()
            .query_row("SELECT count(*) FROM pragma_database_list WHERE name = 'x'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(attached, 0);
        assert!(j.closure_by_name("stage1").unwrap().is_some());
    }

    #[test]
    fn journal_query_reads_the_schema_through_sqlite_master_and_pragma_functions() {
        let j = fresh();
        for sql in [
            "SELECT name FROM sqlite_master WHERE type = 'table'",
            "SELECT name FROM pragma_table_info('closures')",
        ] {
            let v = call(&j, "journal_query", json!({ "sql": sql }));
            assert!(payload(&v)["row_count"].as_u64().unwrap() > 0, "{sql}: {v}");
        }
    }

    #[test]
    fn journal_query_does_not_run_a_trailing_statement() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1");
        let _ = call(&j, "journal_query", json!({
            "sql": "SELECT 1; DELETE FROM closures",
        }));
        assert!(j.closure_by_name("stage1").unwrap().is_some());
    }

    #[test]
    fn journal_query_has_no_load_extension() {
        let j = fresh();
        let v = call(&j, "journal_query", json!({
            "sql": "SELECT load_extension('/nonexistent')",
        }));
        assert_eq!(v["result"]["isError"], true, "{v}");
    }

    #[test]
    fn journal_query_aborts_a_runaway_query_and_leaves_the_connection_usable() {
        let j = fresh();
        let started = std::time::Instant::now();
        let v = call(&j, "journal_query", json!({
            "sql": "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c) \
                    SELECT count(*) FROM c",
        }));
        assert_eq!(v["result"]["isError"], true, "{v}");
        assert!(started.elapsed() < JOURNAL_QUERY_BUDGET * 5);
        let _ = seed_closure(&j, "after");
        let v = call(&j, "journal_query", json!({ "sql": "SELECT name FROM closures" }));
        assert_eq!(payload(&v)["rows"][0], json!(["after"]));
    }

    #[test]
    fn journal_query_handles_null_cells() {
        let j = fresh();
        let _ = seed_closure(&j, "stage1"); // note is NULL by default
        let v = call(&j, "journal_query", json!({
            "sql": "SELECT note FROM closures WHERE name='stage1'",
        }));
        let body = payload(&v);
        assert_eq!(body["rows"][0][0], Value::Null);
    }

}
