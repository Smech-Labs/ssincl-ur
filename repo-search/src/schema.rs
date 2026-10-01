//! Open + migrate the index. WAL so read-only consumers never block the
//! single writer. The index lives at `<data-dir>/state/search.sqlite`.

use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use crate::error::Error;

/// Highest schema version this binary applies. Bump in lockstep with each new
/// migration. The tokenizer config baked into the `documents` table is part
/// of this contract; altering it is a version bump and a full rebuild.
pub const SCHEMA_VERSION: i64 = 2;

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_initial.sql")),
    (2, include_str!("../migrations/0002_doc_rowids.sql")),
];

/// Open the index at `path` for writing, creating + migrating it if absent.
/// Sets WAL so readers never block this writer.
pub fn open_or_init(path: &Path) -> Result<Connection, Error> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    // A second writer (the on-demand `reindex` CLI racing the dispatcher's
    // converge tick) should wait for the write lock, not fail with SQLITE_BUSY.
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
    apply_migrations(&conn)?;
    Ok(conn)
}

/// Open the index read-only. The exact pattern dispatch-web and the CLI use:
/// one sqlite file, no socket, no token. Fails if the file is absent.
pub fn open_read_only(path: &Path) -> Result<Connection, Error> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
    Ok(conn)
}

/// Open an in-memory index (tests, ephemeral indexing).
pub fn open_in_memory() -> Result<Connection, Error> {
    let conn = Connection::open_in_memory()?;
    apply_migrations(&conn)?;
    Ok(conn)
}

fn apply_migrations(conn: &Connection) -> Result<(), Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_version (
             version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);",
    )?;
    let applied: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_version",
        [],
        |r| r.get(0),
    )?;
    if applied > SCHEMA_VERSION {
        return Err(Error::SchemaTooNew { what: "search index", found: applied, supported: SCHEMA_VERSION });
    }
    for (ver, sql) in MIGRATIONS {
        if *ver > applied {
            conn.execute_batch(sql)?;
            conn.execute(
                "INSERT INTO schema_version (version, applied_at) \
                 VALUES (?1, strftime('%s','now'))",
                [ver],
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_db_from_a_newer_binary_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        drop(open_or_init(&path).unwrap());
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO schema_version (version, applied_at) VALUES (?1, '0')",
                [SCHEMA_VERSION + 1],
            )
            .unwrap();
        match open_or_init(&path) {
            Err(Error::SchemaTooNew { what: "search index", found, supported }) => {
                assert_eq!((found, supported), (SCHEMA_VERSION + 1, SCHEMA_VERSION));
            }
            other => panic!("expected SchemaTooNew, got {:?}", other.map(|_| ())),
        }
    }
}
