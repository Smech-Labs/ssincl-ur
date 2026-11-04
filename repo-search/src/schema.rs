//! Open + migrate the index. WAL so read-only consumers never block the
//! single writer. The index lives at `<data-dir>/state/search.sqlite`.

use std::path::Path;

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};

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
    migrate(conn, MIGRATIONS)
}

/// Every pending migration and its ledger row in one immediate
/// transaction, so a failure partway leaves nothing half-applied.
fn migrate(conn: &Connection, migrations: &[(i64, &str)]) -> Result<(), Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_version (
             version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);",
    )?;
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let applied: i64 = tx.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_version",
        [],
        |r| r.get(0),
    )?;
    if applied > SCHEMA_VERSION {
        return Err(Error::SchemaTooNew { what: "search index", found: applied, supported: SCHEMA_VERSION });
    }
    for (ver, sql) in migrations {
        if *ver > applied {
            tx.execute_batch(sql)?;
            tx.execute(
                "INSERT INTO schema_version (version, applied_at) \
                 VALUES (?1, strftime('%s','now'))",
                [ver],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_migration_leaves_nothing_behind() {
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn, &[(1, "CREATE TABLE a (x);")]).unwrap();
        let broken = [(1, "CREATE TABLE a (x);"), (2, "CREATE TABLE b (x); CREATE TABLE ( ;")];
        assert!(migrate(&conn, &broken).is_err());
        let b: i64 = conn.query_row("SELECT count(*) FROM sqlite_master WHERE name = 'b'", [], |r| r.get(0)).unwrap();
        assert_eq!((b, version_of(&conn)), (0, 1));
    }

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

    fn version_of(conn: &Connection) -> i64 {
        conn.query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn an_index_at_an_older_version_is_migrated_forward_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);",
            )
            .unwrap();
            conn.execute_batch(MIGRATIONS[0].1).unwrap();
            conn.execute("INSERT INTO schema_version VALUES (1, 0)", []).unwrap();
        }
        assert_eq!(version_of(&open_or_init(&path).unwrap()), SCHEMA_VERSION);
        let conn = open_or_init(&path).unwrap();
        let rows: i64 = conn.query_row("SELECT COUNT(*) FROM schema_version", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, SCHEMA_VERSION, "a reopen applied a migration twice");
    }

    #[test]
    fn a_read_only_open_needs_an_existing_index_and_cannot_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        assert!(open_read_only(&path).is_err(), "opened an absent index");
        drop(open_or_init(&path).unwrap());
        let ro = open_read_only(&path).unwrap();
        assert_eq!(version_of(&ro), SCHEMA_VERSION);
        assert!(ro.execute("DELETE FROM schema_version", []).is_err());
    }

    #[test]
    fn a_file_that_is_not_an_index_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        std::fs::write(&path, vec![0x5au8; 8192]).unwrap();
        assert!(open_or_init(&path).is_err());
    }
}
