//! The design journal -- a SQLite database under
//! `data/designer/journal.sqlite`.
//!
//! Scaffold scope: open/init/migrate + schema-version readback +
//! one helper per table that the binary smoke tests need. The full
//! CRUD surface lands as the design loop comes online.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension};

use crate::error::Error;

/// Initial schema, embedded so the binary needs no on-disk migration
/// files at runtime. New migrations append more `&str`s.
pub const SCHEMA_SQL: &str = include_str!("../migrations/0001_initial.sql");

/// Schema version this build of designer understands. Bumps when a
/// new migration lands.
pub const SCHEMA_VERSION: i64 = 1;

/// Thin wrapper around a `rusqlite::Connection`.
pub struct Journal {
    conn: Connection,
}

impl Journal {
    /// Open the journal at `path`, creating + migrating if absent.
    /// Pragmas (WAL, FK on, NORMAL sync) come from the migration
    /// itself so a hand-opened sqlite shell sees the same shape.
    pub fn open_or_init(path: &Path) -> Result<Self, Error> {
        let conn = Connection::open(path)?;
        // Apply the initial migration; CREATE TABLE IF NOT EXISTS
        // makes it idempotent, INSERT OR IGNORE keeps the version
        // row stable.
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self { conn })
    }

    /// Read the highest applied schema version. Returns `None` if the
    /// `schema_version` table is empty (which should not happen after
    /// a successful `open_or_init`).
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

    /// Count rows in a table. Convenience for smoke tests + the
    /// `designer status` CLI; not a performance path.
    pub fn count(&self, table: &str) -> Result<i64, Error> {
        let sql = format!("SELECT COUNT(*) FROM {}", validate_table_name(table)?);
        let n: i64 = self.conn.query_row(&sql, [], |row| row.get(0))?;
        Ok(n)
    }

    /// Borrow the underlying connection. Used by the binaries until
    /// the typed accessor surface lands.
    pub fn conn(&self) -> &Connection {
        &self.conn
    }
}

/// Whitelist table names so [`Journal::count`] cannot be turned into
/// SQL injection by an upstream caller forwarding user input. Every
/// known table goes here.
fn validate_table_name(table: &str) -> Result<&'static str, Error> {
    match table {
        "closures" => Ok("closures"),
        "targets" => Ok("targets"),
        "attempts" => Ok("attempts"),
        "proposals" => Ok("proposals"),
        "blocks" => Ok("blocks"),
        "knowledge_rules" => Ok("knowledge_rules"),
        "rule_applications" => Ok("rule_applications"),
        "schema_version" => Ok("schema_version"),
        other => Err(Error::ConfigInvalid {
            field: "table_name",
            reason: format!("unknown table {other:?}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn open_creates_schema() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        let j = Journal::open_or_init(&path).unwrap();
        assert_eq!(j.schema_version().unwrap(), Some(SCHEMA_VERSION));
        assert!(path.exists());
    }

    #[test]
    fn reopen_is_idempotent_and_keeps_version() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        let _ = Journal::open_or_init(&path).unwrap();
        let j = Journal::open_or_init(&path).unwrap();
        assert_eq!(j.schema_version().unwrap(), Some(SCHEMA_VERSION));
    }

    #[test]
    fn every_known_table_starts_empty() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        let j = Journal::open_or_init(&path).unwrap();
        for t in [
            "closures",
            "targets",
            "attempts",
            "proposals",
            "blocks",
            "knowledge_rules",
            "rule_applications",
        ] {
            assert_eq!(j.count(t).unwrap(), 0, "table {t} should start empty");
        }
        assert_eq!(j.count("schema_version").unwrap(), 1);
    }

    #[test]
    fn count_rejects_unknown_table() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        let j = Journal::open_or_init(&path).unwrap();
        let err = j.count("sqlite_master").unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "got {err:?}");
    }
}
