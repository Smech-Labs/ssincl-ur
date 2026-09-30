//! Dedup state: which (consumer, provider, provider-nvr, closure) drifts we
//! have already seeded a rebuild for. Keeps the reconcile loop from re-seeding
//! (and re-release-bumping) the same stale consumer every scan. A consumer
//! is seeded again only when the provider bumps to a new N-V-R (a fresh
//! signature) -- or, once it is rebuilt, the drift clears and never recurs.
//!
//! The closure is part of the key so a consumer that moves registries
//! (base -> common) re-seeds into the new registry's closure: its owning
//! closure changes (`abi-rebuilds-base` -> `abi-rebuilds-common`), a fresh
//! key, rather than being suppressed by the pre-move record.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension};

pub struct Db {
    conn: Connection,
}

/// One seeded-rebuild record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedRecord<'a> {
    pub consumer: &'a str,
    pub provider: &'a str,
    pub provider_nvr: &'a str,
    pub soname: &'a str,
    pub closure: &'a str,
    pub target_id: &'a str,
    pub release_bumped_to: Option<u32>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        // Migrate a legacy table whose UNIQUE was the 3-column drift
        // signature: rebuild it with the destination closure folded into
        // the key, preserving every recorded seed (the `closure` column
        // already exists, so the copy is lossless). Detected off the
        // stored CREATE text -- a legacy DDL lacks the widened key.
        let existing: Option<String> = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='seeded'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("inspect schema: {e}"))?;
        if existing
            .as_deref()
            .is_some_and(|sql| !sql.contains("provider_nvr, closure"))
        {
            conn.execute_batch(
                "ALTER TABLE seeded RENAME TO seeded_legacy;
                 CREATE TABLE seeded (
                     consumer          TEXT NOT NULL,
                     provider          TEXT NOT NULL,
                     provider_nvr      TEXT NOT NULL,
                     soname            TEXT NOT NULL,
                     closure           TEXT NOT NULL,
                     target_id         TEXT NOT NULL,
                     release_bumped_to INTEGER,
                     seeded_at         INTEGER NOT NULL,
                     UNIQUE(consumer, provider, provider_nvr, closure)
                 );
                 INSERT OR IGNORE INTO seeded
                   (consumer, provider, provider_nvr, soname, closure, target_id, release_bumped_to, seeded_at)
                   SELECT consumer, provider, provider_nvr, soname, closure, target_id, release_bumped_to, seeded_at
                     FROM seeded_legacy;
                 DROP TABLE seeded_legacy;",
            )
            .map_err(|e| format!("migrate schema: {e}"))?;
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS seeded (
                 consumer          TEXT NOT NULL,
                 provider          TEXT NOT NULL,
                 provider_nvr      TEXT NOT NULL,
                 soname            TEXT NOT NULL,
                 closure           TEXT NOT NULL,
                 target_id         TEXT NOT NULL,
                 release_bumped_to INTEGER,
                 seeded_at         INTEGER NOT NULL,
                 UNIQUE(consumer, provider, provider_nvr, closure)
             );",
        )
        .map_err(|e| format!("init schema: {e}"))?;
        Ok(Self { conn })
    }

    /// True when a rebuild for exactly this (consumer, provider,
    /// provider-nvr, closure) signature was already seeded. The closure
    /// scopes the dedup to the destination registry, so a consumer that
    /// moved registries re-seeds into its new closure.
    pub fn already_seeded(
        &self,
        consumer: &str,
        provider: &str,
        provider_nvr: &str,
        closure: &str,
    ) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT 1 FROM seeded WHERE consumer=?1 AND provider=?2 AND provider_nvr=?3 AND closure=?4",
                (consumer, provider, provider_nvr, closure),
                |_| Ok(()),
            )
            .map(|_| true)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(false),
                other => Err(format!("already_seeded: {other}")),
            })
    }

    /// The newest seeded target for `consumer` in `closure` and when it was
    /// seeded (unix seconds). A signature that piggybacked on an earlier redo
    /// in the same pass records no target of its own, so this reads the
    /// consumer's latest real one.
    pub fn latest_seed(&self, consumer: &str, closure: &str) -> Result<Option<(String, i64)>, String> {
        self.conn
            .query_row(
                "SELECT target_id, seeded_at FROM seeded
                  WHERE consumer=?1 AND closure=?2 AND target_id != ''
                  ORDER BY seeded_at DESC LIMIT 1",
                (consumer, closure),
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("latest_seed: {e}"))
    }

    #[cfg(test)]
    pub fn backdate(&self, consumer: &str, secs: i64) {
        self.conn
            .execute("UPDATE seeded SET seeded_at = seeded_at - ?2 WHERE consumer=?1", (consumer, secs))
            .unwrap();
    }

    #[cfg(test)]
    pub fn fail_writes(&self) {
        self.conn.execute_batch("PRAGMA query_only = ON").unwrap();
    }

    /// Record a seeded rebuild. Idempotent on the (consumer, provider,
    /// provider-nvr, closure) key -- a duplicate signature is ignored.
    pub fn record(&self, rec: &SeedRecord<'_>) -> Result<(), String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.conn
            .execute(
                "INSERT OR IGNORE INTO seeded
                   (consumer, provider, provider_nvr, soname, closure, target_id, release_bumped_to, seeded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    rec.consumer,
                    rec.provider,
                    rec.provider_nvr,
                    rec.soname,
                    rec.closure,
                    rec.target_id,
                    rec.release_bumped_to,
                    now,
                ],
            )
            .map(|_| ())
            .map_err(|e| format!("record seed: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec<'a>(consumer: &'a str, target_id: &'a str) -> SeedRecord<'a> {
        SeedRecord {
            consumer,
            provider: "nettle",
            provider_nvr: "4.0-2",
            soname: "libhogweed.so.6",
            closure: "abi-rebuilds-base",
            target_id,
            release_bumped_to: Some(10),
        }
    }

    #[test]
    fn open_creates_missing_parents_and_persists_across_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("a/b/state.db");
        Db::open(&path).unwrap().record(&rec("gnutls", "01AAA")).unwrap();
        let db = Db::open(&path).unwrap();
        assert!(db.already_seeded("gnutls", "nettle", "4.0-2", "abi-rebuilds-base").unwrap());
        assert_eq!(db.latest_seed("gnutls", "abi-rebuilds-base").unwrap().unwrap().0, "01AAA");
    }

    #[test]
    fn open_under_a_file_parent_fails_on_the_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("plain");
        std::fs::write(&file, "x").unwrap();
        let e = Db::open(&file.join("state.db")).err().unwrap();
        assert!(e.starts_with("create ") && e.contains("plain"), "{e}");
    }

    #[test]
    fn open_of_a_directory_path_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let e = Db::open(tmp.path()).err().unwrap();
        assert!(e.contains(&tmp.path().display().to_string()), "{e}");
    }

    #[test]
    fn open_of_a_non_database_file_fails_on_the_schema() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state.db");
        std::fs::write(&path, vec![b'x'; 4096]).unwrap();
        let e = Db::open(&path).err().unwrap();
        assert!(e.starts_with("inspect schema:"), "{e}");
    }

    #[test]
    fn latest_seed_skips_piggybacked_rows_without_a_target() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(db.latest_seed("gnutls", "abi-rebuilds-base").unwrap(), None);
        db.record(&SeedRecord { provider_nvr: "4.0-3", ..rec("gnutls", "") }).unwrap();
        assert_eq!(db.latest_seed("gnutls", "abi-rebuilds-base").unwrap(), None);
        db.record(&rec("gnutls", "01AAA")).unwrap();
        assert_eq!(db.latest_seed("gnutls", "abi-rebuilds-base").unwrap().unwrap().0, "01AAA");
    }

    #[test]
    fn record_then_dedups_on_signature() {
        let db = Db::open_in_memory().unwrap();
        assert!(!db.already_seeded("gnutls", "nettle", "4.0-2", "abi-rebuilds-base").unwrap());
        db.record(&SeedRecord {
            consumer: "gnutls",
            provider: "nettle",
            provider_nvr: "4.0-2",
            soname: "libhogweed.so.6",
            closure: "abi-rebuilds-base",
            target_id: "01AAA",
            release_bumped_to: Some(10),
        })
        .unwrap();
        assert!(db.already_seeded("gnutls", "nettle", "4.0-2", "abi-rebuilds-base").unwrap());
        // A different provider N-V-R (a later bump) is a fresh signature.
        assert!(!db.already_seeded("gnutls", "nettle", "4.1-1", "abi-rebuilds-base").unwrap());
    }

    #[test]
    fn same_drift_different_closure_is_not_deduped() {
        // A consumer moved base -> common: same drift signature, new
        // owning closure. The pre-move record must NOT suppress a rebuild
        // into the common closure.
        let db = Db::open_in_memory().unwrap();
        db.record(&SeedRecord {
            consumer: "openssh",
            provider: "openssl",
            provider_nvr: "3.5.6-1",
            soname: "libssl.so.3",
            closure: "abi-rebuilds-base",
            target_id: "01OLD",
            release_bumped_to: Some(2),
        })
        .unwrap();
        assert!(db.already_seeded("openssh", "openssl", "3.5.6-1", "abi-rebuilds-base").unwrap());
        assert!(!db.already_seeded("openssh", "openssl", "3.5.6-1", "abi-rebuilds-common").unwrap());
        // And the common-closure seed can be recorded (the old 3-column
        // UNIQUE would have silently dropped it as a duplicate).
        db.record(&SeedRecord {
            consumer: "openssh",
            provider: "openssl",
            provider_nvr: "3.5.6-1",
            soname: "libssl.so.3",
            closure: "abi-rebuilds-common",
            target_id: "01NEW",
            release_bumped_to: Some(1),
        })
        .unwrap();
        assert!(db.already_seeded("openssh", "openssl", "3.5.6-1", "abi-rebuilds-common").unwrap());
    }

    #[test]
    fn duplicate_record_is_ignored() {
        let db = Db::open_in_memory().unwrap();
        let rec = SeedRecord {
            consumer: "gnutls",
            provider: "nettle",
            provider_nvr: "4.0-2",
            soname: "libnettle.so.8",
            closure: "abi-rebuilds-base",
            target_id: "01AAA",
            release_bumped_to: Some(10),
        };
        db.record(&rec).unwrap();
        db.record(&rec).unwrap(); // no error, no duplicate
        assert!(db.already_seeded("gnutls", "nettle", "4.0-2", "abi-rebuilds-base").unwrap());
    }

    #[test]
    fn migrates_legacy_three_col_unique_preserving_rows_and_widening_key() {
        // A v1 DB: the drift-signature-only UNIQUE, one recorded seed.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE seeded (
                 consumer TEXT NOT NULL, provider TEXT NOT NULL,
                 provider_nvr TEXT NOT NULL, soname TEXT NOT NULL,
                 closure TEXT NOT NULL, target_id TEXT NOT NULL,
                 release_bumped_to INTEGER, seeded_at INTEGER NOT NULL,
                 UNIQUE(consumer, provider, provider_nvr)
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO seeded VALUES
             ('openssh','openssl','3.5.6-1','libssl.so.3','abi-rebuilds','01OLD',2,123)",
            [],
        )
        .unwrap();

        let db = Db::init(conn).unwrap();
        // The legacy row survived the migration.
        assert!(db.already_seeded("openssh", "openssl", "3.5.6-1", "abi-rebuilds").unwrap());
        // The widened key is now in force: the same drift in a different
        // closure is a fresh signature (was impossible under v1).
        assert!(!db.already_seeded("openssh", "openssl", "3.5.6-1", "abi-rebuilds-common").unwrap());
        db.record(&SeedRecord {
            consumer: "openssh",
            provider: "openssl",
            provider_nvr: "3.5.6-1",
            soname: "libssl.so.3",
            closure: "abi-rebuilds-common",
            target_id: "01NEW",
            release_bumped_to: Some(1),
        })
        .unwrap();
        assert!(db.already_seeded("openssh", "openssl", "3.5.6-1", "abi-rebuilds-common").unwrap());
    }

    #[test]
    fn migration_is_idempotent_on_an_already_widened_db() {
        // Re-opening a v2 DB (already-widened key) must not migrate again
        // or lose rows.
        let db = Db::open_in_memory().unwrap();
        db.record(&SeedRecord {
            consumer: "gnutls",
            provider: "nettle",
            provider_nvr: "4.0-2",
            soname: "libhogweed.so.6",
            closure: "abi-rebuilds-base",
            target_id: "01AAA",
            release_bumped_to: Some(10),
        })
        .unwrap();
        // init again over the same connection is a no-op create.
        let db = Db::init(db.conn).unwrap();
        assert!(db.already_seeded("gnutls", "nettle", "4.0-2", "abi-rebuilds-base").unwrap());
    }
}
