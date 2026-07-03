//! Dedup state: which (consumer, provider, provider-nvr) drifts we have
//! already seeded a rebuild for. Keeps the reconcile loop from re-seeding
//! (and re-release-bumping) the same stale consumer every scan. A consumer
//! is seeded again only when the provider bumps to a new N-V-R (a fresh
//! signature) -- or, once it is rebuilt, the drift clears and never recurs.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;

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
                 UNIQUE(consumer, provider, provider_nvr)
             );",
        )
        .map_err(|e| format!("init schema: {e}"))?;
        Ok(Self { conn })
    }

    /// True when a rebuild for exactly this (consumer, provider,
    /// provider-nvr) signature was already seeded.
    pub fn already_seeded(
        &self,
        consumer: &str,
        provider: &str,
        provider_nvr: &str,
    ) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT 1 FROM seeded WHERE consumer=?1 AND provider=?2 AND provider_nvr=?3",
                (consumer, provider, provider_nvr),
                |_| Ok(()),
            )
            .map(|_| true)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(false),
                other => Err(format!("already_seeded: {other}")),
            })
    }

    /// Record a seeded rebuild. Idempotent on the (consumer, provider,
    /// provider-nvr) key -- a duplicate signature is ignored.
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

    #[test]
    fn record_then_dedups_on_signature() {
        let db = Db::open_in_memory().unwrap();
        assert!(!db.already_seeded("gnutls", "nettle", "4.0-2").unwrap());
        db.record(&SeedRecord {
            consumer: "gnutls",
            provider: "nettle",
            provider_nvr: "4.0-2",
            soname: "libhogweed.so.6",
            closure: "abi-rebuilds",
            target_id: "01AAA",
            release_bumped_to: Some(10),
        })
        .unwrap();
        assert!(db.already_seeded("gnutls", "nettle", "4.0-2").unwrap());
        // A different provider N-V-R (a later bump) is a fresh signature.
        assert!(!db.already_seeded("gnutls", "nettle", "4.1-1").unwrap());
    }

    #[test]
    fn duplicate_record_is_ignored() {
        let db = Db::open_in_memory().unwrap();
        let rec = SeedRecord {
            consumer: "gnutls",
            provider: "nettle",
            provider_nvr: "4.0-2",
            soname: "libnettle.so.8",
            closure: "abi-rebuilds",
            target_id: "01AAA",
            release_bumped_to: Some(10),
        };
        db.record(&rec).unwrap();
        db.record(&rec).unwrap(); // no error, no duplicate
        assert!(db.already_seeded("gnutls", "nettle", "4.0-2").unwrap());
    }
}
