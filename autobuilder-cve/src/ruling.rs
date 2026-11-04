//! A curator's ruling that a vulnerability affects no version of a package,
//! or none from a floor version up (docs/design/vulnerability-data.md,
//! "Evidence and confidence tiers").

use std::cmp::Ordering;

use rusqlite::{Connection, params};
use version_line::compare;
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::identity::require_text;
use crate::index::get_vuln;
use crate::journal::{NOW, rescan_package, write_txn};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnRuling {
    pub source_name: String,
    pub vuln_id: String,
    /// Not affected from this version up; None is every version.
    #[serde(default)]
    pub from_version: Option<String>,
    pub rationale: String,
    pub set_by: String,
    pub set_at: String,
    /// The record's modified date, when it changed after the ruling.
    pub record_modified: Option<String>,
}

impl VulnRuling {
    /// Whether the ruling holds at `version`.
    pub fn covers(&self, version: &str) -> bool {
        self.from_version.as_deref().is_none_or(|floor| compare(version, floor) != Ordering::Less)
    }
}

/// Rule `vuln_id` (or any alias of it) not affected for every version of
/// `source_name`, or from `from_version` up, and re-scan the package's
/// groups.
pub fn rule_not_affected(
    conn: &Connection,
    source_name: &str,
    vuln_id: &str,
    from_version: Option<&str>,
    rationale: &str,
    set_by: &str,
) -> Result<VulnRuling, Error> {
    require_text("rationale", rationale)?;
    let from_version = from_version.map(str::trim).filter(|v| !v.is_empty());
    if let Some(v) = from_version {
        if !v.chars().next().is_some_and(|c| c.is_ascii_digit()) || v.chars().any(char::is_whitespace) {
            return Err(Error::InvalidVersion { version: v.to_string() });
        }
    }
    let rec = get_vuln(conn, vuln_id)?.ok_or_else(|| Error::VulnNotFound { id: vuln_id.to_string() })?;
    write_txn(conn, || {
        conn.execute(
            &format!(
                "INSERT INTO cve_vuln_rulings (source_name, vuln_id, from_version, rationale, set_by, set_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, {NOW})
                 ON CONFLICT(source_name, vuln_id)
                 DO UPDATE SET from_version = ?3, rationale = ?4, set_by = ?5, set_at = {NOW}"
            ),
            params![source_name, rec.vuln_id, from_version, rationale.trim(), set_by],
        )?;
        rescan_package(conn, source_name)
    })?;
    Ok(rulings_for(conn, source_name)?.into_iter().find(|r| r.vuln_id == rec.vuln_id).expect("row just written"))
}

/// Revoke the ruling on `vuln_id` (or any alias of it) and re-scan; false
/// when there was none.
pub fn revoke_ruling(conn: &Connection, source_name: &str, vuln_id: &str) -> Result<bool, Error> {
    let vuln_id = get_vuln(conn, vuln_id)?.map_or_else(|| vuln_id.to_string(), |r| r.vuln_id);
    write_txn(conn, || {
        let n = conn.execute(
            "DELETE FROM cve_vuln_rulings WHERE source_name = ?1 AND vuln_id = ?2",
            params![source_name, vuln_id],
        )?;
        if n > 0 {
            rescan_package(conn, source_name)?;
        }
        Ok(n > 0)
    })
}

/// Every ruling on a package, vuln_id order.
pub fn rulings_for(conn: &Connection, source_name: &str) -> Result<Vec<VulnRuling>, Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT r.source_name, r.vuln_id, r.from_version, r.rationale, r.set_by, r.set_at,
                CASE WHEN v.modified > r.set_at THEN v.modified END
         FROM cve_vuln_rulings r LEFT JOIN vuln v ON v.vuln_id = r.vuln_id
         WHERE r.source_name = ?1 ORDER BY r.vuln_id",
    )?;
    let rows = stmt.query_map(params![source_name], |r| {
        Ok(VulnRuling {
            source_name: r.get(0)?,
            vuln_id: r.get(1)?,
            from_version: r.get(2)?,
            rationale: r.get(3)?,
            set_by: r.get(4)?,
            set_at: r.get(5)?,
            record_modified: r.get(6)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}
