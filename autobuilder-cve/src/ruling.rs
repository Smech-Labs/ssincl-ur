//! A curator's ruling that a vulnerability affects no version of a package
//! (docs/design/vulnerability-data.md, "Evidence and confidence tiers").

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::identity::require_text;
use crate::index::get_vuln;
use crate::journal::{NOW, rescan_package, write_txn};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnRuling {
    pub source_name: String,
    pub vuln_id: String,
    pub rationale: String,
    pub set_by: String,
    pub set_at: String,
    /// The record's modified date, when it changed after the ruling.
    pub record_modified: Option<String>,
}

/// Rule `vuln_id` (or any alias of it) not affected for every version of
/// `source_name`, and re-scan the package's groups.
pub fn rule_not_affected(
    conn: &Connection,
    source_name: &str,
    vuln_id: &str,
    rationale: &str,
    set_by: &str,
) -> Result<VulnRuling, Error> {
    require_text("rationale", rationale)?;
    let rec = get_vuln(conn, vuln_id)?.ok_or_else(|| Error::VulnNotFound { id: vuln_id.to_string() })?;
    write_txn(conn, || {
        conn.execute(
            &format!(
                "INSERT INTO cve_vuln_rulings (source_name, vuln_id, rationale, set_by, set_at)
                 VALUES (?1, ?2, ?3, ?4, {NOW})
                 ON CONFLICT(source_name, vuln_id) DO UPDATE SET rationale = ?3, set_by = ?4, set_at = {NOW}"
            ),
            params![source_name, rec.vuln_id, rationale.trim(), set_by],
        )?;
        rescan_package(conn, source_name)
    })?;
    Ok(rulings_for(conn, source_name)?.into_iter().find(|r| r.vuln_id == rec.vuln_id).expect("row just written"))
}

/// Revoke a ruling and re-scan; false when there was none.
pub fn revoke_ruling(conn: &Connection, source_name: &str, vuln_id: &str) -> Result<bool, Error> {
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
        "SELECT r.source_name, r.vuln_id, r.rationale, r.set_by, r.set_at,
                CASE WHEN v.modified > r.set_at THEN v.modified END
         FROM cve_vuln_rulings r LEFT JOIN vuln v ON v.vuln_id = r.vuln_id
         WHERE r.source_name = ?1 ORDER BY r.vuln_id",
    )?;
    let rows = stmt.query_map(params![source_name], |r| {
        Ok(VulnRuling {
            source_name: r.get(0)?,
            vuln_id: r.get(1)?,
            rationale: r.get(2)?,
            set_by: r.get(3)?,
            set_at: r.get(4)?,
            record_modified: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}
