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
        self.from_version
            .as_deref()
            .is_none_or(|floor| compare(version, floor) != Ordering::Less || post_release_of(version, floor))
    }
}

// The line comparison ranks any text tail below its base, so openssh's
// 10.6p1 would fall under a 10.6 floor; a non-pre-release tail is above it.
fn post_release_of(version: &str, floor: &str) -> bool {
    let Some(tail) = version.strip_prefix(floor) else { return false };
    let tail = tail.trim_start_matches(['-', '_', '.', '~', '+']).to_ascii_lowercase();
    tail.starts_with(|c: char| c.is_ascii_alphabetic())
        && !["rc", "alpha", "beta", "pre", "dev"].iter().any(|p| tail.starts_with(p))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn floor(f: &str) -> VulnRuling {
        VulnRuling {
            source_name: "openssh".into(),
            vuln_id: "CVE-2026-1".into(),
            from_version: Some(f.into()),
            rationale: "r".into(),
            set_by: "t".into(),
            set_at: "t".into(),
            record_modified: None,
        }
    }

    #[test]
    fn a_floor_covers_its_post_release_tails() {
        let r = floor("10.6");
        for v in ["10.6", "10.6p1", "10.6p2", "10.6_p1", "10.7p1", "11.0"] {
            assert!(r.covers(v), "{v}");
        }
        for v in ["10.5p1", "10.6rc1", "10.6_beta2", "10.6pre1", "10.5"] {
            assert!(!r.covers(v), "{v}");
        }
        assert!(floor("1.0.2").covers("1.0.2a"));
        assert!(!floor("1.0.2").covers("1.0.1z"));
        assert!(floor("10.6p1").covers("10.6p2") && !floor("10.6p2").covers("10.6p1"));
    }
}
