//! CVE fixes a recipe carries as patches, read off the patch file names
//! (docs/design/vulnerability-data.md, "Evidence and confidence tiers").

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::journal::{NOW, write_txn};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPatch {
    pub source_name: String,
    pub version: String,
    pub vuln_id: String,
    pub patch: String,
    pub release: String,
    pub recorded_at: String,
}

/// The CVE ids a patch file name holds as whole tokens, upper-cased, in
/// order of appearance: `0003-cve-2014-8139.patch` names CVE-2014-8139;
/// `CVE-2014-81390` does not name CVE-2014-8139, and `XCVE-2014-8139`
/// names nothing.
pub fn vuln_ids_in_patch_name(file: &str) -> Vec<String> {
    let name = file.rsplit('/').next().unwrap_or(file).to_ascii_uppercase();
    let b = name.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(off) = name[i..].find("CVE-") {
        let at = i + off;
        i = at + 4;
        if at > 0 && b[at - 1].is_ascii_alphanumeric() {
            continue;
        }
        let year = &b[i..b.len().min(i + 5)];
        if year.len() < 5 || !year[..4].iter().all(u8::is_ascii_digit) || year[4] != b'-' {
            continue;
        }
        let digits = b[i + 5..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits < 4 {
            continue;
        }
        let end = i + 5 + digits;
        if b.get(end).is_some_and(u8::is_ascii_alphabetic) {
            continue;
        }
        let id = name[at..end].to_string();
        if !out.contains(&id) {
            out.push(id);
        }
        i = end;
    }
    out
}

/// Replace the (package, version)'s patch list with the CVE ids
/// `patch_files` name; the first file naming an id keeps it.
pub fn record_local_patches(
    conn: &Connection,
    source_name: &str,
    version: &str,
    release: &str,
    patch_files: &[&str],
) -> Result<Vec<LocalPatch>, Error> {
    write_txn(conn, || {
        conn.execute(
            "DELETE FROM cve_local_patches WHERE source_name = ?1 AND version = ?2",
            params![source_name, version],
        )?;
        let mut stmt = conn.prepare_cached(&format!(
            "INSERT OR IGNORE INTO cve_local_patches (source_name, version, vuln_id, patch, release, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, {NOW})"
        ))?;
        for file in patch_files {
            let base = file.rsplit('/').next().unwrap_or(file);
            for id in vuln_ids_in_patch_name(base) {
                stmt.execute(params![source_name, version, id, base, release])?;
            }
        }
        Ok(())
    })?;
    local_patches_for(conn, source_name, version)
}

/// The (package, version)'s recorded patch list, vuln_id order.
pub fn local_patches_for(conn: &Connection, source_name: &str, version: &str) -> Result<Vec<LocalPatch>, Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT source_name, version, vuln_id, patch, release, recorded_at FROM cve_local_patches
         WHERE source_name = ?1 AND version = ?2 ORDER BY vuln_id",
    )?;
    let rows = stmt.query_map(params![source_name, version], |r| {
        Ok(LocalPatch {
            source_name: r.get(0)?,
            version: r.get(1)?,
            vuln_id: r.get(2)?,
            patch: r.get(3)?,
            release: r.get(4)?,
            recorded_at: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

#[cfg(test)]
mod tests {
    use super::vuln_ids_in_patch_name as ids;

    #[test]
    fn a_patch_name_names_whole_cve_ids() {
        assert_eq!(ids("CVE-2014-8139.patch"), ["CVE-2014-8139"]);
        assert_eq!(ids("0003-cve-2014-8139.patch"), ["CVE-2014-8139"]);
        assert_eq!(ids("patches/zip-3.0-CVE-2014-8139-fix.patch"), ["CVE-2014-8139"]);
        assert_eq!(ids("0001-CVE-2014-8139_CVE-2014-8140.patch"), ["CVE-2014-8139", "CVE-2014-8140"]);
        assert_eq!(ids("CVE-2014-8139.CVE-2014-8139.patch"), ["CVE-2014-8139"]);
        assert_eq!(ids("CVE-2024-123456.patch"), ["CVE-2024-123456"]);
        for none in ["CVE-2014-81390x.patch", "XCVE-2014-8139.patch", "CVE-14-8139.patch", "CVE-2014-813.patch", "fix-overflow.patch", "CVE-"] {
            assert!(ids(none).is_empty(), "{none}");
        }
    }
}
