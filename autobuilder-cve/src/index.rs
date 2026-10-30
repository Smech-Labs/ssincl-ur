//! Read-only lookups over the vulnerability index cve-watcher writes.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::CveRef;
use crate::error::Error;
use crate::evidence::EvidenceRow;
use crate::identity::{IDENTITY_COLS, PkgIdentity, map_identity};
use crate::model::{IdKind, Statement};

/// One `vuln` row with all of its evidence, every source and identity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnRecord {
    pub vuln_id: String,
    pub aliases: Vec<String>,
    pub state: String,
    pub tags: Vec<String>,
    pub published: Option<String>,
    pub modified: Option<String>,
    pub summary: Option<String>,
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<f32>,
    pub cvss_source: Option<String>,
    pub nvd_status: Option<String>,
    pub refs: Vec<CveRef>,
    pub evidence: Vec<EvidenceRow>,
}

/// A CPE dictionary product.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpeProduct {
    pub vendor: String,
    pub product: String,
    pub title: Option<String>,
    pub references: Vec<String>,
}

fn json_list<T: serde::de::DeserializeOwned>(s: Option<String>) -> Vec<T> {
    s.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Look a vulnerability up by its id or any alias (a GHSA or RUSTSEC id
/// resolves to the CVE row it was filed under).
pub fn get_vuln(conn: &Connection, id: &str) -> Result<Option<VulnRecord>, Error> {
    const COLS: &str = "vuln_id, aliases, state, tags, published, modified, summary, cvss_vector,
                        cvss_score, cvss_source, nvd_status, \"references\"";
    let read = |r: &rusqlite::Row<'_>| {
        Ok(VulnRecord {
            vuln_id: r.get(0)?,
            aliases: json_list(r.get(1)?),
            state: r.get(2)?,
            tags: json_list(r.get(3)?),
            published: r.get(4)?,
            modified: r.get(5)?,
            summary: r.get(6)?,
            cvss_vector: r.get(7)?,
            cvss_score: r.get::<_, Option<f64>>(8)?.map(|c| c as f32),
            cvss_source: r.get(9)?,
            nvd_status: r.get(10)?,
            refs: json_list(r.get(11)?),
            evidence: Vec::new(),
        })
    };
    // By primary key first: the alias scan parses every row's aliases.
    let mut row = conn
        .query_row(&format!("SELECT {COLS} FROM vuln WHERE vuln_id = ?1"), params![id], read)
        .optional()?;
    if row.is_none() {
        row = conn
            .query_row(
                &format!(
                    "SELECT {COLS} FROM vuln
                     WHERE EXISTS (SELECT 1 FROM json_each(vuln.aliases) WHERE value = ?1)
                     ORDER BY vuln_id LIMIT 1"
                ),
                params![id],
                read,
            )
            .optional()?;
    }
    let Some(mut rec) = row else { return Ok(None) };
    let mut stmt = conn.prepare(&format!(
        "SELECT {EVIDENCE_COLS} FROM vuln_evidence WHERE vuln_id = ?1
         ORDER BY source, id_kind, id_key, rowid"
    ))?;
    let rows = stmt.query_map(params![rec.vuln_id], map_evidence)?;
    rec.evidence = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Some(rec))
}

const EVIDENCE_COLS: &str =
    "source, id_kind, id_key, status, start, start_incl, \"end\", end_incl, default_status";

fn map_evidence(r: &rusqlite::Row<'_>) -> rusqlite::Result<EvidenceRow> {
    let kind: String = r.get(1)?;
    let status: String = r.get(3)?;
    let default_status: Option<String> = r.get(8)?;
    Ok(EvidenceRow {
        source: r.get(0)?,
        kind: IdKind::parse(&kind).unwrap_or(IdKind::Osv),
        key: r.get(2)?,
        status: Statement::parse(&status).unwrap_or(Statement::Unknown),
        start: r.get(4)?,
        start_incl: r.get(5)?,
        end: r.get(6)?,
        end_incl: r.get(7)?,
        default_status: default_status.as_deref().and_then(Statement::parse),
    })
}

/// One identity key: the package rows holding it and the records using it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyDetail {
    pub kind: IdKind,
    pub key: String,
    /// Distinct records carrying the key; `vulns` holds the newest of them.
    pub records: u64,
    /// Every package row on the key, in any state.
    pub holders: Vec<PkgIdentity>,
    pub vulns: Vec<KeyVuln>,
}

/// A record carrying a key, with only the evidence filed under that key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyVuln {
    pub vuln_id: String,
    pub aliases: Vec<String>,
    pub published: Option<String>,
    pub summary: Option<String>,
    pub cvss_score: Option<f32>,
    pub evidence: Vec<EvidenceRow>,
}

/// The holders of `key` and its newest `limit` records, by publication date.
pub fn key_detail(conn: &Connection, kind: IdKind, key: &str, limit: usize) -> Result<KeyDetail, Error> {
    let records: i64 = conn.query_row(
        "SELECT count(DISTINCT vuln_id) FROM vuln_evidence WHERE id_kind = ?1 AND id_key = ?2",
        params![kind.as_str(), key],
        |r| r.get(0),
    )?;
    let holders = conn
        .prepare(&format!(
            "SELECT {IDENTITY_COLS} FROM cve_pkg_identity WHERE id_kind = ?1 AND id_key = ?2
             ORDER BY source_name"
        ))?
        .query_map(params![kind.as_str(), key], map_identity)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut stmt = conn.prepare(
        "SELECT vuln_id, aliases, published, summary, cvss_score FROM vuln
         WHERE vuln_id IN (SELECT vuln_id FROM vuln_evidence WHERE id_kind = ?1 AND id_key = ?2)
         ORDER BY coalesce(published, '') DESC, vuln_id DESC LIMIT ?3",
    )?;
    let mut vulns = stmt
        .query_map(params![kind.as_str(), key, i64::try_from(limit).unwrap_or(i64::MAX)], |r| {
            Ok(KeyVuln {
                vuln_id: r.get(0)?,
                aliases: json_list(r.get(1)?),
                published: r.get(2)?,
                summary: r.get(3)?,
                cvss_score: r.get::<_, Option<f64>>(4)?.map(|c| c as f32),
                evidence: Vec::new(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut ev = conn.prepare_cached(&format!(
        "SELECT {EVIDENCE_COLS} FROM vuln_evidence WHERE vuln_id = ?1 AND id_kind = ?2 AND id_key = ?3
         ORDER BY source, rowid"
    ))?;
    for v in &mut vulns {
        v.evidence = ev
            .query_map(params![v.vuln_id, kind.as_str(), key], map_evidence)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
    }
    Ok(KeyDetail { kind, key: key.to_string(), records: u64::try_from(records).unwrap_or(0), holders, vulns })
}

/// Search the CPE dictionary on vendor, product, title or a reference
/// URL, case-insensitively. Exact product matches first.
pub fn cpe_search(conn: &Connection, query: &str, limit: usize) -> Result<Vec<CpeProduct>, Error> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Ok(Vec::new());
    }
    let like = format!("%{}%", q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
    let mut stmt = conn.prepare(
        "SELECT vendor, product, title, \"references\" FROM cpe_dict
         WHERE vendor LIKE ?1 ESCAPE '\\' OR product LIKE ?1 ESCAPE '\\'
            OR lower(title) LIKE ?1 ESCAPE '\\' OR lower(\"references\") LIKE ?1 ESCAPE '\\'
         ORDER BY product = ?2 DESC, vendor = ?2 DESC, product, vendor LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![like, q, i64::try_from(limit).unwrap_or(i64::MAX)], |r| {
        Ok(CpeProduct {
            vendor: r.get(0)?,
            product: r.get(1)?,
            title: r.get(2)?,
            references: json_list(r.get(3)?),
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}
