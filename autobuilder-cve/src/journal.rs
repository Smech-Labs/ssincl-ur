//! The CVE journal: SQLite at `data/cve/journal.sqlite`.
//!
//! [`open_or_init`] applies the embedded migrations and hands back a
//! `Connection`. The public operations (`scan`, `promotion_gate`,
//! `decide`, `list_groups`, `get_group`) are free functions over a
//! `&Connection`, matching the API shape in
//! `docs/components/autobuilder-cve.md`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, params, params_from_iter,
};
use ulid::Ulid;

use crate::error::Error;
use crate::id::GroupId;
use version_line::{DEFAULT_LINE, compare, validate as validate_line};

use crate::identity::{coverage_for, matcher_v2, recommendations_for};
use crate::matcher::matches_v2;
use crate::model::{Applicability, Coverage, CveStatus, Severity, Tier, ecosystem_is_authoritative};
use crate::version::{applicability, range_matches};
use crate::{
    CveDetail, CveGroup, CveRef, CveScanResult, CveVerdict, Exposure, ExposureFilter, GroupFilter, LineSpec,
    VerdictStatus, VulnVerdict,
    Page, PkgAlias, PriorRuling, PromotionBlocked,
};

/// Highest schema version this binary applies. Bump in lockstep with
/// each new migration file.
pub const SCHEMA_VERSION: i64 = 12;

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_initial.sql")),
    (2, include_str!("../migrations/0002_exposure_release.sql")),
    (3, include_str!("../migrations/0003_applicable_count.sql")),
    (4, include_str!("../migrations/0004_line_specs.sql")),
    (5, include_str!("../migrations/0005_pkg_aliases.sql")),
    (6, include_str!("../migrations/0006_bump_requests.sql")),
    (7, include_str!("../migrations/0007_vulnerability_data.sql")),
    (8, include_str!("../migrations/0008_identity_opinions.sql")),
    (9, include_str!("../migrations/0009_vuln_rulings.sql")),
    (10, include_str!("../migrations/0010_ruling_from_version.sql")),
    (11, include_str!("../migrations/0011_local_patches.sql")),
    (12, include_str!("../migrations/0012_vuln_verdicts.sql")),
];

pub(crate) const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%fZ','now')";

/// Open the journal at `path`, creating + migrating it if absent.
pub fn open_or_init(path: &Path) -> Result<Connection, Error> {
    let conn = Connection::open(path)?;
    apply_migrations(&conn)?;
    Ok(conn)
}

/// Open an in-memory journal (tests, ephemeral scans).
pub fn open_in_memory() -> Result<Connection, Error> {
    let conn = Connection::open_in_memory()?;
    apply_migrations(&conn)?;
    Ok(conn)
}

/// Switching a rollback-journal file to WAL needs it exclusively, and
/// SQLite answers BUSY there without consulting the busy handler; retry
/// for as long as the busy timeout would have waited.
fn set_wal(conn: &Connection) -> Result<(), Error> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match conn.execute_batch("PRAGMA journal_mode = WAL;") {
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::DatabaseBusy && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            r => return Ok(r?),
        }
    }
}

fn apply_migrations(conn: &Connection) -> Result<(), Error> {
    // Connection-scoped settings; 0001 setting them only reached the connection that ran it.
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    set_wal(conn)?;
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS schema_version (
             version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);",
    )?;
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let applied: i64 = tx
        .query_row("SELECT COALESCE(MAX(version), 0) FROM schema_version", [], |r| {
            r.get(0)
        })?;
    if applied > SCHEMA_VERSION {
        return Err(Error::SchemaTooNew { what: "CVE journal", found: applied, supported: SCHEMA_VERSION });
    }
    for (ver, sql) in MIGRATIONS {
        if *ver > applied {
            tx.execute_batch(sql)?;
            tx.execute(
                &format!("INSERT INTO schema_version (version, applied_at) VALUES (?1, {NOW})"),
                params![ver],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// One OSV record matching a (source, version), as [`matches`] reports it.
#[derive(Debug, Clone, PartialEq)]
pub struct CveMatch {
    pub osv_id: String,
    pub cve_aliases: Vec<String>,
    /// The fix relevant to our version: the `fixed` of a range we fall in.
    pub fixed: Option<String>,
    /// Highest CVSS base score across the record's rows; 0 when none.
    pub cvss: f32,
    pub summary: Option<String>,
    pub applicability: Applicability,
}

/// One OSV record's rows for a package, accumulated across its ranges.
#[derive(Default)]
struct RecordAccum {
    cve_aliases: Vec<String>,
    ranges: Vec<(Option<String>, Option<String>)>,
    matched_fixed: Option<String>,
    matched: bool,
    authoritative: bool,
    cvss: f32,
    summary: Option<String>,
}

/// Every OSV record whose package is `source_name` and at least one of
/// whose ranges covers `version`, tiered by branch-aware applicability.
/// A record carries one row per range; we regroup by `osv_id` so a
/// same-branch fix masked by a higher branch's `[0, fixed)` range is still
/// seen (that grouping is what `applicability` needs the full set for).
///
/// Upstream-authoritative preference: when any CVE is covered by an
/// authoritative-ecosystem record (precise `introduced`), the coarse
/// distro records for that same CVE are dropped -- their `introduced=0`
/// would otherwise re-introduce the very false match the authoritative
/// range excludes.
///
/// Read-only; [`scan`] runs this and then records the group. cve-watcher
/// calls it directly so post-promotion detection matches exactly as the
/// build-time scan does.
pub fn matches(
    conn: &Connection,
    source_name: &str,
    version: &str,
) -> Result<Vec<CveMatch>, Error> {
    // Match the source name and every curated alias it may be filed under.
    let names = pkg_names_for(conn, source_name)?;
    let placeholders = (1..=names.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ");
    let sql = format!(
        "SELECT osv_id, cve_aliases, introduced, fixed, cvss_score, summary, ecosystem
         FROM osv_vuln WHERE pkg_name IN ({placeholders})"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(names.iter()), |r| {
        let osv_id: String = r.get(0)?;
        let aliases: Option<String> = r.get(1)?;
        let introduced: Option<String> = r.get(2)?;
        let fixed: Option<String> = r.get(3)?;
        let cvss: Option<f64> = r.get(4)?;
        let summary: Option<String> = r.get(5)?;
        let ecosystem: String = r.get(6)?;
        Ok((osv_id, aliases, introduced, fixed, cvss, summary, ecosystem))
    })?;

    // The source's line projection (default major.minor unless curated).
    let line_src = resolve_line(conn, source_name)?;
    let mut by_id: BTreeMap<String, RecordAccum> = BTreeMap::new();
    for row in rows {
        let (osv_id, aliases, introduced, fixed, cvss, summary, ecosystem) = row?;
        let acc = by_id.entry(osv_id).or_default();
        if acc.cve_aliases.is_empty() {
            if let Some(a) = aliases.as_deref() {
                acc.cve_aliases = parse_csv(a);
            }
        }
        acc.authoritative = ecosystem_is_authoritative(&ecosystem);
        acc.cvss = acc.cvss.max(cvss.unwrap_or(0.0) as f32);
        if acc.summary.is_none() {
            acc.summary = summary.filter(|s| !s.is_empty());
        }
        if range_matches(version, introduced.as_deref(), fixed.as_deref()) {
            acc.matched = true;
            if acc.matched_fixed.is_none() {
                acc.matched_fixed = fixed.clone();
            }
        }
        acc.ranges.push((introduced, fixed));
    }

    // CVEs covered by at least one authoritative record: their distro
    // records are superseded and dropped below.
    let auth_cves: BTreeSet<String> = by_id
        .values()
        .filter(|a| a.authoritative)
        .flat_map(|a| a.cve_aliases.iter().cloned())
        .collect();

    let mut out = Vec::new();
    for (osv_id, acc) in by_id {
        if !acc.matched {
            continue;
        }
        // Drop a coarse distro record whose every CVE an authoritative
        // source already covers (keep it if it carries an uncovered CVE).
        if !acc.authoritative
            && !acc.cve_aliases.is_empty()
            && acc.cve_aliases.iter().all(|c| auth_cves.contains(c))
        {
            continue;
        }
        let (applicability, _branch_fix) = applicability(version, &acc.ranges, &line_src);
        out.push(CveMatch {
            osv_id,
            cve_aliases: acc.cve_aliases,
            fixed: acc.matched_fixed,
            cvss: acc.cvss,
            summary: acc.summary,
            applicability,
        });
    }
    Ok(out)
}

fn parse_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(String::from)
        .collect()
}

fn max_epss_for(conn: &Connection, cve_ids: &BTreeSet<String>) -> Result<f32, Error> {
    let mut max = 0.0_f32;
    for id in cve_ids {
        let score: Option<f64> = conn
            .query_row(
                "SELECT epss_score FROM cve_epss WHERE cve_id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(s) = score {
            max = max.max(s as f32);
        }
    }
    Ok(max)
}

fn kev_count_for(conn: &Connection, cve_ids: &BTreeSet<String>) -> Result<u32, Error> {
    let mut count = 0;
    for id in cve_ids {
        let hit: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM cve_kev WHERE cve_id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        if hit.is_some() {
            count += 1;
        }
    }
    Ok(count)
}

fn json_array(items: &BTreeSet<String>) -> Result<String, Error> {
    let v: Vec<&String> = items.iter().collect();
    serde_json::to_string(&v).map_err(|source| Error::Json {
        context: "encode id array",
        source,
    })
}

fn parse_json_array(s: &str) -> Result<Vec<String>, Error> {
    serde_json::from_str(s).map_err(|source| Error::Json {
        context: "decode id array",
        source,
    })
}

/// Scan a package against the local OSV index, persist the result, and
/// return it. `source_name`/`version` are the upstream identifiers;
/// `purl` is the package URL recorded for downstream consumers.
pub fn scan(
    conn: &Connection,
    source_name: &str,
    version: &str,
    purl: &str,
) -> Result<CveScanResult, Error> {
    write_txn(conn, || scan_locked(conn, source_name, version, purl))
}

// Read-modify-write under one write lock, so a concurrent decide(Rejected)
// cannot land between the status read and the write that overwrites it.
pub(crate) fn write_txn<T>(conn: &Connection, f: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
    if !conn.is_autocommit() {
        return f();
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let out = f()?;
    tx.commit()?;
    Ok(out)
}

/// Re-scan every recorded group of `source_name` under the identity
/// matcher, after a write that changed what it matches or its coverage.
pub(crate) fn rescan_package(conn: &Connection, source_name: &str) -> Result<(), Error> {
    if !matcher_v2(conn)? {
        return Ok(());
    }
    let groups: Vec<(String, String)> = conn
        .prepare_cached("SELECT version, purl FROM cve_groups WHERE source_name = ?1")?
        .query_map(params![source_name], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    write_txn(conn, || {
        for (version, purl) in &groups {
            scan_locked(conn, source_name, version, purl)?;
        }
        Ok(())
    })
}

fn scan_locked(
    conn: &Connection,
    source_name: &str,
    version: &str,
    purl: &str,
) -> Result<CveScanResult, Error> {
    let existing: Option<(GroupId, String, String)> = conn
        .query_row(
            "SELECT id, osv_ids, status FROM cve_groups
             WHERE source_name = ?1 AND version = ?2",
            params![source_name, version],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    if matcher_v2(conn)? {
        return scan_locked_v2(conn, source_name, version, purl);
    }

    let matches = self::matches(conn, source_name, version)?;

    if matches.is_empty() {
        let existing_id = existing.as_ref().map(|e| &e.0);
        let id = upsert_clean(conn, existing_id, source_name, version, purl, CveStatus::Clean)?;
        let group = None;
        return Ok(CveScanResult {
            source_name: source_name.to_string(),
            version: version.to_string(),
            purl: purl.to_string(),
            group,
            scan_id: id,
            coverage: None,
        });
    }

    let mut osv_ids = BTreeSet::new();
    let mut cve_ids = BTreeSet::new();
    let mut summaries = BTreeSet::new();
    let mut max_cvss = 0.0_f32;
    let mut fixed_version: Option<String> = None;
    for m in &matches {
        osv_ids.insert(m.osv_id.clone());
        for a in &m.cve_aliases {
            cve_ids.insert(a.clone());
        }
        if let Some(s) = &m.summary {
            if !s.is_empty() {
                summaries.insert(s.clone());
            }
        }
        max_cvss = max_cvss.max(m.cvss);
        if let Some(f) = &m.fixed {
            if !f.is_empty() {
                fixed_version = Some(match fixed_version {
                    Some(cur) if compare(&cur, f) == Ordering::Greater => f.clone(),
                    Some(cur) => cur,
                    None => f.clone(),
                });
            }
        }
    }

    let max_epss = max_epss_for(conn, &cve_ids)?;
    let kev_count = kev_count_for(conn, &cve_ids)?;
    let max_severity = Severity::from_score(max_cvss);
    let summary = summaries.into_iter().collect::<Vec<_>>().join("; ");

    // Count distinct live CVEs, not records: one CVE often has several OSV
    // records (Debian + AlmaLinux + Alpine), so counting rows would exceed
    // the group's cve_ids total. A CVE is live if any of its records is.
    let live_cve_ids: BTreeSet<&String> = matches
        .iter()
        .filter(|m| m.applicability.is_live())
        .flat_map(|m| &m.cve_aliases)
        .collect();
    let applicable_count = live_cve_ids.len() as u32;

    // A group auto-clears to FixedOnBranch only when nothing is live: no
    // Applicable/HigherBranchOnly record and no KEV entry (KEV is never
    // branch-suppressed). A live record with no CVE alias still blocks, so
    // gate on the record predicate, not the (alias-derived) count.
    let has_live = matches.iter().any(|m| m.applicability.is_live());
    let scanner_status = if !has_live && kev_count == 0 {
        CveStatus::FixedOnBranch
    } else {
        CveStatus::NeedsReview
    };

    // What a verdict is decided on: each live record's CVE ids, or its own
    // id when it has none; every record when one is KEV-listed.
    let reviewed: BTreeSet<String> = matches
        .iter()
        .filter(|m| kev_count > 0 || m.applicability.is_live())
        .flat_map(|m| if m.cve_aliases.is_empty() { vec![m.osv_id.clone()] } else { m.cve_aliases.clone() })
        .collect();
    let current = match &existing {
        Some((id, ..)) => current_verdicts(conn, id)?,
        None => BTreeMap::new(),
    };
    let status = derive_status(scanner_status, &reviewed, &current);

    let cve_ids_json = json_array(&cve_ids)?;
    let osv_ids_json = json_array(&osv_ids)?;
    let reviewed_json = json_array(&reviewed)?;

    let id = match &existing {
        Some((id, _, _)) => {
            conn.execute(
                &format!(
                    "UPDATE cve_groups SET purl=?2, cve_ids=?3, osv_ids=?4, fixed_version=?5,
                     max_severity=?6, max_cvss=?7, max_epss=?8, kev_count=?9, summary=?10,
                     status=?11, applicable_count=?12, vuln_ids=?13, confirmed_count=0,
                     conflicting_count=0, unversioned_count=0, coverage=NULL,
                     scanned_at={NOW} WHERE id=?1"
                ),
                params![
                    id,
                    purl,
                    cve_ids_json,
                    osv_ids_json,
                    fixed_version,
                    max_severity.as_str(),
                    max_cvss,
                    max_epss,
                    kev_count,
                    summary,
                    status.as_str(),
                    applicable_count,
                    reviewed_json,
                ],
            )?;
            id.clone()
        }
        None => {
            let id = GroupId::new();
            conn.execute(
                &format!(
                    "INSERT INTO cve_groups
                     (id, source_name, version, purl, cve_ids, osv_ids, fixed_version,
                      max_severity, max_cvss, max_epss, kev_count, summary, status,
                      applicable_count, vuln_ids, scanned_at)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,{NOW})"
                ),
                params![
                    id,
                    source_name,
                    version,
                    purl,
                    cve_ids_json,
                    osv_ids_json,
                    fixed_version,
                    max_severity.as_str(),
                    max_cvss,
                    max_epss,
                    kev_count,
                    summary,
                    status.as_str(),
                    applicable_count,
                    reviewed_json,
                ],
            )?;
            id
        }
    };

    let group = get_group(conn, &id)?;
    Ok(CveScanResult {
        source_name: source_name.to_string(),
        version: version.to_string(),
        purl: purl.to_string(),
        group,
        scan_id: id,
        coverage: None,
    })
}

// Identity-matcher scan. The status derives from the per-vulnerability
// verdicts, keyed by canonical id, so a cutover from DEBIAN-CVE-X to
// CVE-X keeps the verdict.
fn scan_locked_v2(
    conn: &Connection,
    source_name: &str,
    version: &str,
    purl: &str,
) -> Result<CveScanResult, Error> {
    let existing: Option<(GroupId,)> = conn
        .query_row(
            "SELECT id FROM cve_groups WHERE source_name = ?1 AND version = ?2",
            params![source_name, version],
            |r| Ok((r.get(0)?,)),
        )
        .optional()?;
    let set = matches_v2(conn, source_name, version)?;
    let blocking: Vec<_> = set.matches.iter().filter(|m| m.blocks()).collect();
    let count = |t: Tier| set.matches.iter().filter(|m| m.tier == t).count() as u32;
    let unversioned_count = count(Tier::Unversioned);

    let vuln_ids: BTreeSet<String> = blocking.iter().map(|m| m.vuln_id.clone()).collect();
    let cve_ids: BTreeSet<String> = blocking.iter().flat_map(|m| m.cve_ids.clone()).collect();
    let summaries: BTreeSet<String> = blocking.iter().filter_map(|m| m.summary.clone()).collect();
    let max_cvss = blocking.iter().map(|m| m.cvss).fold(0.0_f32, f32::max);
    let fixed_version = blocking
        .iter()
        .filter(|m| m.tier == Tier::Confirmed)
        .filter_map(|m| m.fixed.as_deref())
        .max_by(|a, b| compare(a, b))
        .map(String::from);
    let kev_count = blocking.iter().filter(|m| m.kev).count() as u32;
    let max_epss = max_epss_for(conn, &cve_ids)?;

    let scanner_status =
        if blocking.is_empty() { CveStatus::Clean } else { CveStatus::NeedsReview };
    let current = match &existing {
        Some((id, ..)) => current_verdicts(conn, id)?,
        None => BTreeMap::new(),
    };
    let status = derive_status(scanner_status, &vuln_ids, &current);

    let vuln_ids_json = json_array(&vuln_ids)?;
    let cve_ids_json = json_array(&cve_ids)?;
    let summary = summaries.into_iter().collect::<Vec<_>>().join("; ");
    let row = params![
        source_name,
        version,
        purl,
        cve_ids_json,
        vuln_ids_json,
        fixed_version,
        Severity::from_score(max_cvss).as_str(),
        max_cvss,
        max_epss,
        kev_count,
        summary,
        status.as_str(),
        vuln_ids.len() as u32,
        count(Tier::Confirmed),
        count(Tier::Conflicting),
        unversioned_count,
        set.coverage.as_str(),
    ];
    let id = match &existing {
        Some((id, ..)) => {
            conn.execute(
                &format!(
                    "UPDATE cve_groups SET purl=?3, cve_ids=?4, osv_ids=?5, vuln_ids=?5,
                     fixed_version=?6, max_severity=?7, max_cvss=?8, max_epss=?9,
                     kev_count=?10, summary=?11, status=?12, applicable_count=?13,
                     confirmed_count=?14, conflicting_count=?15, unversioned_count=?16,
                     coverage=?17, scanned_at={NOW}
                     WHERE source_name=?1 AND version=?2"
                ),
                row,
            )?;
            id.clone()
        }
        None => {
            let id = GroupId::new();
            conn.execute(
                &format!(
                    "INSERT INTO cve_groups
                     (id, source_name, version, purl, cve_ids, osv_ids, vuln_ids, fixed_version,
                      max_severity, max_cvss, max_epss, kev_count, summary, status,
                      applicable_count, confirmed_count, conflicting_count, unversioned_count,
                      coverage, scanned_at)
                     VALUES (?18,?1,?2,?3,?4,?5,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,
                             {NOW})"
                ),
                params![
                    source_name,
                    version,
                    purl,
                    cve_ids_json,
                    vuln_ids_json,
                    fixed_version,
                    Severity::from_score(max_cvss).as_str(),
                    max_cvss,
                    max_epss,
                    kev_count,
                    summary,
                    status.as_str(),
                    vuln_ids.len() as u32,
                    count(Tier::Confirmed),
                    count(Tier::Conflicting),
                    unversioned_count,
                    set.coverage.as_str(),
                    id,
                ],
            )?;
            id
        }
    };

    let group = if status == CveStatus::Clean { None } else { get_group(conn, &id)? };
    Ok(CveScanResult {
        source_name: source_name.to_string(),
        version: version.to_string(),
        purl: purl.to_string(),
        group,
        scan_id: id,
        coverage: Some(set.coverage),
    })
}

fn upsert_clean(
    conn: &Connection,
    existing: Option<&GroupId>,
    source_name: &str,
    version: &str,
    purl: &str,
    status: CveStatus,
) -> Result<GroupId, Error> {
    match existing {
        Some(id) => {
            conn.execute(
                &format!(
                    "UPDATE cve_groups SET purl=?2, cve_ids='[]', osv_ids='[]',
                     fixed_version=NULL, max_severity=?3, max_cvss=0, max_epss=0, kev_count=0,
                     summary='', status=?4, applicable_count=0, vuln_ids=NULL, confirmed_count=0,
                     conflicting_count=0, unversioned_count=0, coverage=NULL,
                     scanned_at={NOW} WHERE id=?1"
                ),
                params![id, purl, Severity::Unknown.as_str(), status.as_str()],
            )?;
            Ok(id.clone())
        }
        None => {
            let id = GroupId::new();
            conn.execute(
                &format!(
                    "INSERT INTO cve_groups
                     (id, source_name, version, purl, cve_ids, osv_ids, fixed_version,
                      max_severity, max_cvss, max_epss, kev_count, summary, status,
                      applicable_count, scanned_at)
                     VALUES (?1,?2,?3,?4,'[]','[]',NULL,?5,0,0,0,'','Clean',0,{NOW})"
                ),
                params![id, source_name, version, purl, Severity::Unknown.as_str()],
            )?;
            Ok(id)
        }
    }
}

/// The gate predicate for closure promotion (not yet called by the
/// dispatcher or designer; see docs/components/autobuilder-cve.md).
/// `Ok(())` means promotable; `Err` carries the block reason.
pub fn promotion_gate(
    conn: &Connection,
    source_name: &str,
    version: &str,
) -> Result<(), PromotionBlocked> {
    let row: Option<(GroupId, String, String, String, Option<String>)> = conn
        .query_row(
            "SELECT id, status, cve_ids, max_severity, fixed_version FROM cve_groups
             WHERE source_name = ?1 AND version = ?2",
            params![source_name, version],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(unreadable)?;

    let (id, status_str, cve_ids_json, severity_str, _fixed) = match row {
        Some(v) => v,
        None => return Err(PromotionBlocked::NoScan),
    };

    let unreadable_any = |e: Error| PromotionBlocked::JournalUnreadable { message: e.to_string() };
    if matcher_v2(conn).map_err(unreadable_any)? {
        let coverage = coverage_for(conn, source_name).map_err(unreadable_any)?;
        if !matches!(coverage, Coverage::Mapped | Coverage::Untracked) {
            return Err(PromotionBlocked::NoIdentity { group_id: id, coverage });
        }
    }

    let status = CveStatus::parse(&status_str).unwrap_or(CveStatus::NeedsReview);
    if status.passes_gate() {
        return Ok(());
    }

    match status {
        CveStatus::Rejected => {
            let rationale = latest_rationale(conn, &id).map_err(unreadable_any)?.unwrap_or_default();
            Err(PromotionBlocked::Rejected { group_id: id, rationale })
        }
        _ => {
            let cve_count = parse_json_array(&cve_ids_json).map(|v| v.len()).unwrap_or(0);
            Err(PromotionBlocked::NeedsReview {
                group_id: id,
                cve_count,
                max_severity: Severity::parse(&severity_str),
            })
        }
    }
}

fn unreadable(e: rusqlite::Error) -> PromotionBlocked {
    PromotionBlocked::JournalUnreadable {
        message: e.to_string(),
    }
}

/// Each rejected vulnerability with its rationale, `<id>: <rationale>`.
fn latest_rationale(conn: &Connection, id: &GroupId) -> Result<Option<String>, Error> {
    let Some(group) = get_group(conn, id)? else { return Ok(None) };
    let blocking = group.blocking_ids();
    let lines: Vec<String> = group
        .current_verdicts()
        .into_iter()
        .filter(|(v, r)| r.status == VerdictStatus::Rejected && blocking.contains(*v))
        .map(|(v, r)| format!("{v}: {}", r.rationale))
        .collect();
    Ok((!lines.is_empty()).then(|| lines.join("; ")))
}

/// A group's status from its blocking vulnerabilities and their current
/// verdicts: any Rejected is Rejected, any undecided NeedsReview, else
/// AcceptedRisk when one is accepted, else Waived. A scanner status other
/// than NeedsReview (nothing blocks) stands as it is.
fn derive_status(
    scanner: CveStatus,
    blocking: &BTreeSet<String>,
    current: &BTreeMap<String, VerdictStatus>,
) -> CveStatus {
    if scanner != CveStatus::NeedsReview || blocking.is_empty() {
        return scanner;
    }
    let of = |id: &String| current.get(id).copied();
    if blocking.iter().any(|id| of(id) == Some(VerdictStatus::Rejected)) {
        CveStatus::Rejected
    } else if blocking.iter().any(|id| of(id).is_none()) {
        CveStatus::NeedsReview
    } else if blocking.iter().any(|id| of(id) == Some(VerdictStatus::AcceptedRisk)) {
        CveStatus::AcceptedRisk
    } else {
        CveStatus::Waived
    }
}

/// Each vulnerability's current verdict in a group; a `Revoked` row
/// clears the one before it.
fn current_verdicts(conn: &Connection, id: &GroupId) -> Result<BTreeMap<String, VerdictStatus>, Error> {
    let mut out = BTreeMap::new();
    for v in load_vuln_verdicts(conn, id)? {
        if v.status == VerdictStatus::Revoked {
            out.remove(&v.vuln_id);
        } else {
            out.insert(v.vuln_id, v.status);
        }
    }
    Ok(out)
}

/// Record a reviewer's verdict on one vulnerability of a group and derive
/// the group's gate status again. `status` must be a decision
/// (`AcceptedRisk`, `Waived`, `Rejected`), `rationale` non-empty, and
/// `vuln_id` one of the group's blocking ids.
pub fn decide(
    conn: &Connection,
    group_id: &GroupId,
    vuln_id: &str,
    status: CveStatus,
    rationale: &str,
    decided_by: &str,
) -> Result<CveGroup, Error> {
    let verdict = VerdictStatus::of_decision(status).ok_or_else(|| Error::InvalidDecision {
        id: group_id.to_string(),
        status: status.as_str().to_string(),
    })?;
    if rationale.trim().is_empty() {
        return Err(Error::RationaleRequired { id: group_id.to_string() });
    }
    write_txn(conn, || write_verdict(conn, group_id, vuln_id, verdict, rationale, decided_by))
}

/// Undo the verdict on one vulnerability of a group: it needs review
/// again. Any verdict can be undone, `Rejected` included.
pub fn revoke_verdict(conn: &Connection, group_id: &GroupId, vuln_id: &str, revoked_by: &str) -> Result<CveGroup, Error> {
    write_txn(conn, || {
        if !current_verdicts(conn, group_id)?.contains_key(vuln_id) {
            if get_group(conn, group_id)?.is_none() {
                return Err(Error::GroupNotFound { id: group_id.to_string() });
            }
            return Err(Error::NoVerdict { id: group_id.to_string(), vuln_id: vuln_id.to_string() });
        }
        write_verdict(conn, group_id, vuln_id, VerdictStatus::Revoked, "", revoked_by)
    })
}

fn write_verdict(
    conn: &Connection,
    group_id: &GroupId,
    vuln_id: &str,
    verdict: VerdictStatus,
    rationale: &str,
    by: &str,
) -> Result<CveGroup, Error> {
    let group = get_group(conn, group_id)?.ok_or_else(|| Error::GroupNotFound { id: group_id.to_string() })?;
    if matches!(group.status, CveStatus::Clean | CveStatus::FixedOnBranch) {
        return Err(Error::NothingToDecide { id: group_id.to_string() });
    }
    let blocking = group.blocking_ids();
    if !blocking.contains(vuln_id) {
        return Err(Error::NotInGroup { id: group_id.to_string(), vuln_id: vuln_id.to_string() });
    }
    conn.execute(
        &format!(
            "INSERT INTO cve_vuln_verdicts (id, group_id, vuln_id, status, rationale, decided_by, decided_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, {NOW})"
        ),
        params![Ulid::new().to_string(), group_id, vuln_id, verdict.as_str(), rationale, by],
    )?;
    let status = derive_status(CveStatus::NeedsReview, &blocking, &current_verdicts(conn, group_id)?);
    conn.execute("UPDATE cve_groups SET status = ?2 WHERE id = ?1", params![group_id, status.as_str()])?;
    get_group(conn, group_id)?.ok_or_else(|| Error::GroupNotFound { id: group_id.to_string() })
}

/// The line-projection Lua snippet for `source_name`, or `None` for the
/// default major.minor. Read on every scan, so it stays a single indexed
/// primary-key lookup.
pub fn line_spec_for(conn: &Connection, source_name: &str) -> Result<Option<String>, Error> {
    Ok(conn
        .query_row(
            "SELECT line_src FROM cve_line_specs WHERE source_name = ?1",
            params![source_name],
            |r| r.get(0),
        )
        .optional()?)
}

/// Set (replace) the line projection for a source. The snippet is validated
/// as Lua before it is stored -- an invalid snippet is rejected, never
/// persisted, so a scan never trips over unparseable curation.
pub fn set_line_spec(
    conn: &Connection,
    source_name: &str,
    line_src: &str,
    set_by: &str,
) -> Result<(), Error> {
    validate_line(line_src).map_err(|message| Error::InvalidLineSpec {
        source_name: source_name.to_string(),
        message,
    })?;
    conn.execute(
        &format!(
            "INSERT INTO cve_line_specs (source_name, line_src, set_by, set_at)
             VALUES (?1, ?2, ?3, {NOW})
             ON CONFLICT(source_name) DO UPDATE SET line_src=?2, set_by=?3, set_at={NOW}"
        ),
        params![source_name, line_src, set_by],
    )?;
    Ok(())
}

/// Remove a source's line projection, reverting it to the default. Returns
/// whether a row was removed.
pub fn clear_line_spec(conn: &Connection, source_name: &str) -> Result<bool, Error> {
    let n = conn.execute(
        "DELETE FROM cve_line_specs WHERE source_name = ?1",
        params![source_name],
    )?;
    Ok(n > 0)
}

/// Every configured line projection, source-name order.
pub fn list_line_specs(conn: &Connection) -> Result<Vec<LineSpec>, Error> {
    let mut stmt = conn.prepare(
        "SELECT source_name, line_src, set_by, set_at FROM cve_line_specs
         ORDER BY source_name ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(LineSpec {
            source_name: r.get(0)?,
            line_src: r.get(1)?,
            set_by: r.get(2)?,
            set_at: r.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// The effective line snippet for a source: its configured projection or
/// [`DEFAULT_LINE`]. The one resolver the scan path uses.
fn resolve_line(conn: &Connection, source_name: &str) -> Result<String, Error> {
    Ok(line_spec_for(conn, source_name)?.unwrap_or_else(|| DEFAULT_LINE.to_string()))
}

/// The extra OSV pkg_names a source's CVEs may appear under (distro
/// aliases), alias order.
pub fn aliases_for(conn: &Connection, source_name: &str) -> Result<Vec<String>, Error> {
    let mut stmt =
        conn.prepare("SELECT alias FROM cve_pkg_aliases WHERE source_name = ?1 ORDER BY alias ASC")?;
    let rows = stmt.query_map(params![source_name], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Every pkg_name a scan of `source_name` should match: the source itself
/// plus its curated aliases. Threaded into the match query so a CVE filed
/// under a distro alias (openssl3, libcurl) is not missed.
fn pkg_names_for(conn: &Connection, source_name: &str) -> Result<Vec<String>, Error> {
    let mut names = vec![source_name.to_string()];
    names.extend(aliases_for(conn, source_name)?);
    Ok(names)
}

/// Add (or refresh) an OSV pkg_name alias for a source. The alias must be
/// non-empty and distinct from the source name.
pub fn add_alias(
    conn: &Connection,
    source_name: &str,
    alias: &str,
    set_by: &str,
) -> Result<(), Error> {
    let alias = alias.trim();
    if alias.is_empty() {
        return Err(Error::InvalidAlias {
            source_name: source_name.to_string(),
            message: "alias is empty".into(),
        });
    }
    if alias == source_name {
        return Err(Error::InvalidAlias {
            source_name: source_name.to_string(),
            message: "alias equals the source name".into(),
        });
    }
    conn.execute(
        &format!(
            "INSERT INTO cve_pkg_aliases (source_name, alias, set_by, set_at)
             VALUES (?1, ?2, ?3, {NOW})
             ON CONFLICT(source_name, alias) DO UPDATE SET set_by=?3, set_at={NOW}"
        ),
        params![source_name, alias, set_by],
    )?;
    Ok(())
}

/// Remove one alias from a source. Returns whether a row was removed.
pub fn remove_alias(conn: &Connection, source_name: &str, alias: &str) -> Result<bool, Error> {
    let n = conn.execute(
        "DELETE FROM cve_pkg_aliases WHERE source_name = ?1 AND alias = ?2",
        params![source_name, alias],
    )?;
    Ok(n > 0)
}

/// Every configured alias, (source_name, alias) order.
pub fn list_aliases(conn: &Connection) -> Result<Vec<PkgAlias>, Error> {
    let mut stmt = conn.prepare(
        "SELECT source_name, alias, set_by, set_at FROM cve_pkg_aliases
         ORDER BY source_name ASC, alias ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(PkgAlias {
            source_name: r.get(0)?,
            alias: r.get(1)?,
            set_by: r.get(2)?,
            set_at: r.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Load one group, including its full verdict history (oldest first).
pub fn get_group(conn: &Connection, id: &GroupId) -> Result<Option<CveGroup>, Error> {
    let row = conn
        .query_row(
            &format!("SELECT {GROUP_COLS} FROM cve_groups WHERE id = ?1"),
            params![id],
            map_group_row,
        )
        .optional()?;
    let mut group = match row {
        Some(g) => g,
        None => return Ok(None),
    };
    group.verdicts = load_verdicts(conn, id)?;
    group.vuln_verdicts = load_vuln_verdicts(conn, id)?;
    group.recommendations = recommendations_for(conn, id)?;
    Ok(Some(group))
}

/// The group of one `(source_name, version)`, with its verdict history.
pub fn group_for(conn: &Connection, source_name: &str, version: &str) -> Result<Option<CveGroup>, Error> {
    let id: Option<GroupId> = conn
        .query_row(
            "SELECT id FROM cve_groups WHERE source_name = ?1 AND version = ?2",
            params![source_name, version],
            |r| r.get(0),
        )
        .optional()?;
    match id {
        Some(id) => get_group(conn, &id),
        None => Ok(None),
    }
}

const GROUP_COLS: &str = "id, source_name, version, purl, cve_ids, osv_ids, fixed_version,
    max_severity, max_cvss, max_epss, kev_count, summary, status, scanned_at, applicable_count,
    vuln_ids, confirmed_count, conflicting_count, unversioned_count, coverage";

/// SQL conditions with numbered parameters, built up clause by clause.
#[derive(Default)]
struct Where {
    clauses: Vec<String>,
    args: Vec<rusqlite::types::Value>,
}

impl Where {
    /// Add `clause`, its `?`s numbered in order from `args`.
    fn push(&mut self, clause: &str, args: impl IntoIterator<Item = rusqlite::types::Value>) {
        let mut out = String::new();
        let mut args = args.into_iter();
        for (i, part) in clause.split('?').enumerate() {
            if i > 0 {
                self.args.push(args.next().expect("an argument per placeholder"));
                out.push_str(&format!("?{}", self.args.len()));
            }
            out.push_str(part);
        }
        self.clauses.push(out);
    }

    fn sql(&self) -> String {
        if self.clauses.is_empty() { String::new() } else { format!(" WHERE {}", self.clauses.join(" AND ")) }
    }
}

fn text(s: &str) -> rusqlite::types::Value {
    rusqlite::types::Value::Text(s.to_string())
}

/// List groups matching `filter`, newest scan first, one page.
pub fn list_groups(conn: &Connection, filter: &GroupFilter<'_>, page: Page<'_>) -> Result<Vec<CveGroup>, Error> {
    let mut w = Where::default();
    if let Some(s) = filter.status {
        w.push("status = ?", [text(s.as_str())]);
    }
    if let Some(n) = filter.source_name {
        w.push("source_name = ?", [text(n)]);
    }
    if let Some(v) = filter.version {
        w.push("version = ?", [text(v)]);
    }
    if let Some(min) = filter.min_severity {
        let at_least: Vec<_> = [Severity::Unknown, Severity::Low, Severity::Medium, Severity::High, Severity::Critical]
            .into_iter()
            .filter(|s| *s >= min)
            .map(|s| text(s.as_str()))
            .collect();
        let marks = vec!["?"; at_least.len()].join(", ");
        w.push(&format!("max_severity IN ({marks})"), at_least);
    }
    if filter.applicable {
        w.push("applicable_count > 0", []);
    }
    if filter.kev {
        w.push("kev_count > 0", []);
    }
    if let Some(t) = filter.tier {
        w.push(
            match t {
                Tier::Confirmed => "confirmed_count > 0",
                Tier::Conflicting => "conflicting_count > 0",
                Tier::Unversioned => "unversioned_count > 0",
                Tier::NotAffected => "0",
            },
            [],
        );
    }
    if let Some(c) = filter.coverage {
        w.push("coverage = ?", [text(c.as_str())]);
    }
    if let Some(after) = page.after {
        let at: String = conn
            .query_row("SELECT scanned_at FROM cve_groups WHERE id = ?1", [after], |r| r.get(0))
            .optional()?
            .ok_or_else(|| Error::GroupNotFound { id: after.to_string() })?;
        w.push("(scanned_at, id) < (?, ?)", [text(&at), text(after)]);
    }
    w.args.push(rusqlite::types::Value::Integer(i64::try_from(page.limit).unwrap_or(i64::MAX)));
    let sql = format!(
        "SELECT {GROUP_COLS} FROM cve_groups{} ORDER BY scanned_at DESC, id DESC LIMIT ?{}",
        w.sql(),
        w.args.len()
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut groups = stmt.query_map(params_from_iter(w.args.iter()), map_group_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    for g in &mut groups {
        g.verdicts = load_verdicts(conn, &g.id)?;
        g.vuln_verdicts = load_vuln_verdicts(conn, &g.id)?;
        g.recommendations = recommendations_for(conn, &g.id)?;
    }
    Ok(groups)
}

fn map_group_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CveGroup> {
    let cve_ids_json: String = r.get(4)?;
    let osv_ids_json: String = r.get(5)?;
    let severity_str: String = r.get(7)?;
    let status_str: String = r.get(12)?;
    Ok(CveGroup {
        id: r.get(0)?,
        source_name: r.get(1)?,
        version: r.get(2)?,
        purl: r.get(3)?,
        cve_ids: serde_json::from_str(&cve_ids_json).unwrap_or_default(),
        osv_ids: serde_json::from_str(&osv_ids_json).unwrap_or_default(),
        fixed_version: r.get(6)?,
        max_severity: Severity::parse(&severity_str),
        max_cvss: r.get::<_, f64>(8)? as f32,
        max_epss: r.get::<_, f64>(9)? as f32,
        kev_count: r.get::<_, i64>(10)? as u32,
        summary: r.get(11)?,
        status: CveStatus::parse(&status_str).unwrap_or(CveStatus::NeedsReview),
        scanned_at: r.get(13)?,
        applicable_count: r.get::<_, i64>(14)? as u32,
        vuln_ids: r
            .get::<_, Option<String>>(15)?
            .and_then(|j| serde_json::from_str(&j).ok())
            .unwrap_or_default(),
        confirmed_count: r.get::<_, i64>(16)? as u32,
        conflicting_count: r.get::<_, i64>(17)? as u32,
        unversioned_count: r.get::<_, i64>(18)? as u32,
        coverage: r.get::<_, Option<String>>(19)?.as_deref().and_then(Coverage::parse),
        verdicts: Vec::new(),
        vuln_verdicts: Vec::new(),
        recommendations: Vec::new(),
    })
}

fn parse_refs(json: Option<&str>) -> Vec<CveRef> {
    json.and_then(|s| serde_json::from_str::<Vec<CveRef>>(s).ok())
        .unwrap_or_default()
}

fn epss_for(conn: &Connection, cve_ids: &[String]) -> Result<(Option<f32>, Option<f32>), Error> {
    let mut best: Option<(f32, f32)> = None;
    for id in cve_ids {
        let row: Option<(f64, f64)> = conn
            .query_row(
                "SELECT epss_score, epss_percentile FROM cve_epss WHERE cve_id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((score, pct)) = row {
            if best.map(|(b, _)| score as f32 > b).unwrap_or(true) {
                best = Some((score as f32, pct as f32));
            }
        }
    }
    Ok(match best {
        Some((s, p)) => (Some(s), Some(p)),
        None => (None, None),
    })
}

fn any_kev(conn: &Connection, cve_ids: &[String]) -> Result<bool, Error> {
    for id in cve_ids {
        let hit: Option<i64> = conn
            .query_row("SELECT 1 FROM cve_kev WHERE cve_id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()?;
        if hit.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Per-CVE detail for a group, re-joined from the OSV index. Returns an
/// empty vec for an unknown group or one whose records have since left
/// the index.
pub fn group_cve_details(conn: &Connection, id: &GroupId) -> Result<Vec<CveDetail>, Error> {
    let group = match get_group(conn, id)? {
        Some(g) => g,
        None => return Ok(Vec::new()),
    };
    if group.coverage.is_some() {
        return group_cve_details_v2(conn, &group);
    }
    let line_src = resolve_line(conn, &group.source_name)?;
    // The record for a group's osv_id may be filed under an alias pkg_name,
    // so match the source and its aliases -- same set scan() matched on.
    let pkg_names = pkg_names_for(conn, &group.source_name)?;
    let name_ph = (2..2 + pkg_names.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ");
    let detail_sql = format!(
        "SELECT cve_aliases, severity, cvss_score, introduced, fixed, summary, \"references\", ecosystem
         FROM osv_vuln WHERE osv_id = ?1 AND pkg_name IN ({name_ph})"
    );
    let mut out = Vec::new();
    for osv_id in &group.osv_ids {
        // A record often carries several ranges for this package (one per
        // distro release / upstream branch), each with its own fixed
        // version. Show the fix RELEVANT to our version -- the range our
        // version actually falls in, the same range_matches predicate `scan`
        // matched on -- not an arbitrary earlier-branch fix. (OpenSSL
        // backports a CVE to 3.0.x, 3.5.x and 3.6.x; on 3.6.2 the
        // actionable fix is 3.6.3, not 3.0.20.)
        let mut stmt = conn.prepare(&detail_sql)?;
        type DetailRow = (
            Option<String>, Option<String>, Option<f64>, Option<String>,
            Option<String>, Option<String>, Option<String>, String,
        );
        let params: Vec<&dyn rusqlite::ToSql> = std::iter::once(osv_id as &dyn rusqlite::ToSql)
            .chain(pkg_names.iter().map(|n| n as &dyn rusqlite::ToSql))
            .collect();
        let rows: Vec<DetailRow> = stmt
            .query_map(params.as_slice(), |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let chosen = rows
            .iter()
            .find(|row| range_matches(&group.version, row.3.as_deref(), row.4.as_deref()))
            .or_else(|| rows.first());
        let Some((aliases, severity, cvss, _introduced, fixed, summary, refs_json, source)) = chosen
        else {
            continue;
        };
        let (cvss, fixed, summary, source) = (*cvss, fixed.clone(), summary.clone(), source.clone());
        // Tier from the record's full range set, not just the chosen row --
        // the same branch-aware view `scan` uses.
        let record_ranges: Vec<(Option<String>, Option<String>)> =
            rows.iter().map(|r| (r.3.clone(), r.4.clone())).collect();
        let (applicability, branch_fix) =
            applicability(&group.version, &record_ranges, &line_src);
        let cve_aliases = aliases.as_deref().map(parse_csv).unwrap_or_default();
        let (epss_score, epss_percentile) = epss_for(conn, &cve_aliases)?;
        let kev = any_kev(conn, &cve_aliases)?;
        out.push(CveDetail {
            osv_id: osv_id.clone(),
            source,
            cve_aliases,
            cvss_vector: severity.clone(),
            cvss_score: cvss.map(|c| c as f32),
            epss_score,
            epss_percentile,
            kev,
            fixed_version: fixed,
            applicability: Some(applicability),
            tier: None,
            cvss_source: None,
            statements: Vec::new(),
            branch_fix,
            summary: summary.unwrap_or_default(),
            refs: parse_refs(refs_json.as_deref()),
        });
    }
    Ok(out)
}

/// Every non-NotAffected match, re-derived from the index: blocking ones
/// first, then the informational Unversioned tail.
fn group_cve_details_v2(conn: &Connection, group: &CveGroup) -> Result<Vec<CveDetail>, Error> {
    let mut set = matches_v2(conn, &group.source_name, &group.version)?.matches;
    set.sort_by_key(|m| (!m.blocks(), m.tier, m.vuln_id.clone()));
    let mut out = Vec::new();
    for m in set {
        let (cvss_vector, cvss_source, refs): (Option<String>, Option<String>, Option<String>) =
            conn.query_row(
                "SELECT cvss_vector, cvss_source, \"references\" FROM vuln WHERE vuln_id = ?1",
                params![m.vuln_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
        let (epss_score, epss_percentile) = epss_for(conn, &m.cve_ids)?;
        let source =
            m.statements.iter().map(|s| s.source.as_str()).collect::<Vec<_>>().join(", ");
        out.push(CveDetail {
            osv_id: m.vuln_id,
            source,
            cve_aliases: m.cve_ids,
            cvss_vector,
            cvss_score: (m.cvss > 0.0).then_some(m.cvss),
            epss_score,
            epss_percentile,
            kev: m.kev,
            fixed_version: m.fixed,
            applicability: None,
            tier: Some(m.tier),
            cvss_source,
            statements: m.statements,
            branch_fix: None,
            summary: m.summary.unwrap_or_default(),
            refs: parse_refs(refs.as_deref()),
        });
    }
    Ok(out)
}

/// List exposures matching `filter`, newest detection first, one page.
pub fn list_exposures(conn: &Connection, filter: &ExposureFilter<'_>, page: Page<'_>) -> Result<Vec<Exposure>, Error> {
    let mut w = Where::default();
    if let Some(n) = filter.source_name {
        w.push("source_name = ?", [text(n)]);
    }
    if let Some(t) = filter.tier {
        w.push("tier = ?", [text(t.as_str())]);
    }
    if filter.kev {
        w.push("kev = 1", []);
    }
    if filter.unstamped {
        w.push("rebuild_proposed_at IS NULL", []);
    }
    if let Some(after) = page.after {
        let at: String = conn
            .query_row("SELECT detected_at FROM cve_exposures WHERE id = ?1", [after], |r| r.get(0))
            .optional()?
            .ok_or_else(|| Error::ExposureNotFound { id: after.to_string() })?;
        w.push("(detected_at, id) < (?, ?)", [text(&at), text(after)]);
    }
    w.args.push(rusqlite::types::Value::Integer(i64::try_from(page.limit).unwrap_or(i64::MAX)));
    let sql = format!(
        "SELECT id, source_name, version, purl, osv_id, cve_aliases, severity, cvss_vector,
                cvss_score, epss_score, epss_percentile, kev, fixed_version, \"references\",
                detected_at, rebuild_proposed_at, \"release\", vuln_id, tier
         FROM cve_exposures{} ORDER BY detected_at DESC, id DESC LIMIT ?{}",
        w.sql(),
        w.args.len()
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(w.args.iter()), |r| {
        let aliases: String = r.get(5)?;
        let severity_str: String = r.get(6)?;
        let refs_json: Option<String> = r.get(13)?;
        let kev: i64 = r.get(11)?;
        Ok(Exposure {
            id: r.get(0)?,
            source_name: r.get(1)?,
            version: r.get(2)?,
            release: r.get::<_, Option<i64>>(16)?.map(|n| n as u32),
            purl: r.get(3)?,
            osv_id: r.get(4)?,
            vuln_id: r.get(17)?,
            tier: r.get::<_, Option<String>>(18)?.as_deref().and_then(Tier::parse),
            cve_aliases: parse_csv(&aliases),
            severity: Severity::parse(&severity_str),
            cvss_vector: r.get(7)?,
            cvss_score: r.get::<_, Option<f64>>(8)?.map(|c| c as f32),
            epss_score: r.get::<_, Option<f64>>(9)?.map(|c| c as f32),
            epss_percentile: r.get::<_, Option<f64>>(10)?.map(|c| c as f32),
            kev: kev != 0,
            fixed_version: r.get(12)?,
            refs: parse_refs(refs_json.as_deref()),
            detected_at: r.get(14)?,
            rebuild_proposed_at: r.get(15)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// The current verdict on each vulnerability the group shares with another
/// version of its package, newest version first: what was decided about
/// the same CVEs before.
pub fn prior_rulings(conn: &Connection, id: &GroupId) -> Result<Vec<PriorRuling>, Error> {
    let Some(group) = get_group(conn, id)? else {
        return Err(Error::GroupNotFound { id: id.to_string() });
    };
    let ids = group.blocking_ids();
    let mut stmt = conn.prepare(
        "SELECT id FROM cve_groups WHERE source_name = ?1 AND id <> ?2
           AND EXISTS (SELECT 1 FROM cve_vuln_verdicts v WHERE v.group_id = cve_groups.id)",
    )?;
    let others: Vec<GroupId> = stmt
        .query_map(params![group.source_name, id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = Vec::new();
    for oid in others {
        let Some(other) = get_group(conn, &oid)? else { continue };
        for (vuln_id, verdict) in other.current_verdicts() {
            if ids.contains(vuln_id) {
                out.push(PriorRuling {
                    group_id: oid.clone(),
                    version: other.version.clone(),
                    vuln_id: vuln_id.to_string(),
                    verdict: verdict.clone(),
                });
            }
        }
    }
    out.sort_by(|a, b| compare(&b.version, &a.version).then_with(|| a.vuln_id.cmp(&b.vuln_id)));
    Ok(out)
}

fn load_vuln_verdicts(conn: &Connection, id: &GroupId) -> Result<Vec<VulnVerdict>, Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT vuln_id, status, rationale, decided_by, decided_at FROM cve_vuln_verdicts
         WHERE group_id = ?1 ORDER BY rowid ASC",
    )?;
    let rows = stmt.query_map(params![id], |r| {
        let status: String = r.get(1)?;
        Ok(VulnVerdict {
            vuln_id: r.get(0)?,
            // An unknown stored status reads as undone: the vulnerability blocks.
            status: VerdictStatus::parse(&status).unwrap_or(VerdictStatus::Revoked),
            rationale: r.get(2)?,
            decided_by: r.get(3)?,
            decided_at: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn load_verdicts(conn: &Connection, id: &GroupId) -> Result<Vec<CveVerdict>, Error> {
    let mut stmt = conn.prepare(
        "SELECT status, rationale, decided_by, decided_at FROM cve_verdicts
         WHERE group_id = ?1 ORDER BY rowid ASC",
    )?;
    let rows = stmt.query_map(params![id], |r| {
        let status_str: String = r.get(0)?;
        Ok(CveVerdict {
            status: CveStatus::parse(&status_str).unwrap_or(CveStatus::NeedsReview),
            rationale: r.get(1)?,
            decided_by: r.get(2)?,
            decided_at: r.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_status_follows_its_worst_vulnerability() {
        use VerdictStatus::*;
        let ids: BTreeSet<String> = ["a", "b"].map(String::from).into();
        let st = |v: &[(&str, VerdictStatus)]| {
            let cur = v.iter().map(|(k, s)| (k.to_string(), *s)).collect();
            derive_status(CveStatus::NeedsReview, &ids, &cur)
        };
        assert_eq!(st(&[]), CveStatus::NeedsReview);
        assert_eq!(st(&[("a", Waived)]), CveStatus::NeedsReview, "b is undecided");
        assert_eq!(st(&[("a", Rejected)]), CveStatus::Rejected, "a reject outranks an undecided one");
        assert_eq!(st(&[("a", Waived), ("b", Waived)]), CveStatus::Waived);
        assert_eq!(st(&[("a", Waived), ("b", AcceptedRisk)]), CveStatus::AcceptedRisk);
        assert_eq!(st(&[("a", Rejected), ("b", AcceptedRisk)]), CveStatus::Rejected);
        assert_eq!(st(&[("a", Waived), ("b", Waived), ("z", Rejected)]), CveStatus::Waived, "a verdict outside the set does not count");
        let none = BTreeMap::new();
        assert_eq!(derive_status(CveStatus::FixedOnBranch, &ids, &none), CveStatus::FixedOnBranch);
        assert_eq!(derive_status(CveStatus::Clean, &BTreeSet::new(), &none), CveStatus::Clean);
    }

    #[test]
    fn matches_is_sorted_by_osv_id() {
        let conn = open_in_memory().unwrap();
        for id in ["OSV-C", "OSV-A", "OSV-B"] {
            conn.execute(
                "INSERT INTO osv_vuln (osv_id, cve_aliases, pkg_name, ecosystem, introduced, fixed,
                 severity, cvss_score, summary, \"references\", refreshed_at)
                 VALUES (?1, '', 'bash', 'Debian', '5.0', '5.3', NULL, 5.0, '', '[]', 'now')",
                params![id],
            )
            .unwrap();
        }
        let ids: Vec<String> =
            matches(&conn, "bash", "5.1").unwrap().into_iter().map(|m| m.osv_id).collect();
        assert_eq!(ids, ["OSV-A", "OSV-B", "OSV-C"]);
    }

    #[test]
    fn migration_7_carries_language_ecosystem_aliases_only() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);",
        )
        .unwrap();
        for (ver, sql) in &MIGRATIONS[..6] {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version, applied_at) VALUES (?1, 'then')",
                params![ver],
            )
            .unwrap();
        }
        for (source, alias) in [
            ("rust-tracing-subscriber", "tracing-subscriber"),
            ("openssl", "openssl3"),
            ("python-jinja2", "jinja2"),
        ] {
            conn.execute(
                "INSERT INTO cve_pkg_aliases (source_name, alias, set_by, set_at)
                 VALUES (?1, ?2, 'sofar', 't0')",
                params![source, alias],
            )
            .unwrap();
        }
        for (pkg, eco) in [
            ("tracing-subscriber", "crates.io"),
            ("tracing-subscriber", "crates.io"),
            ("openssl3", "Debian"),
            ("jinja2", "PyPI"),
            ("jinja2", "Alpine"),
        ] {
            conn.execute(
                "INSERT INTO osv_vuln (osv_id, cve_aliases, pkg_name, ecosystem, refreshed_at)
                 VALUES ('X', '', ?1, ?2, 'now')",
                params![pkg, eco],
            )
            .unwrap();
        }
        apply_migrations(&conn).unwrap();

        let mut stmt = conn
            .prepare(
                "SELECT source_name, id_kind, id_key, state, set_by FROM cve_pkg_identity
                 ORDER BY source_name",
            )
            .unwrap();
        let rows: Vec<(String, String, String, String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let s = |a: &str| a.to_string();
        assert_eq!(
            rows,
            [
                (s("python-jinja2"), s("osv"), s("PyPI/jinja2"), s("confirmed"), s("sofar")),
                (
                    s("rust-tracing-subscriber"),
                    s("osv"),
                    s("crates.io/tracing-subscriber"),
                    s("confirmed"),
                    s("sofar")
                ),
            ]
        );
        let version: i64 = conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }
}
