//! Package identities, coverage, recommendations and the matcher switch
//! (docs/design/vulnerability-data.md).
//!
//! Identity rows tie a package to the names vulnerability records use for
//! it. [`propose_identity`] is the data path (derivation, agents) and can
//! never touch a row a curator decided; [`decide_identity`] is the curator
//! path.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::error::Error;
use crate::id::GroupId;
use crate::journal::{NOW, rescan_package, write_txn};
use crate::model::{Coverage, CveStatus, IdKind, IdentityState};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PkgIdentity {
    pub source_name: String,
    pub kind: IdKind,
    pub key: String,
    pub state: IdentityState,
    /// Why the row exists: the derivation rule and its facts, or the
    /// setter's note.
    pub basis: String,
    pub set_by: String,
    pub set_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recommendation {
    pub id: String,
    pub group_id: GroupId,
    pub status: CveStatus,
    pub rationale: String,
    pub recommended_by: String,
    pub recommended_at: String,
}

/// A curator's ruling on an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityDecision {
    Confirm,
    Reject,
}

/// Normalize an identity key the way every writer and every evidence
/// parser must, so the two sides meet. `None` when `raw` is not a key of
/// that kind.
///
/// - `cpe`: `vendor:product`, lower-case; a full CPE 2.3 formatted string
///   is accepted and reduced for parts `a` and `o` (NVD files the kernel
///   as `o:linux:linux_kernel`), never `h`.
/// - `cna`: `vendor/product`, case-folded, whitespace runs collapsed.
/// - `repo`: host and path, lower-case, without scheme, user, `www.`,
///   trailing `.git` or `/`; `git@host:path` is accepted.
/// - `osv`: `Ecosystem/name`, trimmed (ecosystem names are case
///   significant in OSV). PyPI names are folded per PEP 503 (lower-case,
///   runs of `-`, `_`, `.` to one `-`) and npm names lower-cased, so the
///   same package meets whichever source spelled it.
/// - `distro`: `vendor/package`, lower-case (`redhat/usbredir`).
///
/// A key that would not normalize to itself again is refused, so a stored
/// key never splits one identity into two rows (`www.www.`, an escaped `:`
/// inside a CPE part).
pub fn normalize_key(kind: IdKind, raw: &str) -> Option<String> {
    let key = normalize_once(kind, raw)?;
    (normalize_once(kind, &key).as_deref() == Some(key.as_str())).then_some(key)
}

fn normalize_once(kind: IdKind, raw: &str) -> Option<String> {
    let raw = raw.trim();
    match kind {
        IdKind::Cpe => {
            let lower = raw.to_ascii_lowercase();
            let (vendor, product) = match lower.strip_prefix("cpe:2.3:") {
                Some(rest) => {
                    let parts = cpe_fields(rest);
                    if !matches!(parts.first().map(String::as_str), Some("a" | "o")) {
                        return None;
                    }
                    (parts.get(1)?.clone(), parts.get(2)?.clone())
                }
                None => match cpe_fields(&lower).as_slice() {
                    [v, p] => (v.clone(), p.clone()),
                    _ => return None,
                },
            };
            let ok = |s: &str| !s.is_empty() && s != "*" && s != "-";
            // `:` and `\` stay escaped, so the key splits back into the same two parts.
            let esc = |s: &str| s.replace('\\', "\\\\").replace(':', "\\:");
            (ok(&vendor) && ok(&product)).then(|| format!("{}:{}", esc(&vendor), esc(&product)))
        }
        IdKind::Cna => {
            let (vendor, product) = raw.split_once('/')?;
            cna_key(vendor, product)
        }
        IdKind::Repo => {
            let mut s = raw.to_ascii_lowercase();
            if let Some(i) = s.find("://") {
                s = s[i + 3..].to_string();
            } else if let Some(rest) = s.strip_prefix("git@") {
                s = rest.replacen(':', "/", 1);
            }
            if let Some(i) = s.find('@').filter(|&i| s[..i].find('/').is_none()) {
                s = s[i + 1..].to_string();
            }
            let s = s.strip_prefix("www.").unwrap_or(&s);
            let s = s.trim_end_matches('/');
            let s = s.strip_suffix(".git").unwrap_or(s).trim_end_matches('/');
            let (host, path) = s.split_once('/')?;
            (!host.is_empty() && !path.is_empty()).then(|| s.to_string())
        }
        IdKind::Osv => {
            let (eco, name) = raw.split_once('/')?;
            let (eco, name) = (eco.trim(), name.trim());
            if eco.is_empty() || name.is_empty() {
                return None;
            }
            let name = match eco {
                "PyPI" => pep503(name),
                "npm" => name.to_lowercase(),
                _ => name.to_string(),
            };
            Some(format!("{eco}/{name}"))
        }
        IdKind::Distro => {
            let (vendor, name) = raw.split_once('/')?;
            let (vendor, name) = (vendor.trim(), name.trim());
            (!vendor.is_empty() && !name.is_empty() && !vendor.contains(' '))
                .then(|| format!("{vendor}/{name}").to_ascii_lowercase())
        }
    }
}

/// Split CPE 2.3 formatted-string fields on unescaped `:` and drop the
/// backslash escapes (`gtk\+` is product `gtk+`).
fn cpe_fields(s: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    out.last_mut().expect("non-empty").push(n);
                }
            }
            ':' => out.push(String::new()),
            c => out.last_mut().expect("non-empty").push(c),
        }
    }
    out
}

fn pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut sep = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            sep = true;
        } else {
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// The `cna` key for a CNA `affected[]` vendor and product.
pub fn cna_key(vendor: &str, product: &str) -> Option<String> {
    let fold = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let (vendor, product) = (fold(vendor), fold(product));
    let junk = |s: &str| s.is_empty() || s == "n/a" || s == "unknown";
    (!junk(&vendor) && !junk(&product)).then(|| format!("{vendor}/{product}"))
}

pub(crate) fn invalid(source_name: &str, message: impl Into<String>) -> Error {
    Error::InvalidIdentity { source_name: source_name.to_string(), message: message.into() }
}

pub(crate) fn checked_key(source_name: &str, kind: IdKind, key: &str) -> Result<String, Error> {
    normalize_key(kind, key)
        .ok_or_else(|| invalid(source_name, format!("{key:?} is not a {} key", kind.as_str())))
}

pub(crate) fn require_text(what: &'static str, text: &str) -> Result<(), Error> {
    if text.trim().is_empty() {
        return Err(Error::BasisRequired { what });
    }
    Ok(())
}

pub(crate) fn row_state(
    conn: &Connection,
    source_name: &str,
    kind: IdKind,
    key: &str,
) -> Result<Option<IdentityState>, Error> {
    let state: Option<String> = conn
        .query_row(
            "SELECT state FROM cve_pkg_identity
             WHERE source_name = ?1 AND id_kind = ?2 AND id_key = ?3",
            params![source_name, kind.as_str(), key],
            |r| r.get(0),
        )
        .optional()?;
    // A corrupt state reads as Rejected: it must neither match nor be overwritten.
    Ok(state.map(|s| IdentityState::parse(&s).unwrap_or(IdentityState::Rejected)))
}

/// Write a `derived` or `proposed` identity. Refused when the key is
/// `confirmed` or `rejected` for the package: only a curator undoes a
/// curator. A `proposed` over a `derived` row is refused too: it would drop
/// that row's matches. Otherwise the existing row's state and basis are
/// replaced. Returns the stored row.
pub fn propose_identity(
    conn: &Connection,
    source_name: &str,
    kind: IdKind,
    key: &str,
    state: IdentityState,
    basis: &str,
    set_by: &str,
) -> Result<PkgIdentity, Error> {
    if !matches!(state, IdentityState::Derived | IdentityState::Proposed) {
        return Err(invalid(source_name, format!("cannot propose state {}", state.as_str())));
    }
    require_text("basis", basis)?;
    let key = checked_key(source_name, kind, key)?;
    let refused = |cur: IdentityState| {
        let why = if cur == IdentityState::Derived {
            "a proposal cannot demote it"
        } else {
            "only a curator changes it"
        };
        invalid(source_name, format!("{} {key} is {}; {why}", kind.as_str(), cur.as_str()))
    };
    let blocks = |cur: IdentityState| {
        matches!(cur, IdentityState::Confirmed | IdentityState::Rejected)
            || (cur == IdentityState::Derived && state == IdentityState::Proposed)
    };
    let before = row_state(conn, source_name, kind, &key)?;
    if let Some(cur) = before.filter(|c| blocks(*c)) {
        return Err(refused(cur));
    }
    // The same rule in SQL, so a row another writer changed after the read
    // is not overwritten.
    let wrote = conn.execute(
        &format!(
            "INSERT INTO cve_pkg_identity (source_name, id_kind, id_key, state, basis, set_by, set_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, {NOW})
             ON CONFLICT(source_name, id_kind, id_key)
             DO UPDATE SET state=?4, basis=?5, set_by=?6, set_at={NOW}
             WHERE state = 'proposed' OR (state = 'derived' AND ?4 = 'derived')"
        ),
        params![source_name, kind.as_str(), key, state.as_str(), basis.trim(), set_by],
    )?;
    if wrote == 0 {
        let cur = row_state(conn, source_name, kind, &key)?.unwrap_or(IdentityState::Rejected);
        return Err(refused(cur));
    }
    if state == IdentityState::Derived && before != Some(IdentityState::Derived) {
        rescan_package(conn, source_name)?;
    }
    stored(conn, source_name, kind, &key)
}

/// Delete the package's `proposed` rows written by `set_by` whose
/// (kind, key) is not in `keep`: a deriver's guesses it would no longer
/// make. Curator rows and other actors' proposals are untouched.
pub fn withdraw_proposed(
    conn: &Connection,
    source_name: &str,
    set_by: &str,
    keep: &BTreeSet<(IdKind, String)>,
) -> Result<usize, Error> {
    let stale: Vec<(IdKind, String)> = identities_for(conn, source_name)?
        .into_iter()
        .filter(|i| i.state == IdentityState::Proposed && i.set_by == set_by && !keep.contains(&(i.kind, i.key.clone())))
        .map(|i| (i.kind, i.key))
        .collect();
    let mut del = conn.prepare_cached(
        "DELETE FROM cve_pkg_identity
         WHERE source_name = ?1 AND id_kind = ?2 AND id_key = ?3 AND state = 'proposed' AND set_by = ?4",
    )?;
    for (kind, key) in &stale {
        del.execute(params![source_name, kind.as_str(), key, set_by])?;
    }
    Ok(stale.len())
}

/// A curator's confirm or reject; creates the row when absent.
pub fn decide_identity(
    conn: &Connection,
    source_name: &str,
    kind: IdKind,
    key: &str,
    decision: IdentityDecision,
    note: &str,
    decided_by: &str,
) -> Result<PkgIdentity, Error> {
    require_text("note", note)?;
    let key = checked_key(source_name, kind, key)?;
    let state = match decision {
        IdentityDecision::Confirm => IdentityState::Confirmed,
        IdentityDecision::Reject => IdentityState::Rejected,
    };
    write_txn(conn, || {
        let row = upsert(conn, source_name, kind, &key, state, note, decided_by)?;
        rescan_package(conn, source_name)?;
        Ok(row)
    })
}

fn upsert(
    conn: &Connection,
    source_name: &str,
    kind: IdKind,
    key: &str,
    state: IdentityState,
    basis: &str,
    set_by: &str,
) -> Result<PkgIdentity, Error> {
    conn.execute(
        &format!(
            "INSERT INTO cve_pkg_identity (source_name, id_kind, id_key, state, basis, set_by, set_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, {NOW})
             ON CONFLICT(source_name, id_kind, id_key)
             DO UPDATE SET state=?4, basis=?5, set_by=?6, set_at={NOW}"
        ),
        params![source_name, kind.as_str(), key, state.as_str(), basis.trim(), set_by],
    )?;
    stored(conn, source_name, kind, key)
}

fn stored(conn: &Connection, source_name: &str, kind: IdKind, key: &str) -> Result<PkgIdentity, Error> {
    Ok(identities_for(conn, source_name)?
        .into_iter()
        .find(|i| i.kind == kind && i.key == key)
        .expect("row just written"))
}

pub(crate) const IDENTITY_COLS: &str = "source_name, id_kind, id_key, state, basis, set_by, set_at";

pub(crate) fn map_identity(r: &rusqlite::Row<'_>) -> rusqlite::Result<PkgIdentity> {
    let kind: String = r.get(1)?;
    let state: String = r.get(3)?;
    Ok(PkgIdentity {
        source_name: r.get(0)?,
        kind: IdKind::parse(&kind).unwrap_or(IdKind::Osv),
        key: r.get(2)?,
        state: IdentityState::parse(&state).unwrap_or(IdentityState::Rejected),
        basis: r.get(4)?,
        set_by: r.get(5)?,
        set_at: r.get(6)?,
    })
}

/// Every identity row of one package, (kind, key) order.
pub fn identities_for(conn: &Connection, source_name: &str) -> Result<Vec<PkgIdentity>, Error> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {IDENTITY_COLS} FROM cve_pkg_identity WHERE source_name = ?1
         ORDER BY id_kind, id_key"
    ))?;
    let rows = stmt.query_map(params![source_name], map_identity)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Identity rows across packages, optionally of one state, in
/// (source_name, kind, key) order. `after` is the last row of the previous
/// page; rows strictly after it are returned.
pub fn list_identities(
    conn: &Connection,
    state: Option<IdentityState>,
    after: Option<&PkgIdentity>,
    limit: usize,
) -> Result<Vec<PkgIdentity>, Error> {
    let (a_src, a_kind, a_key) = after
        .map(|a| (a.source_name.as_str(), a.kind.as_str(), a.key.as_str()))
        .unwrap_or(("", "", ""));
    let mut stmt = conn.prepare(&format!(
        "SELECT {IDENTITY_COLS} FROM cve_pkg_identity
         WHERE (?1 IS NULL OR state = ?1)
           AND (source_name, id_kind, id_key) > (?2, ?3, ?4)
         ORDER BY source_name, id_kind, id_key LIMIT ?5"
    ))?;
    let rows = stmt.query_map(
        params![state.map(IdentityState::as_str), a_src, a_kind, a_key, i64::try_from(limit).unwrap_or(i64::MAX)],
        map_identity,
    )?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// The package's coverage state. A `distro` identity is secondary and
/// never counts.
pub fn coverage_for(conn: &Connection, source_name: &str) -> Result<Coverage, Error> {
    let untracked: bool = conn
        .query_row(
            "SELECT 1 FROM cve_pkg_untracked WHERE source_name = ?1",
            params![source_name],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if untracked {
        return Ok(Coverage::Untracked);
    }
    let states: Vec<PkgIdentity> =
        identities_for(conn, source_name)?.into_iter().filter(|i| i.kind != IdKind::Distro).collect();
    Ok(if states.iter().any(|i| i.state == IdentityState::Confirmed) {
        Coverage::Mapped
    } else if states.iter().any(|i| i.state == IdentityState::Derived) {
        Coverage::Derived
    } else {
        Coverage::Unmapped
    })
}

/// Scanned packages (any `cve_groups` row) with no matching identity and
/// not untracked: the identity curation queue, name order, after `after`.
pub fn unmapped_packages(conn: &Connection, after: Option<&str>, limit: usize) -> Result<Vec<String>, Error> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT g.source_name FROM cve_groups g
         WHERE g.source_name > ?1
           AND NOT EXISTS (SELECT 1 FROM cve_pkg_identity i
                           WHERE i.source_name = g.source_name AND i.state IN ('confirmed', 'derived')
                             AND i.id_kind <> 'distro')
           AND NOT EXISTS (SELECT 1 FROM cve_pkg_untracked u WHERE u.source_name = g.source_name)
         ORDER BY g.source_name LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![after.unwrap_or(""), i64::try_from(limit).unwrap_or(i64::MAX)], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Shortest query [`search_identity_keys`] and [`search_packages`] answer;
/// anything shorter matches most of the index.
pub const SEARCH_MIN_CHARS: usize = 3;

/// A package that holds an identity key, and in which state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyClaim {
    pub source_name: String,
    pub state: IdentityState,
}

/// An identity key the indexed records use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyHit {
    pub kind: IdKind,
    pub key: String,
    /// Distinct vulnerability records carrying the key.
    pub records: u64,
    pub claims: Vec<KeyClaim>,
}

pub(crate) fn like_pattern(q: &str) -> String {
    format!("%{}%", q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
}

/// Keys in `vuln_evidence` containing `query` (ASCII case-insensitive), an
/// exact key first, then by record count. Empty below
/// [`SEARCH_MIN_CHARS`].
pub fn search_identity_keys(
    conn: &Connection,
    query: &str,
    kind: Option<IdKind>,
    limit: usize,
) -> Result<Vec<KeyHit>, Error> {
    let q = query.trim();
    if q.chars().count() < SEARCH_MIN_CHARS {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT id_kind, id_key, count(DISTINCT vuln_id) n FROM vuln_evidence
         WHERE (?1 IS NULL OR id_kind = ?1) AND id_key LIKE ?2 ESCAPE '\\'
         GROUP BY id_kind, id_key
         ORDER BY lower(id_key) = lower(?3) DESC, n DESC, id_kind, id_key LIMIT ?4",
    )?;
    let rows = stmt.query_map(
        params![kind.map(IdKind::as_str), like_pattern(q), q, i64::try_from(limit).unwrap_or(i64::MAX)],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)),
    )?;
    let mut claims = conn.prepare_cached(
        "SELECT source_name, state FROM cve_pkg_identity WHERE id_kind = ?1 AND id_key = ?2
         ORDER BY source_name",
    )?;
    let mut out = Vec::new();
    for row in rows {
        let (kind, key, n) = row?;
        let Some(kind) = IdKind::parse(&kind) else { continue };
        let held = claims
            .query_map(params![kind.as_str(), key], |r| {
                let state: String = r.get(1)?;
                let state = IdentityState::parse(&state).unwrap_or(IdentityState::Rejected);
                Ok(KeyClaim { source_name: r.get(0)?, state })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out.push(KeyHit { kind, key, records: u64::try_from(n).unwrap_or(0), claims: held });
    }
    Ok(out)
}

/// Scanned package names containing `query`, an exact name first, each with
/// its coverage. Empty below [`SEARCH_MIN_CHARS`].
pub fn search_packages(conn: &Connection, query: &str, limit: usize) -> Result<Vec<(String, Coverage)>, Error> {
    let q = query.trim();
    if q.chars().count() < SEARCH_MIN_CHARS {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT DISTINCT source_name FROM cve_groups WHERE source_name LIKE ?1 ESCAPE '\\'
         ORDER BY lower(source_name) = lower(?2) DESC, source_name LIMIT ?3",
    )?;
    let names = stmt
        .query_map(params![like_pattern(q), q, i64::try_from(limit).unwrap_or(i64::MAX)], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    names.into_iter().map(|n| coverage_for(conn, &n).map(|c| (n, c))).collect()
}

/// Packages tied to a vulnerability through a matching identity, with the
/// identities that tie them.
pub fn vuln_packages(conn: &Connection, vuln_id: &str) -> Result<Vec<PkgIdentity>, Error> {
    let mut stmt = conn.prepare(&format!(
        "SELECT DISTINCT {cols} FROM cve_pkg_identity i
         JOIN vuln_evidence e ON e.id_kind = i.id_kind AND e.id_key = i.id_key
         WHERE e.vuln_id = ?1 AND i.state IN ('confirmed', 'derived')
         ORDER BY i.source_name, i.id_kind, i.id_key",
        cols = "i.source_name, i.id_kind, i.id_key, i.state, i.basis, i.set_by, i.set_at"
    ))?;
    let rows = stmt.query_map(params![vuln_id], map_identity)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Mark a package untracked (no external identity), or clear the mark.
/// Setting it needs a rationale; clearing does not.
pub fn set_untracked(
    conn: &Connection,
    source_name: &str,
    untracked: bool,
    rationale: &str,
    set_by: &str,
) -> Result<(), Error> {
    if untracked {
        require_text("rationale", rationale)?;
    }
    write_txn(conn, || {
        if untracked {
            conn.execute(
                &format!(
                    "INSERT INTO cve_pkg_untracked (source_name, rationale, set_by, set_at)
                     VALUES (?1, ?2, ?3, {NOW})
                     ON CONFLICT(source_name) DO UPDATE SET rationale=?2, set_by=?3, set_at={NOW}"
                ),
                params![source_name, rationale.trim(), set_by],
            )?;
        } else {
            conn.execute("DELETE FROM cve_pkg_untracked WHERE source_name = ?1", params![source_name])?;
        }
        rescan_package(conn, source_name)
    })
}

/// Attach an advisory verdict suggestion to a group. Never changes the
/// group's status; `promotion_gate` never reads recommendations.
pub fn recommend(
    conn: &Connection,
    group_id: &GroupId,
    status: CveStatus,
    rationale: &str,
    recommended_by: &str,
) -> Result<Recommendation, Error> {
    let id = group_id.to_string();
    if !status.is_decision() {
        return Err(Error::InvalidDecision { id, status: status.as_str().into() });
    }
    if rationale.trim().is_empty() {
        return Err(Error::RationaleRequired { id });
    }
    let current: Option<String> = conn
        .query_row("SELECT status FROM cve_groups WHERE id = ?1", params![id], |r| r.get(0))
        .optional()?;
    match current.as_deref().map(CveStatus::parse) {
        None => return Err(Error::GroupNotFound { id }),
        Some(Some(CveStatus::Clean)) => return Err(Error::NothingToDecide { id }),
        Some(Some(CveStatus::Rejected)) => return Err(Error::RejectedPermanent { id }),
        Some(_) => {}
    }
    let rec_id = Ulid::new().to_string();
    conn.execute(
        &format!(
            "INSERT INTO cve_recommendations
                 (id, group_id, status, rationale, recommended_by, recommended_at)
             VALUES (?1, ?2, ?3, ?4, ?5, {NOW})"
        ),
        params![rec_id, id, status.as_str(), rationale.trim(), recommended_by],
    )?;
    Ok(recommendations_for(conn, group_id)?
        .into_iter()
        .find(|r| r.id == rec_id)
        .expect("row just written"))
}

/// A group's recommendations, oldest first.
pub fn recommendations_for(
    conn: &Connection,
    group_id: &GroupId,
) -> Result<Vec<Recommendation>, Error> {
    let mut stmt = conn.prepare(
        "SELECT id, status, rationale, recommended_by, recommended_at
         FROM cve_recommendations WHERE group_id = ?1 ORDER BY rowid",
    )?;
    let rows = stmt.query_map(params![group_id.to_string()], |r| {
        let status: String = r.get(1)?;
        Ok(Recommendation {
            id: r.get(0)?,
            group_id: group_id.clone(),
            status: CveStatus::parse(&status).unwrap_or(CveStatus::NeedsReview),
            rationale: r.get(2)?,
            recommended_by: r.get(3)?,
            recommended_at: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Whether `scan`, `matches` and the gate run the identity matcher.
pub fn matcher_v2(conn: &Connection) -> Result<bool, Error> {
    let v: Option<String> = conn
        .query_row("SELECT value FROM cve_meta WHERE key = 'matcher'", [], |r| r.get(0))
        .optional()?;
    Ok(v.as_deref() == Some("v2"))
}

/// Switch the journal's matcher. The cutover sets it once the new sources
/// have completed a full sync; setting it back is the rollback.
pub fn set_matcher_v2(conn: &Connection, on: bool, set_by: &str) -> Result<(), Error> {
    conn.execute(
        &format!(
            "INSERT INTO cve_meta (key, value, set_by, set_at) VALUES ('matcher', ?1, ?2, {NOW})
             ON CONFLICT(key) DO UPDATE SET value=?1, set_by=?2, set_at={NOW}"
        ),
        params![if on { "v2" } else { "v1" }, set_by],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpe_keys() {
        let n = |s| normalize_key(IdKind::Cpe, s);
        assert_eq!(n("Haxx:Curl").as_deref(), Some("haxx:curl"));
        assert_eq!(n("cpe:2.3:a:gnu:glibc:2.40:*:*:*:*:*:*:*").as_deref(), Some("gnu:glibc"));
        assert_eq!(
            n("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*").as_deref(),
            Some("linux:linux_kernel")
        );
        assert_eq!(n("cpe:2.3:h:netapp:hci_compute_node:-:*:*:*:*:*:*:*"), None);
        assert_eq!(n("cpe:2.3:a:*:glibc:*"), None);
        assert_eq!(n("gnu:glibc:2.40"), None);
        assert_eq!(n("glibc"), None);
        assert_eq!(n(":glibc"), None);
        assert_eq!(n("cpe:2.3:a:gtk:gtk\\+:4.0:*:*:*:*:*:*:*").as_deref(), Some("gtk:gtk+"));
        assert_eq!(n("cpe:2.3:a:foo\\:bar:baz:1:*:*:*:*:*:*:*").as_deref(), Some("foo\\:bar:baz"));
        assert_eq!(n("foo\\:bar:baz").as_deref(), Some("foo\\:bar:baz"));
        assert_eq!(n("cpe:2.3:a:a\\\\b:c:*").as_deref(), Some("a\\\\b:c"));
    }

    #[test]
    fn cna_keys() {
        assert_eq!(cna_key("  The  Curl Project ", "CURL").as_deref(), Some("the curl project/curl"));
        assert_eq!(cna_key("n/a", "curl"), None);
        assert_eq!(cna_key("haxx", ""), None);
        assert_eq!(normalize_key(IdKind::Cna, "Haxx/Curl").as_deref(), Some("haxx/curl"));
        assert_eq!(normalize_key(IdKind::Cna, "curl"), None);
    }

    #[test]
    fn repo_keys() {
        let n = |s| normalize_key(IdKind::Repo, s);
        for raw in [
            "https://github.com/curl/curl",
            "https://www.github.com/curl/curl/",
            "git://github.com/curl/curl.git",
            "git@github.com:curl/curl.git",
            "ssh://git@github.com/curl/curl.git/",
            "GitHub.com/Curl/Curl",
        ] {
            assert_eq!(n(raw).as_deref(), Some("github.com/curl/curl"), "{raw}");
        }
        assert_eq!(n("https://github.com"), None);
        assert_eq!(n("https://github.com/"), None);
        assert_eq!(n("").as_deref(), None);
    }

    #[test]
    fn osv_keys() {
        let n = |s| normalize_key(IdKind::Osv, s);
        assert_eq!(n(" crates.io/serde ").as_deref(), Some("crates.io/serde"));
        assert_eq!(n("Go/github.com/a/b").as_deref(), Some("Go/github.com/a/b"));
        assert_eq!(n("PyPI/Jinja2").as_deref(), Some("PyPI/jinja2"));
        assert_eq!(n("PyPI/zope.Interface__x").as_deref(), Some("PyPI/zope-interface-x"));
        assert_eq!(n("npm/@Babel/Core").as_deref(), Some("npm/@babel/core"));
        assert_eq!(n("crates.io/Serde_JSON").as_deref(), Some("crates.io/Serde_JSON"));
        assert_eq!(n("serde"), None);
        assert_eq!(n("/serde"), None);
        assert_eq!(n("PyPI/"), None);
    }

    #[test]
    fn distro_keys() {
        let n = |s| normalize_key(IdKind::Distro, s);
        assert_eq!(n(" redhat/LibRSVG2 ").as_deref(), Some("redhat/librsvg2"));
        assert_eq!(n("red hat/usbredir"), None);
        assert_eq!(n("usbredir"), None);
        assert_eq!(n("redhat/"), None);
    }
}
