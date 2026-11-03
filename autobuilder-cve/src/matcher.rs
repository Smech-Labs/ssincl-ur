//! The identity matcher (docs/design/vulnerability-data.md): a package is
//! tied to vulnerability records only through its matching identities, and
//! every vulnerability is tiered by how its sources' statements agree.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use version_line::{DEFAULT_LINE, compare};

use crate::error::Error;
use crate::evidence::{EvidenceRow, combine, evaluate};
use crate::identity::{coverage_for, identities_for, normalize_key};
use crate::journal::line_spec_for;
use crate::model::{Coverage, IdKind, IdentityState, Statement, Tier};
use crate::patch::{LocalPatch, local_patches_for};
use crate::ruling::{VulnRuling, rulings_for};

/// The identity a source's evidence matched through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRef {
    pub kind: IdKind,
    pub key: String,
    pub state: IdentityState,
}

/// One source's statement on one vulnerability for our version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceStatement {
    pub source: String,
    pub statement: Statement,
    pub range: String,
    pub fix: Option<String>,
    pub identities: Vec<IdentityRef>,
}

impl SourceStatement {
    /// Whether every identity behind this statement is curator-confirmed.
    pub fn identity_confirmed(&self) -> bool {
        self.identities.iter().all(|i| i.state == IdentityState::Confirmed)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnMatch {
    pub vuln_id: String,
    pub cve_ids: Vec<String>,
    pub tier: Tier,
    /// The fix every Affected source agrees satisfies them (the highest
    /// they name), if any.
    pub fixed: Option<String>,
    pub statements: Vec<SourceStatement>,
    pub cvss: f32,
    pub kev: bool,
    pub summary: Option<String>,
}

impl VulnMatch {
    /// Whether this match holds a group in review: Confirmed and
    /// Conflicting always, Unversioned when KEV-listed or when it came
    /// through a `distro` identity (the distribution says it ships it).
    pub fn blocks(&self) -> bool {
        match self.tier {
            Tier::Confirmed | Tier::Conflicting => true,
            Tier::Unversioned => {
                self.kev
                    || self.statements.iter().any(|s| s.identities.iter().any(|i| i.kind == IdKind::Distro))
            }
            Tier::NotAffected => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchSet {
    pub coverage: Coverage,
    /// Every vulnerability that is not NotAffected, vuln_id order.
    pub matches: Vec<VulnMatch>,
    /// Matched vulnerabilities a curator ruled not affected for the package.
    #[serde(default)]
    pub ruled: Vec<RuledMatch>,
    /// Matched vulnerabilities a recipe patch of this version fixes.
    #[serde(default)]
    pub patched: Vec<PatchedMatch>,
}

/// A vulnerability the sources match but a recipe patch names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchedMatch {
    pub vuln: VulnMatch,
    pub patch: LocalPatch,
}

/// A vulnerability the sources match but a curator ruled not affected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuledMatch {
    /// The match as the sources make it, ruling aside.
    pub vuln: VulnMatch,
    pub ruling: VulnRuling,
}

struct VulnInfo {
    aliases: Vec<String>,
    summary: Option<String>,
    cvss: Option<f64>,
}

fn cve_ids_of(vuln_id: &str, aliases: &[String]) -> Vec<String> {
    let ids: BTreeSet<String> = std::iter::once(vuln_id)
        .chain(aliases.iter().map(String::as_str))
        .filter(|id| id.starts_with("CVE-"))
        .map(String::from)
        .collect();
    ids.into_iter().collect()
}

/// Match a package version through its identities. Read-only.
pub fn matches_v2(conn: &Connection, source_name: &str, version: &str) -> Result<MatchSet, Error> {
    matches_with(conn, source_name, version, None)
}

/// What [`matches_v2`] would return for each of `versions` if `key` were
/// added to the package as a `derived` identity. Writes nothing; the check
/// before proposing a mapping.
pub fn identity_preview(
    conn: &Connection,
    source_name: &str,
    kind: IdKind,
    key: &str,
    versions: &[&str],
) -> Result<Vec<(String, MatchSet)>, Error> {
    let key = normalize_key(kind, key).ok_or_else(|| Error::InvalidIdentity {
        source_name: source_name.to_string(),
        message: format!("{key:?} is not a {} key", kind.as_str()),
    })?;
    let extra = IdentityRef { kind, key, state: IdentityState::Derived };
    versions
        .iter()
        .map(|v| Ok((v.to_string(), matches_with(conn, source_name, v, Some(&extra))?)))
        .collect()
}

fn matches_with(
    conn: &Connection,
    source_name: &str,
    version: &str,
    extra: Option<&IdentityRef>,
) -> Result<MatchSet, Error> {
    let mut coverage = coverage_for(conn, source_name)?;
    if coverage == Coverage::Untracked {
        return Ok(MatchSet { coverage, matches: Vec::new(), ruled: Vec::new(), patched: Vec::new() });
    }
    let mut identities: Vec<IdentityRef> = identities_for(conn, source_name)?
        .into_iter()
        .filter(|i| i.state.matches())
        .map(|i| IdentityRef { kind: i.kind, key: i.key, state: i.state })
        .collect();
    if let Some(x) = extra {
        if !identities.iter().any(|i| i.kind == x.kind && i.key == x.key) {
            identities.push(x.clone());
            if coverage == Coverage::Unmapped && x.kind != IdKind::Distro {
                coverage = Coverage::Derived;
            }
        }
    }
    let line_src =
        line_spec_for(conn, source_name)?.unwrap_or_else(|| DEFAULT_LINE.to_string());

    // vuln_id -> source -> (rows, identities they came through)
    type BySource = BTreeMap<String, (Vec<EvidenceRow>, Vec<IdentityRef>)>;
    let mut by_vuln: BTreeMap<String, BySource> = BTreeMap::new();
    let mut info: BTreeMap<String, VulnInfo> = BTreeMap::new();
    let mut stmt = conn.prepare_cached(
        "SELECT e.vuln_id, e.source, e.status, e.start, e.start_incl, e.\"end\", e.end_incl,
                e.default_status, v.aliases, v.summary, v.cvss_score
         FROM vuln_evidence e JOIN vuln v ON v.vuln_id = e.vuln_id
         WHERE e.id_kind = ?1 AND e.id_key = ?2 AND v.state <> 'REJECTED'",
    )?;
    // A `distro` identity is secondary: it speaks only for a vulnerability
    // no other identity matched, so it goes last.
    identities.sort_by_key(|i| i.kind == IdKind::Distro);
    let mut primary: Option<BTreeSet<String>> = None;
    for ident in &identities {
        if ident.kind == IdKind::Distro && primary.is_none() {
            primary = Some(by_vuln.keys().cloned().collect());
        }
        let rows = stmt.query_map(params![ident.kind.as_str(), ident.key], |r| {
            let status: String = r.get(2)?;
            let default_status: Option<String> = r.get(7)?;
            Ok((
                r.get::<_, String>(0)?,
                EvidenceRow {
                    source: r.get(1)?,
                    kind: ident.kind,
                    key: ident.key.clone(),
                    status: Statement::parse(&status).unwrap_or(Statement::Unknown),
                    start: r.get(3)?,
                    start_incl: r.get(4)?,
                    end: r.get(5)?,
                    end_incl: r.get(6)?,
                    default_status: default_status.as_deref().and_then(Statement::parse),
                },
                r.get::<_, String>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<f64>>(10)?,
            ))
        })?;
        for row in rows {
            let (vuln_id, ev, aliases, summary, cvss) = row?;
            if primary.as_ref().is_some_and(|p| p.contains(&vuln_id)) {
                continue;
            }
            info.entry(vuln_id.clone()).or_insert_with(|| VulnInfo {
                aliases: serde_json::from_str(&aliases).unwrap_or_default(),
                summary: summary.filter(|s| !s.is_empty()),
                cvss,
            });
            let (rows, ids) =
                by_vuln.entry(vuln_id).or_default().entry(ev.source.clone()).or_default();
            if !ids.contains(ident) {
                ids.push(ident.clone());
            }
            rows.push(ev);
        }
    }

    let mut rulings: BTreeMap<String, VulnRuling> =
        rulings_for(conn, source_name)?.into_iter().map(|r| (r.vuln_id.clone(), r)).collect();
    let patches: BTreeMap<String, LocalPatch> =
        local_patches_for(conn, source_name, version)?.into_iter().map(|p| (p.vuln_id.clone(), p)).collect();
    let mut matches = Vec::new();
    let mut ruled = Vec::new();
    let mut patched = Vec::new();
    for (vuln_id, sources) in by_vuln {
        let statements: Vec<SourceStatement> = sources
            .into_iter()
            .map(|(source, (rows, identities))| {
                let refs: Vec<&EvidenceRow> = rows.iter().collect();
                let e = evaluate(version, &refs, &line_src);
                SourceStatement {
                    source,
                    statement: e.statement,
                    range: e.range,
                    fix: e.fix,
                    identities,
                }
            })
            .collect();
        let tier = combine(statements.iter().map(|s| (s.source.as_str(), s.statement)));
        if tier == Tier::NotAffected {
            continue;
        }
        let fixed = statements
            .iter()
            .filter(|s| s.statement == Statement::Affected)
            .filter_map(|s| s.fix.as_deref())
            .max_by(|a, b| compare(a, b))
            .map(String::from);
        let vi = &info[&vuln_id];
        let cve_ids = cve_ids_of(&vuln_id, &vi.aliases);
        let kev = any_kev(conn, &cve_ids)?;
        let m = VulnMatch {
            cvss: vi.cvss.unwrap_or(0.0) as f32,
            summary: vi.summary.clone(),
            vuln_id,
            cve_ids,
            tier,
            fixed,
            statements,
            kev,
        };
        if let Some(ruling) = rulings.remove(&m.vuln_id).filter(|r| r.covers(version)) {
            ruled.push(RuledMatch { vuln: m, ruling });
        } else if let Some(patch) =
            std::iter::once(&m.vuln_id).chain(&m.cve_ids).find_map(|id| patches.get(&id.to_ascii_uppercase()))
        {
            patched.push(PatchedMatch { patch: patch.clone(), vuln: m });
        } else {
            matches.push(m);
        }
    }
    Ok(MatchSet { coverage, matches, ruled, patched })
}

fn any_kev(conn: &Connection, cve_ids: &[String]) -> Result<bool, Error> {
    let mut stmt = conn.prepare_cached("SELECT 1 FROM cve_kev WHERE cve_id = ?1")?;
    for id in cve_ids {
        if stmt.exists(params![id])? {
            return Ok(true);
        }
    }
    Ok(false)
}
