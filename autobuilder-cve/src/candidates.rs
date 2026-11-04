//! Identity candidates and advisory opinions
//! (docs/design/vulnerability-data.md, "Every package has a decided
//! identity"). Candidates are the keys worth a curator's judgement; an
//! opinion is a reader's answer filed beside one. Neither matches, and
//! neither moves the gate.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::error::Error;
use crate::identity::{
    coverage_for,
    IdentityDecision, KeyClaim, PkgIdentity, checked_key, decide_identity, identities_for, invalid, like_pattern,
    propose_identity, require_text, row_state,
};
use crate::journal::{NOW, write_txn};
use crate::model::{Coverage, IdKind, IdentityState};

/// Hosts that serve many projects: on these only a repo-like `host/a/b`
/// path says which project a URL is.
pub const SHARED_HOSTS: &[&str] = &[
    "github.com",
    "gitlab.com",
    "codeberg.org",
    "bitbucket.org",
    "sourceforge.net",
    "sf.net",
    "downloads.sourceforge.net",
    "gnu.org",
    "ftp.gnu.org",
    "savannah.gnu.org",
    "download.gnome.org",
    "gitlab.gnome.org",
    "gitlab.freedesktop.org",
    "freedesktop.org",
    "kernel.org",
    "git.kernel.org",
    "cdn.kernel.org",
    "launchpad.net",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "npmjs.com",
    "registry.npmjs.org",
    "debian.org",
    "salsa.debian.org",
    "apache.org",
    "archive.apache.org",
    "kde.org",
    "invent.kde.org",
    "download.kde.org",
    "x.org",
    "xorg.freedesktop.org",
    "googlesource.com",
    "gnupg.org",
    "xiph.org",
    "downloads.xiph.org",
    "mozilla.org",
    "archive.mozilla.org",
    "python.org",
    "metacpan.org",
    "cpan.metacpan.org",
    "cpan.org",
    "search.cpan.org",
    "rubygems.org",
    "pkg.go.dev",
    "proxy.golang.org",
    "hackage.haskell.org",
    "static.crates.io",
    "pypi.io",
];

/// First path segments of a registry's download tree on a shared host
/// (CPAN `authors/id/...`, PyPI `packages/source/...`): never a project.
const DOWNLOAD_TREES: &[&str] = &["authors", "packages"];

/// A reference location this many dictionary products share is a hosting
/// site, not a project: it names none of them.
const HOSTING_SITE_PRODUCTS: usize = 10;

/// Host (lower-cased, without user or `www.`) and path of a URL.
pub fn host_path(url: &str) -> Option<(String, String)> {
    let rest = url.trim().split_once("://")?.1;
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = host.rsplit('@').next().unwrap_or(host).to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    (!host.is_empty()).then(|| (host, path.to_string()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpinionVerdict {
    SameProject,
    Different,
    Unsure,
    /// On the package, not a key: it has no external identity.
    FirstParty,
}

impl OpinionVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            OpinionVerdict::SameProject => "same_project",
            OpinionVerdict::Different => "different",
            OpinionVerdict::Unsure => "unsure",
            OpinionVerdict::FirstParty => "first_party",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "same_project" => OpinionVerdict::SameProject,
            "different" => OpinionVerdict::Different,
            "unsure" => OpinionVerdict::Unsure,
            "first_party" => OpinionVerdict::FirstParty,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityOpinionIn {
    pub source_name: String,
    pub kind: Option<IdKind>,
    pub key: Option<String>,
    pub verdict: OpinionVerdict,
    pub confidence: f64,
    pub rationale: String,
    pub model: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityOpinion {
    pub id: String,
    pub source_name: String,
    pub kind: Option<IdKind>,
    pub key: Option<String>,
    pub verdict: OpinionVerdict,
    pub confidence: f64,
    pub rationale: String,
    pub model: String,
    pub filed_by: String,
    pub filed_at: String,
}

/// File an opinion. A `same_project` opinion on a key the package has no
/// row for also proposes it, so it shows in the queue; nothing else
/// changes.
pub fn file_identity_opinion(
    conn: &Connection,
    o: &IdentityOpinionIn,
    filed_by: &str,
) -> Result<IdentityOpinion, Error> {
    let src = o.source_name.as_str();
    require_text("source_name", src)?;
    require_text("rationale", &o.rationale)?;
    require_text("model", &o.model)?;
    if !o.confidence.is_finite() || !(0.0..=1.0).contains(&o.confidence) {
        return Err(invalid(src, format!("confidence {} is not within 0..1", o.confidence)));
    }
    let key = match (o.kind, o.key.as_deref(), o.verdict) {
        (None, None, OpinionVerdict::FirstParty) => None,
        (_, _, OpinionVerdict::FirstParty) => {
            return Err(invalid(src, "first_party is an opinion on the package, not a key"));
        }
        (Some(kind), Some(key), _) => Some((kind, checked_key(src, kind, key)?)),
        _ => return Err(invalid(src, "an opinion on a key needs both kind and key")),
    };
    write_txn(conn, || {
        if let (Some((kind, key)), OpinionVerdict::SameProject) = (&key, o.verdict) {
            if row_state(conn, src, *kind, key)?.is_none() {
                let basis = format!("opinion ({}, {:.2}): {}", o.model.trim(), o.confidence, o.rationale.trim());
                propose_identity(conn, src, *kind, key, IdentityState::Proposed, &basis, filed_by)?;
            }
        }
        let id = Ulid::new().to_string();
        conn.execute(
            &format!(
                "INSERT INTO cve_identity_opinions
                 (id, source_name, id_kind, id_key, verdict, confidence, rationale, model, filed_by, filed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, {NOW})"
            ),
            params![
                id,
                src,
                key.as_ref().map(|(k, _)| k.as_str()),
                key.as_ref().map(|(_, k)| k.as_str()),
                o.verdict.as_str(),
                o.confidence,
                o.rationale.trim(),
                o.model.trim(),
                filed_by
            ],
        )?;
        opinion_by_id(conn, &id)
    })
}

const OPINION_COLS: &str =
    "id, source_name, id_kind, id_key, verdict, confidence, rationale, model, filed_by, filed_at";

fn map_opinion(r: &rusqlite::Row<'_>) -> rusqlite::Result<IdentityOpinion> {
    let kind: Option<String> = r.get(2)?;
    let verdict: String = r.get(4)?;
    Ok(IdentityOpinion {
        id: r.get(0)?,
        source_name: r.get(1)?,
        kind: kind.as_deref().and_then(IdKind::parse),
        key: r.get(3)?,
        verdict: OpinionVerdict::parse(&verdict).unwrap_or(OpinionVerdict::Unsure),
        confidence: r.get(5)?,
        rationale: r.get(6)?,
        model: r.get(7)?,
        filed_by: r.get(8)?,
        filed_at: r.get(9)?,
    })
}

fn opinion_by_id(conn: &Connection, id: &str) -> Result<IdentityOpinion, Error> {
    Ok(conn.query_row(&format!("SELECT {OPINION_COLS} FROM cve_identity_opinions WHERE id = ?1"), [id], map_opinion)?)
}

/// The newest opinion per key of a package (and on the package itself),
/// newest first.
pub fn identity_opinions_for(conn: &Connection, source_name: &str) -> Result<Vec<IdentityOpinion>, Error> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {OPINION_COLS} FROM cve_identity_opinions WHERE source_name = ?1 ORDER BY rowid DESC"
    ))?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for o in stmt.query_map([source_name], map_opinion)? {
        let o = o?;
        if seen.insert((o.kind, o.key.clone())) {
            out.push(o);
        }
    }
    Ok(out)
}

/// A key worth judging for a package, with what there is to judge it by.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityCandidate {
    pub kind: IdKind,
    pub key: String,
    /// Why it is a candidate, one line per reason.
    pub why: Vec<String>,
    /// Distinct vulnerability records carrying the key.
    pub records: u64,
    /// Packages holding the key, this one included.
    pub claims: Vec<KeyClaim>,
    /// This package's row for the key, if it has one.
    pub state: Option<IdentityState>,
    pub opinion: Option<IdentityOpinion>,
    /// The newest few records carrying the key, to judge it by.
    pub samples: Vec<RecordSample>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordSample {
    pub vuln_id: String,
    pub summary: Option<String>,
}

/// Records sampled per candidate, and the summary characters kept of each.
const SAMPLES: i64 = 3;
const SAMPLE_CHARS: usize = 400;

fn fold(s: &str) -> String {
    s.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

/// The product part of a key, the part a name can spell.
fn product_of(kind: IdKind, key: &str) -> &str {
    match kind {
        IdKind::Cpe => key.rsplit(':').next().unwrap_or(key),
        _ => key.rsplit('/').next().unwrap_or(key),
    }
}

/// Names the package could be filed under: its own, without a packaging
/// prefix, and each repository name in `urls`.
fn name_terms(source_name: &str, urls: &[&str]) -> BTreeSet<String> {
    let mut terms = BTreeSet::new();
    terms.insert(fold(source_name));
    for pre in ["rust-", "python-", "python3-", "perl-", "ruby-", "golang-", "lua-"] {
        if let Some(rest) = source_name.strip_prefix(pre) {
            terms.insert(fold(rest));
        }
    }
    for u in urls {
        if let Some((host, path)) = host_path(u) {
            let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            if SHARED_HOSTS.contains(&host.as_str()) && segs.len() >= 2 && !segs[0].contains('.') {
                terms.insert(fold(segs[1].trim_end_matches(".git")));
            }
        }
    }
    terms.retain(|t| !t.is_empty());
    terms
}

/// Places in a CPE dictionary reference that would name the project.
fn url_locations(urls: &[&str]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for u in urls {
        let Some((host, path)) = host_path(u) else { continue };
        let path = path.to_ascii_lowercase();
        if SHARED_HOSTS.contains(&host.as_str()) {
            let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).take(2).collect();
            if segs.len() == 2 && !DOWNLOAD_TREES.contains(&segs[0]) {
                out.insert(format!("{host}/{}/{}", segs[0], segs[1].trim_end_matches(".git")));
            }
        } else {
            out.insert(host);
        }
    }
    out
}

/// The keys worth a curator's judgement for `source_name`; see
/// docs/components/autobuilder-cve.md. Confirmed and rejected rows are
/// decided already and are left out. Ranked: a `same_project` opinion
/// first, a `different` one last, then by record count.
pub fn identity_candidates(
    conn: &Connection,
    source_name: &str,
    urls: &[&str],
    limit: usize,
) -> Result<Vec<IdentityCandidate>, Error> {
    let mut why: BTreeMap<(IdKind, String), Vec<String>> = BTreeMap::new();
    let mut add = |kind: IdKind, key: String, reason: String| {
        let r = why.entry((kind, key)).or_default();
        if !r.contains(&reason) {
            r.push(reason);
        }
    };

    let mut by_term = conn.prepare_cached(
        "SELECT DISTINCT id_kind, id_key FROM vuln_evidence
         WHERE id_kind IN ('cna', 'cpe', 'osv') AND id_key LIKE ?1 ESCAPE '\\'",
    )?;
    for term in name_terms(source_name, urls) {
        // Keys keep their separators ('gnome:gdk-pixbuf') and terms are
        // folded ('gdkpixbuf'), so the pattern lets anything sit between
        // letters; the fold() check below does the matching.
        let spread = format!("%{}%", term.chars().map(String::from).collect::<Vec<_>>().join("%"));
        for row in by_term.query_map([spread], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (kind, key) = row?;
            let Some(kind) = IdKind::parse(&kind) else { continue };
            if fold(product_of(kind, &key)) == term {
                add(kind, key, format!("the product name spells {term}"));
            }
        }
    }

    let mut by_ref = conn.prepare_cached(
        "SELECT vendor, product FROM cpe_dict WHERE lower(\"references\") LIKE ?1 ESCAPE '\\' LIMIT 50",
    )?;
    let mut repo_seen =
        conn.prepare_cached("SELECT 1 FROM vuln_evidence WHERE id_kind = 'repo' AND id_key = ?1 LIMIT 1")?;
    for loc in url_locations(urls) {
        let products = by_ref
            .query_map([like_pattern(&loc)], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if products.len() < HOSTING_SITE_PRODUCTS {
            for (vendor, product) in products {
                add(IdKind::Cpe, format!("{vendor}:{product}"), format!("CPE dictionary references {loc}"));
            }
        }
        if loc.matches('/').count() == 2 && repo_seen.exists([&loc])? {
            add(IdKind::Repo, loc.clone(), "records name the recipe's source repository".to_string());
        }
    }

    for i in identities_for(conn, source_name)? {
        if matches!(i.state, IdentityState::Derived | IdentityState::Proposed) {
            add(i.kind, i.key.clone(), format!("{} row: {}", i.state.as_str(), i.basis));
        }
    }

    let opinions: BTreeMap<(Option<IdKind>, Option<String>), IdentityOpinion> =
        identity_opinions_for(conn, source_name)?.into_iter().map(|o| ((o.kind, o.key.clone()), o)).collect();
    let mut records =
        conn.prepare_cached("SELECT count(DISTINCT vuln_id) FROM vuln_evidence WHERE id_kind = ?1 AND id_key = ?2")?;
    let mut claims = conn.prepare_cached(
        "SELECT source_name, state FROM cve_pkg_identity WHERE id_kind = ?1 AND id_key = ?2 ORDER BY source_name",
    )?;
    let mut sample = conn.prepare_cached(
        "SELECT v.vuln_id, v.summary FROM vuln v
         WHERE v.vuln_id IN (SELECT vuln_id FROM vuln_evidence WHERE id_kind = ?1 AND id_key = ?2)
         ORDER BY v.published DESC, v.vuln_id DESC LIMIT ?3",
    )?;
    let mut out = Vec::new();
    for ((kind, key), reasons) in why {
        let state = row_state(conn, source_name, kind, &key)?;
        if matches!(state, Some(IdentityState::Confirmed | IdentityState::Rejected)) {
            continue;
        }
        let n: i64 = records.query_row(params![kind.as_str(), key], |r| r.get(0))?;
        let held = claims
            .query_map(params![kind.as_str(), key], |r| {
                let s: String = r.get(1)?;
                Ok(KeyClaim {
                    source_name: r.get(0)?,
                    state: IdentityState::parse(&s).unwrap_or(IdentityState::Rejected),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let opinion = opinions.get(&(Some(kind), Some(key.clone()))).cloned();
        let samples = sample
            .query_map(params![kind.as_str(), key, SAMPLES], |r| {
                let summary: Option<String> = r.get(1)?;
                Ok(RecordSample { vuln_id: r.get(0)?, summary: summary.map(|s| s.chars().take(SAMPLE_CHARS).collect()) })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out.push(IdentityCandidate {
            kind,
            key,
            why: reasons,
            records: u64::try_from(n).unwrap_or(0),
            claims: held,
            state,
            opinion,
            samples,
        });
    }
    let rank = |c: &IdentityCandidate| match c.opinion.as_ref().map(|o| o.verdict) {
        Some(OpinionVerdict::SameProject) => 0,
        Some(OpinionVerdict::Different) => 2,
        _ => 1,
    };
    out.sort_by(|a, b| rank(a).cmp(&rank(b)).then(b.records.cmp(&a.records)).then(a.key.cmp(&b.key)));
    out.truncate(limit);
    Ok(out)
}

/// Derived rows whose key is exact by construction -- an `osv` registry
/// name or a `repo` -- and held by no other package. Confirming them is
/// one curator decision over keys that can only name that package.
pub fn exact_derived_identities(conn: &Connection) -> Result<Vec<PkgIdentity>, Error> {
    let mut stmt = conn.prepare(
        "SELECT source_name, id_kind, id_key FROM cve_pkg_identity i
         WHERE state = 'derived' AND id_kind IN ('osv', 'repo')
           AND NOT EXISTS (SELECT 1 FROM cve_pkg_identity o
                           WHERE o.id_kind = i.id_kind AND o.id_key = i.id_key
                             AND o.source_name <> i.source_name AND o.state <> 'rejected')
         ORDER BY source_name, id_kind, id_key",
    )?;
    let keys = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Vec::new();
    for (src, kind, key) in keys {
        if let Some(i) = identities_for(conn, &src)?.into_iter().find(|i| i.kind.as_str() == kind && i.key == key) {
            out.push(i);
        }
    }
    Ok(out)
}

/// Confirm every [`exact_derived_identities`] row, refusing unless the set
/// is still `expect` rows long (what the curator was shown).
pub fn confirm_exact_derived(
    conn: &Connection,
    expect: usize,
    note: &str,
    decided_by: &str,
) -> Result<Vec<PkgIdentity>, Error> {
    require_text("note", note)?;
    write_txn(conn, || {
        let rows = exact_derived_identities(conn)?;
        if rows.len() != expect {
            return Err(invalid(
                "*",
                format!("{} exact derived rows now, {expect} were shown; reload and decide again", rows.len()),
            ));
        }
        rows.iter()
            .map(|i| decide_identity(conn, &i.source_name, i.kind, &i.key, IdentityDecision::Confirm, note, decided_by))
            .collect()
    })
}

/// Pending rows of packages the gate would refuse whose newest opinion is
/// `same_project` at `min_confidence` or above, keyed by nothing another
/// package holds. Each comes with that opinion.
pub fn opinion_backed_identities(
    conn: &Connection,
    min_confidence: f64,
) -> Result<Vec<(PkgIdentity, IdentityOpinion)>, Error> {
    if !min_confidence.is_finite() || !(0.0..=1.0).contains(&min_confidence) {
        return Err(invalid("*", format!("confidence {min_confidence} is not within 0..1")));
    }
    let mut stmt = conn.prepare(
        "SELECT DISTINCT source_name FROM cve_pkg_identity i
         WHERE state IN ('derived', 'proposed') AND id_kind <> 'distro'
           AND NOT EXISTS (SELECT 1 FROM cve_pkg_identity o
                           WHERE o.id_kind = i.id_kind AND o.id_key = i.id_key
                             AND o.source_name <> i.source_name AND o.state <> 'rejected')
         ORDER BY source_name",
    )?;
    let names = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let mut held = conn.prepare_cached(
        "SELECT 1 FROM cve_pkg_identity WHERE id_kind = ?1 AND id_key = ?2
           AND source_name <> ?3 AND state <> 'rejected'",
    )?;
    let mut out = Vec::new();
    for src in names {
        if matches!(coverage_for(conn, &src)?, Coverage::Mapped | Coverage::Untracked) {
            continue;
        }
        let opinions = identity_opinions_for(conn, &src)?;
        for i in identities_for(conn, &src)? {
            if !matches!(i.state, IdentityState::Derived | IdentityState::Proposed) || i.kind == IdKind::Distro {
                continue;
            }
            let Some(o) = opinions.iter().find(|o| o.kind == Some(i.kind) && o.key.as_deref() == Some(&i.key)) else {
                continue;
            };
            if o.verdict != OpinionVerdict::SameProject || o.confidence < min_confidence {
                continue;
            }
            if held.exists(params![i.kind.as_str(), i.key, src])? {
                continue;
            }
            out.push((i, o.clone()));
        }
    }
    Ok(out)
}

/// Confirm every [`opinion_backed_identities`] row at `min_confidence`,
/// refusing unless the set is still `expect` rows long.
pub fn confirm_opinion_backed(
    conn: &Connection,
    min_confidence: f64,
    expect: usize,
    note: &str,
    decided_by: &str,
) -> Result<Vec<PkgIdentity>, Error> {
    require_text("note", note)?;
    write_txn(conn, || {
        let rows = opinion_backed_identities(conn, min_confidence)?;
        if rows.len() != expect {
            return Err(invalid(
                "*",
                format!("{} opinion-backed rows now, {expect} were shown; reload and decide again", rows.len()),
            ));
        }
        rows.iter()
            .map(|(i, _)| {
                decide_identity(conn, &i.source_name, i.kind, &i.key, IdentityDecision::Confirm, note, decided_by)
            })
            .collect()
    })
}

/// A package the identity gate would refuse, with what there is to decide.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateQueueEntry {
    pub source_name: String,
    pub coverage: Coverage,
    /// The newest scanned group, which the group page opens on.
    pub group_id: String,
    pub version: String,
    pub needs_review: u64,
    /// `derived` and `proposed` rows.
    pub pending: Vec<PkgIdentity>,
    pub opinions: Vec<IdentityOpinion>,
}

/// Every scanned package whose coverage is neither mapped nor untracked,
/// name order.
pub fn gate_queue(conn: &Connection) -> Result<Vec<GateQueueEntry>, Error> {
    let mut stmt = conn.prepare(
        "SELECT g.source_name, g.id, g.version,
                (SELECT count(*) FROM cve_groups n WHERE n.source_name = g.source_name AND n.status = 'NeedsReview')
         FROM cve_groups g
         WHERE g.rowid = (SELECT h.rowid FROM cve_groups h WHERE h.source_name = g.source_name
                          ORDER BY h.scanned_at DESC, h.rowid DESC LIMIT 1)
         ORDER BY g.source_name",
    )?;
    let groups = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Vec::new();
    for (src, group_id, version, needs_review) in groups {
        let coverage = coverage_for(conn, &src)?;
        if matches!(coverage, Coverage::Mapped | Coverage::Untracked) {
            continue;
        }
        let pending = identities_for(conn, &src)?
            .into_iter()
            .filter(|i| matches!(i.state, IdentityState::Derived | IdentityState::Proposed))
            .collect();
        out.push(GateQueueEntry {
            opinions: identity_opinions_for(conn, &src)?,
            source_name: src,
            coverage,
            group_id,
            version,
            needs_review: u64::try_from(needs_review).unwrap_or(0),
            pending,
        });
    }
    Ok(out)
}
