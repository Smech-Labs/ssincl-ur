//! Build-time CVE scan gate for the Ur Project autobuilder.
//!
//! Queries a local OSV advisory index (populated by `cve-watcher`) for
//! every package name + upstream version passing through
//! `autobuilder-core`, groups the hits into one review unit per
//! `(source_name, version)`, persists the result and any human verdict in
//! `data/cve/journal.sqlite`, and exposes [`promotion_gate`] -- the gate
//! predicate for closure promotion (not yet called by the dispatcher or
//! designer; see docs/components/autobuilder-cve.md).
//!
//! The Ur Project ships upstream versions without backporting, so the match key
//! is `(source_name, upstream_version)` -- the same tuple OSV files CVEs
//! against. No CPE, no OVAL, no distro EVR comparison.
//!
//! This crate owns the CVE journal schema; `cve-mcp`
//! (review surface) and `cve-watcher` (index refresh + advisory feed)
//! depend on it for that schema.

#![forbid(unsafe_code)]

mod candidates;
mod error;
mod evidence;
mod id;
mod identity;
mod index;
mod journal;
mod matcher;
mod model;
mod patch;
mod ruling;
mod version;

pub use error::Error;
pub use candidates::{
    GateQueueEntry, IdentityCandidate, IdentityOpinion, IdentityOpinionIn, OpinionVerdict, RecordSample,
    SHARED_HOSTS, confirm_exact_derived, confirm_opinion_backed, exact_derived_identities, file_identity_opinion,
    gate_queue, host_path, identity_candidates, identity_opinions_for, opinion_backed_identities,
};
pub use evidence::{EvidenceRow, Evaluated, combine, evaluate};
pub use id::GroupId;
pub use identity::{
    IdentityDecision, KeyClaim, KeyHit, PkgIdentity, Recommendation, SEARCH_MIN_CHARS, cna_key,
    coverage_for, decide_identity, identities_for, list_identities, matcher_v2, normalize_key,
    propose_identity, recommend, recommendations_for, search_identity_keys, search_packages,
    set_matcher_v2, set_untracked, unmapped_packages, vuln_packages, withdraw_proposed,
};
pub use journal::{
    CveMatch, SCHEMA_VERSION, add_alias, prior_rulings, aliases_for, clear_line_spec, decide, get_group, group_for,
    revoke_verdict,
    group_cve_details, line_spec_for, list_aliases, list_exposures, list_groups, list_line_specs,
    matches, open_in_memory, open_or_init, promotion_gate, remove_alias, scan, set_line_spec,
};
pub use index::{CpeProduct, KeyDetail, KeyVuln, VulnRecord, cpe_search, get_vuln, key_detail};
pub use matcher::{
    IdentityRef, MatchSet, PatchedMatch, RuledMatch, SourceStatement, VulnMatch, identity_preview, matches_v2,
};
pub use patch::{LocalPatch, local_patches_for, record_local_patches, vuln_ids_in_patch_name};
pub use ruling::{VulnRuling, revoke_ruling, rule_not_affected, rulings_for};
pub use model::{
    Applicability, Coverage, CveStatus, IdKind, IdentityState, Severity, Statement, Tier,
    ecosystem_is_authoritative,
};
pub use version::applicability;
pub use version_line::{compare, in_range};

use serde::{Deserialize, Serialize};

/// Outcome of a [`scan`]. `group` is `None` when the scan is clean (no
/// OSV hits); the journal still records a `Clean` sentinel so the gate
/// can distinguish clean from never-scanned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CveScanResult {
    pub source_name: String,
    pub version: String,
    pub purl: String,
    pub group: Option<CveGroup>,
    pub scan_id: GroupId,
    /// The package's coverage under the identity matcher; `None` when the
    /// journal still runs the schema-6 matcher.
    pub coverage: Option<Coverage>,
}

/// One CVE review unit: all OSV records affecting a single
/// `(source_name, version)`, plus its verdict history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CveGroup {
    pub id: GroupId,
    pub source_name: String,
    pub version: String,
    pub purl: String,
    /// All CVE aliases across matching OSV records (sorted, deduped).
    pub cve_ids: Vec<String>,
    /// The OSV record ids that matched (sorted, deduped).
    pub osv_ids: Vec<String>,
    /// Earliest fixed version across matching records, if any.
    pub fixed_version: Option<String>,
    /// How many of the group's CVEs are live (`Applicable` or
    /// `HigherBranchOnly`) -- i.e. not already fixed on our release branch.
    /// The headline "3 of 25" the review UI shows: `cve_ids.len()` total,
    /// `applicable_count` needing a human. Zero for a `FixedOnBranch` group.
    pub applicable_count: u32,
    /// The canonical ids a verdict is decided on (the blocking matches');
    /// identity matcher only (zero / `None` on a schema-6 row): the count
    /// per tier and the package's coverage at scan time.
    pub vuln_ids: Vec<String>,
    pub confirmed_count: u32,
    pub conflicting_count: u32,
    pub unversioned_count: u32,
    pub coverage: Option<Coverage>,
    pub max_severity: Severity,
    pub max_cvss: f32,
    pub max_epss: f32,
    pub kev_count: u32,
    pub summary: String,
    pub status: CveStatus,
    /// RFC3339 UTC millisecond timestamp of the most recent scan.
    pub scanned_at: String,
    /// Group-wide verdicts from before per-vulnerability review, oldest
    /// first; history only.
    pub verdicts: Vec<CveVerdict>,
    /// Per-vulnerability verdict history, oldest first.
    #[serde(default)]
    pub vuln_verdicts: Vec<VulnVerdict>,
    /// Advisory recommendations, oldest first; never a verdict.
    pub recommendations: Vec<Recommendation>,
}

/// A per-source line (branch) projection: the Lua snippet deciding which
/// release line a version belongs to for CVE tiering. Absent => the default
/// major.minor. Curation, stored in the journal, not the recipe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LineSpec {
    pub source_name: String,
    pub line_src: String,
    pub set_by: String,
    /// RFC3339 UTC millisecond timestamp.
    pub set_at: String,
}

/// An OSV package-name alias: an extra `pkg_name` a source's CVEs may be
/// filed under (openssl -> openssl3, curl -> libcurl). Curation in the
/// journal; unioned into the scan match query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PkgAlias {
    pub source_name: String,
    pub alias: String,
    pub set_by: String,
    /// RFC3339 UTC millisecond timestamp.
    pub set_at: String,
}

impl CveGroup {
    /// The canonical ids a verdict is decided on.
    pub fn blocking_ids(&self) -> std::collections::BTreeSet<String> {
        self.vuln_ids.iter().cloned().collect()
    }

    /// Each vulnerability's current verdict (its newest row, unless that
    /// row is `Revoked`).
    pub fn current_verdicts(&self) -> std::collections::BTreeMap<&str, &VulnVerdict> {
        let mut out = std::collections::BTreeMap::new();
        for v in &self.vuln_verdicts {
            if v.status == VerdictStatus::Revoked {
                out.remove(v.vuln_id.as_str());
            } else {
                out.insert(v.vuln_id.as_str(), v);
            }
        }
        out
    }
}

/// The current verdict on a vulnerability in another version of the same
/// package (see [`prior_rulings`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PriorRuling {
    pub group_id: GroupId,
    pub version: String,
    pub vuln_id: String,
    pub verdict: VulnVerdict,
}

/// What a per-vulnerability verdict row says; `Revoked` undoes the one
/// before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerdictStatus {
    AcceptedRisk,
    Waived,
    Rejected,
    Revoked,
}

impl VerdictStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            VerdictStatus::AcceptedRisk => "AcceptedRisk",
            VerdictStatus::Waived => "Waived",
            VerdictStatus::Rejected => "Rejected",
            VerdictStatus::Revoked => "Revoked",
        }
    }

    pub fn parse(s: &str) -> Option<VerdictStatus> {
        Some(match s {
            "AcceptedRisk" => VerdictStatus::AcceptedRisk,
            "Waived" => VerdictStatus::Waived,
            "Rejected" => VerdictStatus::Rejected,
            "Revoked" => VerdictStatus::Revoked,
            _ => return None,
        })
    }

    /// The verdict a reviewer decision records; `None` for a status that is
    /// not a decision.
    pub fn of_decision(s: CveStatus) -> Option<VerdictStatus> {
        match s {
            CveStatus::AcceptedRisk => Some(VerdictStatus::AcceptedRisk),
            CveStatus::Waived => Some(VerdictStatus::Waived),
            CveStatus::Rejected => Some(VerdictStatus::Rejected),
            _ => None,
        }
    }
}

/// One row of a vulnerability's verdict history in a group.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnVerdict {
    pub vuln_id: String,
    pub status: VerdictStatus,
    pub rationale: String,
    pub decided_by: String,
    /// RFC3339 UTC millisecond timestamp.
    pub decided_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CveVerdict {
    pub status: CveStatus,
    pub rationale: String,
    /// PASETO token `sub` (or operator-supplied actor) that decided.
    pub decided_by: String,
    /// RFC3339 UTC millisecond timestamp.
    pub decided_at: String,
}

/// One external reference attached to an OSV record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CveRef {
    #[serde(rename = "type")]
    pub kind: String,
    pub url: String,
}

/// Per-CVE detail for a group, re-joined from the OSV index at read time
/// (the group row stores only aggregates). Powers `cve-mcp`'s
/// `group_inspect` / `GET /groups/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CveDetail {
    pub osv_id: String,
    /// The OSV feed this record came from (`osv_vuln.ecosystem`: Debian,
    /// AlmaLinux, Alpine, Linux, ...). Lets the UI show provenance and
    /// corroboration -- a CVE flagged by several sources is higher-confidence
    /// than a Debian-only one.
    pub source: String,
    pub cve_aliases: Vec<String>,
    /// The highest CVSS vector string on the OSV record, if any.
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<f32>,
    pub epss_score: Option<f32>,
    pub epss_percentile: Option<f32>,
    pub kev: bool,
    /// The fix relevant to our version -- the `fixed` of the range we fall
    /// in (not an arbitrary earlier-branch fix).
    pub fixed_version: Option<String>,
    /// Branch-aware applicability tier (see [`Applicability`]); schema-6
    /// groups only.
    pub applicability: Option<Applicability>,
    /// Identity-matcher groups only: the tier, the CVSS source, and every
    /// source's statement with the identities behind it.
    pub tier: Option<Tier>,
    pub cvss_source: Option<String>,
    pub statements: Vec<SourceStatement>,
    /// When our release branch carries a fix for this CVE, the version it
    /// landed in -- the evidence behind `AlreadyFixedOnBranch` (fix at/below
    /// us) or an ahead-of-us `Applicable`. `None` for `HigherBranchOnly`.
    pub branch_fix: Option<String>,
    pub summary: String,
    pub refs: Vec<CveRef>,
}

/// Which groups [`list_groups`] returns; every set field must hold.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GroupFilter<'a> {
    pub status: Option<CveStatus>,
    pub source_name: Option<&'a str>,
    pub version: Option<&'a str>,
    pub min_severity: Option<Severity>,
    /// One or more blocking matches.
    pub applicable: bool,
    /// One or more KEV-listed CVEs.
    pub kev: bool,
    /// One or more matches of this tier.
    pub tier: Option<Tier>,
    pub coverage: Option<Coverage>,
}

/// Which exposures [`list_exposures`] returns; every set field must hold.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExposureFilter<'a> {
    pub source_name: Option<&'a str>,
    pub tier: Option<Tier>,
    pub kev: bool,
    /// No bump requested yet (`rebuild_proposed_at` NULL).
    pub unstamped: bool,
}

/// Keyset paging, newest first: rows after the one with id `after`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Page<'a> {
    pub after: Option<&'a str>,
    pub limit: usize,
}

impl Page<'_> {
    pub fn first(limit: usize) -> Self {
        Page { after: None, limit }
    }
}

/// A post-promotion exposure: a promoted package that gained a CVE after
/// it was built. Written by `cve-watcher`; surfaced read-only by `cve-mcp`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Exposure {
    pub id: String,
    pub source_name: String,
    pub version: String,
    /// The promoted package's release (the R in N-V-R) at detection time.
    /// `None` for exposures recorded before release capture was added.
    pub release: Option<u32>,
    pub purl: String,
    pub osv_id: String,
    /// Identity matcher rows only: the canonical id and the tier.
    pub vuln_id: Option<String>,
    pub tier: Option<Tier>,
    pub cve_aliases: Vec<String>,
    pub severity: Severity,
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<f32>,
    pub epss_score: Option<f32>,
    pub epss_percentile: Option<f32>,
    pub kev: bool,
    pub fixed_version: Option<String>,
    pub refs: Vec<CveRef>,
    pub detected_at: String,
    pub rebuild_proposed_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromotionBlocked {
    /// Under the identity matcher, the package has no decided identity:
    /// coverage neither mapped nor untracked. Checked before the status.
    NoIdentity { group_id: GroupId, coverage: Coverage },
    /// Hits present with no settling verdict (or new CVEs since the last
    /// verdict reset the group).
    NeedsReview {
        group_id: GroupId,
        cve_count: usize,
        max_severity: Severity,
    },
    /// A human rejected a vulnerability of this version; `rationale` names
    /// each rejected one.
    Rejected { group_id: GroupId, rationale: String },
    /// The package has never been scanned. Treated as `NeedsReview` for
    /// gate purposes: it blocks until a scan runs.
    NoScan,
    /// The journal could not be read. Fails closed, but names the real
    /// cause instead of reporting the package as never scanned.
    JournalUnreadable { message: String },
}

impl std::fmt::Display for PromotionBlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PromotionBlocked::NeedsReview {
                group_id,
                cve_count,
                max_severity,
            } => write!(
                f,
                "group {group_id} needs review: {cve_count} CVE(s), max severity {}",
                max_severity.as_str()
            ),
            PromotionBlocked::Rejected { group_id, rationale } => {
                write!(f, "group {group_id} rejected: {rationale}")
            }
            PromotionBlocked::NoIdentity { group_id, coverage } => write!(
                f,
                "no decided CVE identity (coverage {}): confirm one or untrack the package on group {group_id}",
                coverage.as_str()
            ),
            PromotionBlocked::NoScan => write!(f, "package has never been CVE-scanned"),
            PromotionBlocked::JournalUnreadable { message } => {
                write!(f, "CVE journal unreadable: {message}")
            }
        }
    }
}

impl std::error::Error for PromotionBlocked {}
