use serde::{Deserialize, Serialize};

/// CVSS-derived qualitative severity. Ordered: `Unknown < Low < Medium
/// < High < Critical`, so `max()` over a group's records gives the
/// headline severity and threshold comparisons (`>= High`) work directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Map a CVSS base score (0.0-10.0) to the standard qualitative band.
    /// A 0.0 (or negative/garbage) score is `Unknown` -- "none" and "we
    /// don't know" collapse for gate purposes.
    pub fn from_score(score: f32) -> Self {
        if score >= 9.0 {
            Severity::Critical
        } else if score >= 7.0 {
            Severity::High
        } else if score >= 4.0 {
            Severity::Medium
        } else if score > 0.0 {
            Severity::Low
        } else {
            Severity::Unknown
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Unknown => "Unknown",
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
            Severity::Critical => "Critical",
        }
    }

    /// Parse a stored severity string. Unrecognized input is `Unknown`
    /// rather than an error: a foreign or future variant must never wedge
    /// a scan.
    pub fn parse(s: &str) -> Self {
        match s {
            "Low" => Severity::Low,
            "Medium" => Severity::Medium,
            "High" => Severity::High,
            "Critical" => Severity::Critical,
            _ => Severity::Unknown,
        }
    }
}

/// Applicability of one matched OSV record to our version, decided by the
/// release branch its fixes land on. `branch(V)` is V's `major.minor`
/// prefix (3.5.7 -> "3.5"). Distro OSV records express every branch's fix
/// as a `[0, fixed)` range, so a higher branch's fix spuriously covers a
/// lower-branch version; this tier is what tells those apart. Computed
/// each scan -- never a human verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Applicability {
    /// Our branch shipped a fix at or below our version -- we already carry
    /// it. Not applicable; suppressed from the review count.
    AlreadyFixedOnBranch,
    /// A same-branch fix lands ahead of our version, or an open (unfixed)
    /// range matched. Genuinely affected.
    Applicable,
    /// Only cross-branch `[0, higher-branch fixed)` ranges matched, with no
    /// same-branch range at all. The distro `introduced=0` is almost
    /// certainly coarse (true introduced is on that higher branch). Kept in
    /// review, flagged to verify against an upstream-authoritative source.
    HigherBranchOnly,
}

impl Applicability {
    pub fn as_str(self) -> &'static str {
        match self {
            Applicability::AlreadyFixedOnBranch => "AlreadyFixedOnBranch",
            Applicability::Applicable => "Applicable",
            Applicability::HigherBranchOnly => "HigherBranchOnly",
        }
    }

    /// Whether this tier counts toward a group's "needs a human" total.
    /// `AlreadyFixedOnBranch` does not; the other two do.
    pub fn is_live(self) -> bool {
        !matches!(self, Applicability::AlreadyFixedOnBranch)
    }
}

/// Whether an OSV ecosystem's ranges are upstream-authoritative (precise
/// `introduced`) rather than a distro tracker's coarse `[0, fixed)` per
/// branch. Distro feeds set `introduced=0` for every branch's fix, so a
/// higher branch's fix spuriously covers a lower-branch version. When an
/// authoritative record for the same CVE exists, the matcher prefers it
/// and drops the distro record for that CVE. Unknown ecosystems are
/// treated as authoritative (safe: they never suppress a distro record).
pub fn ecosystem_is_authoritative(ecosystem: &str) -> bool {
    !matches!(
        ecosystem,
        "Debian"
            | "Alpine"
            | "AlmaLinux"
            | "Linux"
            | "Ubuntu"
            | "Rocky Linux"
            | "openSUSE"
            | "SUSE"
            | "Red Hat"
            | "Chainguard"
            | "Wolfi"
            | "Mageia"
    )
}

/// Lifecycle status of a CVE group (one per `(source_name, version)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CveStatus {
    /// Scanned, no OSV hits. The gate passes. Stored as a sentinel row so
    /// the gate can tell this apart from never-scanned.
    Clean,
    /// Scanned, every matched CVE is already fixed on our release branch
    /// (`AlreadyFixedOnBranch`). Auto-cleared, no human needed; the gate
    /// passes. Recomputed each scan, so a newly-appearing live CVE reopens
    /// it to `NeedsReview`.
    FixedOnBranch,
    /// Hits present, no verdict yet. The gate blocks.
    NeedsReview,
    /// A human accepted the risk for the deployed version (rationale
    /// required). The gate passes.
    AcceptedRisk,
    /// A human judged the hit inapplicable -- false positive, feature not
    /// compiled, code path unreachable (rationale required). Gate passes.
    Waived,
    /// A human rejected one of the group's vulnerabilities. The gate blocks
    /// until that verdict is undone or the vulnerability leaves the group.
    Rejected,
}

impl CveStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CveStatus::Clean => "Clean",
            CveStatus::FixedOnBranch => "FixedOnBranch",
            CveStatus::NeedsReview => "NeedsReview",
            CveStatus::AcceptedRisk => "AcceptedRisk",
            CveStatus::Waived => "Waived",
            CveStatus::Rejected => "Rejected",
        }
    }

    /// Parse a stored status string. Returns `None` for unrecognized
    /// input so a corrupt journal surfaces rather than silently passing
    /// the gate.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Clean" => Some(CveStatus::Clean),
            "FixedOnBranch" => Some(CveStatus::FixedOnBranch),
            "NeedsReview" => Some(CveStatus::NeedsReview),
            "AcceptedRisk" => Some(CveStatus::AcceptedRisk),
            "Waived" => Some(CveStatus::Waived),
            "Rejected" => Some(CveStatus::Rejected),
            _ => None,
        }
    }

    /// Whether this status lets a package through `promotion_gate`.
    pub fn passes_gate(self) -> bool {
        matches!(
            self,
            CveStatus::Clean
                | CveStatus::FixedOnBranch
                | CveStatus::AcceptedRisk
                | CveStatus::Waived
        )
    }

    /// Whether a reviewer may set this status via `decide`. `Clean` and
    /// `NeedsReview` are scanner states, not decisions.
    pub fn is_decision(self) -> bool {
        matches!(
            self,
            CveStatus::AcceptedRisk | CveStatus::Waived | CveStatus::Rejected
        )
    }
}

/// One source's verdict on one package version for one vulnerability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Statement {
    Affected,
    Unaffected,
    /// The source names the package but gives no usable version data.
    Unknown,
}

/// How the statements of all sources combine for one package version
/// (docs/design/vulnerability-data.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Tier {
    Confirmed,
    Conflicting,
    Unversioned,
    NotAffected,
}

/// How a vulnerability record names a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IdKind {
    Cpe,
    Cna,
    Repo,
    Osv,
    /// A distribution's own package name: secondary, never coverage.
    Distro,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IdentityState {
    Confirmed,
    Derived,
    Proposed,
    Rejected,
}

/// Whether CVE data is available for a package at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Coverage {
    /// At least one confirmed identity.
    Mapped,
    /// Matching only through derived identities.
    Derived,
    /// No matching identity: no CVE data, never to be read as clean.
    Unmapped,
    /// A curator recorded that the package has no external identity.
    Untracked,
}

macro_rules! str_enum {
    ($t:ty { $($v:ident => $s:literal),+ $(,)? }) => {
        impl $t {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$v => $s),+ }
            }
            /// `None` for unrecognized input, so a corrupt row surfaces.
            pub fn parse(s: &str) -> Option<Self> {
                match s { $($s => Some(Self::$v),)+ _ => None }
            }
        }
    };
}

str_enum!(Statement { Affected => "affected", Unaffected => "unaffected", Unknown => "unknown" });
str_enum!(Tier {
    Confirmed => "Confirmed",
    Conflicting => "Conflicting",
    Unversioned => "Unversioned",
    NotAffected => "NotAffected",
});
str_enum!(IdKind { Cpe => "cpe", Cna => "cna", Repo => "repo", Osv => "osv", Distro => "distro" });
str_enum!(IdentityState {
    Confirmed => "confirmed",
    Derived => "derived",
    Proposed => "proposed",
    Rejected => "rejected",
});
str_enum!(Coverage {
    Mapped => "Mapped",
    Derived => "Derived",
    Unmapped => "Unmapped",
    Untracked => "Untracked",
});

impl IdentityState {
    /// Whether an identity in this state ties records to the package.
    pub fn matches(self) -> bool {
        matches!(self, IdentityState::Confirmed | IdentityState::Derived)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_from_score_bands() {
        assert_eq!(Severity::from_score(-1.0), Severity::Unknown);
        assert_eq!(Severity::from_score(0.0), Severity::Unknown);
        assert_eq!(Severity::from_score(0.1), Severity::Low);
        assert_eq!(Severity::from_score(3.9), Severity::Low);
        assert_eq!(Severity::from_score(4.0), Severity::Medium);
        assert_eq!(Severity::from_score(6.9), Severity::Medium);
        assert_eq!(Severity::from_score(7.0), Severity::High);
        assert_eq!(Severity::from_score(8.9), Severity::High);
        assert_eq!(Severity::from_score(9.0), Severity::Critical);
        assert_eq!(Severity::from_score(10.0), Severity::Critical);
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Unknown);
        assert!(Severity::High >= Severity::High);
    }

    #[test]
    fn severity_str_roundtrip() {
        for s in [
            Severity::Unknown,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(Severity::parse(s.as_str()), s);
        }
        assert_eq!(Severity::parse("bogus"), Severity::Unknown);
    }

    #[test]
    fn status_str_roundtrip() {
        for s in [
            CveStatus::Clean,
            CveStatus::FixedOnBranch,
            CveStatus::NeedsReview,
            CveStatus::AcceptedRisk,
            CveStatus::Waived,
            CveStatus::Rejected,
        ] {
            assert_eq!(CveStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(CveStatus::parse("nope"), None);
    }

    #[test]
    fn fixed_on_branch_passes_gate_but_is_not_a_decision() {
        assert!(CveStatus::FixedOnBranch.passes_gate());
        assert!(!CveStatus::FixedOnBranch.is_decision());
    }

    #[test]
    fn applicability_str_and_liveness() {
        assert_eq!(Applicability::AlreadyFixedOnBranch.as_str(), "AlreadyFixedOnBranch");
        assert_eq!(Applicability::Applicable.as_str(), "Applicable");
        assert_eq!(Applicability::HigherBranchOnly.as_str(), "HigherBranchOnly");
        assert!(!Applicability::AlreadyFixedOnBranch.is_live());
        assert!(Applicability::Applicable.is_live());
        assert!(Applicability::HigherBranchOnly.is_live());
    }

    #[test]
    fn new_enums_roundtrip() {
        for v in [Statement::Affected, Statement::Unaffected, Statement::Unknown] {
            assert_eq!(Statement::parse(v.as_str()), Some(v));
        }
        for v in [Tier::Confirmed, Tier::Conflicting, Tier::Unversioned, Tier::NotAffected] {
            assert_eq!(Tier::parse(v.as_str()), Some(v));
        }
        for v in [IdKind::Cpe, IdKind::Cna, IdKind::Repo, IdKind::Osv, IdKind::Distro] {
            assert_eq!(IdKind::parse(v.as_str()), Some(v));
        }
        for v in [
            IdentityState::Confirmed,
            IdentityState::Derived,
            IdentityState::Proposed,
            IdentityState::Rejected,
        ] {
            assert_eq!(IdentityState::parse(v.as_str()), Some(v));
        }
        for v in [Coverage::Mapped, Coverage::Derived, Coverage::Unmapped, Coverage::Untracked] {
            assert_eq!(Coverage::parse(v.as_str()), Some(v));
        }
        assert_eq!(Tier::parse("confirmed"), None);
        assert_eq!(IdKind::parse("CPE"), None);
    }

    #[test]
    fn only_confirmed_and_derived_identities_match() {
        assert!(IdentityState::Confirmed.matches());
        assert!(IdentityState::Derived.matches());
        assert!(!IdentityState::Proposed.matches());
        assert!(!IdentityState::Rejected.matches());
    }

    #[test]
    fn status_gate_and_decision_predicates() {
        assert!(CveStatus::Clean.passes_gate());
        assert!(CveStatus::AcceptedRisk.passes_gate());
        assert!(CveStatus::Waived.passes_gate());
        assert!(!CveStatus::NeedsReview.passes_gate());
        assert!(!CveStatus::Rejected.passes_gate());

        assert!(CveStatus::AcceptedRisk.is_decision());
        assert!(CveStatus::Waived.is_decision());
        assert!(CveStatus::Rejected.is_decision());
        assert!(!CveStatus::Clean.is_decision());
        assert!(!CveStatus::NeedsReview.is_decision());
    }
}
