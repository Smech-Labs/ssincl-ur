//! CVE severity + group-status enums and their string/score mappings.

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

/// Lifecycle status of a CVE group (one per `(source_name, version)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CveStatus {
    /// Scanned, no OSV hits. The gate passes. Stored as a sentinel row so
    /// the gate can tell this apart from never-scanned.
    Clean,
    /// Hits present, no verdict yet. The gate blocks.
    NeedsReview,
    /// A human accepted the risk for the deployed version (rationale
    /// required). The gate passes.
    AcceptedRisk,
    /// A human judged the hit inapplicable -- false positive, feature not
    /// compiled, code path unreachable (rationale required). Gate passes.
    Waived,
    /// A human rejected the version. The gate blocks, permanently for this
    /// (name, version).
    Rejected,
}

impl CveStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CveStatus::Clean => "Clean",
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
            CveStatus::Clean | CveStatus::AcceptedRisk | CveStatus::Waived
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
