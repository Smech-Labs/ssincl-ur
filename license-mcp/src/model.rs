//! Domain types persisted in the journal.
//!
//! Today: just [`PatternStatus`], the lifecycle enum for the
//! `patterns` table. More types land here as the corpus grows
//! more state (scan rows, unknowns rows, blacklist rows, etc.).

use std::fmt;

/// Lifecycle state of a pattern in the corpus.
///
/// State machine (only these transitions are legal; the journal
/// enforces them):
///
/// ```text
///   Candidate --promote--> Proposed --promote--> Curated
///        \                    |                     |
///         \                   v                     v
///          \--------------> Retired <---------------/
/// ```
///
/// - `Candidate`: agent-proposed (via `resolve_unknown`), no
///   human has signed off yet. Not used at match time -- a
///   candidate pattern that fired would mean the agent's
///   judgment was acted on without review, which the design
///   rejects.
/// - `Proposed`: one human has confirmed the
///   (snippet, spdx) tuple. Active at match time so the corpus
///   can grow by use. Hit count is incremented on each match.
/// - `Curated`: a second human confirm after hit_count >= 5,
///   meaning the pattern has fired repeatedly in real scans
///   without retraction. Treated identically to Proposed at
///   match time -- the distinction is for ops dashboards
///   ("how much of the corpus is battle-tested?").
/// - `Retired`: removed from active matching. Stays in the
///   journal so a frozen-corpus replay reproduces the same
///   verdicts a past scan recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PatternStatus {
    Candidate,
    Proposed,
    Curated,
    Retired,
}

impl PatternStatus {
    /// Canonical wire/storage form. Stable: changes here cascade
    /// into the SQL `status` column and break replay
    /// reproducibility, so they must come with a migration.
    pub fn as_str(self) -> &'static str {
        match self {
            PatternStatus::Candidate => "candidate",
            PatternStatus::Proposed => "proposed",
            PatternStatus::Curated => "curated",
            PatternStatus::Retired => "retired",
        }
    }

    /// Parse the storage form back into the enum. Returns None
    /// for unknown strings; callers should treat that as journal
    /// corruption (a status the current binary doesn't know
    /// about, written by a future binary).
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "candidate" => Some(PatternStatus::Candidate),
            "proposed" => Some(PatternStatus::Proposed),
            "curated" => Some(PatternStatus::Curated),
            "retired" => Some(PatternStatus::Retired),
            _ => None,
        }
    }

    /// `true` when patterns in this status participate in
    /// fuzzy matching. False for Candidate (not human-confirmed
    /// yet) and Retired (deliberately removed).
    pub fn is_active_in_matching(self) -> bool {
        matches!(self, PatternStatus::Proposed | PatternStatus::Curated)
    }
}

impl fmt::Display for PatternStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [PatternStatus; 4] = [
        PatternStatus::Candidate,
        PatternStatus::Proposed,
        PatternStatus::Curated,
        PatternStatus::Retired,
    ];

    #[test]
    fn as_str_and_from_str_round_trip_each_variant() {
        for (st, s) in [
            (PatternStatus::Candidate, "candidate"),
            (PatternStatus::Proposed, "proposed"),
            (PatternStatus::Curated, "curated"),
            (PatternStatus::Retired, "retired"),
        ] {
            assert_eq!(st.as_str(), s);
            assert_eq!(st.to_string(), s);
            assert_eq!(PatternStatus::from_str(s), Some(st));
        }
    }

    #[test]
    fn from_str_rejects_unknown() {
        assert_eq!(PatternStatus::from_str("bogus"), None);
        assert_eq!(PatternStatus::from_str(""), None);
        assert_eq!(PatternStatus::from_str("Candidate"), None);
    }

    #[test]
    fn only_proposed_and_curated_match() {
        for st in ALL {
            let expect = matches!(st, PatternStatus::Proposed | PatternStatus::Curated);
            assert_eq!(st.is_active_in_matching(), expect, "{st:?}");
        }
        // Pin the exact truth table so a `matches!`-to-bool mutation flips.
        assert!(!PatternStatus::Candidate.is_active_in_matching());
        assert!(PatternStatus::Proposed.is_active_in_matching());
        assert!(PatternStatus::Curated.is_active_in_matching());
        assert!(!PatternStatus::Retired.is_active_in_matching());
    }
}
