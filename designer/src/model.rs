//! State-machine enums for the design journal.
//!
//! Stored in SQLite as lowercase strings. The `as_str` / `from_str`
//! pair is the canonical mapping; downstream code that reads the
//! journal must round-trip through these.

use std::str::FromStr;

macro_rules! string_enum {
    (
        $(#[$meta:meta])*
        $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $s:literal ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $( $(#[$vmeta])* $variant ),+ }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $( Self::$variant => $s ),+ }
            }
        }

        impl FromStr for $name {
            type Err = String;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $( $s => Ok(Self::$variant), )+
                    other => Err(format!("unknown {}: {:?}", stringify!($name), other)),
                }
            }
        }
    };
}

string_enum!(
    /// `closures.state` -- closure-level lifecycle.
    ClosureState {
        Active    = "active",
        Paused    = "paused",
        Completed = "completed",
        Abandoned = "abandoned",
    }
);

string_enum!(
    /// `targets.state` -- per-recipe lifecycle.
    TargetState {
        Pending   = "pending",
        Building  = "building",
        Proposed  = "proposed",
        /// Reviewed + approved by a human, staged for promotion but not
        /// yet written to canonical. The ABI cascade uses this: a
        /// dependent is `Accepted` (its own review done) and held until
        /// its soname-bumping dependency is also accepted, then the whole
        /// set flushes to canonical atomically. See docs/design/abi-rebuild.md.
        Accepted  = "accepted",
        Promoted  = "promoted",
        Blocked   = "blocked",
        Abandoned = "abandoned",
    }
);

string_enum!(
    /// `targets.origin` -- who/what put the target into the closure.
    /// Read by the proposal rationale builder so the review surface
    /// attributes a candidate truthfully instead of guessing from the
    /// free-form `upstream` note.
    Origin {
        /// Human-driven: closure seed, `designer add-seed`, or an
        /// operator `candidate_submit` / `redo`.
        Operator       = "operator",
        /// An upstream-watcher routine version-bump candidate.
        UpstreamWatcher = "upstream-watcher",
        /// Designer's own autonomous dep-expansion. Kept for historical
        /// rows written by the retired seed-suggestion accept path.
        Converger      = "converger",
        /// A cve-watcher-driven bump: this recipe is exposed to a
        /// published vulnerability with a known upstream fix. The
        /// `cause` carries the CVE ids.
        CveWatcher     = "cve-watcher",
        /// An ABI cascade rebuild -- a dependency dropped a soname or
        /// rebuilt a rustlib at a new hash, so this consumer is
        /// release-bumped against the new ABI. Filed by designer's own
        /// in-process cascade or by bump-watcher's drift reconciler.
        /// The `cause` carries the capability vector.
        Abi            = "abi",
    }
);

impl Origin {
    /// The token the proposal rationale leads with. Short and
    /// scan-able in a review list; the enum's `as_str` stays the
    /// on-disk form.
    pub fn label(self) -> &'static str {
        match self {
            Origin::Operator => "Operator",
            Origin::UpstreamWatcher => "Upstream",
            Origin::Converger => "Dep",
            Origin::CveWatcher => "CVE",
            Origin::Abi => "ABI",
        }
    }
}

impl Default for Origin {
    fn default() -> Self {
        Origin::Operator
    }
}

/// Why a target is in a closure: who filed it plus the fact that
/// justifies it. Producers supply both; designer cannot infer "this
/// was a CVE" from a recipe. The pair travels together because a
/// re-file overwrites both -- an operator redo of a target a CVE bump
/// once owned is no longer CVE work.
///
/// `cause` is the origin-specific fragment the rationale prints after
/// the origin token, and it is data, not prose:
/// `CVE-2026-0001,CVE-2026-0134 [KEV]`,
/// `soname:libhogweed.so.6 -> libhogweed.so.8 from nettle`,
/// `of gnutls`. `None` for origins that need no qualifier (a routine
/// upstream bump is fully described by its version vector).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Attribution {
    pub origin: Origin,
    pub cause: Option<String>,
}

impl Attribution {
    /// The default: a human filed this by hand.
    pub fn operator() -> Self {
        Self::default()
    }

    /// An origin with no further qualifier.
    pub fn of(origin: Origin) -> Self {
        Self { origin, cause: None }
    }

    /// An origin plus its cause. An all-whitespace cause is dropped so
    /// the rationale never renders a dangling separator.
    pub fn new(origin: Origin, cause: impl Into<String>) -> Self {
        let cause = cause.into();
        let cause = cause.trim().to_string();
        Self {
            origin,
            cause: (!cause.is_empty()).then_some(cause),
        }
    }
}

string_enum!(
    /// `attempts.verdict` -- classifier outcome.
    AttemptVerdict {
        Pass            = "pass",
        FailConfigure   = "fail_configure",
        FailCompile     = "fail_compile",
        FailLink        = "fail_link",
        FailTest        = "fail_test",
        FailRepro       = "fail_repro",
        FailClassify    = "fail_classify",
        FailDepMissing  = "fail_dep_missing",
        Timeout         = "timeout",
        Error           = "error",
    }
);

string_enum!(
    /// `promotions.state` -- where one member's canonical write got to.
    PromotionState {
        /// The intent row is written and the commit has not been
        /// confirmed. A registry holding one of these is mid-promotion.
        Committing = "committing",
        /// The commit exists and the target advanced, in one
        /// transaction.
        Committed  = "committed",
        /// Recovery found no commit for it. The target stayed
        /// `accepted` and can be promoted again.
        Aborted    = "aborted",
    }
);

string_enum!(
    /// `proposals.state` -- promotion review lifecycle.
    ProposalState {
        Pending   = "pending",
        Approved  = "approved",
        Rejected  = "rejected",
        Withdrawn = "withdrawn",
    }
);

string_enum!(
    /// `blocks.state` -- human-input request lifecycle.
    BlockState {
        Open      = "open",
        Resolved  = "resolved",
        Withdrawn = "withdrawn",
    }
);

string_enum!(
    /// `blocks.kind` -- why designer is asking for help (or, for
    /// the `WaitingOnTarget` variant, what designer is automatically
    /// pausing on).
    BlockKind {
        NovelFailure         = "novel_failure",
        RustChangeNeeded     = "rust_change_needed",
        ConflictingOptions   = "conflicting_options",
        LicenseUnclear       = "license_unclear",
        /// The pre-build malware scan could not run at all (journal
        /// unwritable, unreachable upstream, unreadable archive).
        /// Findings themselves never block a build -- only the scan
        /// failing to run does.
        MalwareUnclear       = "malware_unclear",
        UpstreamChoice       = "upstream_choice",
        BudgetExhausted      = "budget_exhausted",
        DepInferenceUncertain = "dep_inference_uncertain",
        /// Target X is paused until target Y reaches `proposed`.
        /// The `blocks.waiting_for_target_id` column points at Y;
        /// when Y transitions to `proposed` the journal auto-
        /// resolves the block and returns X to `building`.
        WaitingOnTarget      = "waiting_on_target",
        /// Detected cycle in the wait-graph; operator must break it.
        DepCycle             = "dep_cycle",
        /// Target row exists but has `recipe_path = NULL` -- designer
        /// knows the package name but not where to fetch the source.
        /// Resolved via the `seed_attach_upstream` MCP tool, which
        /// fetches + verifies + writes a stub recipe and points the
        /// target at it.
        UpstreamUrlMissing   = "upstream_url_missing",
        /// Retired with the knowledge rules (migration 0027); no
        /// producer remains. Kept so historical rows still parse.
        MutationNoProgress   = "mutation_no_progress",
        /// Retired with the knowledge rules (migration 0027); no
        /// producer remains. Kept so historical rows still parse.
        PatchHint            = "patch_hint",
    }
);

string_enum!(
    /// `license_scans.status` -- who recorded the scan verdict and
    /// whether it still needs a human. The promotion gate accepts
    /// everything except `NeedsReview`.
    LicenseScanStatus {
        /// Legacy agent-attached row (pre-0013 `license_attach`),
        /// grandfathered as valid at promotion.
        Attached    = "attached",
        /// Daemon-run scan, unambiguous verdict. The runner fetched
        /// the sources itself and recorded the computed aggregate;
        /// no agent was in the chain of custody.
        Auto        = "auto",
        /// Daemon-run scan, ambiguous (NOASSERTION aggregate,
        /// low-confidence hits, or a [license_scan] policy block in
        /// the recipe). Builds proceed; promotion refuses until a
        /// curator resolves the aggregate.
        NeedsReview = "needs_review",
        /// A curator decided the final aggregate via the RBAC'd
        /// designer-api route; resolved_by is the token sub.
        Resolved    = "resolved",
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_every_variant() {
        // A sample value per enum -- if any of these breaks the
        // FromStr is wrong, and downstream journal reads can't
        // recover state.
        let pairs: &[(&str, fn(&str) -> bool)] = &[
            ("active", |s| ClosureState::from_str(s).is_ok()),
            ("paused", |s| ClosureState::from_str(s).is_ok()),
            ("completed", |s| ClosureState::from_str(s).is_ok()),
            ("abandoned", |s| ClosureState::from_str(s).is_ok()),
            ("pending", |s| TargetState::from_str(s).is_ok()),
            ("building", |s| TargetState::from_str(s).is_ok()),
            ("proposed", |s| TargetState::from_str(s).is_ok()),
            ("promoted", |s| TargetState::from_str(s).is_ok()),
            ("blocked", |s| TargetState::from_str(s).is_ok()),
            ("pass", |s| AttemptVerdict::from_str(s).is_ok()),
            ("fail_repro", |s| AttemptVerdict::from_str(s).is_ok()),
            ("open", |s| BlockState::from_str(s).is_ok()),
            ("resolved", |s| BlockState::from_str(s).is_ok()),
            ("novel_failure", |s| BlockKind::from_str(s).is_ok()),
            ("budget_exhausted", |s| BlockKind::from_str(s).is_ok()),
            ("patch_hint", |s| BlockKind::from_str(s).is_ok()),
            ("mutation_no_progress", |s| BlockKind::from_str(s).is_ok()),
            ("attached", |s| LicenseScanStatus::from_str(s).is_ok()),
            ("auto", |s| LicenseScanStatus::from_str(s).is_ok()),
            ("needs_review", |s| LicenseScanStatus::from_str(s).is_ok()),
            ("resolved", |s| LicenseScanStatus::from_str(s).is_ok()),
        ];
        for (s, f) in pairs {
            assert!(f(s), "round-trip {s:?} failed");
        }
    }

    #[test]
    fn unknown_strings_rejected() {
        assert!(ClosureState::from_str("alive").is_err());
        assert!(TargetState::from_str("done").is_err());
        assert!(AttemptVerdict::from_str("ok").is_err());
        assert!(BlockState::from_str("closed").is_err());
    }

    #[test]
    fn as_str_is_canonical() {
        assert_eq!(ClosureState::Active.as_str(), "active");
        assert_eq!(TargetState::Building.as_str(), "building");
        assert_eq!(AttemptVerdict::FailLink.as_str(), "fail_link");
        assert_eq!(BlockKind::RustChangeNeeded.as_str(), "rust_change_needed");
    }
}
