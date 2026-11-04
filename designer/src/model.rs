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
            pub const ALL: &'static [Self] = &[$( Self::$variant ),+];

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
    #[derive(Default)]
    Origin {
        /// Human-driven: closure seed, `designer add-seed`, or an
        /// operator `candidate_submit` / `redo`.
        #[default]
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

/// Someone outside the project who wrote a candidate the operator filed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contributor {
    pub name: String,
    pub email: String,
}

impl Contributor {
    /// `Name <email>`, the git ident spelling; refused rather than scrubbed,
    /// since a silently mangled credit misattributes the work.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("contributor {raw:?}: {why}, expected \"Name <email>\"");
        if !raw.chars().all(|c| c.is_ascii() && !c.is_ascii_control()) {
            return Err(bad("must be printable ASCII"));
        }
        let (name, rest) = raw.trim().split_once('<').ok_or_else(|| bad("no <email>"))?;
        let email = rest.strip_suffix('>').ok_or_else(|| bad("must end in >"))?;
        let (name, email) = (name.trim(), email.trim());
        if name.is_empty() || name.contains('>') {
            return Err(bad("empty or malformed name"));
        }
        if email.contains(['<', '>', ' ']) || !email.contains('@') {
            return Err(bad("malformed email"));
        }
        Ok(Self { name: name.to_string(), email: email.to_string() })
    }

    pub fn ident(&self) -> String {
        format!("{} <{}>", self.name, self.email)
    }
}

/// The credit a promotion commit gives: the contributor authors it, the
/// pull request it came from is linked and closed. See
/// docs/design/registry-git.md "Identity".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credit {
    pub contributor: Option<Contributor>,
    pub pull_request: Option<String>,
}

impl Credit {
    pub fn is_empty(&self) -> bool {
        self.contributor.is_none() && self.pull_request.is_none()
    }

    /// A full http(s) URL: the closing keyword only resolves an absolute reference.
    pub fn parse_pull_request(raw: &str) -> Result<String, String> {
        let url = raw.trim();
        let ok = (url.starts_with("https://") || url.starts_with("http://"))
            && url.chars().all(|c| c.is_ascii_graphic());
        if !ok {
            return Err(format!("pull_request {raw:?}: must be one http(s) URL"));
        }
        Ok(url.to_string())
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
        /// A build dep is pinned to an N-V-R no repo has built AND no live
        /// closure member is going to publish -- the pin's target is
        /// abandoned, is building something else, or does not exist. A
        /// `WaitingOnTarget` hold here would never auto-resolve, so the
        /// scheduling fact is surfaced as a real block instead.
        PinUnbackable        = "pin_unbackable",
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
    fn a_contributor_parses_the_git_ident_spelling() {
        let c = Contributor::parse("  Dan Partelly <2435356+DanPartelly@users.noreply.github.com> ")
            .unwrap();
        assert_eq!(c.name, "Dan Partelly");
        assert_eq!(c.email, "2435356+DanPartelly@users.noreply.github.com");
        assert_eq!(c.ident(), "Dan Partelly <2435356+DanPartelly@users.noreply.github.com>");
    }

    #[test]
    fn a_malformed_contributor_is_refused_not_scrubbed() {
        for raw in [
            "Dan",
            "<d@x.org>",
            "Dan <d@x.org",
            "Dan <dx.org>",
            "Dan <d @x.org>",
            "Dan <a<d@x.org>",
            "D>n <d@x.org>",
            "Dan\n <d@x.org>",
            "Dan\u{e9} <d@x.org>",
        ] {
            assert!(Contributor::parse(raw).is_err(), "{raw:?} parsed");
        }
    }

    #[test]
    fn a_pull_request_must_be_one_absolute_url() {
        assert_eq!(
            Credit::parse_pull_request(" https://code.example/o/r/pulls/3 ").unwrap(),
            "https://code.example/o/r/pulls/3"
        );
        assert!(Credit::parse_pull_request("http://h/o/r/pulls/3").is_ok());
        for raw in ["#3", "pulls/3", "https://h/o r", "ftp://h/x", "https://h/\u{e9}"] {
            assert!(Credit::parse_pull_request(raw).is_err(), "{raw:?} parsed");
        }
    }

    #[test]
    fn an_empty_credit_is_empty() {
        assert!(Credit::default().is_empty());
        assert!(!Credit { contributor: None, pull_request: Some("https://h/p".into()) }.is_empty());
    }

    fn round_trips<T>(all: &[T], as_str: fn(T) -> &'static str)
    where
        T: Copy + PartialEq + std::fmt::Debug + FromStr<Err = String>,
    {
        let mut seen = std::collections::BTreeSet::new();
        for &v in all {
            assert_eq!(T::from_str(as_str(v)), Ok(v));
            assert!(seen.insert(as_str(v)), "{v:?} shares its string");
        }
    }

    #[test]
    fn round_trip_every_variant() {
        round_trips(ClosureState::ALL, ClosureState::as_str);
        round_trips(TargetState::ALL, TargetState::as_str);
        round_trips(Origin::ALL, Origin::as_str);
        round_trips(AttemptVerdict::ALL, AttemptVerdict::as_str);
        round_trips(PromotionState::ALL, PromotionState::as_str);
        round_trips(ProposalState::ALL, ProposalState::as_str);
        round_trips(BlockState::ALL, BlockState::as_str);
        round_trips(BlockKind::ALL, BlockKind::as_str);
        round_trips(LicenseScanStatus::ALL, LicenseScanStatus::as_str);
        assert_eq!(Origin::default(), Origin::Operator);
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
