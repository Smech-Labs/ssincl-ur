//! Property tests: arbitrary wire values survive a JSON ser/de
//! round-trip byte-identically. Covers the four types the spec calls
//! out (Job, Run, JobEvent, LogEvent) plus the DTOs they nest.

use autobuilder_api::{
    ArtifactRef, BuildMode, CheckCounts, Job, JobEvent, JobFailureKind, JobKind, JobState, LogEvent, LogStream, Run,
    RunSummary, Scope, Trigger,
};
use proptest::prelude::*;

fn roundtrips<T>(v: &T)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let s = serde_json::to_string(v).expect("serialize");
    let back: T = serde_json::from_str(&s).expect("deserialize");
    assert_eq!(v, &back, "round-trip mismatch via JSON: {s}");
    // Re-serialize the decoded value: bytes must be identical.
    let s2 = serde_json::to_string(&back).expect("reserialize");
    assert_eq!(s, s2, "non-idempotent serialization: {s} != {s2}");
}

fn arb_job_state() -> impl Strategy<Value = JobState> {
    prop_oneof![
        Just(JobState::Pending),
        Just(JobState::Running),
        Just(JobState::Succeeded),
        Just(JobState::Failed),
        Just(JobState::Skipped),
        Just(JobState::Cancelled),
        Just(JobState::Interrupted),
    ]
}

fn arb_failure_kind() -> impl Strategy<Value = JobFailureKind> {
    prop_oneof![
        Just(JobFailureKind::Compile),
        Just(JobFailureKind::Repro),
        Just(JobFailureKind::Sandbox),
        Just(JobFailureKind::Interrupted),
        Just(JobFailureKind::Other),
    ]
}

fn arb_build_mode() -> impl Strategy<Value = BuildMode> {
    prop_oneof![Just(BuildMode::Bootstrap), Just(BuildMode::Release)]
}

fn arb_job_kind() -> impl Strategy<Value = JobKind> {
    prop_oneof![Just(JobKind::Build), Just(JobKind::Compose)]
}

fn arb_trigger() -> impl Strategy<Value = Trigger> {
    prop_oneof![
        any::<String>().prop_map(|git_sha| Trigger::RegistryPush { git_sha }),
        Just(Trigger::Scheduled),
        any::<String>().prop_map(|operator| Trigger::Manual { operator }),
    ]
}

fn arb_artifact() -> impl Strategy<Value = ArtifactRef> {
    (
        any::<String>(),
        any::<String>(),
        any::<String>(),
        any::<u64>(),
        any::<String>(),
        any::<String>(),
    )
        .prop_map(|(name, subpkg, version, release, arch, sha256)| ArtifactRef {
            name,
            subpkg,
            version,
            release,
            arch,
            sha256,
        })
}

fn arb_check_counts() -> impl Strategy<Value = CheckCounts> {
    (
        (any::<u32>(), any::<u32>(), any::<u32>(), any::<u32>(), any::<u32>()),
        any::<String>(),
        proptest::collection::btree_map(any::<String>(), any::<i64>(), 0..4),
    )
        .prop_map(|((passed, failed, skipped, errored, xfailed), status, extra)| CheckCounts {
            passed,
            failed,
            skipped,
            errored,
            xfailed,
            status,
            extra,
        })
}

fn arb_job() -> impl Strategy<Value = Job> {
    let ident =
        (any::<String>(), any::<String>(), any::<String>(), arb_job_kind(), arb_job_state());
    let timing = (
        proptest::option::of(any::<String>()),
        proptest::option::of(any::<String>()),
        proptest::option::of(any::<u64>()),
        proptest::collection::vec(arb_artifact(), 0..4),
    );
    let tail = (
        proptest::option::of(any::<String>()),
        proptest::option::of(arb_failure_kind()),
        any::<String>(),
        any::<u64>(),
        proptest::option::of(arb_check_counts()),
    );
    (ident, timing, tail).prop_map(
        |(
            (id, run_id, recipe, kind, state),
            (started_at, finished_at, duration_s, artifacts),
            (log_path, failure_kind, version, release, check),
        )| Job {
            id: id.into(),
            run_id: run_id.into(),
            recipe: recipe.into(),
            kind,
            state,
            started_at,
            finished_at,
            duration_s,
            artifacts,
            log_path,
            failure_kind,
            version,
            release,
            check,
        },
    )
}

fn arb_run_summary() -> impl Strategy<Value = RunSummary> {
    (
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
    )
        .prop_map(
            |(recipes_total, recipes_ok, recipes_fail, recipes_skip)| {
                RunSummary {
                    recipes_total,
                    recipes_ok,
                    recipes_fail,
                    recipes_skip,
                }
            },
        )
}

fn arb_run() -> impl Strategy<Value = Run> {
    // Two groups rather than one flat tuple: proptest implements Strategy
    // for tuples up to 10 wide, and `kind` is the eleventh field.
    let ident = (any::<String>(), arb_trigger(), arb_build_mode(), arb_job_kind());
    let rest = (
        any::<String>(),
        any::<String>(),
        any::<String>(),
        any::<String>(),
        proptest::option::of(any::<String>()),
        arb_run_summary(),
        proptest::option::of(any::<String>()),
    );
    (ident, rest).prop_map(
        |(
            (id, trigger, mode, kind),
            (registry, registry_sha, stage_repo, started_at, finished_at, summary, recipe_path),
        )| Run {
            id: id.into(),
            trigger,
            mode,
            kind,
            registry: registry.into(),
            registry_sha,
            stage_repo: stage_repo.into(),
            started_at,
            finished_at,
            summary,
            recipe_path,
        },
    )
}

fn arb_log_stream() -> impl Strategy<Value = LogStream> {
    prop_oneof![Just(LogStream::Stdout), Just(LogStream::Stderr)]
}

fn arb_log_event() -> impl Strategy<Value = LogEvent> {
    (any::<String>(), arb_log_stream(), any::<String>())
        .prop_map(|(ts, stream, line)| LogEvent { ts, stream, line })
}

fn arb_job_event() -> impl Strategy<Value = JobEvent> {
    prop_oneof![
        (any::<String>(), arb_job_state(), arb_job_state())
            .prop_map(|(ts, from, to)| JobEvent::StateChange { ts, from, to }),
        (any::<String>(), any::<String>())
            .prop_map(|(ts, phase)| JobEvent::PhaseStart { ts, phase }),
        (any::<String>(), any::<String>(), any::<u64>())
            .prop_map(|(ts, phase, duration_s)| JobEvent::PhaseEnd { ts, phase, duration_s }),
        (any::<String>(), arb_artifact())
            .prop_map(|(ts, artifact)| JobEvent::ArtifactPublished { ts, artifact }),
        (any::<String>(), any::<String>(), any::<String>(), any::<String>())
            .prop_map(|(ts, file, sha_a, sha_b)| JobEvent::ReproduceFail { ts, file, sha_a, sha_b }),
        (any::<String>(), any::<String>())
            .prop_map(|(ts, message)| JobEvent::Diagnostic { ts, message }),
    ]
}

proptest! {
    #[test]
    fn job_round_trips(j in arb_job()) {
        roundtrips(&j);
    }

    #[test]
    fn run_round_trips(r in arb_run()) {
        roundtrips(&r);
    }

    #[test]
    fn job_event_round_trips(e in arb_job_event()) {
        roundtrips(&e);
    }

    #[test]
    fn log_event_round_trips(e in arb_log_event()) {
        roundtrips(&e);
    }
}

proptest! {
    #[test]
    fn scope_pattern_without_star_matches_iff_equal(
        pattern in "[a-z*-]{0,6}[a-z-]",
        name in "[a-z*-]{0,7}",
    ) {
        let s = Scope { registries: vec![pattern.clone()], stage_repos: vec![pattern.clone()] };
        prop_assert_eq!(s.matches_registry(&name), pattern == name);
        prop_assert_eq!(s.matches_stage_repo(&name), pattern == name);
        prop_assert!(s.matches_registry(&pattern));
    }
}
