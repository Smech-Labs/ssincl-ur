//! Surface smoke for autobuilder-api: every public type round-trips
//! through serde_json byte-identically, path helpers produce the
//! documented URL shapes, enums serialize to the documented strings,
//! and a few invariants from the spec are checked at the type level.

use autobuilder_api::{
    API_V1, API_VERSION, ApiError, ArtifactRef, BuildMode, ERR_BAD_REQUEST, ERR_CONFLICT,
    ERR_FORBIDDEN, ERR_INTERNAL, ERR_NOT_FOUND, ERR_NOT_IMPLEMENTED, ERR_UNAUTHORIZED, Error, Job,
    JobEvent, JobId, JobState, JobSubmitRequest, LogEvent, LogStream, RegistryName,
    RegistryOrder, RegistrySummary, Role, Run, RunSummary, Scope, StageRepoIndex,
    StageRepoName, TOKEN_AUDIENCE, TokenClaims, Trigger, audit, job, job_events, job_log, jobs,
    registries, registry_order, registry_refresh, stage_repo_index, stage_repo_runs,
};

fn roundtrip<T>(v: &T) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let s = serde_json::to_string(v).expect("serialize");
    let back: T = serde_json::from_str(&s).expect("deserialize");
    assert_eq!(v, &back, "round-trip mismatch via JSON: {s}");
    back
}

#[test]
fn api_version_is_one() {
    assert_eq!(API_VERSION, "1");
}

#[test]
fn api_v1_prefix() {
    assert_eq!(API_V1, "/api/v1");
}

#[test]
fn token_audience_is_pinned() {
    assert_eq!(TOKEN_AUDIENCE, "autobuilder-pipeline");
}

#[test]
fn error_codes_are_kebab_case() {
    for code in [
        ERR_NOT_FOUND,
        ERR_UNAUTHORIZED,
        ERR_FORBIDDEN,
        ERR_BAD_REQUEST,
        ERR_CONFLICT,
        ERR_INTERNAL,
        ERR_NOT_IMPLEMENTED,
    ] {
        assert!(
            code.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
            "error code not kebab-case: {code}"
        );
        assert!(!code.is_empty());
    }
}

#[test]
fn paths_match_spec() {
    let jid: JobId = "01J6XYZ".into();
    let rname: RegistryName = "native".into();
    let srname: StageRepoName = "bootstrap-stage1".into();

    assert_eq!(jobs(), "/api/v1/jobs");
    assert_eq!(job(&jid), "/api/v1/jobs/01J6XYZ");
    assert_eq!(job_log(&jid), "/api/v1/jobs/01J6XYZ/log");
    assert_eq!(job_events(&jid), "/api/v1/jobs/01J6XYZ/events");
    assert_eq!(registries(), "/api/v1/registries");
    assert_eq!(registry_order(&rname), "/api/v1/registries/native/order");
    assert_eq!(
        registry_refresh(&rname),
        "/api/v1/registries/native/refresh"
    );
    assert_eq!(
        stage_repo_index(&srname),
        "/api/v1/stage-repo/bootstrap-stage1/index"
    );
    assert_eq!(
        stage_repo_runs(&srname),
        "/api/v1/stage-repo/bootstrap-stage1/runs"
    );
    assert_eq!(audit(), "/api/v1/audit");
}

#[test]
fn job_state_serializes_lowercase() {
    let cases = [
        (JobState::Pending, "\"pending\""),
        (JobState::Running, "\"running\""),
        (JobState::Succeeded, "\"succeeded\""),
        (JobState::Failed, "\"failed\""),
        (JobState::Skipped, "\"skipped\""),
        (JobState::Cancelled, "\"cancelled\""),
    ];
    for (state, expected) in cases {
        assert_eq!(serde_json::to_string(&state).unwrap(), expected);
    }
}

#[test]
fn build_mode_serializes_lowercase() {
    assert_eq!(
        serde_json::to_string(&BuildMode::Bootstrap).unwrap(),
        "\"bootstrap\""
    );
    assert_eq!(
        serde_json::to_string(&BuildMode::Release).unwrap(),
        "\"release\""
    );
}

#[test]
fn role_serializes_lowercase() {
    assert_eq!(serde_json::to_string(&Role::Viewer).unwrap(), "\"viewer\"");
    assert_eq!(
        serde_json::to_string(&Role::Operator).unwrap(),
        "\"operator\""
    );
    assert_eq!(
        serde_json::to_string(&Role::Curator).unwrap(),
        "\"curator\""
    );
    assert_eq!(serde_json::to_string(&Role::Admin).unwrap(), "\"admin\"");
    assert_eq!(serde_json::to_string(&Role::Signer).unwrap(), "\"signer\"");
}

#[test]
fn log_stream_serializes_lowercase() {
    assert_eq!(
        serde_json::to_string(&LogStream::Stdout).unwrap(),
        "\"stdout\""
    );
    assert_eq!(
        serde_json::to_string(&LogStream::Stderr).unwrap(),
        "\"stderr\""
    );
}

#[test]
fn trigger_tagged_union_round_trips() {
    let push = Trigger::RegistryPush {
        git_sha: "deadbeef".into(),
    };
    let sched = Trigger::Scheduled;
    let manual = Trigger::Manual {
        operator: "sofar".into(),
    };
    roundtrip(&push);
    roundtrip(&sched);
    roundtrip(&manual);

    // Tag value matches the documented kebab-case form.
    let push_json = serde_json::to_string(&push).unwrap();
    assert!(push_json.contains("\"kind\":\"registry-push\""), "{push_json}");
    let sched_json = serde_json::to_string(&sched).unwrap();
    assert!(sched_json.contains("\"kind\":\"scheduled\""), "{sched_json}");
    let manual_json = serde_json::to_string(&manual).unwrap();
    assert!(manual_json.contains("\"kind\":\"manual\""), "{manual_json}");
}

#[test]
fn job_event_tagged_union_round_trips() {
    let events = [
        JobEvent::StateChange {
            ts: "2026-05-15T12:00:00Z".into(),
            from: JobState::Pending,
            to: JobState::Running,
        },
        JobEvent::PhaseStart {
            ts: "2026-05-15T12:00:01Z".into(),
            phase: "configure".into(),
        },
        JobEvent::PhaseEnd {
            ts: "2026-05-15T12:00:42Z".into(),
            phase: "configure".into(),
            duration_s: 41,
        },
        JobEvent::ArtifactPublished {
            ts: "2026-05-15T12:01:00Z".into(),
            artifact: ArtifactRef {
                name: "m4".into(),
                subpkg: "bin".into(),
                version: "1.4.21".into(),
                release: 1,
                arch: "x86_64".into(),
                sha256: "0".repeat(64),
            },
        },
        JobEvent::ReproduceFail {
            ts: "2026-05-15T12:02:00Z".into(),
            file: "/usr/bin/m4".into(),
            sha_a: "a".repeat(64),
            sha_b: "b".repeat(64),
        },
        JobEvent::Diagnostic {
            ts: "2026-05-15T12:03:00Z".into(),
            message: "hello".into(),
        },
    ];
    for e in &events {
        roundtrip(e);
    }

    let s = serde_json::to_string(&events[0]).unwrap();
    assert!(s.contains("\"kind\":\"state-change\""), "{s}");
    let s = serde_json::to_string(&events[2]).unwrap();
    assert!(s.contains("\"kind\":\"phase-end\""), "{s}");
    let s = serde_json::to_string(&events[3]).unwrap();
    assert!(s.contains("\"kind\":\"artifact-published\""), "{s}");
    let s = serde_json::to_string(&events[4]).unwrap();
    assert!(s.contains("\"kind\":\"reproduce-fail\""), "{s}");
}

#[test]
fn dtos_round_trip() {
    let aref = ArtifactRef {
        name: "gcc".into(),
        subpkg: "lib".into(),
        version: "13.2.0".into(),
        release: 1,
        arch: "x86_64".into(),
        sha256: "f".repeat(64),
    };
    let job = Job {
        id: "01J6XYZ".into(),
        run_id: "01J6RUN".into(),
        recipe: "gcc".into(),
        layer: 7,
        state: JobState::Succeeded,
        started_at: Some("2026-05-15T12:00:00Z".into()),
        finished_at: Some("2026-05-15T12:30:00Z".into()),
        duration_s: Some(1800),
        artifacts: vec![aref.clone()],
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
    };
    roundtrip(&job);

    let run = Run {
        id: "01J6RUN".into(),
        trigger: Trigger::Scheduled,
        mode: BuildMode::Bootstrap,
        registry: "bootstrap".into(),
        registry_sha: "deadbeef".into(),
        stage_repo: "bootstrap-stage1".into(),
        started_at: "2026-05-15T12:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
            layers_total: 12,
            layers_done: 3,
            recipes_total: 198,
            recipes_ok: 30,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: None,
    };
    roundtrip(&run);

    let req = JobSubmitRequest {
        registry: Some("native".into()),
        recipe: Some("m4".into()),
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
    };
    roundtrip(&req);

    let req_all = JobSubmitRequest {
        registry: Some("native".into()),
        recipe: None,
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
    };
    roundtrip(&req_all);

    // Scratch dispatch shape: no registry, explicit recipe_path + stage_repo.
    let req_scratch = JobSubmitRequest {
        registry: None,
        recipe: None,
        recipe_path: Some("/home/dev/wherever/my-recipe".into()),
        stage_repo: Some("scratch".into()),
        closure_store: None,
        mode: BuildMode::Release,
    };
    roundtrip(&req_scratch);

    let reg = RegistrySummary {
        name: "native".into(),
        seed: "bootstrap-assets@abc".into(),
        stage_repo: "native".into(),
        recipes_total: 312,
        git_sha: Some("deadbeef".into()),
    };
    roundtrip(&reg);

    let order = RegistryOrder {
        registry: "native".into(),
        git_sha: Some("deadbeef".into()),
        layers: vec![vec!["m4".into()], vec!["make".into(), "perl".into()]],
    };
    roundtrip(&order);

    let idx = StageRepoIndex {
        name: "bootstrap-stage1".into(),
        timestamp_signed_at: Some("2026-05-15T12:00:00Z".into()),
        targets_count: 198,
        data_blob_count: 412,
        runs_count: 7,
    };
    roundtrip(&idx);

    let log = LogEvent {
        ts: "2026-05-15T12:00:00Z".into(),
        stream: LogStream::Stdout,
        line: "checking for gcc... yes".into(),
    };
    roundtrip(&log);
}

#[test]
fn api_error_round_trips_with_and_without_details() {
    let bare = ApiError {
        status: 404,
        code: ERR_NOT_FOUND.into(),
        message: "no such job".into(),
        details: None,
    };
    roundtrip(&bare);

    let with = ApiError {
        status: 400,
        code: ERR_BAD_REQUEST.into(),
        message: "validation failed".into(),
        details: Some(serde_json::json!({"field": "registry"})),
    };
    roundtrip(&with);

    let s = serde_json::to_string(&bare).unwrap();
    assert!(!s.contains("\"details\""), "bare error must omit details: {s}");
}

#[test]
fn token_claims_round_trip_and_audience() {
    let claims = TokenClaims {
        sub: "alice".into(),
        role: Role::Admin,
        scope: Scope::unrestricted(),
        iat: 1_700_000_000,
        exp: 1_700_086_400,
        aud: TOKEN_AUDIENCE.into(),
    };
    let back = roundtrip(&claims);
    assert_eq!(back.aud, TOKEN_AUDIENCE);
}

#[test]
fn scope_glob_match() {
    let s = Scope {
        registries: vec!["dev-*".into(), "native".into()],
        stage_repos: vec!["*".into()],
    };
    assert!(s.matches_registry("native"));
    assert!(s.matches_registry("dev-foo"));
    assert!(s.matches_registry("dev-"));
    assert!(!s.matches_registry("release"));
    assert!(!s.matches_registry("anything-dev"));
    assert!(s.matches_stage_repo("bootstrap-stage1"));
    assert!(s.matches_stage_repo("native"));
}

#[test]
fn scope_unrestricted_matches_anything() {
    let s = Scope::unrestricted();
    assert!(s.matches_registry(""));
    assert!(s.matches_registry("x"));
    assert!(s.matches_stage_repo("y"));
}

#[test]
fn error_display_does_not_panic() {
    let bare = ApiError {
        status: 500,
        code: ERR_INTERNAL.into(),
        message: "boom".into(),
        details: None,
    };
    let e = Error::Api(bare.clone());
    let s = e.to_string();
    assert!(s.contains("500") && s.contains(ERR_INTERNAL) && s.contains("boom"), "{s}");

    let ni = Error::NotImplemented;
    assert_eq!(ni.to_string(), "not implemented");
}
