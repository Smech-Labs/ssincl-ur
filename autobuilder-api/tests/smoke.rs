//! Surface smoke for autobuilder-api: every public type round-trips
//! through serde_json byte-identically, path helpers produce the
//! documented URL shapes, enums serialize to the documented strings,
//! and a few invariants from the spec are checked at the type level.

use autobuilder_api::{
    API_V1, API_VERSION, ApiError, ArtifactRef, BuildMode, CheckCounts, CompositionSummary,
    ERR_BAD_REQUEST, ERR_CONFLICT, ERR_FORBIDDEN, ERR_INTERNAL, ERR_NOT_FOUND, ERR_NOT_IMPLEMENTED,
    ERR_SOURCE_NOT_CACHED, ERR_UNAUTHORIZED, Job, JobEvent, JobFailureKind, JobId, JobKind,
    JobState, JobSubmitRequest, LogEvent, LogStream, RecipeDetail, RecipeFile, RecipeName,
    RecipeSummary, RegistryName, RegistrySummary, Role, Run, RunSummary, Scope, SourceDiffEntry,
    SourceDiffFile, SourceDiffStat, SourceDiffStatus, StageRepoIndex, StageRepoName,
    TOKEN_AUDIENCE, TokenClaims, Trigger, audit, job, job_events, job_log, jobs, registries,
    registry_recipe, registry_recipes, registry_refresh, source_diff_file, source_diff_stat,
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

    assert_eq!(jobs(), "/api/v1/jobs");
    assert_eq!(job(&jid), "/api/v1/jobs/01J6XYZ");
    assert_eq!(job_log(&jid), "/api/v1/jobs/01J6XYZ/log");
    assert_eq!(job_events(&jid), "/api/v1/jobs/01J6XYZ/events");
    assert_eq!(registries(), "/api/v1/registries");
    assert_eq!(
        registry_refresh(&rname),
        "/api/v1/registries/native/refresh"
    );
    assert_eq!(audit(), "/api/v1/audit");

    assert_eq!(
        registry_recipes(&rname),
        "/api/v1/registries/native/recipes"
    );
    let recipe: RecipeName = "m4".into();
    assert_eq!(
        registry_recipe(&rname, &recipe),
        "/api/v1/registries/native/recipes/m4"
    );
    assert_eq!(source_diff_stat(), "/api/v1/source-diff/stat");
    assert_eq!(source_diff_file(), "/api/v1/source-diff/file");
}

#[test]
fn newtype_as_str_round_trips() {
    // From<&str> via .into(), then as_str() back, for every newtype.
    let jid: JobId = "01J".into();
    let rid: autobuilder_api::RunId = "01R".into();
    let rn: RecipeName = "m4".into();
    let reg: RegistryName = "native".into();
    let sr: StageRepoName = "stage1".into();
    assert_eq!(jid.as_str(), "01J");
    assert_eq!(rid.as_str(), "01R");
    assert_eq!(rn.as_str(), "m4");
    assert_eq!(reg.as_str(), "native");
    assert_eq!(sr.as_str(), "stage1");

    // From<String> for every newtype (distinct impl from From<&str>).
    assert_eq!(JobId::from("a".to_string()).as_str(), "a");
    assert_eq!(autobuilder_api::RunId::from("b".to_string()).as_str(), "b");
    assert_eq!(RecipeName::from("c".to_string()).as_str(), "c");
    assert_eq!(RegistryName::from("d".to_string()).as_str(), "d");
    assert_eq!(StageRepoName::from("e".to_string()).as_str(), "e");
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
        (JobState::Interrupted, "\"interrupted\""),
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
    assert_eq!(serde_json::to_string(&Role::Tester).unwrap(), "\"tester\"");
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
        kind: JobKind::Build,
        state: JobState::Succeeded,
        started_at: Some("2026-05-15T12:00:00Z".into()),
        finished_at: Some("2026-05-15T12:30:00Z".into()),
        duration_s: Some(1800),
        artifacts: vec![aref.clone()],
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
            check: None,
    };
    roundtrip(&job);

    let run = Run {
        id: "01J6RUN".into(),
        trigger: Trigger::Scheduled,
        mode: BuildMode::Bootstrap,
        kind: JobKind::Build,
        registry: "bootstrap".into(),
        registry_sha: "deadbeef".into(),
        stage_repo: "bootstrap-stage1".into(),
        started_at: "2026-05-15T12:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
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
        attestations: Vec::new(),
    };
    roundtrip(&req);

    let req_all = JobSubmitRequest {
        registry: Some("native".into()),
        recipe: None,
        recipe_path: None,
        stage_repo: None,
        closure_store: None,
        mode: BuildMode::Release,
        attestations: Vec::new(),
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
        attestations: Vec::new(),
    };
    roundtrip(&req_scratch);

    let reg = RegistrySummary {
        name: "native".into(),
        stage_repo: "native".into(),
        recipes_total: 312,
        git_sha: Some("deadbeef".into()),
    };
    roundtrip(&reg);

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
        name: None,
        email: None,
    };
    let back = roundtrip(&claims);
    assert_eq!(back.aud, TOKEN_AUDIENCE);
}

#[test]
fn scope_glob_match() {
    let s = Scope {
        registries: vec!["dev-*".into(), "native".into()],
        stage_repos: vec!["bootstrap-*".into(), "native".into()],
    };
    assert!(s.matches_registry("native"));
    assert!(s.matches_registry("dev-foo"));
    assert!(s.matches_registry("dev-"));
    assert!(!s.matches_registry("release"));
    assert!(!s.matches_registry("anything-dev"));
    assert!(s.matches_stage_repo("bootstrap-stage1"));
    assert!(s.matches_stage_repo("native"));
    assert!(!s.matches_stage_repo("release"));
    assert!(!s.matches_stage_repo("dev-foo"));
}

#[test]
fn scope_unrestricted_matches_anything() {
    let s = Scope::unrestricted();
    assert!(s.matches_registry(""));
    assert!(s.matches_registry("x"));
    assert!(s.matches_stage_repo("y"));
}

#[test]
fn job_failure_kind_serializes_lowercase() {
    let cases = [
        (JobFailureKind::Compile, "\"compile\""),
        (JobFailureKind::Repro, "\"repro\""),
        (JobFailureKind::Sandbox, "\"sandbox\""),
        (JobFailureKind::Interrupted, "\"interrupted\""),
        (JobFailureKind::PostPublish, "\"post_publish\""),
        (JobFailureKind::Other, "\"other\""),
    ];
    for (kind, expected) in cases {
        assert_eq!(serde_json::to_string(&kind).unwrap(), expected);
        roundtrip(&kind);
    }
}

#[test]
fn source_diff_status_serializes_lowercase() {
    let cases = [
        (SourceDiffStatus::Added, "\"added\""),
        (SourceDiffStatus::Removed, "\"removed\""),
        (SourceDiffStatus::Modified, "\"modified\""),
        (SourceDiffStatus::Renamed, "\"renamed\""),
    ];
    for (status, expected) in cases {
        assert_eq!(serde_json::to_string(&status).unwrap(), expected);
        roundtrip(&status);
    }
}

#[test]
fn source_not_cached_code_is_kebab_case() {
    assert_eq!(ERR_SOURCE_NOT_CACHED, "source-not-cached");
}

#[test]
fn job_round_trips_with_all_optional_fields_populated() {
    let job = Job {
        id: "01J6XYZ".into(),
        run_id: "01J6RUN".into(),
        recipe: "gcc".into(),
        kind: JobKind::Build,
        state: JobState::Failed,
        started_at: Some("2026-05-15T12:00:00Z".into()),
        finished_at: Some("2026-05-15T12:30:00Z".into()),
        duration_s: Some(1800),
        artifacts: vec![ArtifactRef {
            name: "gcc".into(),
            subpkg: "lib".into(),
            version: "13.2.0".into(),
            release: 1,
            arch: "x86_64".into(),
            sha256: "f".repeat(64),
        }],
        log_path: Some("/data/state/work/01J6XYZ/log".into()),
        failure_kind: Some(JobFailureKind::Repro),
        version: "13.2.0".into(),
        release: 1,
        check: Some(CheckCounts {
            passed: 42,
            failed: 1,
            skipped: 3,
            errored: 0,
            xfailed: 0,
            status: "ran".into(),
            extra: Default::default(),
        }),
    };
    let s = serde_json::to_string(&job).unwrap();
    assert!(s.contains("\"log_path\""), "{s}");
    assert!(s.contains("\"failure_kind\":\"repro\""), "{s}");
    assert!(s.contains("\"version\":\"13.2.0\""), "{s}");
    assert!(s.contains("\"check\""), "{s}");
    assert!(s.contains("\"status\":\"ran\""), "{s}");
    roundtrip(&job);

    // failure_kind omitted on a non-failed job (skip_serializing_if).
    let ok = Job {
        state: JobState::Succeeded,
        failure_kind: None,
        log_path: None,
        ..job
    };
    let s = serde_json::to_string(&ok).unwrap();
    assert!(!s.contains("failure_kind"), "{s}");
    assert!(!s.contains("log_path"), "{s}");
}

#[test]
fn run_round_trips_with_scratch_recipe_path() {
    let run = Run {
        id: "01J6RUN".into(),
        trigger: Trigger::Manual {
            operator: "sofar".into(),
        },
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: "_scratch".into(),
        registry_sha: String::new(),
        stage_repo: "scratch".into(),
        started_at: "2026-05-15T12:00:00Z".into(),
        finished_at: Some("2026-05-15T12:05:00Z".into()),
        summary: RunSummary {
            recipes_total: 1,
            recipes_ok: 1,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: Some("/home/dev/my-recipe".into()),
    };
    let s = serde_json::to_string(&run).unwrap();
    assert!(s.contains("\"recipe_path\":\"/home/dev/my-recipe\""), "{s}");
    roundtrip(&run);
}

#[test]
fn job_submit_request_scratch_with_closure_store_round_trips() {
    let req = JobSubmitRequest {
        registry: None,
        recipe: None,
        recipe_path: Some("/home/dev/closure/member".into()),
        stage_repo: Some("scratch".into()),
        closure_store: Some("/data/designer/closures/foo/store".into()),
        mode: BuildMode::Release,
        attestations: Vec::new(),
    };
    let s = serde_json::to_string(&req).unwrap();
    assert!(!s.contains("\"registry\""), "registry omitted when None: {s}");
    assert!(s.contains("\"closure_store\""), "{s}");
    roundtrip(&req);
}

#[test]
fn recipe_browsing_dtos_round_trip() {
    let summary = RecipeSummary {
        name: "m4".into(),
        version: "1.4.21".into(),
        release: 1,
        description: Some("macro processor".into()),
        license_hint: Some("GPL-3.0-or-later".into()),
        build_deps_count: 3,
        has_patches: true,
    };
    roundtrip(&summary);

    // Optional fields omitted on the wire when absent.
    let bare = RecipeSummary {
        description: None,
        license_hint: None,
        ..summary
    };
    let s = serde_json::to_string(&bare).unwrap();
    assert!(!s.contains("description"), "{s}");
    assert!(!s.contains("license_hint"), "{s}");

    let detail = RecipeDetail {
        name: "m4".into(),
        version: "1.4.21".into(),
        release: 1,
        recipe_toml: "[package]\nname = \"m4\"\n".into(),
        patches: vec!["0001-fix.patch".into()],
        files: vec![
            RecipeFile {
                name: "0001-fix.patch".into(),
                bytes: 42,
                text: Some("--- a\n+++ b\n".into()),
                note: None,
            },
            RecipeFile {
                name: "upstream-key.asc".into(),
                bytes: 3100,
                text: None,
                note: Some("binary".into()),
            },
        ],
    };
    roundtrip(&detail);

    // Empty patches/files still round-trip.
    let empty = RecipeDetail {
        patches: vec![],
        files: vec![],
        ..detail
    };
    roundtrip(&empty);
}

#[test]
fn source_diff_dtos_round_trip() {
    let entry = SourceDiffEntry {
        path: "src/main.c".into(),
        status: SourceDiffStatus::Modified,
        old_path: None,
        added_lines: 12,
        removed_lines: 3,
        old_bytes: 800,
        new_bytes: 920,
        binary: false,
    };
    roundtrip(&entry);

    let renamed = SourceDiffEntry {
        path: "src/new.c".into(),
        status: SourceDiffStatus::Renamed,
        old_path: Some("src/old.c".into()),
        ..entry.clone()
    };
    let s = serde_json::to_string(&renamed).unwrap();
    assert!(s.contains("\"status\":\"renamed\""), "{s}");
    assert!(s.contains("\"old_path\":\"src/old.c\""), "{s}");
    roundtrip(&renamed);

    let stat = SourceDiffStat {
        old_sha: "a".repeat(64),
        new_sha: "b".repeat(64),
        entries: vec![entry, renamed],
        files_changed: 2,
        added_lines: 24,
        removed_lines: 6,
        renames_truncated: true,
    };
    roundtrip(&stat);

    // Identical pair: empty entries, zero totals (never an error).
    let same = SourceDiffStat {
        old_sha: "c".repeat(64),
        new_sha: "c".repeat(64),
        entries: vec![],
        files_changed: 0,
        added_lines: 0,
        removed_lines: 0,
        renames_truncated: false,
    };
    roundtrip(&same);

    let file = SourceDiffFile {
        path: "src/main.c".into(),
        status: SourceDiffStatus::Modified,
        old_path: None,
        old_bytes: 800,
        new_bytes: 920,
        diff: Some("@@ -1 +1 @@\n-a\n+b\n".into()),
        note: None,
    };
    roundtrip(&file);

    // Binary/over-cap: diff None, note set.
    let capped = SourceDiffFile {
        diff: None,
        note: Some("binary".into()),
        ..file
    };
    let s = serde_json::to_string(&capped).unwrap();
    assert!(!s.contains("\"diff\""), "diff omitted when None: {s}");
    assert!(s.contains("\"note\":\"binary\""), "{s}");
    roundtrip(&capped);
}

#[test]
fn legacy_layer_fields_are_ignored_on_deserialize() {
    let job: Job = serde_json::from_str(
        r#"{"id":"j","run_id":"r","recipe":"m4","layer":0,"state":"succeeded","artifacts":[]}"#,
    )
    .unwrap();
    assert_eq!(job.recipe.as_str(), "m4");
    assert!(!serde_json::to_string(&job).unwrap().contains("layer"));

    let summary: RunSummary = serde_json::from_str(
        r#"{"layers_total":1,"layers_done":1,"recipes_total":1,"recipes_ok":1,"recipes_fail":0,"recipes_skip":0}"#,
    )
    .unwrap();
    assert_eq!(summary.recipes_ok, 1);
    assert!(!serde_json::to_string(&summary).unwrap().contains("layer"));
}

fn claims_with(name: Option<&str>, email: Option<&str>) -> TokenClaims {
    TokenClaims {
        sub: "alice".into(),
        role: Role::Curator,
        scope: Scope::unrestricted(),
        iat: 0,
        exp: 1,
        aud: TOKEN_AUDIENCE.into(),
        name: name.map(str::to_string),
        email: email.map(str::to_string),
    }
}

#[test]
fn token_claims_identity_requires_both_non_blank() {
    assert_eq!(
        claims_with(Some("Alice"), Some("a@example.org")).identity(),
        Some(("Alice", "a@example.org"))
    );
    assert_eq!(
        claims_with(Some("  Alice B \t"), Some(" a@example.org\n")).identity(),
        Some(("Alice B", "a@example.org"))
    );
    assert_eq!(claims_with(None, Some("a@example.org")).identity(), None);
    assert_eq!(claims_with(Some("Alice"), None).identity(), None);
    assert_eq!(claims_with(None, None).identity(), None);
    assert_eq!(claims_with(Some(" \t "), Some("a@example.org")).identity(), None);
    assert_eq!(claims_with(Some("Alice"), Some("")).identity(), None);
    assert_eq!(claims_with(Some(""), Some("  ")).identity(), None);
}

fn registry_scope(patterns: &[&str]) -> Scope {
    Scope {
        registries: patterns.iter().map(|p| p.to_string()).collect(),
        stage_repos: vec![],
    }
}

#[test]
fn scope_empty_pattern_list_denies_everything() {
    let s = registry_scope(&[]);
    assert!(!s.matches_registry("x"));
    assert!(!s.matches_registry(""));
    assert!(!s.matches_registry("*"));
    assert!(!s.matches_stage_repo("x"));
}

#[test]
fn scope_glob_adversarial_patterns() {
    let mid = registry_scope(&["a*b"]);
    assert!(mid.matches_registry("a*b"));
    assert!(!mid.matches_registry("ab"));
    assert!(!mid.matches_registry("axb"));

    let empty = registry_scope(&[""]);
    assert!(empty.matches_registry(""));
    assert!(!empty.matches_registry("x"));

    let double = registry_scope(&["**"]);
    assert!(double.matches_registry("*"));
    assert!(double.matches_registry("*x"));
    assert!(!double.matches_registry("x"));
    assert!(!double.matches_registry(""));

    let exact = registry_scope(&["native"]);
    assert!(!exact.matches_registry("*"));
    assert!(!exact.matches_registry("native*"));
    assert!(!exact.matches_registry("nativ"));
}

#[test]
fn job_kind_as_str_matches_serde_form() {
    for (kind, label) in [(JobKind::Build, "build"), (JobKind::Compose, "compose")] {
        assert_eq!(kind.as_str(), label);
        assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{label}\""));
    }
}

#[test]
fn composition_summary_name_matches_dir_defaults_true() {
    let absent: CompositionSummary = serde_json::from_str(
        r#"{"name":"c","type":"disk","composition_sha256":"00"}"#,
    )
    .unwrap();
    assert!(absent.name_matches_dir);
    let explicit: CompositionSummary = serde_json::from_str(
        r#"{"name":"c","type":"disk","composition_sha256":"00","name_matches_dir":false}"#,
    )
    .unwrap();
    assert!(!explicit.name_matches_dir);
}

#[test]
fn token_claims_reject_malformed_payloads() {
    let base = serde_json::json!({
        "sub": "alice",
        "role": "admin",
        "scope": {"registries": ["*"], "stage_repos": ["*"]},
        "iat": 1,
        "exp": 2,
        "aud": TOKEN_AUDIENCE,
    });
    serde_json::from_value::<TokenClaims>(base.clone()).expect("baseline parses");

    let with = |key: &str, v: serde_json::Value| {
        let mut o = base.clone();
        o[key] = v;
        o
    };
    let without = |key: &str| {
        let mut o = base.clone();
        o.as_object_mut().unwrap().remove(key);
        o
    };
    let bad = [
        with("role", serde_json::json!("root")),
        with("role", serde_json::json!("Admin")),
        with("role", serde_json::json!("")),
        with("role", serde_json::json!(null)),
        with("exp", serde_json::json!("2")),
        with("exp", serde_json::json!(u64::MAX)),
        with("iat", serde_json::json!(1e20)),
        with("exp", serde_json::json!(1.5)),
        with("scope", serde_json::json!({"registries": ["*"]})),
        with("scope", serde_json::json!("*")),
        without("scope"),
        without("aud"),
        without("sub"),
        without("role"),
        without("exp"),
    ];
    for v in bad {
        assert!(serde_json::from_value::<TokenClaims>(v.clone()).is_err(), "accepted: {v}");
    }
}

#[test]
fn role_rejects_unknown_and_miscased_labels() {
    for s in ["\"root\"", "\"Admin\"", "\"ADMIN\"", "\"\"", "0"] {
        assert!(serde_json::from_str::<Role>(s).is_err(), "accepted role {s}");
    }
}

#[test]
fn value_payloads_serialize_with_sorted_keys() {
    let details: serde_json::Value =
        serde_json::from_str(r#"{"zeta":1,"alpha":{"y":2,"b":3},"mid":[{"k":1,"a":2}]}"#).unwrap();
    let e = ApiError {
        status: 400,
        code: ERR_BAD_REQUEST.into(),
        message: "m".into(),
        details: Some(details),
    };
    assert_eq!(
        serde_json::to_string(&e).unwrap(),
        r#"{"status":400,"code":"bad-request","message":"m","details":{"alpha":{"b":3,"y":2},"mid":[{"a":2,"k":1}],"zeta":1}}"#
    );
}

#[test]
fn image_test_closure_is_optional_and_absent_when_none() {
    let mut image: autobuilder_api::ImageTestImage = serde_json::from_value(serde_json::json!({
        "composition": "live-usb",
        "build_id": "01M51K5A6FQFW5BGAM8DAJP8N0",
        "signature_verified": true,
        "files": [],
    }))
    .unwrap();
    assert_eq!(image.closure, None);
    assert!(!serde_json::to_string(&image).unwrap().contains("closure"));
    image.closure = Some("sofar-gnome51-20261015".into());
    assert_eq!(roundtrip(&image).closure.as_deref(), Some("sofar-gnome51-20261015"));
}

#[test]
fn closure_images_discovery_has_the_documented_shape() {
    let v = autobuilder_api::ImageTestClosureImages {
        closures: vec![autobuilder_api::ImageTestClosure {
            name: "sofar-gnome51-20261015".into(),
            compositions: vec![autobuilder_api::ImageTestClosureComposition {
                name: "live-usb".into(),
                latest: "01M51K5A6FQFW5BGAM8DAJP8N0".into(),
                patched: false,
            }],
        }],
    };
    assert_eq!(
        serde_json::to_value(roundtrip(&v)).unwrap(),
        serde_json::json!({ "closures": [ { "name": "sofar-gnome51-20261015",
            "compositions": [ { "name": "live-usb", "latest": "01M51K5A6FQFW5BGAM8DAJP8N0", "patched": false } ] } ] })
    );
}
