//! Integration tests for the SQLite-backed state store.
//!
//! Exercises every method on the [`StateStore`] trait, the schema
//! migration path (fresh open + reopen idempotency), and several
//! invariants that matter to consumers (FK cascade, filter semantics,
//! audit insert order, JSON round-trips of composite payloads).

use std::path::Path;

use dispatcher::{
    ArtifactRef, AuditEntry, BuildMode, CompositionBuild, Error, Job, JobEvent, JobFilter, JobId,
    JobKind, JobState,
    RegistryName, Run, RunId, RunSummary, SqliteStateStore, StageRepoName, StateStore, Trigger,
};

fn open(dir: &Path) -> SqliteStateStore {
    SqliteStateStore::open(dir).expect("open")
}

fn open_in_mem() -> SqliteStateStore {
    SqliteStateStore::open_in_memory().expect("open in-memory")
}

fn sample_run(id: &str) -> Run {
    Run {
        id: RunId::from(id),
        trigger: Trigger::Manual {
            operator: "sofar".into(),
        },
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: RegistryName::from("native"),
        registry_sha: "deadbeef".into(),
        stage_repo: StageRepoName::from("native"),
        started_at: "2026-05-16T00:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 5,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: None,
    }
}

fn sample_job(id: &str, run_id: &str, recipe: &str, state: JobState) -> Job {
    Job {
        id: JobId::from(id),
        run_id: RunId::from(run_id),
        recipe: recipe.into(),
        kind: JobKind::Build,
        state,
        started_at: None,
        finished_at: None,
        duration_s: None,
        artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
            check: None,
    }
}

#[test]
fn open_creates_db_at_expected_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open(dir.path());
    assert_eq!(store.path(), dir.path().join("orchestrator.db"));
    assert!(store.path().exists(), "db file must be created on open");
}

#[test]
fn open_is_idempotent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let v1 = open(dir.path()).schema_version().expect("v");
    let v2 = open(dir.path()).schema_version().expect("v");
    assert_eq!(v1, v2);
    assert!(v1 > 0, "schema must be migrated past version 0");
}

#[test]
fn create_run_and_get_round_trip() {
    let store = open_in_mem();
    let run = sample_run("01J6RUN1");
    store.create_run(&run).expect("create");
    let got = store.get_run(&run.id).expect("get").expect("present");
    assert_eq!(got, run);
}

#[test]
fn get_run_returns_none_for_unknown_id() {
    let store = open_in_mem();
    let got = store.get_run(&RunId::from("nope")).expect("get");
    assert!(got.is_none());
}

#[test]
fn run_closure_store_defaults_none_and_round_trips() {
    let store = open_in_mem();
    let run = sample_run("01J6RUNCS");
    store.create_run(&run).expect("create");
    // A freshly-created run has no closure store.
    assert_eq!(store.run_closure_store(&run.id).expect("get"), None);

    store
        .set_run_closure_store(&run.id, "/data/repo/closures/gnome-42")
        .expect("set");
    assert_eq!(
        store.run_closure_store(&run.id).expect("get"),
        Some("/data/repo/closures/gnome-42".to_string())
    );

    // Closure store stays off the public Run wire type.
    let got = store.get_run(&run.id).expect("get").expect("present");
    assert_eq!(got, run);
}

#[test]
fn run_closure_store_unknown_id_is_none() {
    let store = open_in_mem();
    assert_eq!(
        store.run_closure_store(&RunId::from("nope")).expect("get"),
        None
    );
}

#[test]
fn source_attestation_store_defaults_none_upserts_and_overwrites() {
    let store = open_in_mem();
    assert_eq!(store.source_attestation("abc").expect("get"), None);

    let att = autobuilder_api::SourceAttestationInput {
        sha256: "abc".into(),
        verified_by: "gpg".into(),
        key_fpr: "FPR1".into(),
        sig_created: Some("2026-01-04T00:00:00+00:00".into()),
    };
    store.upsert_source_attestation(&att).expect("upsert");
    let got = store.source_attestation("abc").expect("get").expect("present");
    assert_eq!(got, att);

    // Content-addressed by sha256: a re-verify overwrites in place.
    let att2 = autobuilder_api::SourceAttestationInput {
        sha256: "abc".into(),
        verified_by: "gpg".into(),
        key_fpr: "FPR2".into(),
        sig_created: None,
    };
    store.upsert_source_attestation(&att2).expect("upsert");
    let got = store.source_attestation("abc").expect("get").expect("present");
    assert_eq!(got.key_fpr, "FPR2");
    assert_eq!(got.sig_created, None);
}

#[test]
fn create_run_round_trips_every_trigger_variant() {
    let store = open_in_mem();
    let mut r1 = sample_run("01J6PUSH");
    r1.trigger = Trigger::RegistryPush {
        git_sha: "cafef00d".into(),
    };
    let mut r2 = sample_run("01J6SCHED");
    r2.trigger = Trigger::Scheduled;
    let r3 = sample_run("01J6MAN");
    for r in [&r1, &r2, &r3] {
        store.create_run(r).expect("create");
        let got = store.get_run(&r.id).expect("get").expect("present");
        assert_eq!(got.trigger, r.trigger);
    }
}

#[test]
fn create_run_round_trips_both_modes() {
    let store = open_in_mem();
    let mut boot = sample_run("01J6B");
    boot.mode = BuildMode::Bootstrap;
    let mut rel = sample_run("01J6R");
    rel.mode = BuildMode::Release;
    store.create_run(&boot).expect("create boot");
    store.create_run(&rel).expect("create rel");
    assert_eq!(
        store.get_run(&boot.id).unwrap().unwrap().mode,
        BuildMode::Bootstrap
    );
    assert_eq!(
        store.get_run(&rel.id).unwrap().unwrap().mode,
        BuildMode::Release
    );
}

#[test]
fn create_job_and_round_trip() {
    let store = open_in_mem();
    let run = sample_run("01J6RUN");
    store.create_run(&run).unwrap();

    let aref = ArtifactRef {
        name: "m4".into(),
        subpkg: "bin".into(),
        version: "1.4.21".into(),
        release: 1,
        arch: "x86_64".into(),
        sha256: "f".repeat(64),
    };
    let mut job = sample_job("01J6JOB", "01J6RUN", "m4", JobState::Succeeded);
    job.artifacts.push(aref);
    job.started_at = Some("2026-05-16T00:01:00Z".into());
    job.finished_at = Some("2026-05-16T00:02:00Z".into());
    job.duration_s = Some(60);

    store.create_job(&job).unwrap();
    let got = store.get_job(&job.id).unwrap().expect("present");
    assert_eq!(got, job);
}

#[test]
fn create_job_without_parent_run_fails_via_fk() {
    let store = open_in_mem();
    let job = sample_job("01J6ORPHAN", "01J6NOPE", "m4", JobState::Pending);
    let err = store.create_job(&job).expect_err("FK violation");
    assert!(matches!(err, Error::Sqlite(_)), "got: {err}");
}

#[test]
fn update_job_state_persists() {
    let store = open_in_mem();
    let run = sample_run("01J6RUN");
    store.create_run(&run).unwrap();
    let job = sample_job("01J6JOB", "01J6RUN", "m4", JobState::Pending);
    store.create_job(&job).unwrap();

    store
        .update_job_state(&job.id, JobState::Running)
        .expect("update");
    let got = store.get_job(&job.id).unwrap().unwrap();
    assert_eq!(got.state, JobState::Running);

    store
        .update_job_state(&job.id, JobState::Succeeded)
        .expect("update again");
    let got = store.get_job(&job.id).unwrap().unwrap();
    assert_eq!(got.state, JobState::Succeeded);
}

#[test]
fn update_job_state_stamps_started_at_on_running_transition() {
    // Regression: pre-fix update_job_state wrote only the state
    // column. The wire fields started_at / finished_at / duration_s
    // were defined on Job and exposed in /api/v1/jobs but never
    // populated -- every job's payload omitted them permanently,
    // and the only post-insert mutator never touched them. Post-fix
    // the running transition stamps started_at; the finished
    // transition stamps finished_at + duration_s.
    let store = open_in_mem();
    let run = sample_run("01J6RUN");
    store.create_run(&run).unwrap();
    let job = sample_job("01J6JOB", "01J6RUN", "m4", JobState::Pending);
    store.create_job(&job).unwrap();

    let got = store.get_job(&job.id).unwrap().unwrap();
    assert!(got.started_at.is_none(), "fresh pending job: {got:?}");
    assert!(got.finished_at.is_none(), "fresh pending job: {got:?}");

    store
        .update_job_state(&job.id, JobState::Running)
        .expect("running");
    let got = store.get_job(&job.id).unwrap().unwrap();
    assert!(
        got.started_at.is_some(),
        "pending->running must stamp started_at, got: {got:?}"
    );
    assert!(
        got.finished_at.is_none(),
        "pending->running must not stamp finished_at, got: {got:?}"
    );
}

#[test]
fn update_job_state_stamps_finished_at_and_duration_on_terminal_transition() {
    let store = open_in_mem();
    let run = sample_run("01J6RUN");
    store.create_run(&run).unwrap();
    let job = sample_job("01J6JOB", "01J6RUN", "m4", JobState::Pending);
    store.create_job(&job).unwrap();

    store
        .update_job_state(&job.id, JobState::Running)
        .expect("running");
    store
        .update_job_state(&job.id, JobState::Succeeded)
        .expect("succeeded");
    let got = store.get_job(&job.id).unwrap().unwrap();
    assert!(
        got.started_at.is_some(),
        "running->succeeded must preserve started_at, got: {got:?}"
    );
    assert!(
        got.finished_at.is_some(),
        "running->succeeded must stamp finished_at, got: {got:?}"
    );
    assert!(
        got.duration_s.is_some(),
        "duration_s must be computed when started_at is set, got: {got:?}"
    );
}

#[test]
fn update_job_state_running_re_entry_does_not_overwrite_started_at() {
    // A pathological pending->running->(refused terminal)->running re-entry
    // must not move started_at forward. COALESCE on the started_at
    // column keeps the original. (The terminal-guard on the WHERE
    // clause normally prevents a re-entry, but the COALESCE makes the
    // invariant explicit at the SQL layer rather than relying on the
    // guard.)
    let store = open_in_mem();
    let run = sample_run("01J6RUN");
    store.create_run(&run).unwrap();
    let job = sample_job("01J6JOB", "01J6RUN", "m4", JobState::Pending);
    store.create_job(&job).unwrap();

    store
        .update_job_state(&job.id, JobState::Running)
        .expect("first running");
    let first = store.get_job(&job.id).unwrap().unwrap();
    let started = first.started_at.clone().expect("started_at on first running");

    // Re-entry via Running -> Running. The guard allows it (Running
    // isn't in the terminal list); started_at must stay pinned.
    store
        .update_job_state(&job.id, JobState::Running)
        .expect("re-entry");
    let again = store.get_job(&job.id).unwrap().unwrap();
    assert_eq!(
        again.started_at.as_deref(),
        Some(started.as_str()),
        "started_at must be sticky across re-entry, got: {again:?}"
    );
}

#[test]
fn update_job_state_terminal_without_running_leaves_duration_null() {
    // Aborted-pending path: scheduler skips a job without ever
    // running it. Terminal stamp arrives with started_at still NULL;
    // duration_s must stay NULL rather than wraparound or zero.
    let store = open_in_mem();
    let run = sample_run("01J6RUN");
    store.create_run(&run).unwrap();
    let job = sample_job("01J6JOB", "01J6RUN", "m4", JobState::Pending);
    store.create_job(&job).unwrap();

    store
        .update_job_state(&job.id, JobState::Skipped)
        .expect("skipped from pending");
    let got = store.get_job(&job.id).unwrap().unwrap();
    assert!(
        got.started_at.is_none(),
        "skip-from-pending must not invent a started_at, got: {got:?}"
    );
    assert!(
        got.finished_at.is_some(),
        "terminal transition stamps finished_at unconditionally, got: {got:?}"
    );
    assert!(
        got.duration_s.is_none(),
        "duration_s must be NULL when started_at is NULL, got: {got:?}"
    );
}

#[test]
fn create_run_with_jobs_persists_run_closure_store_and_jobs() {
    let store = open_in_mem();
    let run = sample_run("R1");
    let jobs = [
        sample_job("J1", "R1", "a", JobState::Pending),
        sample_job("J2", "R1", "b", JobState::Pending),
    ];
    store
        .create_run_with_jobs(&run, &jobs, Some("/data/closures/x"), Some("[packages.append]"))
        .unwrap();
    assert_eq!(store.get_run(&run.id).unwrap().unwrap(), run);
    assert_eq!(store.run_closure_store(&run.id).unwrap().as_deref(), Some("/data/closures/x"));
    assert_eq!(store.run_closure_patch(&run.id).unwrap().as_deref(), Some("[packages.append]"));
    assert_eq!(store.list_jobs(&JobFilter::default()).unwrap(), jobs);
}

#[test]
fn create_run_with_jobs_rolls_back_the_run_when_a_job_insert_fails() {
    let store = open_in_mem();
    let run = sample_run("R1");
    let dup = sample_job("J1", "R1", "a", JobState::Pending);
    store
        .create_run_with_jobs(&run, &[dup.clone(), dup], Some("/data/closures/x"), None)
        .expect_err("duplicate job id");
    assert!(store.get_run(&run.id).unwrap().is_none());
    assert!(store.list_jobs(&JobFilter::default()).unwrap().is_empty());

    store.create_run_with_jobs(&run, &[], None, None).expect("the id is free again");
}

#[test]
fn update_job_state_unknown_job_errors() {
    let store = open_in_mem();
    let err = store
        .update_job_state(&JobId::from("nope"), JobState::Running)
        .expect_err("not-found");
    assert!(matches!(err, Error::JobNotFound(s) if s == "nope"));
}

#[test]
fn list_jobs_returns_all_when_filter_empty() {
    let store = open_in_mem();
    let run = sample_run("01J6RUN");
    store.create_run(&run).unwrap();
    for i in 0..3u32 {
        let id = format!("J{i}");
        let job = sample_job(&id, "01J6RUN", &format!("r{i}"), JobState::Pending);
        store.create_job(&job).unwrap();
    }
    let all = store.list_jobs(&JobFilter::default()).unwrap();
    assert_eq!(all.len(), 3);
}

#[test]
fn list_jobs_filters_by_run_id() {
    let store = open_in_mem();
    let mut run1 = sample_run("R1");
    run1.id = RunId::from("R1");
    let mut run2 = sample_run("R2");
    run2.id = RunId::from("R2");
    store.create_run(&run1).unwrap();
    store.create_run(&run2).unwrap();
    store
        .create_job(&sample_job("J1", "R1", "a", JobState::Pending))
        .unwrap();
    store
        .create_job(&sample_job("J2", "R1", "b", JobState::Pending))
        .unwrap();
    store
        .create_job(&sample_job("J3", "R2", "c", JobState::Pending))
        .unwrap();

    let filter = JobFilter {
        run_id: Some(RunId::from("R1")),
        ..Default::default()
    };
    let got = store.list_jobs(&filter).unwrap();
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|j| j.run_id.as_str() == "R1"));
}

#[test]
fn list_jobs_filters_by_state() {
    let store = open_in_mem();
    let run = sample_run("R1");
    store.create_run(&run).unwrap();
    store
        .create_job(&sample_job("A", "R1", "a", JobState::Pending))
        .unwrap();
    store
        .create_job(&sample_job("B", "R1", "b", JobState::Running))
        .unwrap();
    store
        .create_job(&sample_job("C", "R1", "c", JobState::Succeeded))
        .unwrap();
    store
        .create_job(&sample_job("D", "R1", "d", JobState::Failed))
        .unwrap();

    let f = JobFilter {
        state: Some(JobState::Succeeded),
        ..Default::default()
    };
    let succ = store.list_jobs(&f).unwrap();
    assert_eq!(succ.len(), 1);
    assert_eq!(succ[0].id.as_str(), "C");
}

#[test]
fn list_jobs_filters_by_registry_via_join() {
    let store = open_in_mem();
    let mut native = sample_run("R-NAT");
    native.registry = RegistryName::from("native");
    let mut boot = sample_run("R-BOOT");
    boot.registry = RegistryName::from("bootstrap");
    store.create_run(&native).unwrap();
    store.create_run(&boot).unwrap();
    store
        .create_job(&sample_job("J1", "R-NAT", "a", JobState::Pending))
        .unwrap();
    store
        .create_job(&sample_job("J2", "R-BOOT", "b", JobState::Pending))
        .unwrap();

    let f = JobFilter {
        registry: Some(RegistryName::from("native")),
        ..Default::default()
    };
    let got = store.list_jobs(&f).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].id.as_str(), "J1");
}

#[test]
fn list_jobs_limit_keeps_newest_n_in_recipe_id_order() {
    let store = open_in_mem();
    store.create_run(&sample_run("R1")).unwrap();
    for (id, recipe) in [("J1", "c"), ("J2", "a"), ("J3", "b"), ("J4", "a"), ("J5", "c")] {
        store
            .create_job(&sample_job(id, "R1", recipe, JobState::Pending))
            .unwrap();
    }
    let got = store
        .list_jobs(&JobFilter { limit: Some(3), ..Default::default() })
        .unwrap();
    let ids: Vec<&str> = got.iter().map(|j| j.id.as_str()).collect();
    assert_eq!(ids, ["J4", "J3", "J5"]);

    let all = store
        .list_jobs(&JobFilter { limit: Some(100), ..Default::default() })
        .unwrap();
    assert_eq!(all, store.list_jobs(&JobFilter::default()).unwrap());
    assert!(store
        .list_jobs(&JobFilter { limit: Some(0), ..Default::default() })
        .unwrap()
        .is_empty());
}

#[test]
fn list_jobs_registry_filter_with_limit_across_two_registries() {
    let store = open_in_mem();
    let mut native = sample_run("R-NAT");
    native.registry = RegistryName::from("native");
    let mut boot = sample_run("R-BOOT");
    boot.registry = RegistryName::from("bootstrap");
    store.create_run(&native).unwrap();
    store.create_run(&boot).unwrap();
    for (id, run, recipe) in [
        ("J1", "R-NAT", "z"),
        ("J2", "R-BOOT", "a"),
        ("J3", "R-NAT", "y"),
        ("J4", "R-BOOT", "b"),
        ("J5", "R-NAT", "x"),
    ] {
        store
            .create_job(&sample_job(id, run, recipe, JobState::Pending))
            .unwrap();
    }
    let native_all = store
        .list_jobs(&JobFilter {
            registry: Some(RegistryName::from("native")),
            ..Default::default()
        })
        .unwrap();
    let ids: Vec<&str> = native_all.iter().map(|j| j.id.as_str()).collect();
    assert_eq!(ids, ["J5", "J3", "J1"]);

    let newest_two = store
        .list_jobs(&JobFilter {
            registry: Some(RegistryName::from("native")),
            limit: Some(2),
            ..Default::default()
        })
        .unwrap();
    let ids: Vec<&str> = newest_two.iter().map(|j| j.id.as_str()).collect();
    assert_eq!(ids, ["J5", "J3"]);

    let boot = store
        .list_jobs(&JobFilter {
            registry: Some(RegistryName::from("bootstrap")),
            ..Default::default()
        })
        .unwrap();
    let ids: Vec<&str> = boot.iter().map(|j| j.id.as_str()).collect();
    assert_eq!(ids, ["J2", "J4"]);
    assert!(store
        .list_jobs(&JobFilter {
            registry: Some(RegistryName::from("nope")),
            ..Default::default()
        })
        .unwrap()
        .is_empty());
}

#[test]
fn list_jobs_combines_filters() {
    let store = open_in_mem();
    let mut native = sample_run("R-NAT");
    native.registry = RegistryName::from("native");
    store.create_run(&native).unwrap();
    let mut boot = sample_run("R-BOOT");
    boot.registry = RegistryName::from("bootstrap");
    store.create_run(&boot).unwrap();

    for (id, run, state) in [
        ("J1", "R-NAT", JobState::Succeeded),
        ("J2", "R-NAT", JobState::Failed),
        ("J3", "R-BOOT", JobState::Succeeded),
    ] {
        store
            .create_job(&sample_job(id, run, "r", state))
            .unwrap();
    }

    let f = JobFilter {
        run_id: Some(RunId::from("R-NAT")),
        state: Some(JobState::Succeeded),
        registry: Some(RegistryName::from("native")),
        limit: None,
    };
    let got = store.list_jobs(&f).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].id.as_str(), "J1");
}

#[test]
fn list_jobs_orders_by_recipe_then_id() {
    let store = open_in_mem();
    let run = sample_run("R1");
    store.create_run(&run).unwrap();
    for (id, recipe) in [("J3", "b"), ("J4", "a"), ("J1", "z"), ("J2", "a")] {
        store
            .create_job(&sample_job(id, "R1", recipe, JobState::Pending))
            .unwrap();
    }

    let got = store.list_jobs(&JobFilter::default()).unwrap();
    let ids: Vec<&str> = got.iter().map(|j| j.id.as_str()).collect();
    assert_eq!(ids, vec!["J2", "J4", "J3", "J1"]);
}

#[test]
fn list_runs_filters_by_stage_repo_and_orders_by_started_at_desc() {
    let store = open_in_mem();
    for (id, ts) in [
        ("R1", "2026-05-16T00:00:00Z"),
        ("R2", "2026-05-16T01:00:00Z"),
        ("R3", "2026-05-16T02:00:00Z"),
    ] {
        let mut r = sample_run(id);
        r.started_at = ts.into();
        r.stage_repo = StageRepoName::from("native");
        store.create_run(&r).unwrap();
    }
    let mut other = sample_run("R-OTHER");
    other.stage_repo = StageRepoName::from("bootstrap-stage1");
    store.create_run(&other).unwrap();

    let got = store
        .list_runs(&StageRepoName::from("native"))
        .expect("list");
    let ids: Vec<&str> = got.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, vec!["R3", "R2", "R1"], "newest first");

    let boot = store
        .list_runs(&StageRepoName::from("bootstrap-stage1"))
        .unwrap();
    assert_eq!(boot.len(), 1);
    assert_eq!(boot[0].id.as_str(), "R-OTHER");
}

#[test]
fn runs_and_composition_builds_in_one_second_sort_by_time_not_text() {
    let store = open_in_mem();
    for (id, ts) in [("R-whole", "2026-05-16T00:00:05Z"), ("R-half", "2026-05-16T00:00:05.5Z")] {
        let mut r = sample_run(id);
        r.started_at = ts.into();
        r.stage_repo = StageRepoName::from("native");
        store.create_run(&r).unwrap();
    }
    let ids = |runs: Vec<Run>| runs.into_iter().map(|r| r.id.as_str().to_string()).collect::<Vec<_>>();
    assert_eq!(ids(store.list_runs(&StageRepoName::from("native")).unwrap()), ["R-half", "R-whole"]);
    assert_eq!(ids(store.list_all_runs().unwrap()), ["R-half", "R-whole"]);

    store
        .record_composition_build(&build("j-whole", "container-base", "d1", "f1", "2026-09-06T01:00:05Z"))
        .unwrap();
    store
        .record_composition_build(&build("j-half", "container-base", "d1", "f2", "2026-09-06T01:00:05.25Z"))
        .unwrap();
    let latest = store.latest_composition_build("container-base").unwrap().unwrap();
    assert_eq!(latest.build_id, "j-half");
}

#[test]
fn append_event_round_trips_every_variant() {
    let store = open_in_mem();
    let run = sample_run("R1");
    store.create_run(&run).unwrap();
    let job = sample_job("J1", "R1", "m4", JobState::Running);
    store.create_job(&job).unwrap();

    let aref = ArtifactRef {
        name: "m4".into(),
        subpkg: "bin".into(),
        version: "1.4.21".into(),
        release: 1,
        arch: "x86_64".into(),
        sha256: "0".repeat(64),
    };
    let events = vec![
        JobEvent::StateChange {
            ts: "2026-05-16T00:00:01Z".into(),
            from: JobState::Pending,
            to: JobState::Running,
        },
        JobEvent::PhaseStart {
            ts: "2026-05-16T00:00:02Z".into(),
            phase: "configure".into(),
        },
        JobEvent::PhaseEnd {
            ts: "2026-05-16T00:00:42Z".into(),
            phase: "configure".into(),
            duration_s: 40,
        },
        JobEvent::ArtifactPublished {
            ts: "2026-05-16T00:01:00Z".into(),
            artifact: aref,
        },
        JobEvent::ReproduceFail {
            ts: "2026-05-16T00:02:00Z".into(),
            file: "/usr/bin/m4".into(),
            sha_a: "a".repeat(64),
            sha_b: "b".repeat(64),
        },
        JobEvent::Diagnostic {
            ts: "2026-05-16T00:03:00Z".into(),
            message: "hello".into(),
        },
    ];
    for e in &events {
        store.append_event(&job.id, e).expect("append");
    }
    // No public read API yet; verify via the underlying SQL count.
    // (Future StateStore::list_events lands with SSE replay support.)
    // For now, the round-trip-without-error is the test.
}

#[test]
fn append_event_unknown_job_fails_via_fk() {
    let store = open_in_mem();
    let event = JobEvent::Diagnostic {
        ts: "now".into(),
        message: "hi".into(),
    };
    let err = store
        .append_event(&JobId::from("nope"), &event)
        .expect_err("FK violation");
    assert!(matches!(err, Error::Sqlite(_)), "got: {err}");
}

#[test]
fn audit_append_and_tail_in_lifo_order() {
    let store = open_in_mem();
    for i in 0..5 {
        let entry = AuditEntry {
            ts: format!("2026-05-16T00:0{i}:00Z"),
            subject: format!("alice-{i}"),
            action: "dispatch".into(),
            target: "registry/native".into(),
            token_claims_hash: "f".repeat(64),
        };
        store.audit_append(&entry).unwrap();
    }
    let tail = store.audit_tail(3).unwrap();
    assert_eq!(tail.len(), 3);
    // Newest first: subjects must be alice-4, alice-3, alice-2.
    let subjects: Vec<&str> = tail.iter().map(|e| e.subject.as_str()).collect();
    assert_eq!(subjects, vec!["alice-4", "alice-3", "alice-2"]);
}

#[test]
fn audit_tail_zero_returns_empty() {
    let store = open_in_mem();
    let entry = AuditEntry {
        ts: "now".into(),
        subject: "alice".into(),
        action: "x".into(),
        target: "y".into(),
        token_claims_hash: "h".into(),
    };
    store.audit_append(&entry).unwrap();
    let got = store.audit_tail(0).unwrap();
    assert!(got.is_empty());
}

#[test]
fn fk_cascade_deletes_jobs_with_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open(dir.path());

    let run = sample_run("R1");
    store.create_run(&run).unwrap();
    store
        .create_job(&sample_job("J1", "R1", "a", JobState::Pending))
        .unwrap();
    store
        .create_job(&sample_job("J2", "R1", "b", JobState::Pending))
        .unwrap();
    assert_eq!(store.list_jobs(&JobFilter::default()).unwrap().len(), 2);

    // Drop the live store so we can open a fresh connection that
    // can perform the DELETE without contending on the Mutex.
    drop(store);
    let other = rusqlite::Connection::open(dir.path().join("orchestrator.db")).unwrap();
    other
        .execute("PRAGMA foreign_keys = ON;", [])
        .unwrap();
    let removed = other
        .execute("DELETE FROM runs WHERE id = ?1", rusqlite::params!["R1"])
        .unwrap();
    assert_eq!(removed, 1);

    let store = open(dir.path());
    let jobs = store.list_jobs(&JobFilter::default()).unwrap();
    assert_eq!(jobs.len(), 0, "FK cascade must have removed orphan jobs");
}

#[test]
fn update_run_summary_persists_all_six_counters() {
    let store = open_in_mem();
    let run = sample_run("R1");
    store.create_run(&run).unwrap();

    let new_summary = RunSummary {
        recipes_total: 20,
        recipes_ok: 12,
        recipes_fail: 1,
        recipes_skip: 2,
    };
    store
        .update_run_summary(&RunId::from("R1"), &new_summary)
        .expect("update");
    let got = store.get_run(&RunId::from("R1")).unwrap().unwrap();
    assert_eq!(got.summary, new_summary);
}

#[test]
fn update_run_summary_unknown_run_errors() {
    let store = open_in_mem();
    let s = RunSummary {
        recipes_total: 1,
        recipes_ok: 0,
        recipes_fail: 0,
        recipes_skip: 0,
    };
    let err = store
        .update_run_summary(&RunId::from("nope"), &s)
        .expect_err("not found");
    assert!(matches!(err, Error::RunNotFound(s) if s == "nope"));
}

#[test]
fn set_run_finished_at_persists() {
    let store = open_in_mem();
    let run = sample_run("R1");
    store.create_run(&run).unwrap();
    assert!(store.get_run(&run.id).unwrap().unwrap().finished_at.is_none());

    store
        .set_run_finished_at(&run.id, "2026-05-16T23:00:00Z")
        .expect("set");
    let got = store.get_run(&run.id).unwrap().unwrap();
    assert_eq!(got.finished_at.as_deref(), Some("2026-05-16T23:00:00Z"));
}

#[test]
fn set_run_finished_at_unknown_run_errors() {
    let store = open_in_mem();
    let err = store
        .set_run_finished_at(&RunId::from("nope"), "now")
        .expect_err("not found");
    assert!(matches!(err, Error::RunNotFound(s) if s == "nope"));
}

fn diagnostic_event(ts: &str, msg: &str) -> JobEvent {
    JobEvent::Diagnostic {
        ts: ts.into(),
        message: msg.into(),
    }
}

#[test]
fn list_events_returns_persisted_in_id_order() {
    let store = open_in_mem();
    let run = sample_run("R1");
    store.create_run(&run).unwrap();
    let job = sample_job("J1", "R1", "m4", JobState::Running);
    store.create_job(&job).unwrap();

    for n in 0..5 {
        store
            .append_event(&job.id, &diagnostic_event(&format!("t{n}"), &format!("m{n}")))
            .unwrap();
    }
    let events = store.list_events(&job.id, None, 100).unwrap();
    assert_eq!(events.len(), 5);
    // Cursor ids are strictly increasing.
    for w in events.windows(2) {
        assert!(w[0].0 < w[1].0);
    }
    // Payloads are in insertion order.
    let msgs: Vec<&str> = events
        .iter()
        .map(|(_, e)| match e {
            JobEvent::Diagnostic { message, .. } => message.as_str(),
            _ => "??",
        })
        .collect();
    assert_eq!(msgs, vec!["m0", "m1", "m2", "m3", "m4"]);
}

#[test]
fn list_events_filters_by_after_cursor() {
    let store = open_in_mem();
    let run = sample_run("R1");
    store.create_run(&run).unwrap();
    let job = sample_job("J1", "R1", "m4", JobState::Running);
    store.create_job(&job).unwrap();
    for n in 0..3 {
        store
            .append_event(&job.id, &diagnostic_event("t", &format!("m{n}")))
            .unwrap();
    }
    let all = store.list_events(&job.id, None, 100).unwrap();
    assert_eq!(all.len(), 3);
    let mid_cursor = all[0].0;
    let after = store.list_events(&job.id, Some(mid_cursor), 100).unwrap();
    assert_eq!(after.len(), 2, "after the first cursor, two events remain");
    assert_eq!(after[0].0, all[1].0);
}

#[test]
fn list_events_respects_limit() {
    let store = open_in_mem();
    let run = sample_run("R1");
    store.create_run(&run).unwrap();
    let job = sample_job("J1", "R1", "m4", JobState::Running);
    store.create_job(&job).unwrap();
    for n in 0..10 {
        store
            .append_event(&job.id, &diagnostic_event("t", &format!("m{n}")))
            .unwrap();
    }
    let two = store.list_events(&job.id, None, 2).unwrap();
    assert_eq!(two.len(), 2);
    let zero = store.list_events(&job.id, None, 0).unwrap();
    assert!(zero.is_empty());
}

#[test]
fn list_events_filters_by_job_id() {
    let store = open_in_mem();
    let run = sample_run("R1");
    store.create_run(&run).unwrap();
    let j1 = sample_job("J1", "R1", "a", JobState::Running);
    let j2 = sample_job("J2", "R1", "b", JobState::Running);
    store.create_job(&j1).unwrap();
    store.create_job(&j2).unwrap();
    store.append_event(&j1.id, &diagnostic_event("t", "for-j1")).unwrap();
    store.append_event(&j2.id, &diagnostic_event("t", "for-j2")).unwrap();

    let only_j1 = store.list_events(&j1.id, None, 100).unwrap();
    assert_eq!(only_j1.len(), 1);
    if let JobEvent::Diagnostic { message, .. } = &only_j1[0].1 {
        assert_eq!(message, "for-j1");
    } else {
        panic!("wrong event variant");
    }
}

#[test]
fn list_events_unknown_job_returns_empty() {
    let store = open_in_mem();
    let out = store
        .list_events(&JobId::from("nope"), None, 100)
        .unwrap();
    assert!(out.is_empty());
}

// -- State machine on update_job_state -----------------------------

fn make_job_in_state(store: &SqliteStateStore, job_id: &str, state: JobState) {
    let run = sample_run("R-SM");
    if store.get_run(&run.id).unwrap().is_none() {
        store.create_run(&run).unwrap();
    }
    let job = sample_job(job_id, "R-SM", "m4", JobState::Pending);
    store.create_job(&job).unwrap();
    if state != JobState::Pending {
        assert!(store.update_job_state(&JobId::from(job_id), state).unwrap());
    }
}

#[test]
fn update_job_state_pending_to_running_returns_true() {
    let store = open_in_mem();
    make_job_in_state(&store, "J1", JobState::Pending);
    let changed = store
        .update_job_state(&JobId::from("J1"), JobState::Running)
        .unwrap();
    assert!(changed);
    let got = store.get_job(&JobId::from("J1")).unwrap().unwrap();
    assert_eq!(got.state, JobState::Running);
}

#[test]
fn update_job_state_running_to_pending_allowed() {
    // The state machine only blocks transitions out of terminal
    // states. Running -> Pending is semantically unusual but
    // permitted; tests rely on it for reset-between-cases patterns.
    let store = open_in_mem();
    make_job_in_state(&store, "J1", JobState::Running);
    let changed = store
        .update_job_state(&JobId::from("J1"), JobState::Pending)
        .unwrap();
    assert!(changed);
    assert_eq!(
        store.get_job(&JobId::from("J1")).unwrap().unwrap().state,
        JobState::Pending
    );
}

#[test]
fn update_job_state_refuses_from_cancelled() {
    let store = open_in_mem();
    make_job_in_state(&store, "J1", JobState::Cancelled);
    let changed = store
        .update_job_state(&JobId::from("J1"), JobState::Running)
        .unwrap();
    assert!(!changed, "Cancelled is terminal; transition must be refused");
    assert_eq!(
        store.get_job(&JobId::from("J1")).unwrap().unwrap().state,
        JobState::Cancelled
    );
}

#[test]
fn update_job_state_refuses_from_succeeded() {
    let store = open_in_mem();
    make_job_in_state(&store, "J1", JobState::Succeeded);
    let changed = store
        .update_job_state(&JobId::from("J1"), JobState::Running)
        .unwrap();
    assert!(!changed);
}

#[test]
fn update_job_state_refuses_from_failed() {
    let store = open_in_mem();
    make_job_in_state(&store, "J1", JobState::Failed);
    let changed = store
        .update_job_state(&JobId::from("J1"), JobState::Pending)
        .unwrap();
    assert!(!changed);
}

#[test]
fn update_job_state_refuses_from_skipped() {
    let store = open_in_mem();
    make_job_in_state(&store, "J1", JobState::Skipped);
    let changed = store
        .update_job_state(&JobId::from("J1"), JobState::Running)
        .unwrap();
    assert!(!changed);
}

#[test]
fn update_job_state_unknown_job_still_errors_not_found() {
    let store = open_in_mem();
    let err = store
        .update_job_state(&JobId::from("ghost"), JobState::Running)
        .expect_err("not found");
    assert!(matches!(err, Error::JobNotFound(s) if s == "ghost"));
}

#[test]
fn running_to_interrupted_round_trips_and_clears_started_at() {
    let store = open_in_mem();
    make_job_in_state(&store, "J1", JobState::Running);
    let started = store.get_job(&JobId::from("J1")).unwrap().unwrap().started_at;
    assert!(started.is_some(), "running job should have started_at stamped");

    let changed = store
        .update_job_state(&JobId::from("J1"), JobState::Interrupted)
        .unwrap();
    assert!(changed);
    let job = store.get_job(&JobId::from("J1")).unwrap().unwrap();
    assert_eq!(job.state, JobState::Interrupted);
    assert!(
        job.started_at.is_none(),
        "interrupt must clear started_at so the resumed run measures cleanly"
    );
}

#[test]
fn interrupted_can_return_to_pending_and_to_failed() {
    let store = open_in_mem();
    make_job_in_state(&store, "J1", JobState::Interrupted);
    assert!(
        store
            .update_job_state(&JobId::from("J1"), JobState::Pending)
            .unwrap(),
        "interrupted -> pending must be allowed (resume path)"
    );

    make_job_in_state(&store, "J2", JobState::Interrupted);
    assert!(
        store
            .update_job_state(&JobId::from("J2"), JobState::Failed)
            .unwrap(),
        "interrupted -> failed must be allowed (cap-exceeded path)"
    );
}

#[test]
fn bump_interrupt_count_increments_and_returns_new_value() {
    let store = open_in_mem();
    make_job_in_state(&store, "J1", JobState::Running);
    assert_eq!(store.bump_interrupt_count(&JobId::from("J1")).unwrap(), 1);
    assert_eq!(store.bump_interrupt_count(&JobId::from("J1")).unwrap(), 2);
    assert_eq!(store.bump_interrupt_count(&JobId::from("J1")).unwrap(), 3);
}

#[test]
fn bump_interrupt_count_unknown_job_errors_not_found() {
    let store = open_in_mem();
    let err = store
        .bump_interrupt_count(&JobId::from("ghost"))
        .expect_err("not found");
    assert!(matches!(err, Error::JobNotFound(s) if s == "ghost"));
}

#[test]
fn job_state_interrupted_string_round_trips_through_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    {
        let store = open(dir.path());
        make_job_in_state(&store, "J1", JobState::Interrupted);
    }
    // Reopen: the "interrupted" TEXT must parse back into the enum.
    let store = open(dir.path());
    let job = store.get_job(&JobId::from("J1")).unwrap().unwrap();
    assert_eq!(job.state, JobState::Interrupted);
}

/// A compose run and its job round-trip their kind, and the sentinels a
/// compose run puts in the registry/stage_repo columns come back verbatim.
///
/// The reuse is deliberate: the log path, the event stream, cancel, the
/// restart reconciler and the work-dir reaper are all keyed on a row in
/// `jobs`, so a parallel table for compose would need every one of them
/// again. `_composition` mirrors the `_scratch` sentinel scratch dispatch
/// has used since v2.
#[test]
fn a_compose_run_and_job_round_trip_their_kind() {
    let store = open_in_mem();

    let mut run = sample_run("01J6COMPOSE");
    run.kind = JobKind::Compose;
    run.registry = RegistryName::from("_composition");
    run.registry_sha = "3f5a".into();
    run.stage_repo = StageRepoName::from("_images");
    store.create_run(&run).expect("create run");

    let mut job = sample_job("01J6CJOB", "01J6COMPOSE", "container-base", JobState::Pending);
    job.kind = JobKind::Compose;
    store.create_job(&job).expect("create job");

    let got = store.get_run(&run.id).expect("get run").expect("run present");
    assert_eq!(got.kind, JobKind::Compose);
    assert_eq!(got.registry.as_str(), "_composition");
    assert_eq!(got.registry_sha, "3f5a");
    assert_eq!(got.stage_repo.as_str(), "_images");

    let got = store.get_job(&job.id).expect("get job").expect("job present");
    assert_eq!(got.kind, JobKind::Compose);
    // The composition's directory name, in the column a build uses for its
    // recipe: the unit of work's name, which is what the log path and the
    // job listing actually want.
    assert_eq!(got.recipe.as_str(), "container-base");
}

/// Build and compose jobs coexist in one store and keep their kinds apart.
#[test]
fn build_and_compose_jobs_do_not_bleed_into_each_other() {
    let store = open_in_mem();
    store.create_run(&sample_run("01J6MIXED")).expect("create run");

    store
        .create_job(&sample_job("01J6B", "01J6MIXED", "zlib", JobState::Pending))
        .expect("build job");
    let mut compose = sample_job("01J6C", "01J6MIXED", "container-base", JobState::Pending);
    compose.kind = JobKind::Compose;
    store.create_job(&compose).expect("compose job");

    let jobs = store
        .list_jobs(&JobFilter {
            run_id: Some(RunId::from("01J6MIXED")),
            ..Default::default()
        })
        .expect("list");
    let kinds: Vec<(&str, JobKind)> =
        jobs.iter().map(|j| (j.recipe.as_str(), j.kind)).collect();
    assert!(kinds.contains(&("zlib", JobKind::Build)), "{kinds:?}");
    assert!(kinds.contains(&("container-base", JobKind::Compose)), "{kinds:?}");
}

fn build(id: &str, comp: &str, desc: &str, fp: &str, at: &str) -> CompositionBuild {
    CompositionBuild {
        build_id: id.into(),
        composition: comp.into(),
        run_id: format!("run-{id}"),
        descriptor_sha256: desc.into(),
        closure_fingerprint: fp.into(),
        published_at: at.into(),
        artifact_sha256: "cc".into(),
    }
}

/// The drift check reads exactly one row: the newest build of one
/// composition. Everything it needs -- the two hashes and the publish time
/// -- is on that row, so a pass is one query per composition rather than a
/// walk of the store.
#[test]
fn latest_composition_build_is_the_newest_and_scoped_to_its_composition() {
    let store = open_in_mem();
    store
        .record_composition_build(&build("j-1", "container-base", "d1", "f1", "2026-09-06T01:00:00Z"))
        .unwrap();
    store
        .record_composition_build(&build("j-2", "container-base", "d1", "f2", "2026-09-06T03:00:00Z"))
        .unwrap();
    // A different composition published in between must not be mistaken for
    // this one's latest.
    store
        .record_composition_build(&build("j-3", "generic-cloud", "d9", "f9", "2026-09-06T02:00:00Z"))
        .unwrap();

    let latest = store.latest_composition_build("container-base").unwrap().unwrap();
    assert_eq!(latest.build_id, "j-2");
    assert_eq!(latest.closure_fingerprint, "f2");

    let all = store.composition_builds("container-base").unwrap();
    assert_eq!(all.iter().map(|b| b.build_id.as_str()).collect::<Vec<_>>(), ["j-2", "j-1"]);
}

/// A composition that has never been composed is `None`, not an error --
/// that is the state every new descriptor starts in, and the drift check
/// reads it as "compose it".
#[test]
fn a_never_composed_composition_has_no_latest_build() {
    let store = open_in_mem();
    assert!(store.latest_composition_build("brand-new").unwrap().is_none());
    assert!(store.composition_builds("brand-new").unwrap().is_empty());
}

/// A build id is a job id, so a second row for one can only be a republish
/// over a partial publish. Replace it rather than accumulate duplicates the
/// newest-first query would then have to disambiguate.
#[test]
fn recording_a_build_id_twice_replaces_rather_than_duplicates() {
    let store = open_in_mem();
    store
        .record_composition_build(&build("j-1", "container-base", "d1", "f1", "2026-09-06T01:00:00Z"))
        .unwrap();
    store
        .record_composition_build(&build("j-1", "container-base", "d2", "f2", "2026-09-06T02:00:00Z"))
        .unwrap();

    let all = store.composition_builds("container-base").unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].closure_fingerprint, "f2");
}

/// Retention reaps a build directory; the row must go with it, or the drift
/// check compares against an image nobody can fetch.
#[test]
fn forgetting_a_build_moves_latest_back_to_the_one_still_on_disk() {
    let store = open_in_mem();
    store
        .record_composition_build(&build("j-1", "container-base", "d1", "f1", "2026-09-06T01:00:00Z"))
        .unwrap();
    store
        .record_composition_build(&build("j-2", "container-base", "d1", "f2", "2026-09-06T02:00:00Z"))
        .unwrap();

    store.forget_composition_build("j-2").unwrap();
    assert_eq!(
        store.latest_composition_build("container-base").unwrap().unwrap().build_id,
        "j-1"
    );
}
