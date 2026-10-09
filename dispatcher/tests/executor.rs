//! Integration tests for [`RunExecutor`]: seed a multi-job run into the
//! state store, then run it through the executor against a scripted
//! worker stub. Verify state-machine transitions, summary counters,
//! mode-specific failure semantics, and event log shape.

use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};

use dispatcher::{
    ArtifactRef, BuildMode, Error, EventBus, FilesystemPublisher, GcConfig, Job, JobFilter, JobId,
    Scheduler,
    JobKind, JobState, NoopWorkerHarness, RegistryName, Run, RunExecutor, RunId, RunSummary,
    SqliteStateStore, StageRepoName, StageRepoPublisher, StateStore, Trigger, WorkerExit,
    WorkerHandle, WorkerHarness,
};

/// Helper: build a RunExecutor with a fresh EventBus. Tests don't
/// need to assert on bus behavior here (see tests/event_bus.rs);
/// they just need a bus to exist so the executor's constructor is
/// satisfied.
fn make_exec(state: Arc<dyn StateStore>, harness: Arc<dyn WorkerHarness>) -> RunExecutor {
    // Effectively unbounded: these tests assert state-machine and
    // summary behavior, not the concurrency cap.
    RunExecutor::new(state, harness, Arc::new(EventBus::default()), usize::MAX)
}

mod common;
use common::SHA;

struct Fixture {
    _dir: tempfile::TempDir,
    state_dir: std::path::PathBuf,
    state: Arc<SqliteStateStore>,
}

fn build_fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let state = Arc::new(SqliteStateStore::open(&state_dir).expect("open state"));
    Fixture {
        _dir: dir,
        state_dir,
        state,
    }
}

/// A `WorkerHarness` that emits a configurable [`WorkerExit`] per
/// recipe. Default is `WorkerExit::Ok` for any recipe not in the
/// table. `wait` looks the recipe up from the state store via the
/// handle's `job_id`, so the test can write the outcomes once and
/// not thread them through individually.
struct ScriptedWorker {
    state: Arc<SqliteStateStore>,
    outcomes: Mutex<HashMap<String, WorkerExit>>,
    publish_first: Mutex<std::collections::HashSet<String>>,
    order: Mutex<Vec<String>>,
}

impl ScriptedWorker {
    fn new(state: Arc<SqliteStateStore>) -> Self {
        ScriptedWorker {
            state,
            outcomes: Mutex::new(HashMap::new()),
            publish_first: Mutex::new(std::collections::HashSet::new()),
            order: Mutex::new(Vec::new()),
        }
    }

    fn set(&self, recipe: &str, exit: WorkerExit) {
        self.outcomes
            .lock()
            .unwrap()
            .insert(recipe.to_string(), exit);
    }

    /// Mark a recipe as one whose worker records published artifacts before
    /// its scripted exit -- mirroring the real worker committing the publish
    /// milestone before the advisory check phase.
    fn set_publish_first(&self, recipe: &str) {
        self.publish_first
            .lock()
            .unwrap()
            .insert(recipe.to_string());
    }

    #[allow(clippy::result_large_err)]
    fn lookup_recipe(&self, job_id: &JobId) -> Result<String, Error> {
        let job = self
            .state
            .get_job(job_id)?
            .ok_or_else(|| Error::JobNotFound(job_id.as_str().to_string()))?;
        Ok(job.recipe.as_str().to_string())
    }
}

impl WorkerHarness for ScriptedWorker {
    fn spawn(&self, job_id: &JobId) -> Result<WorkerHandle, Error> {
        Ok(WorkerHandle {
            job_id: job_id.clone(),
            pid: 0,
        })
    }
    fn wait(&self, handle: WorkerHandle) -> Result<WorkerExit, Error> {
        let recipe = self.lookup_recipe(&handle.job_id)?;
        self.order.lock().unwrap().push(recipe.clone());
        if self.publish_first.lock().unwrap().contains(&recipe) {
            let artifact = ArtifactRef {
                name: recipe.clone(),
                subpkg: "bin".to_string(),
                version: "1.0".to_string(),
                release: 1,
                arch: "x86_64".to_string(),
                sha256: SHA.to_string(),
            };
            self.state
                .update_job_artifacts(&handle.job_id, std::slice::from_ref(&artifact))?;
        }
        let exit = self
            .outcomes
            .lock()
            .unwrap()
            .get(&recipe)
            .cloned()
            .unwrap_or(WorkerExit::Ok);
        Ok(exit)
    }
    fn cancel(&self, _job_id: &JobId) -> Result<bool, Error> {
        Ok(false)
    }
}

/// Seed a four-job run straight into the store, inserted out of recipe
/// order. The scheduler only mints one-job runs, but the executor runs
/// any run's jobs in recipe order, so its multi-job failure semantics are
/// exercised on a hand-built run.
fn dispatch(fx: &Fixture, mode: BuildMode) -> dispatcher::RunId {
    dispatch_jobs(
        fx,
        mode,
        &[("zlib", "1.3.1"), ("perl", "5.38.0"), ("make", "4.4.1"), ("m4", "1.4.21")],
    )
}

fn dispatch_jobs(fx: &Fixture, mode: BuildMode, jobs: &[(&str, &str)]) -> dispatcher::RunId {
    let run_id = RunId::from(ulid::Ulid::new().to_string().as_str());
    fx.state
        .create_run(&Run {
            id: run_id.clone(),
            trigger: Trigger::Scheduled,
            mode,
            kind: JobKind::Build,
            registry: RegistryName::from("test"),
            registry_sha: String::new(),
            stage_repo: StageRepoName::from("test-stage"),
            started_at: "2026-06-03T00:00:00Z".into(),
            finished_at: None,
            summary: RunSummary {
                recipes_total: jobs.len() as u32,
                recipes_ok: 0,
                recipes_fail: 0,
                recipes_skip: 0,
            },
            recipe_path: None,
        })
        .unwrap();
    for &(recipe, version) in jobs {
        fx.state
            .create_job(&Job {
                id: JobId::from(ulid::Ulid::new().to_string().as_str()),
                run_id: run_id.clone(),
                recipe: recipe.into(),
                kind: JobKind::Build,
                state: JobState::Pending,
                started_at: None,
                finished_at: None,
                duration_s: None,
                artifacts: Vec::new(),
                log_path: None,
                failure_kind: None,
                version: version.into(),
                release: 1,
                check: None,
            })
            .unwrap();
    }
    run_id
}

#[test]
fn executor_happy_path_marks_all_succeeded() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Release);
    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
    );
    exec.execute_run(&run_id).expect("execute");

    let run = fx.state.get_run(&run_id).unwrap().unwrap();
    assert!(run.finished_at.is_some(), "finished_at must be set");
    assert_eq!(run.summary.recipes_ok, 4);
    assert_eq!(run.summary.recipes_fail, 0);
    assert_eq!(run.summary.recipes_skip, 0);

    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id),
            ..Default::default()
        })
        .unwrap();
    assert!(
        jobs.iter().all(|j| j.state == JobState::Succeeded),
        "every job must end Succeeded: {:?}",
        jobs.iter()
            .map(|j| (j.recipe.as_str(), j.state))
            .collect::<Vec<_>>()
    );
}

#[test]
fn eager_gc_reaps_succeeded_but_keeps_failed_work_dirs() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Bootstrap);

    // m4 fails; the rest succeed. Bootstrap mode doesn't abort on a
    // failure, so we exercise both eager-reap (succeeded) and keep
    // (failed) in one pass.
    let worker = Arc::new(ScriptedWorker::new(fx.state.clone()));
    worker.set("m4", WorkerExit::Failed { exit_code: 1 });

    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        })
        .unwrap();

    // Stand up a work/<job-id>/ tree for every dispatched job, as the
    // real worker pipeline would.
    let gc_dir = tempfile::tempdir().unwrap();
    let work_root = gc_dir.path().join("work");
    for job in &jobs {
        let d = work_root.join(job.id.as_str());
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("marker"), b"x").unwrap();
    }

    let exec = RunExecutor::new(
        fx.state.clone() as Arc<dyn StateStore>,
        worker as Arc<dyn WorkerHarness>,
        Arc::new(EventBus::default()),
        usize::MAX,
    )
    .with_eager_gc(&work_root, &GcConfig::default());
    exec.execute_run(&run_id).expect("execute");

    let after = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id),
            ..Default::default()
        })
        .unwrap();
    for job in &after {
        let d = work_root.join(job.id.as_str());
        match job.state {
            JobState::Succeeded => assert!(!d.exists(), "succeeded {} not reaped", job.recipe.as_str()),
            JobState::Failed => assert!(d.exists(), "failed {} wrongly reaped", job.recipe.as_str()),
            _ => {}
        }
    }
    assert!(after.iter().any(|j| j.state == JobState::Succeeded));
    assert!(after.iter().any(|j| j.state == JobState::Failed));
}

#[test]
fn run_sweep_reaps_terminal_dirs_against_live_store() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Bootstrap);
    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id),
            ..Default::default()
        })
        .unwrap();

    let work = fx.state_dir.join("work");
    let logs = fx.state_dir.join("logs");
    for job in &jobs {
        fs::create_dir_all(work.join(job.id.as_str())).unwrap();
        fs::create_dir_all(&logs).unwrap();
        fs::write(logs.join(format!("{}.log", job.id.as_str())), b"x").unwrap();
    }

    for job in &jobs {
        match job.recipe.as_str() {
            "m4" => {
                fx.state.update_job_state(&job.id, JobState::Running).unwrap();
                fx.state.update_job_state(&job.id, JobState::Succeeded).unwrap();
            }
            "make" => {
                fx.state.update_job_state(&job.id, JobState::Running).unwrap();
                fx.state.update_job_state(&job.id, JobState::Failed).unwrap();
            }
            "perl" => { /* leave Pending */ }
            "zlib" => {
                fx.state.update_job_state(&job.id, JobState::Running).unwrap();
            }
            _ => {}
        }
    }

    // min_free_bytes: 0 disables the disk-pressure backstop so this
    // test exercises only the time+count retention policy. With the
    // 50 GiB default floor, a host whose tempdir filesystem has less
    // than that free escalates the sweep and reaps the recent failed
    // dir this test expects to survive -- an environment-fragile pass.
    let cfg = GcConfig { min_free_bytes: 0, ..Default::default() };
    let report = dispatcher::run_sweep(
        &*fx.state.clone() as &dyn StateStore,
        &fx.state_dir,
        &work,
        &cfg,
        time::OffsetDateTime::now_utc(),
    )
    .unwrap();

    let id_of = |recipe: &str| {
        jobs.iter()
            .find(|j| j.recipe.as_str() == recipe)
            .unwrap()
            .id
            .as_str()
            .to_string()
    };

    assert!(!work.join(id_of("m4")).exists(), "succeeded m4 must be reaped");
    assert!(work.join(id_of("make")).exists(), "recent failed make must survive");
    assert!(work.join(id_of("perl")).exists(), "pending perl must survive");
    assert!(work.join(id_of("zlib")).exists(), "running zlib must survive");
    assert_eq!(report.work_dirs_removed, 1);
    // m4's log shares its job's recent finished_at (well within 5d) -> kept.
    assert!(logs.join(format!("{}.log", id_of("m4"))).exists());
}

#[test]
fn eager_gc_disabled_leaves_work_dirs_intact() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Release);

    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        })
        .unwrap();
    let gc_dir = tempfile::tempdir().unwrap();
    let work_root = gc_dir.path().join("work");
    for job in &jobs {
        fs::create_dir_all(work_root.join(job.id.as_str())).unwrap();
    }

    let disabled = GcConfig { enabled: false, ..GcConfig::default() };
    let exec = RunExecutor::new(
        fx.state.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
        Arc::new(EventBus::default()),
        usize::MAX,
    )
    .with_eager_gc(&work_root, &disabled);
    exec.execute_run(&run_id).expect("execute");

    for job in &jobs {
        assert!(work_root.join(job.id.as_str()).exists());
    }
}

#[test]
fn release_mode_first_failure_aborts_run() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Release);

    let worker = Arc::new(ScriptedWorker::new(fx.state.clone()));
    worker.set("m4", WorkerExit::Failed { exit_code: 1 });

    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        worker as Arc<dyn WorkerHarness>,
    );
    exec.execute_run(&run_id).expect("execute");

    let run = fx.state.get_run(&run_id).unwrap().unwrap();
    assert!(run.finished_at.is_some());
    assert_eq!(run.summary.recipes_fail, 1);
    // m4 fails; make + perl + zlib all Skipped.
    assert_eq!(run.summary.recipes_skip, 3);
    assert_eq!(run.summary.recipes_ok, 0);

    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id),
            ..Default::default()
        })
        .unwrap();
    let by_recipe: HashMap<&str, JobState> =
        jobs.iter().map(|j| (j.recipe.as_str(), j.state)).collect();
    assert_eq!(by_recipe.get("m4"), Some(&JobState::Failed));
    assert_eq!(by_recipe.get("make"), Some(&JobState::Skipped));
    assert_eq!(by_recipe.get("perl"), Some(&JobState::Skipped));
    assert_eq!(by_recipe.get("zlib"), Some(&JobState::Skipped));
}

#[test]
fn bootstrap_mode_failure_does_not_halt_other_recipes() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Bootstrap);

    let worker = Arc::new(ScriptedWorker::new(fx.state.clone()));
    worker.set("m4", WorkerExit::Failed { exit_code: 1 });

    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        worker as Arc<dyn WorkerHarness>,
    );
    exec.execute_run(&run_id).expect("execute");

    let run = fx.state.get_run(&run_id).unwrap().unwrap();
    assert!(run.finished_at.is_some());
    // m4 fails; everything else runs in bootstrap mode (v0 does not
    // mark downstream-blocked yet -- see STATUS.toml).
    assert_eq!(run.summary.recipes_fail, 1);
    assert_eq!(run.summary.recipes_ok, 3);
    assert_eq!(run.summary.recipes_skip, 0);

    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id),
            ..Default::default()
        })
        .unwrap();
    let by_recipe: HashMap<&str, JobState> =
        jobs.iter().map(|j| (j.recipe.as_str(), j.state)).collect();
    assert_eq!(by_recipe.get("m4"), Some(&JobState::Failed));
    assert_eq!(by_recipe.get("make"), Some(&JobState::Succeeded));
    assert_eq!(by_recipe.get("perl"), Some(&JobState::Succeeded));
    assert_eq!(by_recipe.get("zlib"), Some(&JobState::Succeeded));
}

#[test]
fn killed_worker_marks_job_cancelled() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Bootstrap);

    let worker = Arc::new(ScriptedWorker::new(fx.state.clone()));
    worker.set("perl", WorkerExit::Killed { signal: 9 });

    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        worker as Arc<dyn WorkerHarness>,
    );
    exec.execute_run(&run_id).expect("execute");

    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        })
        .unwrap();
    let by_recipe: HashMap<&str, JobState> =
        jobs.iter().map(|j| (j.recipe.as_str(), j.state)).collect();
    assert_eq!(by_recipe.get("perl"), Some(&JobState::Cancelled));

    let run = fx.state.get_run(&run_id).unwrap().unwrap();
    // Cancelled counts as a skip in the summary (v0; revisit if a
    // dedicated cancelled counter lands).
    assert_eq!(run.summary.recipes_skip, 1);
    assert_eq!(run.summary.recipes_ok, 3);
    assert_eq!(run.summary.recipes_fail, 0);
}

#[test]
fn killed_worker_after_publish_marks_job_succeeded() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Bootstrap);

    // The worker published its artifact (the pre-check commit milestone),
    // then was killed -- an out-of-band cancel / converger reset / restart /
    // check timeout during the advisory check phase. The committed build must
    // survive: Succeeded, not Cancelled.
    let worker = Arc::new(ScriptedWorker::new(fx.state.clone()));
    worker.set_publish_first("perl");
    worker.set("perl", WorkerExit::Killed { signal: 9 });

    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        worker as Arc<dyn WorkerHarness>,
    );
    exec.execute_run(&run_id).expect("execute");

    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        })
        .unwrap();
    let by_recipe: HashMap<&str, JobState> =
        jobs.iter().map(|j| (j.recipe.as_str(), j.state)).collect();
    assert_eq!(by_recipe.get("perl"), Some(&JobState::Succeeded));

    let run = fx.state.get_run(&run_id).unwrap().unwrap();
    // A post-publish kill counts as a successful build, not a skip.
    assert_eq!(run.summary.recipes_skip, 0);
    assert_eq!(run.summary.recipes_ok, 4);
    assert_eq!(run.summary.recipes_fail, 0);
}

#[test]
fn release_mode_first_failure_skips_every_later_job() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Release);

    let worker = Arc::new(ScriptedWorker::new(fx.state.clone()));
    // Two failures. Only the first matters for the aborted-after
    // counter; the second never executes.
    worker.set("m4", WorkerExit::Failed { exit_code: 2 });
    worker.set("perl", WorkerExit::Failed { exit_code: 3 });

    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        worker as Arc<dyn WorkerHarness>,
    );
    exec.execute_run(&run_id).expect("execute");

    let run = fx.state.get_run(&run_id).unwrap().unwrap();
    assert_eq!(run.summary.recipes_fail, 1, "only the first failure runs");
    assert_eq!(run.summary.recipes_skip, 3);
    assert_eq!(run.summary.recipes_ok, 0);

    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id),
            ..Default::default()
        })
        .unwrap();
    let perl_state = jobs
        .iter()
        .find(|j| j.recipe.as_str() == "perl")
        .map(|j| j.state)
        .unwrap();
    assert_eq!(perl_state, JobState::Skipped, "perl never executes");
}

#[test]
fn execute_run_runs_jobs_in_recipe_order() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Bootstrap);
    let worker = Arc::new(ScriptedWorker::new(fx.state.clone()));
    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        worker.clone() as Arc<dyn WorkerHarness>,
    );
    exec.execute_run(&run_id).expect("execute");
    assert_eq!(*worker.order.lock().unwrap(), ["m4", "make", "perl", "zlib"]);
    let run = fx.state.get_run(&run_id).unwrap().unwrap();
    assert_eq!(run.summary.recipes_ok, 4);
}

#[test]
fn execute_unknown_run_errors() {
    let fx = build_fixture();
    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
    );
    let err = exec
        .execute_run(&dispatcher::RunId::from("nope"))
        .expect_err("run not found");
    assert!(matches!(err, Error::RunNotFound(s) if s == "nope"));
}

#[test]
fn executor_skips_jobs_cancelled_before_execute() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Release);

    // Mark m4 Cancelled out-of-band before execution starts. The
    // executor's Pending -> Running transition on m4 must be refused
    // by the state machine; m4 stays Cancelled and the worker is
    // never invoked. Other recipes run normally (cancelled != failed,
    // so release-mode abort does not trigger).
    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        })
        .unwrap();
    let m4_id = jobs
        .iter()
        .find(|j| j.recipe.as_str() == "m4")
        .map(|j| j.id.clone())
        .unwrap();
    fx.state
        .update_job_state(&m4_id, JobState::Cancelled)
        .unwrap();

    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
    );
    exec.execute_run(&run_id).expect("execute");

    let final_jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        })
        .unwrap();
    let by_recipe: HashMap<&str, JobState> = final_jobs
        .iter()
        .map(|j| (j.recipe.as_str(), j.state))
        .collect();
    assert_eq!(by_recipe.get("m4"), Some(&JobState::Cancelled));
    assert_eq!(by_recipe.get("make"), Some(&JobState::Succeeded));
    assert_eq!(by_recipe.get("perl"), Some(&JobState::Succeeded));
    assert_eq!(by_recipe.get("zlib"), Some(&JobState::Succeeded));

    // m4's StateChange event log shows the Pending -> Cancelled
    // transition only (no spurious Pending -> Running emitted by
    // the executor on the refused transition).
    let events = fx.state.list_events(&m4_id, None, 100).unwrap();
    let kinds: Vec<&str> = events
        .iter()
        .map(|(_, e)| match e {
            dispatcher::JobEvent::StateChange { .. } => "state-change",
            _ => "other",
        })
        .collect();
    // The out-of-band update_job_state call did not emit an event
    // (that's a state store concern, not a transition emitter), so
    // m4's event log should be empty modulo any state-change emitted
    // by the executor. The executor's refused transition must NOT
    // emit one.
    assert_eq!(
        kinds.len(),
        0,
        "no events expected on m4; got {kinds:?}"
    );
}

#[test]
fn execute_run_persists_finished_at_after_completion() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Release);
    let before = fx.state.get_run(&run_id).unwrap().unwrap();
    assert!(before.finished_at.is_none());

    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
    );
    exec.execute_run(&run_id).expect("execute");
    let after = fx.state.get_run(&run_id).unwrap().unwrap();
    assert!(after.finished_at.is_some());
}

/// A worker harness that tracks how many workers are live at once.
/// `spawn` bumps the gauge and sleeps briefly so concurrent runs
/// actually overlap; `wait` drops it. The high-water mark must never
/// exceed the executor's `max_parallel_builds`.
#[derive(Default)]
struct Counts {
    current: usize,
    max_seen: usize,
    gave_up: bool,
}

#[derive(Default)]
struct ConcurrencyHarness {
    counts: Mutex<Counts>,
    overlap: std::sync::Condvar,
}

impl WorkerHarness for ConcurrencyHarness {
    fn spawn(&self, job_id: &JobId) -> Result<WorkerHandle, Error> {
        let mut c = self.counts.lock().unwrap();
        c.current += 1;
        c.max_seen = c.max_seen.max(c.current);
        self.overlap.notify_all();
        // Hold the slot until a second build is in flight, so the overlap
        // is observed by construction rather than by wall-clock luck.
        let (mut c, timeout) = self
            .overlap
            .wait_timeout_while(c, std::time::Duration::from_secs(10), |c| {
                c.max_seen < 2 && !c.gave_up
            })
            .unwrap();
        if timeout.timed_out() {
            c.gave_up = true;
        }
        Ok(WorkerHandle {
            job_id: job_id.clone(),
            pid: 0,
        })
    }
    fn wait(&self, _handle: WorkerHandle) -> Result<WorkerExit, Error> {
        self.counts.lock().unwrap().current -= 1;
        Ok(WorkerExit::Ok)
    }
    fn cancel(&self, _job_id: &JobId) -> Result<bool, Error> {
        Ok(false)
    }
}

#[test]
fn executor_caps_concurrent_workers_across_runs() {
    // Four runs (four jobs each) all driven through one executor whose
    // gate permits only two builds at once. Each run is serial within
    // itself; the cap bounds concurrency *across* runs.
    let fx = build_fixture();
    let run_ids: Vec<_> = (0..4).map(|_| dispatch(&fx, BuildMode::Release)).collect();

    let harness = Arc::new(ConcurrencyHarness::default());
    let exec = Arc::new(RunExecutor::new(
        fx.state.clone() as Arc<dyn StateStore>,
        harness.clone(),
        Arc::new(EventBus::default()),
        2,
    ));

    let handles: Vec<_> = run_ids
        .into_iter()
        .map(|rid| {
            let exec = exec.clone();
            std::thread::spawn(move || exec.execute_run(&rid).expect("execute"))
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    let c = harness.counts.lock().unwrap();
    assert_eq!(c.max_seen, 2, "the cap allows two in flight and never more");
    assert_eq!(c.current, 0, "all permits released");
}

/// A registry run that finishes writes a runs/<run-id>/manifest.toml
/// record into its stage repo -- the artefact dispatch-web's
/// /local/runs view enumerates.
#[test]
fn executor_writes_run_record_for_registry_run() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Release);

    let stage_root = fx.state_dir.parent().unwrap().join("repo").join("test-stage");
    let sink: Arc<dyn StageRepoPublisher> = Arc::new(FilesystemPublisher::new(std::iter::once((
        "test-stage".to_string(),
        stage_root.clone(),
    ))));
    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
    )
    .with_run_record_sink(sink);
    exec.execute_run(&run_id).expect("execute");

    let manifest = stage_root
        .join("runs")
        .join(run_id.as_str())
        .join("manifest.toml");
    assert!(
        manifest.is_file(),
        "run record must be written: {}",
        manifest.display()
    );
    let body = fs::read_to_string(&manifest).unwrap();
    assert!(body.contains(run_id.as_str()), "record names the run");
    assert!(body.contains("finished_at"), "record carries finish time");
    assert!(
        body.contains("\"m4\"") || body.contains("m4"),
        "record carries the run's jobs"
    );
}

/// A scratch run (registry "_scratch") is throwaway; no run record is
/// written even when a sink is attached.
#[test]
fn executor_skips_run_record_for_scratch_run() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let state = Arc::new(SqliteStateStore::open(&state_dir).expect("open state"));

    let run_id = RunId::from("01SCRATCHRUN0000000000000R");
    let run = Run {
        id: run_id.clone(),
        trigger: Trigger::Manual {
            operator: "sofar".into(),
        },
        mode: BuildMode::Bootstrap,
        kind: JobKind::Build,
        registry: RegistryName::from("_scratch"),
        registry_sha: String::new(),
        stage_repo: StageRepoName::from("test-stage"),
        started_at: "2026-06-03T00:00:00Z".into(),
        finished_at: None,
        summary: RunSummary {
            recipes_total: 1,
            recipes_ok: 0,
            recipes_fail: 0,
            recipes_skip: 0,
        },
        recipe_path: Some("/tmp/scratch-recipe".into()),
    };
    state.create_run(&run).unwrap();
    let job = Job {
        id: JobId::from("01SCRATCHJOB0000000000000J"),
        run_id: run_id.clone(),
        recipe: "scratchpkg".into(),
        kind: JobKind::Build,
        state: JobState::Pending,
        started_at: None,
        finished_at: None,
        duration_s: None,
        artifacts: Vec::new(),
        log_path: None,
        failure_kind: None,
        version: String::new(),
        release: 0,
        check: None,
    };
    state.create_job(&job).unwrap();

    let stage_root = dir.path().join("repo").join("test-stage");
    let sink: Arc<dyn StageRepoPublisher> = Arc::new(FilesystemPublisher::new(std::iter::once((
        "test-stage".to_string(),
        stage_root.clone(),
    ))));
    let exec = make_exec(state.clone() as Arc<dyn StateStore>, Arc::new(NoopWorkerHarness))
        .with_run_record_sink(sink);
    exec.execute_run(&run_id).expect("execute");

    assert!(
        !stage_root.join("runs").exists(),
        "scratch run must not write a run record"
    );
}

struct BrokenHarness {
    fail_spawn: bool,
}

impl WorkerHarness for BrokenHarness {
    fn spawn(&self, job_id: &JobId) -> Result<WorkerHandle, Error> {
        if self.fail_spawn {
            return Err(Error::State {
                message: "spawn refused".into(),
            });
        }
        Ok(WorkerHandle {
            job_id: job_id.clone(),
            pid: 0,
        })
    }
    fn wait(&self, _handle: WorkerHandle) -> Result<WorkerExit, Error> {
        Err(Error::State {
            message: "wait refused".into(),
        })
    }
    fn cancel(&self, _job_id: &JobId) -> Result<bool, Error> {
        Ok(false)
    }
}

fn assert_harness_error_fails_job_and_finishes_run(fail_spawn: bool) {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Release);
    let stage_root = fx.state_dir.parent().unwrap().join("repo").join("test-stage");
    let sink: Arc<dyn StageRepoPublisher> = Arc::new(FilesystemPublisher::new(std::iter::once((
        "test-stage".to_string(),
        stage_root.clone(),
    ))));
    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        Arc::new(BrokenHarness { fail_spawn }),
    )
    .with_run_record_sink(sink);
    exec.execute_run(&run_id).expect("a harness error still finishes the run");

    let run = fx.state.get_run(&run_id).unwrap().unwrap();
    assert!(run.finished_at.is_some());
    assert_eq!(run.summary.recipes_fail, 1);
    assert_eq!(run.summary.recipes_skip, 3);
    assert!(stage_root.join("runs").join(run_id.as_str()).join("manifest.toml").is_file());

    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id),
            ..Default::default()
        })
        .unwrap();
    for job in &jobs {
        if job.recipe.as_str() == "m4" {
            assert_eq!(job.state, JobState::Failed);
            assert_eq!(job.failure_kind, Some(autobuilder_api::JobFailureKind::Other));
        } else {
            assert_eq!(job.state, JobState::Skipped, "{}", job.recipe.as_str());
        }
    }
}

#[test]
fn spawn_error_fails_the_job_and_finishes_the_run() {
    assert_harness_error_fails_job_and_finishes_run(true);
}

#[test]
fn wait_error_fails_the_job_and_finishes_the_run() {
    assert_harness_error_fails_job_and_finishes_run(false);
}

#[test]
fn release_resume_skips_pending_jobs_after_a_pre_restart_failure() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Release);
    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        })
        .unwrap();
    let m4 = jobs.iter().find(|j| j.recipe.as_str() == "m4").unwrap();
    fx.state.update_job_state(&m4.id, JobState::Failed).unwrap();

    let worker = Arc::new(ScriptedWorker::new(fx.state.clone()));
    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        worker.clone() as Arc<dyn WorkerHarness>,
    );
    exec.execute_run(&run_id).expect("execute");

    assert!(worker.order.lock().unwrap().is_empty(), "no job may build after a release failure");
    let run = fx.state.get_run(&run_id).unwrap().unwrap();
    assert!(run.finished_at.is_some());
    assert_eq!(run.summary.recipes_skip, 3);
    assert_eq!(run.summary.recipes_ok, 0);
}

/// A worker that runs until `cancel` kills it.
#[derive(Default)]
struct KillableHarness {
    open: std::sync::atomic::AtomicBool,
    live: Mutex<HashMap<String, bool>>,
    cv: std::sync::Condvar,
    cancels: Mutex<Vec<String>>,
}

impl KillableHarness {
    fn wait_live(&self, id: &JobId) {
        let live = self.live.lock().unwrap();
        let (_live, t) = self
            .cv
            .wait_timeout_while(live, std::time::Duration::from_secs(10), |l| {
                !l.contains_key(id.as_str())
            })
            .unwrap();
        assert!(!t.timed_out(), "worker for {} never spawned", id.as_str());
    }
}

impl WorkerHarness for KillableHarness {
    fn spawn(&self, job_id: &JobId) -> Result<WorkerHandle, Error> {
        self.live.lock().unwrap().insert(job_id.as_str().to_string(), false);
        self.cv.notify_all();
        Ok(WorkerHandle { job_id: job_id.clone(), pid: 0 })
    }
    fn wait(&self, handle: WorkerHandle) -> Result<WorkerExit, Error> {
        let live = self.live.lock().unwrap();
        let (_live, t) = self
            .cv
            .wait_timeout_while(live, std::time::Duration::from_secs(10), |l| {
                !self.open.load(std::sync::atomic::Ordering::SeqCst)
                    && l.get(handle.job_id.as_str()) != Some(&true)
            })
            .unwrap();
        if self.open.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(WorkerExit::Ok);
        }
        // A worker nobody kills "finishes", so a missed kill shows as a wrong count, not a hang.
        Ok(if t.timed_out() { WorkerExit::Ok } else { WorkerExit::Killed { signal: 9 } })
    }
    fn cancel(&self, job_id: &JobId) -> Result<bool, Error> {
        self.cancels.lock().unwrap().push(job_id.as_str().to_string());
        let mut live = self.live.lock().unwrap();
        match live.get_mut(job_id.as_str()) {
            Some(killed @ false) => {
                *killed = true;
                self.cv.notify_all();
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

fn job_ids(fx: &Fixture, run_id: &RunId) -> Vec<JobId> {
    fx.state
        .list_jobs(&JobFilter { run_id: Some(run_id.clone()), ..Default::default() })
        .unwrap()
        .into_iter()
        .map(|j| j.id)
        .collect()
}

fn assert_counts_add_up(fx: &Fixture, run_id: &RunId, skip: u32) {
    let s = fx.state.get_run(run_id).unwrap().unwrap().summary;
    assert_eq!(s.recipes_skip, skip, "{s:?}");
    assert_eq!(s.recipes_ok + s.recipes_fail + s.recipes_skip, s.recipes_total, "{s:?}");
}

#[test]
fn cancel_while_a_job_runs_and_another_run_waits_on_the_gate_keeps_every_count() {
    let fx = build_fixture();
    let harness = Arc::new(KillableHarness::default());
    let exec = Arc::new(RunExecutor::new(
        fx.state.clone() as Arc<dyn StateStore>,
        harness.clone(),
        Arc::new(EventBus::default()),
        1,
    ));
    let run_a = dispatch(&fx, BuildMode::Release);
    let run_b = dispatch(&fx, BuildMode::Release);

    let a = {
        let (exec, id) = (exec.clone(), run_a.clone());
        std::thread::spawn(move || exec.execute_run(&id).expect("execute a"))
    };
    harness.wait_live(&job_ids(&fx, &run_a)[0]);
    let b = {
        let (exec, id) = (exec.clone(), run_b.clone());
        std::thread::spawn(move || exec.execute_run(&id).expect("execute b"))
    };
    std::thread::sleep(std::time::Duration::from_millis(200));

    let sched = dispatcher::LocalScheduler::new(vec![], vec![], fx.state.clone() as Arc<dyn StateStore>)
        .with_harness(harness.clone());
    sched.cancel_run(&run_b).expect("cancel b");
    sched.cancel_run(&run_a).expect("cancel a");
    a.join().unwrap();
    b.join().unwrap();

    assert_counts_add_up(&fx, &run_a, 4);
    assert_counts_add_up(&fx, &run_b, 4);
    let live = harness.live.lock().unwrap();
    assert!(job_ids(&fx, &run_b).iter().all(|j| !live.contains_key(j.as_str())));
    for id in job_ids(&fx, &run_a).into_iter().chain(job_ids(&fx, &run_b)) {
        assert_eq!(fx.state.get_job(&id).unwrap().unwrap().state, JobState::Cancelled);
    }
}

/// Delegates to the SQLite store, running `hook` just before the first
/// Pending -> Cancelled compare-and-set, so a test can slip an executor
/// claim between `cancel_run`'s list and its cancel.
struct ClaimRaceStore {
    inner: Arc<SqliteStateStore>,
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    get_run_calls: std::sync::atomic::AtomicUsize,
}

#[allow(clippy::result_large_err)]
impl StateStore for ClaimRaceStore {
    fn create_run(&self, run: &Run) -> Result<(), Error> {
        self.inner.create_run(run)
    }
    fn create_job(&self, job: &Job) -> Result<(), Error> {
        self.inner.create_job(job)
    }
    fn update_job_state(&self, id: &JobId, new: JobState) -> Result<bool, Error> {
        self.inner.update_job_state(id, new)
    }
    fn update_job_state_if(&self, id: &JobId, from: JobState, to: JobState) -> Result<bool, Error> {
        if from == JobState::Pending && to == JobState::Cancelled {
            if let Some(hook) = self.hook.lock().unwrap().take() {
                hook();
            }
        }
        self.inner.update_job_state_if(id, from, to)
    }
    fn set_job_failure_kind(&self, id: &JobId, kind: autobuilder_api::JobFailureKind) -> Result<(), Error> {
        self.inner.set_job_failure_kind(id, kind)
    }
    fn set_job_check_result(&self, id: &JobId, check: &dispatcher::CheckCounts) -> Result<(), Error> {
        self.inner.set_job_check_result(id, check)
    }
    fn bump_interrupt_count(&self, id: &JobId) -> Result<u32, Error> {
        self.inner.bump_interrupt_count(id)
    }
    fn set_dep_fingerprint(&self, id: &JobId, fingerprint: &str) -> Result<(), Error> {
        self.inner.set_dep_fingerprint(id, fingerprint)
    }
    fn update_job_artifacts(&self, id: &JobId, artifacts: &[ArtifactRef]) -> Result<(), Error> {
        self.inner.update_job_artifacts(id, artifacts)
    }
    fn append_event(&self, id: &JobId, event: &dispatcher::JobEvent) -> Result<i64, Error> {
        self.inner.append_event(id, event)
    }
    fn list_jobs(&self, filter: &JobFilter) -> Result<Vec<Job>, Error> {
        self.inner.list_jobs(filter)
    }
    fn list_backoff_rows(&self) -> Result<Vec<dispatcher::BackoffRow>, Error> {
        self.inner.list_backoff_rows()
    }
    fn get_job(&self, id: &JobId) -> Result<Option<Job>, Error> {
        self.inner.get_job(id)
    }
    fn list_runs(&self, stage_repo: &StageRepoName) -> Result<Vec<Run>, Error> {
        self.inner.list_runs(stage_repo)
    }
    fn get_run(&self, id: &RunId) -> Result<Option<Run>, Error> {
        self.get_run_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.get_run(id)
    }
    fn update_run_summary(&self, id: &RunId, summary: &RunSummary) -> Result<(), Error> {
        self.inner.update_run_summary(id, summary)
    }
    fn add_run_summary(&self, id: &RunId, delta: &RunSummary) -> Result<(), Error> {
        self.inner.add_run_summary(id, delta)
    }
    fn set_run_finished_at(&self, id: &RunId, finished_at: &str) -> Result<(), Error> {
        self.inner.set_run_finished_at(id, finished_at)
    }
    fn reopen_run(&self, id: &RunId) -> Result<(), Error> {
        self.inner.reopen_run(id)
    }
    fn list_events(
        &self,
        job_id: &JobId,
        after_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<(i64, dispatcher::JobEvent)>, Error> {
        self.inner.list_events(job_id, after_id, limit)
    }
    fn events_after_global(
        &self,
        after_id: i64,
        limit: usize,
    ) -> Result<Vec<(JobId, i64, dispatcher::JobEvent)>, Error> {
        self.inner.events_after_global(after_id, limit)
    }
    fn max_event_id(&self) -> Result<i64, Error> {
        self.inner.max_event_id()
    }
    fn audit_append(&self, entry: &dispatcher::AuditEntry) -> Result<(), Error> {
        self.inner.audit_append(entry)
    }
    fn audit_tail(&self, limit: usize) -> Result<Vec<dispatcher::AuditEntry>, Error> {
        self.inner.audit_tail(limit)
    }
}

#[test]
fn a_job_claimed_between_cancel_list_and_cancel_is_killed_and_counted_once() {
    let fx = build_fixture();
    let run_id = dispatch_jobs(&fx, BuildMode::Release, &[("m4", "1.4.21")]);
    let job = job_ids(&fx, &run_id).remove(0);
    let harness = Arc::new(KillableHarness::default());
    let exec = Arc::new(make_exec(fx.state.clone() as Arc<dyn StateStore>, harness.clone()));
    let executor_thread = Arc::new(Mutex::new(None));

    let store = Arc::new(ClaimRaceStore {
        inner: fx.state.clone(),
        hook: Mutex::new(None),
        get_run_calls: Default::default(),
    });
    *store.hook.lock().unwrap() = Some(Box::new({
        let (exec, harness, run_id, job, slot) =
            (exec.clone(), harness.clone(), run_id.clone(), job.clone(), executor_thread.clone());
        move || {
            let t = std::thread::spawn(move || exec.execute_run(&run_id).expect("execute"));
            harness.wait_live(&job);
            *slot.lock().unwrap() = Some(t);
        }
    }));

    let sched = dispatcher::LocalScheduler::new(vec![], vec![], store as Arc<dyn StateStore>)
        .with_harness(harness.clone());
    sched.cancel_run(&run_id).expect("cancel");
    executor_thread.lock().unwrap().take().expect("hook ran").join().unwrap();

    assert_eq!(harness.cancels.lock().unwrap().as_slice(), &[job.as_str().to_string()]);
    assert_eq!(fx.state.get_job(&job).unwrap().unwrap().state, JobState::Cancelled);
    assert_counts_add_up(&fx, &run_id, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_runs_wait_for_a_slot_without_taking_a_blocking_thread() {
    let fx = build_fixture();
    let run_ids: Vec<_> = (0..5)
        .map(|_| dispatch_jobs(&fx, BuildMode::Release, &[("m4", "1.4.21")]))
        .collect();
    let harness = Arc::new(KillableHarness::default());
    let store = Arc::new(ClaimRaceStore {
        inner: fx.state.clone(),
        hook: Mutex::new(None),
        get_run_calls: Default::default(),
    });
    let exec = Arc::new(RunExecutor::new(
        store.clone() as Arc<dyn StateStore>,
        harness.clone(),
        Arc::new(EventBus::default()),
        1,
    ));

    let handles: Vec<_> = run_ids.iter().map(|id| exec.spawn_run(id.clone(), "test")).collect();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        store.get_run_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "only the run holding the slot may enter execute_run"
    );

    {
        let _live = harness.live.lock().unwrap();
        harness.open.store(true, std::sync::atomic::Ordering::SeqCst);
        harness.cv.notify_all();
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(store.get_run_calls.load(std::sync::atomic::Ordering::SeqCst), 5);
    for id in &run_ids {
        assert_eq!(fx.state.get_run(id).unwrap().unwrap().summary.recipes_ok, 1);
    }
}
