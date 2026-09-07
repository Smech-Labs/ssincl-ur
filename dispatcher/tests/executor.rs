//! Integration tests for [`LayerExecutor`]: build a registry, dispatch
//! it through [`LocalScheduler`], then run it through the executor
//! against a scripted worker stub. Verify state-machine transitions,
//! summary counters, mode-specific failure semantics, and event log
//! shape.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use dispatcher::{
    ArtifactRef, BuildMode, DispatchKind, DispatchRequest, Error, EventBus, FilesystemPublisher,
    GcConfig, Job, JobFilter, JobId, JobKind, JobState, LayerExecutor, LocalScheduler, NoopWorkerHarness,
    RegistryConfig, RegistryName, Run, RunId, RunSummary, Scheduler, SqliteStateStore,
    StageRepoConfig, StageRepoKind, StageRepoName, StageRepoPublisher, StateStore, Trigger,
    WorkerExit, WorkerHandle, WorkerHarness,
};

/// Helper: build a LayerExecutor with a fresh EventBus. Tests don't
/// need to assert on bus behavior here (see tests/event_bus.rs);
/// they just need a bus to exist so the executor's constructor is
/// satisfied.
fn make_exec(state: Arc<dyn StateStore>, harness: Arc<dyn WorkerHarness>) -> LayerExecutor {
    // Effectively unbounded: these tests assert state-machine and
    // summary behavior, not the concurrency cap.
    LayerExecutor::new(state, harness, Arc::new(EventBus::default()), usize::MAX)
}

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

/// 4-recipe registry: m4 -> [make, perl] -> bash. Same shape the
/// scheduler tests use; mirroring keeps the two crates' fixture
/// vocabularies aligned.
fn write_fixture_registry(root: &Path) {
    write(
        &root.join("registry.toml"),
        r#"[registry]
name = "test"
seed = "bootstrap-assets@stub"

[[recipe]]
path = "recipes/m4"

[[recipe]]
path = "recipes/make"

[[recipe]]
path = "recipes/perl"

[[recipe]]
path = "recipes/bash"
"#,
    );
    for (name, version, deps) in [
        ("m4", "1.4.21", vec![]),
        ("make", "4.4.1", vec!["m4"]),
        ("perl", "5.38.0", vec!["m4"]),
        ("bash", "5.2", vec!["m4", "perl"]),
    ] {
        let dir = root.join("recipes").join(name);
        let needed = deps
            .iter()
            .map(|d| format!("\"{d}\""))
            .collect::<Vec<_>>()
            .join(", ");
        write(
            &dir.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "{name}"
version = "{version}"
release = 1
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://example.invalid/{name}.tar.gz"
sha256 = "{SHA}"
unpack_to = "."

[build_deps]
needed = [{needed}]

[stage]
min = "stage0"
"#
            ),
        );
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    state_dir: std::path::PathBuf,
    state: Arc<SqliteStateStore>,
    scheduler: LocalScheduler,
}

fn build_fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let registry_path = dir.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_fixture_registry(&registry_path);

    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let state = Arc::new(SqliteStateStore::open(&state_dir).expect("open state"));

    let registries = vec![RegistryConfig {
        name: "test".into(),
        git_url: "https://example.invalid/test".into(),
        local_path: registry_path,
        default_mode: BuildMode::Release,
        closure: None,
    }];
    let stage_repos = vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
        name: "test-stage".into(),
        root: dir.path().join("stage"),
        url: None,
        trust_root_path: dir.path().join("stage/metadata/1.root.json"),
        retention_days: 30,
        kind: StageRepoKind::Native,
        signing_key_seed_hex: None,
        realizes: Some("test".into()),
        primary: true,
        buildroot_repo: None,
        ..Default::default()
    }];
    let scheduler =
        LocalScheduler::new(registries, stage_repos, state.clone() as Arc<dyn StateStore>);
    Fixture {
        _dir: dir,
        state_dir,
        state,
        scheduler,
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
}

impl ScriptedWorker {
    fn new(state: Arc<SqliteStateStore>) -> Self {
        ScriptedWorker {
            state,
            outcomes: Mutex::new(HashMap::new()),
            publish_first: Mutex::new(std::collections::HashSet::new()),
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

fn dispatch(fx: &Fixture, mode: BuildMode) -> dispatcher::RunId {
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("test"),
            recipe: None,
            stage_repo: None,
        },
        mode,
        trigger: Trigger::Scheduled,
    };
    fx.scheduler.dispatch_run(req).expect("dispatch")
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
    assert_eq!(run.summary.layers_done, 3);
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

    let exec = LayerExecutor::new(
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
            "bash" => {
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
    assert!(work.join(id_of("bash")).exists(), "running bash must survive");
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
    let exec = LayerExecutor::new(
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
    // m4 fails; make + perl + bash all Skipped.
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
    assert_eq!(by_recipe.get("bash"), Some(&JobState::Skipped));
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
    assert_eq!(by_recipe.get("bash"), Some(&JobState::Succeeded));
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
fn release_mode_failure_in_layer_zero_skips_everything_downstream() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Release);

    let worker = Arc::new(ScriptedWorker::new(fx.state.clone()));
    // Two failures, both in different layers. Only the first matters
    // for the aborted-after counter; the second never executes.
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
fn execute_run_increments_layers_done_per_layer() {
    let fx = build_fixture();
    let run_id = dispatch(&fx, BuildMode::Bootstrap);
    let exec = make_exec(
        fx.state.clone() as Arc<dyn StateStore>,
        Arc::new(NoopWorkerHarness),
    );
    exec.execute_run(&run_id).expect("execute");
    let run = fx.state.get_run(&run_id).unwrap().unwrap();
    // 3 layers (m4=0, make+perl=1, bash=2).
    assert_eq!(run.summary.layers_done, 3);
    assert_eq!(run.summary.layers_total, 3);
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
    assert_eq!(by_recipe.get("bash"), Some(&JobState::Succeeded));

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
struct ConcurrencyHarness {
    current: Mutex<usize>,
    max_seen: Mutex<usize>,
}

impl ConcurrencyHarness {
    fn new() -> Self {
        ConcurrencyHarness {
            current: Mutex::new(0),
            max_seen: Mutex::new(0),
        }
    }
}

impl WorkerHarness for ConcurrencyHarness {
    fn spawn(&self, job_id: &JobId) -> Result<WorkerHandle, Error> {
        {
            let mut cur = self.current.lock().unwrap();
            *cur += 1;
            let mut max = self.max_seen.lock().unwrap();
            if *cur > *max {
                *max = *cur;
            }
        }
        // Hold the slot long enough that other runs would overlap if
        // the gate let them.
        std::thread::sleep(std::time::Duration::from_millis(50));
        Ok(WorkerHandle {
            job_id: job_id.clone(),
            pid: 0,
        })
    }
    fn wait(&self, _handle: WorkerHandle) -> Result<WorkerExit, Error> {
        *self.current.lock().unwrap() -= 1;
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

    let harness = Arc::new(ConcurrencyHarness::new());
    let exec = Arc::new(LayerExecutor::new(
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

    let max = *harness.max_seen.lock().unwrap();
    assert!(max <= 2, "never more than the cap in flight, saw {max}");
    assert!(max >= 2, "the cap should allow real overlap, saw {max}");
    assert_eq!(*harness.current.lock().unwrap(), 0, "all permits released");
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
            layers_total: 1,
            layers_done: 0,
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
        layer: 0,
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
