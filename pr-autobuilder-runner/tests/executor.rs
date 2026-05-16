//! Integration tests for [`LayerExecutor`]: build a registry, dispatch
//! it through [`LocalScheduler`], then run it through the executor
//! against a scripted worker stub. Verify state-machine transitions,
//! summary counters, mode-specific failure semantics, and event log
//! shape.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use pr_autobuilder_runner::{
    BuildMode, DispatchRequest, Error, EventBus, JobFilter, JobId, JobState, LayerExecutor,
    LocalScheduler, NoopWorkerHarness, RegistryConfig, RegistryName, Scheduler, SqliteStateStore,
    StateStore, Trigger, WorkerExit, WorkerHandle, WorkerHarness,
};

/// Helper: build a LayerExecutor with a fresh EventBus. Tests don't
/// need to assert on bus behavior here (see tests/event_bus.rs);
/// they just need a bus to exist so the executor's constructor is
/// satisfied.
fn make_exec(state: Arc<dyn StateStore>, harness: Arc<dyn WorkerHarness>) -> LayerExecutor {
    LayerExecutor::new(state, harness, Arc::new(EventBus::default()))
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
        &format!(
            r#"[registry]
name = "test"
seed = "bootstrap-assets@stub"

[[recipe]]
name = "m4"
path = "recipes/m4"
version = "1.4.21"
sha256 = "{SHA}"

[[recipe]]
name = "make"
path = "recipes/make"
version = "4.4.1"
sha256 = "{SHA}"

[[recipe]]
name = "perl"
path = "recipes/perl"
version = "5.38.0"
sha256 = "{SHA}"

[[recipe]]
name = "bash"
path = "recipes/bash"
version = "5.2"
sha256 = "{SHA}"
"#
        ),
    );
    for (name, deps) in [
        ("m4", vec![]),
        ("make", vec!["m4"]),
        ("perl", vec!["m4"]),
        ("bash", vec!["m4", "perl"]),
    ] {
        let dir = root.join("recipes").join(name);
        write(
            &dir.join("sources.toml"),
            &format!(
                r#"[[source]]
name = "main"
url = "https://example.invalid/{name}.tar.gz"
sha256 = "{SHA}"
unpack_to = "."
"#
            ),
        );
        let needed = deps
            .iter()
            .map(|d| format!("\"{d}\""))
            .collect::<Vec<_>>()
            .join(", ");
        write(
            &dir.join("overrides.toml"),
            &format!(
                r#"[build_deps]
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
        default_stage_repo: "test-stage".into(),
        default_mode: BuildMode::Release,
    }];
    let scheduler =
        LocalScheduler::new(registries, state.clone() as Arc<dyn StateStore>);
    Fixture {
        _dir: dir,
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
}

impl ScriptedWorker {
    fn new(state: Arc<SqliteStateStore>) -> Self {
        ScriptedWorker {
            state,
            outcomes: Mutex::new(HashMap::new()),
        }
    }

    fn set(&self, recipe: &str, exit: WorkerExit) {
        self.outcomes
            .lock()
            .unwrap()
            .insert(recipe.to_string(), exit);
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
        let exit = self
            .outcomes
            .lock()
            .unwrap()
            .get(&recipe)
            .cloned()
            .unwrap_or(WorkerExit::Ok);
        Ok(exit)
    }
    fn cancel(&self, _handle: &WorkerHandle) -> Result<(), Error> {
        Ok(())
    }
}

fn dispatch(fx: &Fixture, mode: BuildMode) -> pr_autobuilder_runner::RunId {
    let req = DispatchRequest {
        registry: RegistryName::from("test"),
        recipe: None,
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
        .execute_run(&pr_autobuilder_runner::RunId::from("nope"))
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
            pr_autobuilder_runner::JobEvent::StateChange { .. } => "state-change",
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
