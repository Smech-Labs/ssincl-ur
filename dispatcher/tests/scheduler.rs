//! Integration tests for [`LocalScheduler`]: build a fixture recipe
//! registry on a tempdir, dispatch a run against a SQLite store, and
//! verify the persisted [`Run`] + [`Job`] rows match the registry's
//! [`autobuilder_deps::BuildOrder`].

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use dispatcher::{
    BuildMode, DispatchKind, DispatchRequest, Error, JobFilter, JobId, JobState, LocalScheduler,
    RecipeName, RegistryConfig, RegistryName, Scheduler, SqliteStateStore, StageRepoConfig,
    StageRepoKind, StageRepoName, StateStore, Trigger, WorkerExit, WorkerHandle, WorkerHarness,
};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A stage repo realizing `realizes`; `primary` marks it the primary,
/// so a registry dispatch that names no target resolves to it.
fn test_stage_repo(name: &str, realizes: &str, primary: bool) -> StageRepoConfig {
    StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, 
        name: name.into(),
        root: PathBuf::from("/tmp").join(name),
        url: None,
        trust_root_path: PathBuf::from("/tmp/trust"),
        retention_days: 30,
        kind: StageRepoKind::Native,
        signing_key_seed_hex: None,
        realizes: Some(realizes.into()),
        primary,
        buildroot_repo: None,
    }
}

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

/// Write a registry of the shape:
///
/// ```text
///   m4   (no deps)             layer 0
///   make (needs m4)            layer 1
///   perl (needs m4)            layer 1
///   bash (needs m4, perl)      layer 2
/// ```
///
/// Total 4 recipes across 3 layers.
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
        let needed_list = deps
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
needed = [{needed_list}]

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
        name: "test".to_string(),
        git_url: "https://example.invalid/test".to_string(),
        local_path: registry_path.clone(),
        default_mode: BuildMode::Release,
        buildroot_repo: None,
        consumes: Vec::new(),
    }];
    // "test-stage" is the registry's primary realizing repo, so a
    // dispatch that names no target resolves to it.
    let stage_repos = vec![test_stage_repo("test-stage", "test", true)];

    let scheduler = LocalScheduler::new(
        registries,
        stage_repos,
        state.clone() as Arc<dyn StateStore>,
    );

    Fixture {
        _dir: dir,
        state,
        scheduler,
    }
}

#[test]
fn dispatch_full_registry_persists_run_and_jobs() {
    let fx = build_fixture();
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("test"),
            recipe: None,
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Manual {
            operator: "sofar".into(),
        },
    };
    let run_id = fx.scheduler.dispatch_run(req).expect("dispatch");

    let run = fx.state.get_run(&run_id).unwrap().expect("run present");
    assert_eq!(run.registry, RegistryName::from("test"));
    assert_eq!(run.mode, BuildMode::Release);
    assert_eq!(run.stage_repo, StageRepoName::from("test-stage"));
    assert!(!run.started_at.is_empty(), "started_at must be set");
    assert!(run.finished_at.is_none());

    assert_eq!(run.summary.recipes_total, 4);
    assert_eq!(run.summary.layers_total, 3);
    assert_eq!(run.summary.layers_done, 0);
    assert_eq!(run.summary.recipes_ok, 0);
    assert_eq!(run.summary.recipes_fail, 0);
    assert_eq!(run.summary.recipes_skip, 0);

    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(jobs.len(), 4);
    assert!(jobs.iter().all(|j| j.state == JobState::Pending));
    assert!(jobs.iter().all(|j| j.run_id == run_id));
    assert!(jobs.iter().all(|j| j.artifacts.is_empty()));

    // Verify layer assignment: m4 in layer 0, make+perl in layer 1, bash in layer 2.
    let by_recipe: std::collections::BTreeMap<&str, u32> = jobs
        .iter()
        .map(|j| (j.recipe.as_str(), j.layer))
        .collect();
    assert_eq!(by_recipe.get("m4"), Some(&0));
    assert_eq!(by_recipe.get("make"), Some(&1));
    assert_eq!(by_recipe.get("perl"), Some(&1));
    assert_eq!(by_recipe.get("bash"), Some(&2));
}

#[test]
fn dispatch_registry_stage_repo_override_targets_named_repo() {
    // A registry realized by more than one repo: convergence names the
    // target explicitly so the run publishes into that leg, not the
    // registry's default_stage_repo.
    let fx = build_fixture();
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("test"),
            recipe: None,
            stage_repo: Some(StageRepoName::from("test-leg-2")),
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    let run_id = fx.scheduler.dispatch_run(req).expect("dispatch");
    let run = fx.state.get_run(&run_id).unwrap().expect("run present");
    assert_eq!(run.stage_repo, StageRepoName::from("test-leg-2"));

    // Single-recipe dispatch honours the override too.
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("test"),
            recipe: Some(RecipeName::from("m4")),
            stage_repo: Some(StageRepoName::from("test-leg-2")),
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    let run_id = fx.scheduler.dispatch_run(req).expect("dispatch");
    let run = fx.state.get_run(&run_id).unwrap().expect("run present");
    assert_eq!(run.stage_repo, StageRepoName::from("test-leg-2"));
}

#[test]
fn dispatch_unknown_registry_errors() {
    let fx = build_fixture();
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("not-there"),
            recipe: None,
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    let err = fx.scheduler.dispatch_run(req).expect_err("unknown registry");
    assert!(
        matches!(&err, Error::RegistryUnknown(name) if name == "not-there"),
        "got: {err:?}"
    );
}

#[test]
fn dispatch_single_recipe_persists_one_pending_job() {
    let fx = build_fixture();
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("test"),
            recipe: Some(RecipeName::from("m4")),
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Manual {
            operator: "sofar".into(),
        },
    };
    let run_id = fx.scheduler.dispatch_run(req).expect("dispatch");

    // Run shape: exactly one recipe, one layer, no closure walk.
    let run = fx.state.get_run(&run_id).unwrap().expect("run present");
    assert_eq!(run.registry, RegistryName::from("test"));
    assert_eq!(run.mode, BuildMode::Release);
    assert_eq!(run.stage_repo, StageRepoName::from("test-stage"));
    assert!(!run.started_at.is_empty());
    assert!(run.finished_at.is_none());
    assert_eq!(run.summary.recipes_total, 1);
    assert_eq!(run.summary.layers_total, 1);
    assert_eq!(run.summary.recipes_ok, 0);
    assert_eq!(run.summary.recipes_fail, 0);
    assert_eq!(run.summary.recipes_skip, 0);

    // Job shape: exactly one Pending job for the named recipe.
    let jobs = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(jobs.len(), 1);
    let job = &jobs[0];
    assert_eq!(job.recipe.as_str(), "m4");
    assert_eq!(job.layer, 0);
    assert_eq!(job.state, JobState::Pending);
    assert!(job.artifacts.is_empty());
}

#[test]
fn dispatch_single_recipe_unknown_recipe_errors_config_invalid() {
    let fx = build_fixture();
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("test"),
            recipe: Some(RecipeName::from("not-a-real-recipe")),
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    let err = fx.scheduler.dispatch_run(req).expect_err("unknown recipe");
    assert!(
        matches!(&err, Error::ConfigInvalid { message }
                if message.contains("not-a-real-recipe")
                && message.contains("not a member")),
        "got: {err:?}"
    );
}

#[test]
fn dispatch_single_recipe_unknown_registry_errors() {
    let fx = build_fixture();
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("not-there"),
            recipe: Some(RecipeName::from("m4")),
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    let err = fx.scheduler.dispatch_run(req).expect_err("unknown registry");
    assert!(
        matches!(&err, Error::RegistryUnknown(name) if name == "not-there"),
        "got: {err:?}"
    );
}

#[test]
fn cancel_run_marks_pending_jobs_cancelled() {
    let fx = build_fixture();
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("test"),
            recipe: None,
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    let run_id = fx.scheduler.dispatch_run(req).unwrap();
    fx.scheduler.cancel_run(&run_id).expect("cancel");

    let jobs = fx
        .state
        .list_jobs(&dispatcher::JobFilter {
            run_id: Some(run_id.clone()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(jobs.len(), 4);
    for job in &jobs {
        assert_eq!(
            job.state,
            dispatcher::JobState::Cancelled,
            "job {} should be Cancelled, got {:?}",
            job.recipe.as_str(),
            job.state
        );
    }
    let run = fx.state.get_run(&run_id).unwrap().unwrap();
    assert!(run.finished_at.is_some(), "finished_at must be set");
    assert_eq!(run.summary.recipes_skip, 4);
}

#[test]
fn cancel_run_unknown_run_errors() {
    let fx = build_fixture();
    let err = fx
        .scheduler
        .cancel_run(&dispatcher::RunId::from("nope"))
        .expect_err("unknown run");
    assert!(matches!(&err, Error::RunNotFound(s) if s == "nope"), "{err:?}");
}

#[test]
fn cancel_run_already_finished_is_conflict() {
    let fx = build_fixture();
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("test"),
            recipe: None,
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    let run_id = fx.scheduler.dispatch_run(req).unwrap();
    // Mark the run finished out-of-band; then a cancel attempt should
    // be a 409 Conflict.
    fx.state
        .set_run_finished_at(&run_id, "2026-05-16T23:59:59Z")
        .unwrap();
    let err = fx.scheduler.cancel_run(&run_id).expect_err("already done");
    assert!(matches!(&err, Error::Conflict { .. }), "{err:?}");
}

#[test]
fn cancel_run_emits_state_change_events() {
    let fx = build_fixture();
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("test"),
            recipe: None,
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    let run_id = fx.scheduler.dispatch_run(req).unwrap();
    fx.scheduler.cancel_run(&run_id).unwrap();
    let jobs = fx
        .state
        .list_jobs(&dispatcher::JobFilter {
            run_id: Some(run_id),
            ..Default::default()
        })
        .unwrap();
    for job in &jobs {
        let events = fx.state.list_events(&job.id, None, 100).unwrap();
        assert_eq!(
            events.len(),
            1,
            "expected one StateChange event for {}, got {:?}",
            job.recipe.as_str(),
            events
        );
        match &events[0].1 {
            dispatcher::JobEvent::StateChange { from, to, .. } => {
                assert_eq!(*from, dispatcher::JobState::Pending);
                assert_eq!(*to, dispatcher::JobState::Cancelled);
            }
            other => panic!("unexpected event variant: {other:?}"),
        }
    }
}

/// Records every `cancel` call and reports a configurable liveness so
/// the two `Running`-job paths in `cancel_run` can be exercised without
/// a real subprocess: `found_live = true` mimics an in-flight worker
/// (the executor would transition the job), `false` mimics no live
/// worker (cancel_run must force the transition itself).
struct RecordingHarness {
    cancelled: Mutex<Vec<String>>,
    found_live: bool,
}

impl WorkerHarness for RecordingHarness {
    fn spawn(&self, job_id: &JobId) -> Result<WorkerHandle, Error> {
        Ok(WorkerHandle { job_id: job_id.clone(), pid: 0 })
    }
    fn cancel(&self, job_id: &JobId) -> Result<bool, Error> {
        self.cancelled.lock().unwrap().push(job_id.as_str().to_string());
        Ok(self.found_live)
    }
    fn wait(&self, _handle: WorkerHandle) -> Result<WorkerExit, Error> {
        Ok(WorkerExit::Ok)
    }
}

// Dispatch a run, flip its layer-0 job to Running, then build a fresh
// scheduler over the same state wired to `harness` and cancel. Returns
// (run_id, the layer-0 job id, the rest) for assertions.
fn dispatch_then_running(
    fx: &Fixture,
    harness: Arc<RecordingHarness>,
) -> (dispatcher::RunId, JobId) {
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("test"),
            recipe: None,
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    let run_id = fx.scheduler.dispatch_run(req).unwrap();
    let jobs = fx
        .state
        .list_jobs(&JobFilter { run_id: Some(run_id.clone()), ..Default::default() })
        .unwrap();
    let running = jobs.iter().find(|j| j.layer == 0).expect("a layer-0 job").id.clone();
    assert!(fx.state.update_job_state(&running, JobState::Running).unwrap());

    let registries = vec![RegistryConfig {
        name: "test".to_string(),
        git_url: "https://example.invalid/test".to_string(),
        local_path: fx._dir.path().join("registry"),
        default_mode: BuildMode::Release,
        buildroot_repo: None,
        consumes: Vec::new(),
    }];
    let scheduler = LocalScheduler::new(registries, vec![test_stage_repo("test-stage", "test", true)], fx.state.clone() as Arc<dyn StateStore>)
        .with_harness(harness);
    scheduler.cancel_run(&run_id).expect("cancel");
    (run_id, running)
}

#[test]
fn cancel_run_signals_live_worker_and_leaves_transition_to_executor() {
    let fx = build_fixture();
    let harness = Arc::new(RecordingHarness { cancelled: Mutex::new(vec![]), found_live: true });
    let (run_id, running) = dispatch_then_running(&fx, harness.clone());

    // The running job's worker was signalled...
    assert_eq!(harness.cancelled.lock().unwrap().as_slice(), &[running.as_str().to_string()]);
    // ...and cancel_run left its DB transition to the executor (which,
    // in production, observes WorkerExit::Killed). So it is still Running.
    let job = fx.state.get_job(&running).unwrap().unwrap();
    assert_eq!(job.state, JobState::Running, "live-worker job is left for the executor");
    // Every other (Pending) job was cancelled, and the run finished.
    let jobs = fx
        .state
        .list_jobs(&JobFilter { run_id: Some(run_id.clone()), ..Default::default() })
        .unwrap();
    for j in jobs.iter().filter(|j| j.id != running) {
        assert_eq!(j.state, JobState::Cancelled, "pending job {} cancelled", j.recipe.as_str());
    }
    assert!(fx.state.get_run(&run_id).unwrap().unwrap().finished_at.is_some());
}

#[test]
fn cancel_run_force_cancels_running_job_with_no_live_worker() {
    let fx = build_fixture();
    // No live worker (daemon-restart scenario): cancel reports false.
    let harness = Arc::new(RecordingHarness { cancelled: Mutex::new(vec![]), found_live: false });
    let (_run_id, running) = dispatch_then_running(&fx, harness.clone());

    // cancel was attempted...
    assert_eq!(harness.cancelled.lock().unwrap().len(), 1);
    // ...and with no worker to do it, cancel_run force-transitioned the
    // orphaned Running job to Cancelled so it does not dangle.
    let job = fx.state.get_job(&running).unwrap().unwrap();
    assert_eq!(job.state, JobState::Cancelled, "orphaned running job force-cancelled");
}

#[test]
fn dispatch_with_missing_registry_path_errors_via_deps() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let state = Arc::new(SqliteStateStore::open(&state_dir).expect("open state"));

    // Point at a registry directory that doesn't exist on disk.
    let registries = vec![RegistryConfig {
        name: "ghost".to_string(),
        git_url: "https://example.invalid/ghost".to_string(),
        local_path: PathBuf::from("/nonexistent/ghost-registry"),
        default_mode: BuildMode::Release,
        buildroot_repo: None,
        consumes: Vec::new(),
    }];
    let scheduler = LocalScheduler::new(registries, vec![test_stage_repo("test-stage", "test", true)], state as Arc<dyn StateStore>);
    let req = DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("ghost"),
            recipe: None,
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    let err = scheduler.dispatch_run(req).expect_err("missing registry");
    assert!(matches!(err, Error::Deps(_)), "got: {err:?}");
}

#[test]
fn dispatch_round_trips_each_trigger_variant() {
    for trigger in [
        Trigger::Manual {
            operator: "alice".into(),
        },
        Trigger::Scheduled,
        Trigger::RegistryPush {
            git_sha: "f".repeat(40),
        },
    ] {
        let fx = build_fixture();
        let req = DispatchRequest {
            attestations: Vec::new(),
            kind: DispatchKind::Registry {
                registry: RegistryName::from("test"),
                recipe: None,
                stage_repo: None,
            },
            mode: BuildMode::Release,
            trigger: trigger.clone(),
        };
        let run_id = fx.scheduler.dispatch_run(req).unwrap();
        let run = fx.state.get_run(&run_id).unwrap().unwrap();
        assert_eq!(run.trigger, trigger);
    }
}

#[test]
fn dispatch_round_trips_both_modes() {
    for mode in [BuildMode::Bootstrap, BuildMode::Release] {
        let fx = build_fixture();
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
        let run_id = fx.scheduler.dispatch_run(req).unwrap();
        let run = fx.state.get_run(&run_id).unwrap().unwrap();
        assert_eq!(run.mode, mode);
    }
}

#[test]
fn two_dispatches_get_distinct_run_ids() {
    let fx = build_fixture();
    let req = || DispatchRequest {
        attestations: Vec::new(),
        kind: DispatchKind::Registry {
            registry: RegistryName::from("test"),
            recipe: None,
            stage_repo: None,
        },
        mode: BuildMode::Release,
        trigger: Trigger::Scheduled,
    };
    let a = fx.scheduler.dispatch_run(req()).unwrap();
    let b = fx.scheduler.dispatch_run(req()).unwrap();
    assert_ne!(a, b);

    // Both runs should be present and both should have 4 jobs each.
    let jobs_a = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(a),
            ..Default::default()
        })
        .unwrap();
    let jobs_b = fx
        .state
        .list_jobs(&JobFilter {
            run_id: Some(b),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(jobs_a.len(), 4);
    assert_eq!(jobs_b.len(), 4);
}
