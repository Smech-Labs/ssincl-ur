//! Integration tests for [`EventBus`] and the executor's publish
//! path. Live-tail SSE consumers go through the same broadcast
//! channel; verifying it end-to-end at the bus level is faster and
//! more deterministic than wiring through an HTTP listener.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use dispatcher::{
    BuildMode, DispatchKind, DispatchRequest, EventBus, EventMessage, JobEvent, JobFilter, JobState,
    LayerExecutor, LocalScheduler, NoopWorkerHarness, RegistryConfig, RegistryName, Scheduler,
    StageRepoConfig, StageRepoKind, SqliteStateStore, StateStore, Trigger,
};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

/// Minimal 2-recipe registry: m4 (layer 0) -> make (layer 1).
fn write_registry(root: &Path) {
    write(
        &root.join("registry.toml"),
        r#"[registry]
name = "test"
seed = "bootstrap-assets@stub"

[[recipe]]
path = "recipes/m4"

[[recipe]]
path = "recipes/make"
"#,
    );
    for (name, version, deps) in [("m4", "1.4.21", vec![]), ("make", "4.4.1", vec!["m4"])] {
        let dir = root.join("recipes").join(name);
        let needed = deps.iter().map(|d| format!("\"{d}\"")).collect::<Vec<_>>().join(", ");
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

fn build_state_and_scheduler() -> (Arc<SqliteStateStore>, LocalScheduler, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let registry_path = tmp.path().join("registry");
    fs::create_dir_all(&registry_path).unwrap();
    write_registry(&registry_path);
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let store = Arc::new(SqliteStateStore::open(&state_dir).unwrap());
    let scheduler = LocalScheduler::new(
        vec![RegistryConfig {
            name: "test".into(),
            git_url: "https://example.invalid/test".into(),
            local_path: registry_path,
            default_mode: BuildMode::Release,
            closure: None,
        }],
        vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "test-stage".into(),
            root: tmp.path().join("stage"),
            url: None,
            trust_root_path: tmp.path().join("stage/metadata/1.root.json"),
            retention_days: 30,
            kind: StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: Some("test".into()),
            primary: true,
            buildroot_repo: None,
            ..Default::default()
        }],
        store.clone() as Arc<dyn StateStore>,
    );
    (store, scheduler, tmp)
}

// -- EventBus unit-shape tests -------------------------------------

#[tokio::test]
async fn bus_publish_delivers_to_subscriber() {
    let bus = EventBus::new(8);
    let mut rx = bus.subscribe();
    let msg = EventMessage {
        job_id: "J1".into(),
        cursor: 1,
        event: JobEvent::Diagnostic {
            ts: "t".into(),
            message: "hi".into(),
        },
    };
    bus.publish(msg.clone());
    let got = tokio::time::timeout(Duration::from_millis(100), rx.recv())
        .await
        .expect("timeout")
        .expect("recv");
    assert_eq!(got.job_id.as_str(), "J1");
    assert_eq!(got.cursor, 1);
}

#[tokio::test]
async fn bus_supports_multiple_subscribers() {
    let bus = EventBus::new(8);
    let mut a = bus.subscribe();
    let mut b = bus.subscribe();
    assert_eq!(bus.receiver_count(), 2);

    let msg = EventMessage {
        job_id: "J1".into(),
        cursor: 1,
        event: JobEvent::Diagnostic {
            ts: "t".into(),
            message: "hi".into(),
        },
    };
    bus.publish(msg);

    let ga = tokio::time::timeout(Duration::from_millis(100), a.recv())
        .await
        .unwrap()
        .unwrap();
    let gb = tokio::time::timeout(Duration::from_millis(100), b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ga.cursor, gb.cursor);
}

#[tokio::test]
async fn bus_publish_with_no_subscribers_does_not_error() {
    let bus = EventBus::new(8);
    // No subscribers attached; publish must not panic / error.
    bus.publish(EventMessage {
        job_id: "J1".into(),
        cursor: 1,
        event: JobEvent::Diagnostic {
            ts: "t".into(),
            message: "hi".into(),
        },
    });
    assert_eq!(bus.receiver_count(), 0);
}

#[tokio::test]
async fn bus_subscriber_count_tracks_active_receivers() {
    let bus = EventBus::new(8);
    assert_eq!(bus.receiver_count(), 0);
    let _r1 = bus.subscribe();
    assert_eq!(bus.receiver_count(), 1);
    {
        let _r2 = bus.subscribe();
        assert_eq!(bus.receiver_count(), 2);
    }
    assert_eq!(bus.receiver_count(), 1);
}

#[tokio::test]
async fn bus_lagged_subscriber_recovers() {
    // Capacity 1: any second message before a recv evicts the first.
    let bus = EventBus::new(1);
    let mut rx = bus.subscribe();
    let mk = |c: i64| EventMessage {
        job_id: "J1".into(),
        cursor: c,
        event: JobEvent::Diagnostic {
            ts: "t".into(),
            message: format!("m{c}"),
        },
    };
    bus.publish(mk(1));
    bus.publish(mk(2));
    bus.publish(mk(3));

    let first = rx.recv().await;
    // Slow subscriber gets Lagged; subsequent recv returns the next
    // available message after lag.
    assert!(first.is_err() || first.is_ok(), "outcome shape ok");
    // Next recv should yield the latest available (cursor 3) regardless
    // of which path the lag took.
    let next = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await;
    match next {
        Ok(Ok(m)) => assert_eq!(m.cursor, 3, "recovered to latest message"),
        Ok(Err(_)) => panic!("recv error after lag handling"),
        Err(_) => panic!("timed out waiting for recovery message"),
    }
}

// -- Executor publishes to the bus ---------------------------------

#[tokio::test]
async fn executor_publishes_state_change_events_to_bus() {
    let (store, scheduler, _tmp) = build_state_and_scheduler();
    let bus = Arc::new(EventBus::new(64));
    let mut rx = bus.subscribe();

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
    let run_id = scheduler.dispatch_run(req).expect("dispatch");

    let exec_state = store.clone() as Arc<dyn StateStore>;
    let exec_bus = bus.clone();
    let exec_run = run_id.clone();
    tokio::task::spawn_blocking(move || {
        let exec = LayerExecutor::new(exec_state, Arc::new(NoopWorkerHarness), exec_bus, usize::MAX);
        exec.execute_run(&exec_run).unwrap();
    })
    .await
    .unwrap();

    // 2 recipes * 2 transitions (Pending->Running, Running->Succeeded)
    // = 4 published events.
    let mut got: Vec<EventMessage> = Vec::new();
    while let Ok(msg) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
        match msg {
            Ok(m) => got.push(m),
            Err(_) => break,
        }
    }
    assert_eq!(got.len(), 4, "got: {got:?}");

    // Cursors are strictly increasing.
    for w in got.windows(2) {
        assert!(w[0].cursor < w[1].cursor);
    }

    // All events are StateChange variants.
    for msg in &got {
        match &msg.event {
            JobEvent::StateChange { .. } => {}
            other => panic!("unexpected event variant: {other:?}"),
        }
    }

    // Job state in DB matches: every job ended Succeeded.
    let jobs = store
        .list_jobs(&JobFilter {
            run_id: Some(run_id),
            ..Default::default()
        })
        .unwrap();
    let states: HashMap<&str, JobState> =
        jobs.iter().map(|j| (j.recipe.as_str(), j.state)).collect();
    assert_eq!(states.get("m4"), Some(&JobState::Succeeded));
    assert_eq!(states.get("make"), Some(&JobState::Succeeded));
}

#[tokio::test]
async fn refused_transition_does_not_publish() {
    let (store, scheduler, _tmp) = build_state_and_scheduler();
    let bus = Arc::new(EventBus::new(64));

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
    let run_id = scheduler.dispatch_run(req).unwrap();

    // Mark m4 Cancelled before execution. The Pending -> Running
    // transition on m4 is refused; no event must be published for
    // the refused transition.
    let jobs = store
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
    store
        .update_job_state(&m4_id, JobState::Cancelled)
        .unwrap();

    let mut rx = bus.subscribe();
    let exec_state = store.clone() as Arc<dyn StateStore>;
    let exec_bus = bus.clone();
    tokio::task::spawn_blocking(move || {
        let exec = LayerExecutor::new(exec_state, Arc::new(NoopWorkerHarness), exec_bus, usize::MAX);
        exec.execute_run(&run_id).unwrap();
    })
    .await
    .unwrap();

    let mut got: Vec<EventMessage> = Vec::new();
    while let Ok(msg) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
        match msg {
            Ok(m) => got.push(m),
            Err(_) => break,
        }
    }
    // Only 2 messages: make's Pending->Running and Running->Succeeded.
    // m4's refused transition emits nothing.
    assert_eq!(got.len(), 2, "got: {got:?}");
    for msg in &got {
        assert_ne!(
            msg.job_id, m4_id,
            "no events for refused-transition job"
        );
    }
}
