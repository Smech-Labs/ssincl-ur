//! Daemon UDS bind tests. The daemon's `run_async` blocks until
//! shutdown_signal() fires; tests spawn it on a tokio task, wait for
//! the socket, optionally speak HTTP/1.1 to it via a raw UnixStream,
//! then abort the task.

#![cfg(unix)]

use std::time::Duration;

use dispatcher::{BuildMode, Daemon, WorkerMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

mod common;
use common::sample_config;

type DaemonTask = tokio::task::JoinHandle<Result<(), dispatcher::Error>>;

async fn wait_for_socket(p: &std::path::Path, daemon: &DaemonTask) {
    use std::os::unix::fs::FileTypeExt;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if std::fs::metadata(p).is_ok_and(|m| m.file_type().is_socket()) {
            return;
        }
        assert!(!daemon.is_finished(), "daemon exited before binding {p:?}");
        assert!(tokio::time::Instant::now() < deadline, "no socket at {p:?} after 10s");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn daemon_creates_socket_file_at_configured_path() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let socket_path = tmp.path().join("api.sock");
    let cfg = sample_config(state_dir, socket_path.clone());

    let daemon = Daemon::from_config(cfg, None).unwrap();
    let handle = tokio::spawn(daemon.run_async());

    wait_for_socket(&socket_path, &handle).await;

    handle.abort();
}

#[tokio::test]
async fn daemon_replaces_stale_socket_file() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let socket_path = tmp.path().join("api.sock");
    // Pre-populate the socket path with a regular file -- simulates
    // an unclean shutdown of a prior daemon.
    std::fs::write(&socket_path, b"stale").unwrap();
    assert!(socket_path.exists());

    let cfg = sample_config(state_dir, socket_path.clone());
    let daemon = Daemon::from_config(cfg, None).unwrap();
    let handle = tokio::spawn(daemon.run_async());

    wait_for_socket(&socket_path, &handle).await;

    handle.abort();
}

#[tokio::test]
async fn daemon_uds_serves_http_requests() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let socket_path = tmp.path().join("api.sock");
    let cfg = sample_config(state_dir, socket_path.clone());

    let daemon = Daemon::from_config(cfg, None).unwrap();
    let handle = tokio::spawn(daemon.run_async());

    wait_for_socket(&socket_path, &handle).await;

    // Connect and issue a raw HTTP/1.1 request. No auth header ->
    // expect 401. We just need to verify the daemon speaks HTTP
    // over UDS.
    let mut stream = UnixStream::connect(&socket_path).await.expect("connect");
    stream
        .write_all(b"GET /api/v1/jobs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    stream.flush().await.unwrap();

    let mut buf = Vec::new();
    // Read with a timeout to avoid blocking indefinitely.
    let read_result = tokio::time::timeout(
        Duration::from_secs(10),
        async {
            let mut chunk = [0u8; 1024];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
                if buf.len() > 8 * 1024 {
                    break;
                }
            }
        },
    )
    .await;
    assert!(read_result.is_ok(), "read timed out");

    let text = String::from_utf8_lossy(&buf);
    assert!(
        text.starts_with("HTTP/1.1 401"),
        "expected 401 Unauthorized; got: {text:?}"
    );
    let (_, body) = text.split_once("\r\n\r\n").expect("header/body split");
    let body: serde_json::Value = serde_json::from_str(body).expect("JSON error body");
    assert_eq!(body["status"], 401, "{body}");
    assert_eq!(body["code"], "unauthorized", "{body}");

    handle.abort();
}

#[tokio::test]
async fn daemon_refuses_a_socket_another_daemon_is_serving() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let socket_path = tmp.path().join("api.sock");
    let live = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();

    let cfg = sample_config(state_dir, socket_path.clone());
    let daemon = Daemon::from_config(cfg, None).unwrap();
    let err = daemon.run_async().await.expect_err("a live socket must be refused");
    assert!(err.to_string().contains("another dispatch is serving"), "{err}");

    std::os::unix::net::UnixStream::connect(&socket_path).expect("live socket still accepts");
    drop(live);
}

#[test]
fn a_seeded_store_topology_wins_over_the_config_and_gets_its_scratch_floor() {
    use dispatcher::{SqliteStateStore, StateStore, Topology};
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let cfg = sample_config(state_dir.clone(), tmp.path().join("api.sock"));

    let mut saved = Topology::from_config(&cfg);
    let mut floor = saved.stage_repos[0].clone();
    floor.name = "stage0".into();
    floor.root = tmp.path().join("stage0");
    floor.trust_root_path = tmp.path().join("stage0/metadata/1.root.json");
    saved.stage_repos.push(floor);
    {
        let store = SqliteStateStore::open(&state_dir).unwrap();
        store.save_topology(&saved).unwrap();
    }

    let daemon = Daemon::from_config(cfg, None).unwrap();
    drop(daemon);
    let topo = SqliteStateStore::open(&state_dir)
        .unwrap()
        .load_topology()
        .unwrap()
        .expect("topology stays seeded");
    let names: Vec<&str> = topo.stage_repos.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["test", "stage0"], "the store, not the config, is authoritative");
    assert!(topo.stage_repos[1].scratch_floor, "the legacy scalar seeds the scratch floor flag");
}

#[test]
fn subprocess_workers_without_a_config_path_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let mut cfg = sample_config(state_dir, tmp.path().join("api.sock"));
    cfg.worker_mode = WorkerMode::Subprocess;
    let err = Daemon::from_config(cfg, None).expect_err("config_path is required");
    assert!(err.to_string().contains("config_path"), "{err}");
}

#[tokio::test]
async fn graceful_shutdown_interrupts_running_jobs_and_unlinks_the_socket() {
    use dispatcher::{
        Job, JobFilter, JobId, JobKind, JobState, RegistryName, Run, RunId, RunSummary,
        StageRepoName, Trigger,
    };
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let socket_path = tmp.path().join("api.sock");
    let daemon = Daemon::from_config(sample_config(state_dir, socket_path.clone()), None).unwrap();
    let store = daemon.app_state().store.clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(daemon.run_until(async {
        let _ = stopped.await;
    }));
    wait_for_socket(&socket_path, &handle).await;

    store
        .create_run(&Run {
            id: RunId::from("R1"),
            trigger: Trigger::Manual { operator: "tester".into() },
            mode: BuildMode::Release,
            kind: JobKind::Build,
            registry: RegistryName::from("test"),
            registry_sha: String::new(),
            stage_repo: StageRepoName::from("test"),
            started_at: "2026-09-30T00:00:00Z".into(),
            finished_at: None,
            summary: RunSummary { recipes_total: 1, recipes_ok: 0, recipes_fail: 0, recipes_skip: 0 },
            recipe_path: None,
        })
        .unwrap();
    store
        .create_job(&Job {
            id: JobId::from("J1"),
            run_id: RunId::from("R1"),
            recipe: "m4".into(),
            kind: JobKind::Build,
            state: JobState::Running,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
            check: None,
        })
        .unwrap();

    stop.send(()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .expect("daemon stops within 10s")
        .expect("daemon task joins");
    assert!(result.is_ok(), "{result:?}");
    assert!(!socket_path.exists(), "socket unlinked on graceful shutdown");
    let running = store
        .list_jobs(&JobFilter { state: Some(JobState::Running), ..Default::default() })
        .unwrap();
    assert!(running.is_empty(), "{running:?}");
    assert_eq!(store.get_job(&JobId::from("J1")).unwrap().unwrap().state, JobState::Interrupted);
}

#[tokio::test]
async fn every_optional_loop_starts_and_the_daemon_still_stops() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let compositions = tmp.path().join("compositions/broken");
    std::fs::create_dir_all(&compositions).unwrap();
    std::fs::write(compositions.join("composition.toml"), "[composition\n").unwrap();
    let socket_path = tmp.path().join("api.sock");
    let mut cfg = sample_config(state_dir, socket_path.clone());
    cfg.stage_repos[0].root = tmp.path().join("stage");
    cfg.stage_repos.push(dispatcher::StageRepoConfig {
        url: Some("http://127.0.0.1:9/Remote".into()),
        ..common::stage_repo("Remote", tmp.path().join("upstream/Remote"))
    });
    cfg.gc.enabled = true;
    cfg.gc.min_free_bytes = u64::MAX;
    std::fs::create_dir_all(cfg.work_root()).unwrap();
    cfg.compose.enabled = true;
    cfg.converge.enabled = true;
    cfg.trust.probe_urls = vec!["http://127.0.0.1:9/timestamp.json".into()];
    cfg.trust.heartbeat_interval_secs = 3600;
    cfg.federation.enabled = true;

    let daemon = Daemon::from_config(cfg, None).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(daemon.run_until(async {
        let _ = stopped.await;
    }));
    wait_for_socket(&socket_path, &handle).await;
    // Past the 500 ms converge debounce, so each loop's first tick has run.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!handle.is_finished(), "a loop's first tick took the daemon down");

    stop.send(()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .expect("daemon stops within 10s")
        .expect("daemon task joins");
    assert!(result.is_ok(), "{result:?}");
    assert!(!socket_path.exists());
}
