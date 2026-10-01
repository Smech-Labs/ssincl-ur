//! Daemon UDS bind tests. The daemon's `run_async` blocks until
//! shutdown_signal() fires; tests spawn it on a tokio task, observe
//! the socket file appearing on disk, optionally speak HTTP/1.1 to
//! it via a raw UnixStream, then abort the task.

#![cfg(unix)]

use std::path::PathBuf;
use std::time::Duration;

use dispatcher::{
    BuildMode, Config, Daemon, RegistryConfig, StageRepoConfig, WorkerMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

fn sample_config(state_dir: PathBuf, socket_path: PathBuf) -> Config {
    Config {
        socket_path,
        cache_dir: state_dir.join("cache"),
        state_dir,
        max_parallel_builds: 2,
        compose: Default::default(),
        worker_mode: WorkerMode::Noop,
        auth_verify_key_hex: "ab".repeat(32),
        worker_run_pipeline: false,
        registries: vec![RegistryConfig {
            name: "test".into(),
            git_url: "https://example.invalid/test".into(),
            local_path: PathBuf::from("/nonexistent"),
            default_mode: BuildMode::Release,
            closure: None,
        }],
        stage_repos: vec![StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: "test".into(),
            root: PathBuf::from("/nonexistent/stage"),
            url: None,
            trust_root_path: PathBuf::from("/nonexistent/stage/metadata/1.root.json"),
            retention_days: 30,
        kind: dispatcher::StageRepoKind::Native,
        signing_key_seed_hex: None,
        realizes: None, primary: false,        buildroot_repo: None,         ..Default::default() }],
        scratch_buildroot_repo: "stage0".into(),
        attestation_key_seed_hex: None,
        scratch_repo_root: None,
        license_reference_dir: None,
        seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
        gc: Default::default(),
        interrupt_retry_cap: 3,
        converge: Default::default(),
        federation: Default::default(),
        trust_key_dir: None,
    }
}

async fn wait_for_path(p: &std::path::Path, max_ms: u64) -> bool {
    let mut elapsed = 0;
    while elapsed < max_ms {
        if p.exists() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        elapsed += 50;
    }
    false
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

    let appeared = wait_for_path(&socket_path, 2000).await;
    assert!(appeared, "socket file not created at {socket_path:?}");

    // It is in fact a unix socket, not a regular file.
    let meta = std::fs::metadata(&socket_path).unwrap();
    let ft = meta.file_type();
    use std::os::unix::fs::FileTypeExt;
    assert!(ft.is_socket(), "expected a socket; got {meta:?}");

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

    // Wait for the daemon to replace the stale file with a real
    // socket.
    let mut tries = 40;
    let mut is_socket = false;
    while tries > 0 {
        if let Ok(meta) = std::fs::metadata(&socket_path) {
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_socket() {
                is_socket = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        tries -= 1;
    }
    assert!(is_socket, "daemon did not replace stale file with a socket");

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

    // Wait for bind.
    assert!(wait_for_path(&socket_path, 2000).await, "no socket");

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
        Duration::from_secs(2),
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
