//! The systemd adoption path, driven by the real systemd-socket-activate.
//!
//! The parent test re-runs this binary as the activated child, so the
//! child's LISTEN_PID names a process that actually holds fd 3.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::sync_channel;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use tempfile::tempdir;
use uds_http::{Client, HttpResponse, serve_unix};

const ACTIVATE: &str = "/usr/bin/systemd-socket-activate";
const CHILD: &str = "UDS_HTTP_ACTIVATION_CHILD";

/// Every non-stdio socket fd this process holds, with whether it is
/// close-on-exec.
fn socket_fds() -> Vec<(i32, bool)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
        let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        if fd < 3 {
            continue;
        }
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        if !target.to_string_lossy().starts_with("socket:") {
            continue;
        }
        let Ok(info) = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")) else {
            continue;
        };
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .and_then(|f| u32::from_str_radix(f.trim(), 8).ok())
            .unwrap();
        out.push((fd, flags & 0o2000000 != 0));
    }
    out
}

#[test]
fn activation_child() {
    let Some(bogus) = std::env::var_os(CHILD) else {
        return;
    };
    let bogus = Path::new(&bogus).to_path_buf();
    let (done_tx, done_rx) = sync_channel(1);
    let (second_tx, second_rx) = sync_channel::<String>(1);
    let done_tx = Mutex::new(done_tx);
    let second_rx = Mutex::new(second_rx);
    let handle = serve_unix(&bogus, 1, move |_| {
        let second = second_rx.lock().unwrap().recv().unwrap();
        let fds = socket_fds();
        let body = format!(
            r#"{{"leaked":{:?},"second":{second:?}}}"#,
            fds.iter().filter(|(_, cloexec)| !cloexec).map(|(fd, _)| fd).collect::<Vec<_>>(),
        );
        let _ = done_tx.lock().unwrap().send(());
        HttpResponse::json(200, body)
    })
    .unwrap();
    let second = match serve_unix(&bogus, 1, |_| HttpResponse::json(200, "")) {
        Ok(_) => "adopted twice".into(),
        Err(e) => e.to_string(),
    };
    second_tx.send(second).unwrap();
    done_rx.recv_timeout(Duration::from_secs(30)).unwrap();
    handle.shutdown();
}

#[test]
fn an_activated_server_serves_the_passed_socket() {
    if !Path::new(ACTIVATE).exists() {
        return;
    }
    let dir = tempdir().unwrap();
    let socket = dir.path().join("a.sock");
    let bogus = dir.path().join("must-not-bind.sock");
    let mut activate = Command::new(ACTIVATE);
    activate.arg("-l").arg(&socket).arg(format!("-E{CHILD}={}", bogus.display()));
    // systemd-socket-activate scrubs the environment; keep the child's coverage.
    if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
        activate.arg(format!("-ELLVM_PROFILE_FILE={profile}"));
    }
    let mut child = activate
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "activation_child", "--test-threads=1"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "systemd-socket-activate never bound");
        thread::sleep(Duration::from_millis(10));
    }

    let resp = Client::new(&socket).request("GET", "/", &[], None).unwrap();
    let body = String::from_utf8(resp.body).unwrap();
    assert!(child.wait().unwrap().success());

    assert_eq!(resp.status, 200);
    assert!(body.contains(r#""leaked":[]"#), "{body}");
    assert!(body.contains("already adopted"), "{body}");
    assert!(!bogus.exists(), "the activated server bound its own path");
    assert!(socket.exists(), "the activated server removed systemd's socket");
}
