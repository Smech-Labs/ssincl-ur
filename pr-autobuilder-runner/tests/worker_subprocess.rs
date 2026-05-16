//! Integration tests for [`SubprocessWorkerHarness`]. Tests use
//! `/bin/true`, `/bin/false`, and `/bin/sleep` so the supervision
//! path is exercised without depending on the runner's own `worker`
//! subcommand body (which is a v0 stub).

#![cfg(unix)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pr_autobuilder_runner::{
    Error, JobId, SubprocessWorkerHarness, WorkerExit, WorkerHandle, WorkerHarness,
};

fn state_dir() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    (tmp, dir)
}

fn harness_with_bin(bin: &str, state: PathBuf) -> SubprocessWorkerHarness {
    let bin = bin.to_string();
    SubprocessWorkerHarness::with_command_builder(
        move |_job_id| Command::new(&bin),
        state,
    )
}

fn harness_with_command(args: Vec<String>, state: PathBuf) -> SubprocessWorkerHarness {
    SubprocessWorkerHarness::with_command_builder(
        move |_job_id| {
            let mut c = Command::new(&args[0]);
            for a in &args[1..] {
                c.arg(a);
            }
            c
        },
        state,
    )
}

#[test]
fn spawn_true_returns_ok() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_bin("/bin/true", sd);
    let handle = h.spawn(&JobId::from("j-ok")).expect("spawn");
    let exit = h.wait(handle).expect("wait");
    assert_eq!(exit, WorkerExit::Ok);
}

#[test]
fn spawn_false_returns_failed() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_bin("/bin/false", sd);
    let handle = h.spawn(&JobId::from("j-fail")).expect("spawn");
    let exit = h.wait(handle).expect("wait");
    match exit {
        WorkerExit::Failed { exit_code } => assert_ne!(exit_code, 0),
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[test]
fn cancel_kills_long_running_subprocess() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_command(
        vec!["/bin/sleep".into(), "60".into()],
        sd,
    );
    let handle = h.spawn(&JobId::from("j-sleep")).expect("spawn");
    let started = Instant::now();
    h.cancel(&handle).expect("cancel");
    // The cancel implementation reaps the child synchronously; a
    // follow-up wait on the same job_id finds nothing and errors.
    let err = h.wait(handle).expect_err("already reaped");
    assert!(matches!(err, Error::WorkerSpawn { .. }), "{err:?}");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "cancel took too long: {elapsed:?}"
    );
}

#[test]
fn cancel_unknown_job_is_noop_ok() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_bin("/bin/true", sd);
    h.cancel(&WorkerHandle {
        job_id: JobId::from("nope"),
        pid: 0,
    })
    .expect("cancel of unknown is silent");
}

#[test]
fn wait_unknown_job_errors() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_bin("/bin/true", sd);
    let err = h
        .wait(WorkerHandle {
            job_id: JobId::from("nope"),
            pid: 0,
        })
        .expect_err("no in-flight");
    assert!(matches!(err, Error::WorkerSpawn { .. }), "{err:?}");
}

#[test]
fn spawn_unknown_exe_errors() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_bin("/this/definitely/does/not/exist", sd);
    let err = h.spawn(&JobId::from("j")).expect_err("no such file");
    assert!(matches!(err, Error::WorkerSpawn { .. }), "{err:?}");
}

#[test]
fn log_file_captures_stdout() {
    let (_tmp, sd) = state_dir();
    // /bin/echo prints to stdout; the harness redirects stdout into
    // the per-job log file.
    let h = harness_with_command(
        vec!["/bin/echo".into(), "hello-from-worker".into()],
        sd.clone(),
    );
    let job_id = JobId::from("j-echo");
    let handle = h.spawn(&job_id).expect("spawn");
    let exit = h.wait(handle).expect("wait");
    assert_eq!(exit, WorkerExit::Ok);

    let log_path = h.log_path_for(&job_id);
    assert!(log_path.exists(), "log file missing: {log_path:?}");
    let text = std::fs::read_to_string(&log_path).unwrap();
    assert!(text.contains("hello-from-worker"), "log: {text}");
}

#[test]
fn log_file_captures_stderr() {
    let (_tmp, sd) = state_dir();
    // `sh -c 'echo to-stderr 1>&2'` writes to stderr; the harness
    // redirects both stdout and stderr to the same log file.
    let h = harness_with_command(
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "echo to-stderr 1>&2".into(),
        ],
        sd.clone(),
    );
    let job_id = JobId::from("j-stderr");
    let handle = h.spawn(&job_id).expect("spawn");
    let _ = h.wait(handle).expect("wait");
    let text = std::fs::read_to_string(h.log_path_for(&job_id)).unwrap();
    assert!(text.contains("to-stderr"), "log: {text}");
}

#[test]
fn multiple_spawns_track_each_independently() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_bin("/bin/true", sd);
    let a = h.spawn(&JobId::from("a")).unwrap();
    let b = h.spawn(&JobId::from("b")).unwrap();
    assert_ne!(a.pid, b.pid);
    assert_eq!(h.wait(a).unwrap(), WorkerExit::Ok);
    assert_eq!(h.wait(b).unwrap(), WorkerExit::Ok);
}

#[test]
fn harness_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SubprocessWorkerHarness>();
    // And usable through Arc<dyn WorkerHarness>.
    let (_tmp, sd) = state_dir();
    let h: Arc<dyn WorkerHarness> = Arc::new(harness_with_bin("/bin/true", sd));
    let handle = h.spawn(&JobId::from("j")).unwrap();
    assert_eq!(h.wait(handle).unwrap(), WorkerExit::Ok);
}

#[test]
fn log_path_for_uses_state_dir_subpath() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_bin("/bin/true", sd.clone());
    let p = h.log_path_for(&JobId::from("01J6XYZ"));
    assert_eq!(p, sd.join("logs").join("01J6XYZ.log"));
}

#[test]
fn worker_subcommand_runs_against_current_exe() {
    // End-to-end style: invoke the runner's own binary in worker
    // mode. The v0 worker body just logs and exits 0; the supervisor
    // path captures the log and observes the Ok exit.
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return, // skip if not available
    };
    // The integration test binary IS the current_exe, not the runner.
    // We need the actual runner binary. cargo puts it next to the
    // test binary in the deps dir's parent.
    let runner_bin = exe
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("pr-autobuilder-runner"));
    let Some(runner_bin) = runner_bin else {
        return;
    };
    if !runner_bin.exists() {
        // Test runs sometimes don't include the bin (e.g., --tests
        // without --all-targets). Skip rather than fail.
        return;
    }

    let (_tmp, sd) = state_dir();
    let h = SubprocessWorkerHarness::new(runner_bin, sd.clone());
    let job_id = JobId::from("01J-real");
    let handle = h.spawn(&job_id).expect("spawn");
    let exit = h.wait(handle).expect("wait");
    assert_eq!(exit, WorkerExit::Ok);

    let log = std::fs::read_to_string(h.log_path_for(&job_id)).unwrap();
    assert!(
        log.contains("job_id=01J-real"),
        "expected the v0 worker body to log job_id; got: {log}"
    );
}
