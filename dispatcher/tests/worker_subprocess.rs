//! Integration tests for [`SubprocessWorkerHarness`]. Most tests use
//! `/bin/true`, `/bin/false`, and `/bin/sleep` so the supervision
//! path is exercised without running a real build.

#![cfg(unix)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dispatcher::{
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
    assert!(h.cancel(&JobId::from("j-sleep")).expect("cancel"), "live child");
    // cancel only signals (SIGKILL); wait() owns reaping and observes
    // the kill as WorkerExit::Killed -- the path the executor relies on
    // to transition a cancelled job to Cancelled.
    let exit = h.wait(handle).expect("wait reaps the killed child");
    assert_eq!(exit, WorkerExit::Killed { signal: 9 });
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "cancel took too long: {elapsed:?}"
    );
}

#[test]
fn a_cancel_before_spawn_keeps_the_worker_from_starting() {
    let (tmp, sd) = state_dir();
    let marker = tmp.path().join("started");
    let h = harness_with_command(
        vec!["/bin/sh".into(), "-c".into(), format!("touch {}", marker.display())],
        sd,
    );
    let job = JobId::from("j-race");
    assert!(!h.cancel(&job).unwrap(), "no live child yet");
    let handle = h.spawn(&job).expect("a pre-cancelled spawn is not an error");
    assert_eq!(h.wait(handle).unwrap(), WorkerExit::Killed { signal: 9 });
    assert!(!marker.exists(), "the cancelled worker must never run");
}

#[test]
fn a_second_spawn_of_a_live_job_is_refused() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_command(vec!["/bin/sleep".into(), "60".into()], sd);
    let job = JobId::from("j-dup");
    let first = h.spawn(&job).expect("spawn");
    let err = h.spawn(&job).expect_err("duplicate job id");
    assert!(err.to_string().contains("already has a live worker"), "{err}");
    assert!(h.cancel(&job).unwrap(), "the first child is still tracked");
    assert_eq!(h.wait(first).unwrap(), WorkerExit::Killed { signal: 9 });
}

#[test]
fn cancel_unknown_job_is_noop_ok() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_bin("/bin/true", sd);
    assert!(
        !h.cancel(&JobId::from("nope")).expect("cancel of unknown is silent"),
        "no live child for an unknown job",
    );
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

fn logged_argv(h: &SubprocessWorkerHarness, job: &JobId) -> String {
    let handle = h.spawn(job).expect("spawn");
    assert_eq!(h.wait(handle).unwrap(), WorkerExit::Ok);
    std::fs::read_to_string(h.log_path_for(job)).unwrap()
}

#[test]
fn new_runs_the_worker_subcommand_with_the_job() {
    let (_tmp, sd) = state_dir();
    let h = SubprocessWorkerHarness::new(PathBuf::from("/bin/echo"), sd);
    assert_eq!(logged_argv(&h, &JobId::from("01J-new")), "worker --job 01J-new\n");
}

#[test]
fn for_daemon_passes_the_config_path() {
    let (_tmp, sd) = state_dir();
    let h = SubprocessWorkerHarness::for_daemon(
        PathBuf::from("/bin/echo"),
        PathBuf::from("/etc/dispatcher/dispatch.toml"),
        sd,
    );
    assert_eq!(
        logged_argv(&h, &JobId::from("01J-d")),
        "worker --job 01J-d --config /etc/dispatcher/dispatch.toml\n"
    );
}

#[test]
fn spawn_errors_when_the_log_dir_cannot_be_made() {
    let (tmp, _sd) = state_dir();
    let not_a_dir = tmp.path().join("file");
    std::fs::write(&not_a_dir, b"x").unwrap();
    let h = harness_with_bin("/bin/true", not_a_dir);
    let err = h.spawn(&JobId::from("j")).expect_err("logs/ under a file");
    assert!(matches!(&err, Error::WorkerSpawn { message } if message.starts_with("mkdir ")), "{err:?}");
}

#[test]
fn log_path_for_uses_state_dir_subpath() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_bin("/bin/true", sd.clone());
    let p = h.log_path_for(&JobId::from("01J6XYZ"));
    assert_eq!(p, sd.join("logs").join("01J6XYZ.log"));
}

#[test]
fn worker_subcommand_reports_a_missing_config_by_path() {
    let runner_bin = PathBuf::from(env!("CARGO_BIN_EXE_smech-dispatch"));

    // Point the worker at an empty re-rooted tree: the config path is fixed
    // by the deployment layout, so the failure mode is a missing file at a
    // named path, not an unresolved argument.
    let (_root_tmp, empty_root) = state_dir();
    let (_tmp, sd) = state_dir();
    let h = SubprocessWorkerHarness::with_command_builder(
        move |job_id| {
            let mut cmd = Command::new(&runner_bin);
            cmd.arg("worker").arg("--job").arg(job_id.as_str());
            cmd.arg("--root").arg(&empty_root);
            cmd
        },
        sd.clone(),
    );
    let job_id = JobId::from("01J-real");
    let handle = h.spawn(&job_id).expect("spawn");
    let exit = h.wait(handle).expect("wait");
    match exit {
        WorkerExit::Failed { exit_code } => assert_eq!(exit_code, 1),
        other => panic!("expected Failed{{exit_code: 1}}; got {other:?}"),
    }

    let log = std::fs::read_to_string(h.log_path_for(&job_id)).unwrap();
    assert!(
        log.contains("etc/dispatcher/dispatch.toml"),
        "expected the error to name the config path; got: {log}"
    );
}

fn gone_or_zombie(pid: &str) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat.rsplit_once(") ").is_some_and(|(_, rest)| rest.starts_with('Z')),
    }
}

#[test]
fn cancel_kills_the_workers_grandchildren_too() {
    let (tmp, sd) = state_dir();
    let pidfile = tmp.path().join("grandchild.pid");
    let h = harness_with_command(
        vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("sleep 60 & echo $! > {}; wait", pidfile.display()),
        ],
        sd,
    );
    let job = JobId::from("j-tree");
    let handle = h.spawn(&job).expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(5);
    let pid = loop {
        if let Ok(s) = std::fs::read_to_string(&pidfile)
            && s.ends_with('\n')
        {
            break s.trim().to_string();
        }
        assert!(Instant::now() < deadline, "the grandchild never started");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(!gone_or_zombie(&pid), "the grandchild runs before cancel");

    assert!(h.cancel(&job).unwrap());
    assert_eq!(h.wait(handle).unwrap(), WorkerExit::Killed { signal: 9 });

    let deadline = Instant::now() + Duration::from_secs(5);
    while !gone_or_zombie(&pid) {
        assert!(Instant::now() < deadline, "grandchild {pid} survived the cancel");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn spawn_errors_when_the_log_file_cannot_be_created() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_bin("/bin/true", sd);
    let job = JobId::from("j");
    std::fs::create_dir_all(h.log_path_for(&job)).unwrap();
    let err = h.spawn(&job).expect_err("the log path is a directory");
    assert!(matches!(&err, Error::WorkerSpawn { message } if message.starts_with("create log file ")), "{err:?}");
}

#[test]
fn debug_names_the_state_dir_and_in_flight_count() {
    let (_tmp, sd) = state_dir();
    let h = harness_with_bin("/bin/true", sd.clone());
    let s = format!("{h:?}");
    assert!(s.starts_with("SubprocessWorkerHarness {"), "{s}");
    assert!(s.contains(&format!("{sd:?}")) && s.contains("in_flight: 0"), "{s}");
}
